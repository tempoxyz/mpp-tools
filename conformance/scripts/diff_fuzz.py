#!/usr/bin/env python3
"""
Differential fuzzer for MPP conformance adapters.

Generates protocol inputs with Hypothesis, sends each one to every selected
adapter and to the TypeScript reference adapter (mppx), and compares the
normalized results: the same success or failure class, and the same parsed
value. Each new divergence is shrunk to a minimal input and printed as a
vector scenario ready to paste into vectors/. Known, accepted differences live
in fuzz/allowlist.json.

Usage:
    uv run --locked python scripts/diff_fuzz.py [--adapters python,go]
        [--budget SECONDS] [--max-examples N] [--seed N] [--operations OPS] [--report PATH]
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import secrets
import string
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Literal, NotRequired, TypedDict, cast, get_args

from harness import CONFORMANCE_DIR, AdapterClient, AdapterConfig, AdapterSession, discover_adapters
from hypothesis import HealthCheck, Phase, Verbosity, given, seed, settings
from hypothesis import strategies as st
from models import AdapterResponse, ErrorType, JsonObject, JsonValue

REFERENCE = "typescript"
ALLOWLIST_PATH = CONFORMANCE_DIR / "fuzz" / "allowlist.json"
FuzzOperation = Literal[
    "challenge.parse",
    "challenge.format",
    "credential.parse",
    "credential.format",
    "receipt.parse",
    "receipt.format",
    "base64url.encode",
    "base64url.decode",
    "challenge.id",
]
"""An operation the fuzzers send to adapters."""
OPERATIONS: tuple[FuzzOperation, ...] = get_args(FuzzOperation)
PARSE_FOR_FORMAT: dict[FuzzOperation, FuzzOperation] = {
    "challenge.format": "challenge.parse",
    "credential.format": "credential.parse",
    "receipt.format": "receipt.parse",
}
DivergenceKind = Literal["accepts", "rejects", "value", "crash", "reference_crash"]
"""How an adapter outcome diverges from the reference."""
KINDS: tuple[DivergenceKind, ...] = get_args(DivergenceKind)
Category = Literal["harmless", "sdk-bug", "adapter-bug"]
"""Why an allowlisted divergence is accepted."""
CATEGORIES: tuple[Category, ...] = get_args(Category)
# Values compared whole: a difference inside them is one field, not one per key.
OPAQUE_FIELDS = {"request", "payload", "extra", "source"}
# Fields are named this many objects deep; deeper differences name their parent.
MAX_FIELD_DEPTH = 8
VECTOR_FILES: dict[FuzzOperation, str] = {
    "challenge.parse": "www-authenticate.json",
    "challenge.format": "www-authenticate.json",
    "credential.parse": "authorization.json",
    "credential.format": "authorization.json",
    "receipt.parse": "receipt.json",
    "receipt.format": "receipt.json",
    "base64url.encode": "base64url.json",
    "base64url.decode": "base64url.json",
    "challenge.id": "challenge-id.json",
}
ERROR_TYPES: dict[str, ErrorType] = {
    "parse": "parse_error",
    "format": "format_error",
    "base64url": "encoding_error",
    "challenge.id": "generation_error",
}
CALL_TIMEOUT = 20.0
CHUNK_EXAMPLES = 25
# Shrinking stops this long after a batch first diverges, keeping the best so far.
SHRINK_SECONDS = 20.0


def as_choice[T: str](value: str, choices: tuple[T, ...]) -> T | None:
    """value as the member of a Literal string set it equals, or None when it is not one."""
    return next((choice for choice in choices if choice == value), None)


# ---------------------------------------------------------------------------
# Normalization and comparison
# ---------------------------------------------------------------------------


def b64url(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


REQUIRED_FIELDS = {
    "challenge": {"id", "realm", "method", "intent", "request"},
    "credential": {"challenge", "payload"},
    "receipt": {"status", "timestamp", "reference"},
}


def _drop_empty(value: JsonValue, required: set[str]) -> JsonValue:
    """Drop optional fields that are null, "" or {}: SDKs differ in omitting them."""
    if not isinstance(value, dict):
        return value
    return {key: item for key, item in value.items() if key in required or item not in (None, "", {})}


def _number(value: JsonValue) -> JsonValue:
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 2**53:
        return float(value)
    return value


_Container = dict[str, JsonValue] | list[JsonValue]


def _numbers(value: JsonValue) -> JsonValue:
    """Compare integers beyond 2**53 as the doubles JavaScript reads them as.

    Walks with an explicit stack: an adapter can return a value nested
    thousands of levels deep (a huge_json request), past the recursion limit.
    """
    if not isinstance(value, (dict, list)):
        return _number(value)
    root: _Container = {} if isinstance(value, dict) else []
    # Each target is an empty container of its source's type.
    stack: list[tuple[_Container, _Container]] = [(value, root)]
    while stack:
        source, target = stack.pop()
        items = source.items() if isinstance(source, dict) else enumerate(source)
        for key, item in items:
            if isinstance(item, (dict, list)):
                copy: _Container = {} if isinstance(item, dict) else []
                stack.append((item, copy))
                item = copy
            else:
                item = _number(item)
            if isinstance(target, dict):
                assert isinstance(key, str)
                target[key] = item
            else:
                target.append(item)
    return root


def _decode_request(challenge: JsonValue) -> JsonValue:
    if not isinstance(challenge, dict):
        return challenge
    encoded = challenge.get("request")
    if not isinstance(encoded, str):
        return challenge
    try:
        decoded = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    except Exception:
        return challenge
    return {**challenge, "request": decoded}


def normalize_value(operation: str, value: JsonValue) -> JsonValue:
    """Normalize one successful adapter value for comparison.

    Optional fields that are null, "" or {} count as absent, a credential's
    challenge request compares decoded, as the vector runner does, and
    integers beyond 2**53 compare as doubles.
    """
    value = _numbers(value)
    if operation == "challenge.parse":
        return _numbers(_decode_request(_drop_empty(value, REQUIRED_FIELDS["challenge"])))
    if operation == "credential.parse":
        credential = _drop_empty(value, REQUIRED_FIELDS["credential"])
        if isinstance(credential, dict) and isinstance(echo := credential.get("challenge"), dict):
            challenge = _drop_empty(echo, REQUIRED_FIELDS["challenge"])
            credential = {**credential, "challenge": _numbers(_decode_request(challenge))}
        return credential
    if operation == "receipt.parse":
        return _drop_empty(value, REQUIRED_FIELDS["receipt"])
    return value


OkOutcome = TypedDict("OkOutcome", {"class": Literal["ok"], "value": JsonValue})
"""A successful response: its normalized value."""
ErrorOutcome = TypedDict("ErrorOutcome", {"class": Literal["error"], "type": ErrorType})
"""A declared error: its class only."""
CrashOutcome = TypedDict("CrashOutcome", {"class": Literal["crash"], "message": str})
"""A timeout, crash, undeclared error type or invalid response."""
type Outcome = OkOutcome | ErrorOutcome | CrashOutcome
"""An adapter response reduced to what the fuzzers compare; narrow on outcome["class"]."""


def outcome(operation: str, response: AdapterResponse) -> Outcome:
    """Reduce an adapter response to its class and normalized value.

    Declared errors compare by class only; messages differ between SDKs.
    Timeouts, crashes, undeclared error types and invalid responses are crashes.
    """
    if response["ok"]:
        return {"class": "ok", "value": normalize_value(operation, response["value"])}
    error = response["error"]
    if error["type"] in ("unknown_error", "unsupported_operation"):
        return {"class": "crash", "message": error["message"]}
    return {"class": "error", "type": error["type"]}


def diff_fields(expected: JsonValue, actual: JsonValue, prefix: str = "", depth: int = 0) -> tuple[str, ...]:
    """Name the fields where two normalized values differ.

    Objects nested MAX_FIELD_DEPTH deep compare whole, so a deeply nested
    value cannot exhaust the recursion limit.
    """
    if not isinstance(expected, dict) or not isinstance(actual, dict) or depth >= MAX_FIELD_DEPTH:
        return () if expected == actual else (prefix.rstrip(".") or "value",)
    fields: list[str] = []
    for key in sorted(set(expected) | set(actual), key=str):
        if key not in expected or key not in actual:
            fields.append(f"{prefix}{key}")
        elif expected[key] == actual[key]:
            continue
        elif key in OPAQUE_FIELDS:
            fields.append(f"{prefix}{key}")
        else:
            fields.extend(diff_fields(expected[key], actual[key], f"{prefix}{key}.", depth + 1))
    return tuple(fields)


def classify(reference: Outcome, actual: Outcome) -> tuple[DivergenceKind, tuple[str, ...]] | None:
    """Classify how an adapter outcome diverges from the reference, if it does."""
    ref_class, act_class = reference["class"], actual["class"]
    if ref_class == "crash" and act_class == "crash":
        return None
    if act_class == "crash":
        return "crash", ()
    if ref_class == "crash":
        return "reference_crash", ()
    if ref_class == "error" and act_class == "ok":
        return "accepts", ()
    if ref_class == "ok" and act_class == "error":
        return "rejects", ()
    # Here an ok reference means an ok actual: every other pairing returned above.
    if reference["class"] == "ok" and actual["class"] == "ok" and reference["value"] != actual["value"]:
        return "value", diff_fields(reference["value"], actual["value"])
    return None


def error_message(response: AdapterResponse) -> str:
    """The error message of a failed response, or "" for a successful one."""
    return "" if response["ok"] else response["error"]["message"]


def error_cause(message: str) -> str:
    """Reduce an error message to the cause it names, without input values.

    Divergences with different causes are tracked separately, so one known
    rejection does not hide another. mppx validation errors are JSON issue
    lists; they reduce to their paths and codes.
    """
    try:
        issues = json.loads(message)
    except (ValueError, TypeError):
        issues = None
    if isinstance(issues, list) and issues and all(isinstance(issue, dict) for issue in issues):
        return ",".join(
            f"{'.'.join(str(part) for part in issue.get('path', []))}:{issue.get('code', '')}" for issue in issues
        )
    message = " ".join(message.split())
    return re.sub(r'"[^"]{0,40}"|\'[^\']{0,40}\'|\b\d+\b', "_", message)[:100]


def input_text(operation: str, input_value: JsonValue) -> str:
    """The text an allowlist inputPattern is matched against."""
    if isinstance(input_value, dict):
        if operation.endswith(".parse") and isinstance(header := input_value.get("header"), str):
            return header
        if operation.startswith("base64url.") and isinstance(text := input_value.get("text"), str):
            return text
    return json.dumps(input_value, ensure_ascii=False, sort_keys=True)


def decoded_text(operation: str, input_value: JsonValue) -> str | None:
    """The base64url JSON documents inside a header, decoded leniently, one per line.

    An allowlist decodedPattern is matched against it, so an entry can name what
    an encoded document holds (such as a null field) rather than its encoding.
    Each line names its document: "challenge: " and "request: " for a
    credential's challenge echo and its decoded request, "credential: " for
    its other members (payload, source), "request: " for a
    challenge's request auth-param, and "receipt: " for a receipt. A
    challenge's opaque auth-param, and the opaque of a credential's challenge
    echo, add an "opaque: " line decoded strictly, or "opaque: <undecodable>"
    when it is not base64url UTF-8 JSON. Documents are
    re-serialized compactly ({"expires":null}), so patterns need not allow for
    whitespace. Anchor a pattern to its line with (?m)^challenge: and the like.
    """
    if not isinstance(input_value, dict) or not isinstance(header := input_value.get("header"), str):
        return None
    header = header.strip()
    if operation == "receipt.parse":
        receipt = _decoded_json(header)
        return None if receipt is None else f"receipt: {_compact(receipt)}"
    if operation == "challenge.parse":
        lines = []
        request_raw = _auth_param(header, "request")
        request = None if request_raw is None else _decoded_json(request_raw)
        if request is not None:
            lines.append(f"request: {_compact(request)}")
        opaque_raw = _auth_param(header, "opaque")
        if opaque_raw is not None:
            lines.append(_opaque_line(opaque_raw))
        return "\n".join(lines) or None
    if operation == "credential.parse":
        parts = header.split(None, 1)
        credential = _decoded_json(parts[1]) if len(parts) == 2 else None
        if not isinstance(credential, dict) or not isinstance(challenge := credential.get("challenge"), dict):
            return None
        lines = [f"challenge: {_compact(challenge)}"]
        encoded = challenge.get("request")
        request = _decoded_json(encoded) if isinstance(encoded, str) else None
        if request is not None:
            lines.append(f"request: {_compact(request)}")
        lines.append(f"credential: {_compact({key: value for key, value in credential.items() if key != 'challenge'})}")
        if isinstance(opaque := challenge.get("opaque"), str):
            lines.append(_opaque_line(opaque))
        return "\n".join(lines)
    return None


def _auth_param(header: str, name: str) -> str | None:
    """The first value of an auth-param, unquoted, or None if the header has none."""
    match = re.search(rf'(?i)(?:^|[\s,]){name}\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,"]+))', header)
    if not match:
        return None
    if match.group(1) is not None:
        return re.sub(r"\\(.)", r"\1", match.group(1))
    return match.group(2)


def _opaque_line(raw: str) -> str:
    """The "opaque: " line of decoded_text: the opaque decoded strictly, so an
    entry can tell a JSON object of strings from anything else."""
    try:
        if not re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", raw):
            raise ValueError(raw)
        value = json.loads(
            base64.urlsafe_b64decode(raw.rstrip("=") + "=" * (-len(raw.rstrip("=")) % 4)).decode("utf-8")
        )
    except (ValueError, binascii.Error):
        return "opaque: <undecodable>"
    return f"opaque: {_compact(value)}"


def _decoded_json(token: str) -> JsonValue:
    token = re.sub(r"[^A-Za-z0-9_-]", "", token.replace("+", "-").replace("/", "_"))
    try:
        return json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode("utf-8", "replace"))
    except (ValueError, binascii.Error):
        return None


def _rejected_credential(header: JsonValue) -> JsonValue:
    """Compare invalid-method echoes by value, not JSON key order or escape spelling."""
    raw: JsonObject = {"unparseable": header}
    if not isinstance(header, str) or not (match := re.fullmatch(r"Payment ([A-Za-z0-9_-]+)", header)):
        return raw
    token = match[1]
    try:
        data = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode()
        if b64url(data) != token:
            return raw
        document = json.loads(data)
    except (ValueError, RecursionError):
        return raw
    if not isinstance(document, dict) or not isinstance(echo := document.get("challenge"), dict):
        return raw
    method = echo.get("method")
    if not isinstance(method, str) or re.fullmatch("[a-z]+", method):
        return raw
    request = echo.get("request")
    if not isinstance(request, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", request):
        return raw
    # Preserve parse failure while keeping field paths such as challenge.description.
    normalized = normalize_value("credential.parse", document)
    if not isinstance(normalized, dict) or "unparseable" in normalized:
        return raw
    return {**normalized, "unparseable": True}


def _compact(value: JsonValue) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def pretty_json(value: object) -> str:
    """Indented JSON, or compact JSON when the value nests too deep to indent.

    json.dumps with indent runs the pure-Python encoder, which recurses once
    per level and fails on a huge_json request thousands of levels deep; the
    compact C encoder does not, so the finding still prints.
    """
    try:
        return json.dumps(value, indent=2, ensure_ascii=False)
    except RecursionError:
        return json.dumps(value, ensure_ascii=False)


@dataclass(frozen=True, slots=True)
class Divergence:
    """One input on which an adapter diverges from the reference."""

    operation: FuzzOperation
    adapter: str
    kind: DivergenceKind
    fields: tuple[str, ...]
    input: JsonValue = field(compare=False)
    reference: AdapterResponse = field(compare=False)
    actual: AdapterResponse = field(compare=False)

    @property
    def message(self) -> str:
        """The error message of the side that failed, if one did."""
        failed = self.reference if self.kind in ("accepts", "reference_crash") else self.actual
        return error_message(failed)

    @property
    def signature(self) -> tuple[str, ...]:
        return (self.operation, self.adapter, self.kind, *self.fields, error_cause(self.message))

    def describe(self) -> str:
        fields = f" ({', '.join(self.fields)})" if self.fields else ""
        return f"{self.adapter} {self.operation} {self.kind}{fields}"


# ---------------------------------------------------------------------------
# Allowlist
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AllowlistEntry:
    """One known, accepted difference from fuzz/allowlist.json."""

    id: str
    adapters: tuple[str, ...]
    operations: tuple[FuzzOperation, ...]
    kinds: tuple[DivergenceKind, ...]
    category: Category
    reason: str
    input_pattern: re.Pattern[str] | None = None
    message_pattern: re.Pattern[str] | None = None
    fields: tuple[str, ...] | None = None
    decoded_pattern: re.Pattern[str] | None = None

    def matches(self, divergence: Divergence) -> bool:
        if "*" not in self.adapters and divergence.adapter not in self.adapters:
            return False
        if divergence.operation not in self.operations or divergence.kind not in self.kinds:
            return False
        if self.fields is not None and not set(divergence.fields) <= set(self.fields):
            return False
        if self.message_pattern is not None and not self.message_pattern.search(divergence.message):
            return False
        if self.decoded_pattern is not None:
            decoded = decoded_text(divergence.operation, divergence.input)
            if decoded is None or not self.decoded_pattern.search(decoded):
                return False
        if self.input_pattern is not None:
            return bool(self.input_pattern.search(input_text(divergence.operation, divergence.input)))
        return True


def _strings(value: JsonValue) -> list[str] | None:
    """value as a list of strings, or None when it is anything else."""
    if not isinstance(value, list):
        return None
    strings = [item for item in value if isinstance(item, str)]
    return strings if len(strings) == len(value) else None


def _entry_text(raw: JsonObject, key: str, where: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where} requires a non-empty {key}")
    return value


def _entry_list[T: str](raw: JsonObject, key: str, where: str, choices: tuple[T, ...]) -> tuple[T, ...]:
    values = _strings(raw.get(key))
    if not values:
        raise ValueError(f"{where} requires a non-empty {key} list")
    chosen = [choice for value in values if (choice := as_choice(value, choices)) is not None]
    if len(chosen) != len(values):
        bad = ", ".join(sorted(set(values) - set(choices)))
        raise ValueError(f"{where} has unknown {key}: {bad}")
    return tuple(chosen)


def parse_allowlist(document: JsonValue, label: str = "allowlist") -> list[AllowlistEntry]:
    """Check an allowlist document and parse its entries."""
    raw_entries = document.get("entries") if isinstance(document, dict) else None
    if not isinstance(raw_entries, list):
        raise ValueError(f"{label} must be an object with an entries list")
    entries: list[AllowlistEntry] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_entries):
        where = f"{label} entry {index}"
        if not isinstance(raw, dict):
            raise ValueError(f"{where} must be an object")
        allowed = {
            "id",
            "adapters",
            "operations",
            "kinds",
            "category",
            "reason",
            "inputPattern",
            "messagePattern",
            "fields",
            "decodedPattern",
        }
        unknown = set(raw) - allowed
        if unknown:
            raise ValueError(f"{where} has unknown keys: {', '.join(sorted(unknown))}")
        entry_id = _entry_text(raw, "id", where)
        category = _entry_text(raw, "category", where)
        reason = _entry_text(raw, "reason", where)
        if entry_id in seen:
            raise ValueError(f"{where} duplicates id {entry_id}")
        seen.add(entry_id)
        chosen_category = as_choice(category, CATEGORIES)
        if chosen_category is None:
            raise ValueError(f"{where} category must be one of {', '.join(CATEGORIES)}")
        adapters = _strings(raw.get("adapters"))
        if not adapters:
            raise ValueError(f"{where} requires a non-empty adapters list")
        operations = _entry_list(raw, "operations", where, OPERATIONS)
        kinds = _entry_list(raw, "kinds", where, KINDS)
        patterns: dict[str, re.Pattern[str] | None] = {}
        for key in ("inputPattern", "messagePattern", "decodedPattern"):
            patterns[key] = None
            if key in raw:
                try:
                    # Not narrowed: re.compile reports a non-string pattern with the TypeError caught below.
                    patterns[key] = re.compile(cast(str, raw[key]))
                except (re.error, TypeError) as exc:
                    raise ValueError(f"{where} {key} is invalid: {exc}") from exc
        raw_fields = raw.get("fields")
        fields = None if raw_fields is None else _strings(raw_fields)
        if raw_fields is not None and fields is None:
            raise ValueError(f"{where} fields must be a list of strings")
        entries.append(
            AllowlistEntry(
                id=entry_id,
                adapters=tuple(adapters),
                operations=operations,
                kinds=kinds,
                category=chosen_category,
                reason=reason,
                input_pattern=patterns["inputPattern"],
                message_pattern=patterns["messagePattern"],
                fields=tuple(fields) if fields is not None else None,
                decoded_pattern=patterns["decodedPattern"],
            )
        )
    return entries


def load_allowlist(path: Path = ALLOWLIST_PATH) -> list[AllowlistEntry]:
    """Load and check fuzz/allowlist.json."""
    return parse_allowlist(json.loads(path.read_text(encoding="utf-8")), str(path))


def find_allowlisted(entries: list[AllowlistEntry], divergence: Divergence) -> AllowlistEntry | None:
    """The entry that accepts a divergence, if any.

    A value divergence in several fields is accepted when each field on its
    own is, so independent known differences compose.
    """
    entry = next((entry for entry in entries if entry.matches(divergence)), None)
    if entry or divergence.kind != "value" or len(divergence.fields) < 2:
        return entry
    covering = [find_allowlisted(entries, replace(divergence, fields=(name,))) for name in divergence.fields]
    return covering[0] if all(covering) else None


# ---------------------------------------------------------------------------
# Reproducers
# ---------------------------------------------------------------------------


class ExpectedErrorJson(TypedDict):
    """A vector test expecting an error of one class."""

    success: Literal[False]
    error_type: ErrorType


type ExpectationJson = Literal[True, "exact"] | ExpectedErrorJson
"""A vector test expectation: success, an exact format match, or an error."""


class ScenarioTests(TypedDict, total=False):
    """The tests of a reproducer scenario."""

    parse: ExpectationJson
    format: ExpectationJson
    generate: ExpectationJson


class Scenario(TypedDict):
    """A reproducer vector scenario (vector.schema.json), in the key order it is printed in."""

    name: str
    description: str
    tags: list[str]
    input: NotRequired[JsonValue]
    expected: NotRequired[JsonValue]
    encoded: NotRequired[str]
    decoded: NotRequired[str]
    wire: NotRequired[str]
    object: NotRequired[JsonValue]
    adapters: NotRequired[list[str]]
    tests: NotRequired[ScenarioTests]


def _member_text(value: JsonValue, key: str) -> str:
    """A member that the fuzz input or the operation's success schema makes a string."""
    assert isinstance(value, dict)
    member = value[key]
    assert isinstance(member, str)
    return member


def _error_expectation(operation: str) -> ExpectedErrorJson:
    if operation == "challenge.id":
        error_type = ERROR_TYPES["challenge.id"]
    elif operation.startswith("base64url."):
        error_type = ERROR_TYPES["base64url"]
    else:
        error_type = ERROR_TYPES[operation.rsplit(".", 1)[1]]
    return {"success": False, "error_type": error_type}


def vector_scenario(divergence: Divergence) -> Scenario | None:
    """Render a divergence as a vector scenario expecting the reference result.

    None when the reference crashed: there is no reference result to expect.
    """
    if divergence.kind == "reference_crash":
        return None
    op = divergence.operation
    digest = hashlib.sha256(json.dumps(divergence.input, sort_keys=True).encode()).hexdigest()[:8]
    reference = divergence.reference
    ok = reference["ok"]
    value: JsonObject | None = reference["value"] if reference["ok"] else None
    scenario: Scenario = {
        "name": f"fuzz_{divergence.adapter}_{divergence.kind}_{digest}",
        "description": f"diff-fuzz: {divergence.describe()} against {REFERENCE}",
        "tags": ["fuzz", "edge-case"],
    }
    expectation: ExpectationJson = True if ok else _error_expectation(op)
    if op == "challenge.id":
        scenario["input"] = divergence.input
        if value is not None:
            scenario["expected"] = value["id"]
        else:
            scenario["tests"] = {"generate": expectation}
    elif op == "base64url.decode":
        scenario["encoded"] = _member_text(divergence.input, "text")
        if value is not None:
            scenario["decoded"] = _member_text(value, "text")
        scenario["tests"] = {"parse": expectation}
    elif op == "base64url.encode":
        scenario["decoded"] = _member_text(divergence.input, "text")
        if value is not None:
            scenario["encoded"] = _member_text(value, "text")
        scenario["tests"] = {"format": expectation}
    elif op.endswith(".parse"):
        scenario["wire"] = _member_text(divergence.input, "header")
        if value is not None:
            scenario["object"] = value
        scenario["tests"] = {"parse": expectation}
    else:
        scenario["object"] = divergence.input
        if value is not None:
            scenario["wire"] = _member_text(value, "header")
        if divergence.kind == "value":
            # The fuzzer compares headers by what the reference parses them
            # to, while a semantic format test parses with each adapter's own
            # parser, which may hide the difference. Compare the wire exactly,
            # for the two adapters that diverged.
            expectation = "exact"
            scenario["adapters"] = [REFERENCE, divergence.adapter]
        scenario["tests"] = {"format": expectation}
    return scenario


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

TOKEN_CHARS = string.ascii_letters + string.digits + "!#$%&'*+-.^_`|~"
B64URL_CHARS = string.ascii_letters + string.digits + "-_"
INTERESTING_CHARS = [
    '"',
    "\\",
    ",",
    "=",
    " ",
    "\t",
    "\r\n",
    "\n",
    ";",
    "\x00",
    "\x7f",
    "\u00e9",
    "\u2028",
    "\U0001f600",
    "\ufeff",
]
DECOYS = ["Payment ", "payment=", ' Payment id="decoy"', 'Basic realm="Payment id=\\"x\\""', "Bearer, "]

identifier = st.from_regex(r"\A[a-z][a-z0-9_-]{0,9}\Z")
token = st.text(alphabet=TOKEN_CHARS, min_size=1, max_size=12)
any_text = st.text(max_size=24)
header_text = st.one_of(
    st.text(alphabet=string.ascii_letters + string.digits + " .:/-_", max_size=24),
    st.text(st.characters(codec="utf-8"), max_size=16),
    st.lists(st.sampled_from([*INTERESTING_CHARS, "a", "Payment"]), max_size=8).map("".join),
)
json_scalar = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**53) + 1, max_value=2**53 - 1),
    st.floats(allow_nan=False, allow_infinity=False),
    any_text,
)
json_value = st.recursive(
    json_scalar,
    lambda children: st.lists(children, max_size=4) | st.dictionaries(any_text, children, max_size=4),
    max_leaves=12,
)
json_object = st.dictionaries(
    st.one_of(st.sampled_from(["amount", "currency", "recipient", "chainId", "methodDetails", "externalId"]), any_text),
    json_value,
    max_size=5,
)
timestamp = st.datetimes(
    min_value=datetime(1970, 1, 1),
    max_value=datetime(2999, 12, 31),
).flatmap(
    lambda moment: st.sampled_from(
        [
            moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
            moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z",
        ]
    )
)


def opaque_wire(value: dict[str, str]) -> str:
    """Encode a string map in RFC 8785 order before binding its wire value."""
    # Python orders by code point, but JCS compares UTF-16 code units.
    ordered = {key: value[key] for key in sorted(value, key=lambda k: k.encode("utf-16-be"))}
    return b64url(json.dumps(ordered, separators=(",", ":"), ensure_ascii=False))


@st.composite
def challenges(draw: st.DrawFn) -> JsonObject:
    challenge: JsonObject = {
        "id": draw(st.one_of(token, header_text.filter(bool))),
        "realm": draw(st.one_of(st.sampled_from(["api.example.com", ""]), header_text)),
        "method": draw(identifier),
        "intent": draw(identifier),
        "request": draw(json_object),
    }
    optional = {
        "description": header_text,
        "digest": st.binary(min_size=32, max_size=32).map(lambda raw: "sha-256=" + base64.b64encode(raw).decode()),
        "expires": timestamp,
        # Servers emit opaque as JCS of a string map; keep it canonical.
        "opaque": st.dictionaries(any_text, any_text, max_size=3).map(opaque_wire),
    }
    for key, strategy in optional.items():
        if draw(st.booleans()):
            challenge[key] = draw(strategy)
    return challenge


class _Missing:
    """Draws as an absent field."""


_MISSING = _Missing()


@st.composite
def credentials(draw: st.DrawFn) -> JsonObject:
    credential: JsonObject = {"challenge": draw(challenges()), "payload": draw(json_object)}
    source = draw(st.one_of(st.nothing(), st.none(), header_text, json_object) | st.just(_MISSING))
    if not isinstance(source, _Missing):
        credential["source"] = source
    return credential


@st.composite
def receipts(draw: st.DrawFn) -> JsonObject:
    receipt: JsonObject = {
        "status": draw(st.one_of(st.just("success"), token)),
        "timestamp": draw(timestamp),
        "reference": draw(st.one_of(token, header_text.filter(bool))),
    }
    receipt["method"] = draw(identifier)
    optional = {
        "externalId": header_text,
        "subscriptionId": token,
        "extra": json_object,
        "originTxHash": header_text,
    }
    for key, strategy in optional.items():
        if draw(st.booleans()):
            receipt[key] = draw(strategy)
    return receipt


def quote(value: str, escape_all: bool = False) -> str:
    if escape_all:
        return '"' + "".join("\\" + char for char in value) + '"'
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


huge_json = st.sampled_from(
    [
        "[" * 5000 + "]" * 5000,
        '{"a":' * 2000 + "1" + "}" * 2000,
        json.dumps({"amount": "1" * 70000}),
        json.dumps({f"k{i}": i for i in range(5000)}),
    ]
)
request_param = st.one_of(
    json_object.map(lambda value: b64url(json.dumps(value, separators=(",", ":")))),
    json_value.map(lambda value: b64url(json.dumps(value))),
    json_object.map(lambda value: base64.b64encode(json.dumps(value).encode()).decode()),
    huge_json.map(b64url),
    st.binary(max_size=24).map(b64url),
    st.text(alphabet=B64URL_CHARS + "=+/. ", max_size=24),
    st.sampled_from(["e30", "e30=", "e30==", "eyJhIjoxLCJhIjoyfQ", "", "bnVsbA", "W10"]),
)


@st.composite
def challenge_headers(draw: st.DrawFn) -> str:
    """Build a WWW-Authenticate value from a challenge with adversarial framing."""
    # Every member but request is a string.
    params = {key: value for key, value in draw(challenges()).items() if isinstance(value, str)}
    params["request"] = draw(request_param)
    items = [(key, value) for key, value in params.items() if draw(st.integers(0, 9)) > 0]
    items += draw(
        st.lists(st.tuples(st.sampled_from(["id", "realm", "x-ext", "Request", "ID"]), header_text), max_size=2)
    )
    items = draw(st.permutations(items))
    parts = []
    for key, value in items:
        if all(char in TOKEN_CHARS for char in value) and value and draw(st.booleans()):
            rendered = value
        else:
            rendered = quote(value, escape_all=draw(st.integers(0, 9)) == 0)
        eq = draw(st.sampled_from(["=", "=", " = ", "= "]))
        parts.append(f"{key}{eq}{rendered}")
    sep = draw(st.sampled_from([", ", ",", " , ", ",, ", " "]))
    scheme = draw(st.sampled_from(["Payment", "Payment", "payment", "PAYMENT", "PayMent", "Payments"]))
    space = draw(st.sampled_from([" ", " ", "  ", "\t", ""]))
    header = f"{scheme}{space}{sep.join(parts)}"
    prefix = draw(st.sampled_from(["", "", "", 'Basic realm="x", ', "Bearer, ", 'Basic realm="Payment id=\\"x\\"", ']))
    suffix = draw(st.sampled_from(["", "", "", ', Basic realm="y"', ",", ', Payment id="second"']))
    return mutate(draw, prefix + header + suffix)


def mutate(draw: st.DrawFn, text: str) -> str:
    """Apply up to three small edits that tend to expose tokenizer differences."""
    for _ in range(draw(st.integers(0, 3))):
        position = draw(st.integers(0, len(text)))
        edit = draw(st.sampled_from(["insert", "delete", "decoy"]))
        if edit == "insert":
            text = text[:position] + draw(st.sampled_from(INTERESTING_CHARS)) + text[position:]
        elif edit == "delete":
            text = text[:position] + text[position + 1 :]
        else:
            text = text[:position] + draw(st.sampled_from(DECOYS)) + text[position:]
    return text


def credential_wire(credential: JsonObject) -> JsonObject:
    """The JSON a credential header carries: the challenge request base64url-encoded."""
    echo = credential["challenge"]
    assert isinstance(echo, dict)  # credentials() draws it as an object
    challenge = dict(echo)
    challenge["request"] = b64url(json.dumps(challenge["request"], separators=(",", ":")))
    return {**credential, "challenge": challenge}


def _tweak_json(draw: st.DrawFn, value: JsonObject) -> JsonObject:
    value = json.loads(json.dumps(value))
    target = value["challenge"] if "challenge" in value and draw(st.booleans()) else value
    if not isinstance(target, dict) or not target:
        return value
    key = draw(st.sampled_from(sorted(target)))
    action = draw(st.sampled_from(["drop", "replace", "add"]))
    if action == "drop":
        del target[key]
    elif action == "replace":
        target[key] = draw(json_value)
    else:
        target[draw(any_text)] = draw(json_value)
    return value


@st.composite
def base64_json_headers(draw: st.DrawFn, documents: st.SearchStrategy[JsonObject], scheme: bool) -> str:
    """Build an Authorization or Payment-Receipt value around base64url JSON."""
    document = draw(documents)
    if draw(st.booleans()):
        document = _tweak_json(draw, document)
    raw = json.dumps(document, separators=(",", ":"), ensure_ascii=draw(st.booleans()))
    encoded = draw(
        st.one_of(
            st.just(b64url(raw)),
            st.just(b64url(raw)),
            st.just(base64.b64encode(raw.encode()).decode()),
            st.just(b64url(raw) + "=="),
            huge_json.map(b64url),
            st.binary(max_size=24).map(b64url),
            st.text(alphabet=B64URL_CHARS + "=+/. ", max_size=24),
        )
    )
    if scheme:
        prefix = draw(
            st.sampled_from(
                ["Payment ", "Payment ", "payment ", "PAYMENT ", "Payment  ", "Payment\t", "Payment", "Bearer "]
            )
        )
        encoded = prefix + encoded + draw(st.sampled_from(["", "", ', Basic realm="x"', ","]))
    return mutate(draw, encoded)


def header_input(strategy: st.SearchStrategy[str]) -> st.SearchStrategy[JsonObject]:
    return strategy.map(lambda header: {"header": header})


def text_input(strategy: st.SearchStrategy[str]) -> st.SearchStrategy[JsonObject]:
    return strategy.map(lambda text: {"text": text})


# The credential header a challenge names. Authorization is the default and
# binds like no header; any other value is inserted before opaque.
credential_header = st.one_of(
    st.sampled_from(["Authorization", "Payment-Authorization", "authorization", "PAYMENT-AUTHORIZATION"]),
    token,
    header_text.filter(bool),
)


@st.composite
def challenge_id_inputs(draw: st.DrawFn) -> JsonObject:
    challenge = draw(challenges())
    params: JsonObject = {
        "secretKey": draw(
            st.one_of(st.just("test-vector-secret-minimum-32-byte-secret"), st.text(min_size=1, max_size=48))
        ),
        "realm": challenge["realm"],
        "method": challenge["method"],
        "intent": challenge["intent"],
        "request": challenge["request"],
    }
    for key in ("expires", "digest", "opaque"):
        if key in challenge:
            params[key] = challenge[key]
    if draw(st.booleans()):
        params["header"] = draw(credential_header)
    return params


STRATEGIES: dict[FuzzOperation, st.SearchStrategy[JsonObject]] = {
    "challenge.parse": header_input(
        st.one_of(
            challenge_headers(),
            st.text(max_size=48),
        )
    ),
    "challenge.format": challenges(),
    "credential.parse": header_input(
        st.one_of(
            base64_json_headers(credentials().map(credential_wire), scheme=True),
            st.text(max_size=48),
        )
    ),
    "credential.format": credentials(),
    "receipt.parse": header_input(
        st.one_of(
            base64_json_headers(receipts(), scheme=False),
            st.text(max_size=48),
        )
    ),
    "receipt.format": receipts(),
    "base64url.encode": text_input(st.text(max_size=64)),
    "base64url.decode": text_input(
        st.one_of(
            st.text(max_size=64).map(b64url),
            st.binary(max_size=48).map(b64url),
            st.text(alphabet=B64URL_CHARS + "=+/ \n", max_size=48),
            st.text(max_size=24),
        )
    ),
    "challenge.id": challenge_id_inputs(),
}


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


class DivergenceFound(Exception):
    pass


@dataclass(slots=True)
class _Shrinking:
    """The divergence a Hypothesis batch is shrinking, once it found one."""

    signature: tuple[str, ...] | None = None
    shrink_deadline: float | None = None
    last: Divergence | None = None


class FuzzAdapters:
    """Run each fuzz input on every supporting SDK, retrying process failures once."""

    def __init__(self, adapters: dict[str, AdapterConfig]):
        self.sessions = {name: AdapterSession(config) for name, config in adapters.items()}
        self.pool = ThreadPoolExecutor(max_workers=max(1, len(self.sessions)))

    def close(self) -> None:
        self.pool.shutdown(wait=True)
        for session in self.sessions.values():
            session.close()

    def _call(self, name: str, operation: str, input_value: JsonValue) -> AdapterResponse:
        for attempt in range(2):
            try:
                response = self.sessions[name].call(operation, input_value, timeout=CALL_TIMEOUT, validate_input=False)
            except Exception as exc:
                # Responses that fail the operation's schema land here.
                return {"ok": False, "error": {"type": "unknown_error", "message": str(exc)}}
            message = error_message(response)
            # A timeout or dead process gets one retry on a fresh process, so a
            # loaded machine does not read as a crash.
            if attempt == 0 and (message == "Timeout" or message.startswith("Adapter process")):
                continue
            return response
        return response

    def responses(self, operation: str, input_value: JsonValue) -> dict[str, AdapterResponse]:
        """Collect responses in adapter order, regardless of completion order."""
        names = [name for name, s in self.sessions.items() if operation in s.adapter.capabilities]
        futures = {name: self.pool.submit(self._call, name, operation, input_value) for name in names}
        return {name: future.result() for name, future in futures.items()}


class Fuzzer(FuzzAdapters):
    def __init__(
        self,
        adapters: dict[str, AdapterConfig],
        allowlist: list[AllowlistEntry],
        *,
        reference: str = REFERENCE,
        verbose: bool = False,
    ):
        self.reference = reference
        self.verbose = verbose
        super().__init__(adapters)
        self.allowlist = allowlist
        self.findings: list[Divergence] = []
        self.known: set[tuple[str, ...]] = set()
        self.allowlisted: Counter[str] = Counter()
        self.cases: Counter[str] = Counter()

    def check(self, operation: FuzzOperation, input_value: JsonValue) -> list[Divergence]:
        """Run one input on every adapter and return its divergences from the reference."""
        self.cases[operation] += 1
        responses = self.responses(operation, input_value)
        outcomes = {name: self._outcome(operation, response) for name, response in responses.items()}
        reference = outcomes[self.reference]
        divergences = []
        for name in responses:
            if name == self.reference:
                continue
            classified = classify(reference, outcomes[name])
            if classified:
                kind, fields = classified
                divergences.append(
                    Divergence(
                        operation,
                        name,
                        kind,
                        fields,
                        input_value,
                        responses[self.reference],
                        responses[name],
                    )
                )
        parse_op = PARSE_FOR_FORMAT.get(operation)
        formatted = responses[self.reference]
        if parse_op and formatted["ok"]:
            divergences += self.check(parse_op, formatted["value"])
        return divergences

    def _outcome(self, operation: FuzzOperation, response: AdapterResponse) -> Outcome:
        result = outcome(operation, response)
        parse_op = PARSE_FOR_FORMAT.get(operation)
        # An ok response is the one whose outcome class is "ok".
        if parse_op and response["ok"]:
            # Formatted headers compare by what the reference parses them to.
            unparseable: JsonValue = {"unparseable": response["value"]["header"]}
            parsed = outcome(parse_op, self._call(self.reference, parse_op, response["value"]))
            if parsed["class"] == "error" and operation == "credential.format":
                unparseable = _rejected_credential(response["value"]["header"])
            return {"class": "ok", "value": parsed["value"] if parsed["class"] == "ok" else unparseable}
        return result

    def run_chunk(self, operation: FuzzOperation, examples: int, chunk_seed: int, deadline: float) -> None:
        """Run one Hypothesis batch, shrinking and recording the first new divergence."""
        state = _Shrinking()

        def body(input_value: JsonObject) -> None:
            pinned = state.signature
            if pinned is None and time.monotonic() > deadline:
                return
            if pinned is not None and state.shrink_deadline is not None and time.monotonic() > state.shrink_deadline:
                return
            fresh = []
            for divergence in self.check(operation, input_value):
                entry = find_allowlisted(self.allowlist, divergence)
                if entry:
                    if pinned is None:
                        self.allowlisted[entry.id] += 1
                elif divergence.signature not in self.known:
                    fresh.append(divergence)
            if pinned is not None:
                fresh = [d for d in fresh if d.signature == pinned]
            if fresh:
                now = time.monotonic()
                if state.shrink_deadline is None:
                    state.shrink_deadline = min(now + SHRINK_SECONDS, max(deadline, now + 5))
                state.signature = fresh[0].signature
                state.last = fresh[0]
                raise DivergenceFound(fresh[0].describe())

        test = settings(
            max_examples=examples,
            deadline=None,
            database=None,
            derandomize=False,
            phases=[Phase.generate, Phase.shrink],
            suppress_health_check=list(HealthCheck),
            verbosity=Verbosity.quiet,
            report_multiple_bugs=False,
        )(given(STRATEGIES[operation])(body))
        test = seed(chunk_seed)(test)
        try:
            test()
        except Exception:
            last = state.last
            if last is None:
                raise
            self.known.add(last.signature)
            self.findings.append(last)

    def run(
        self, operations: list[FuzzOperation], *, budget: float | None, max_examples: int | None, base_seed: int
    ) -> None:
        deadline = time.monotonic() + budget if budget is not None else float("inf")
        done: Counter[str] = Counter()
        round_index = 0
        while time.monotonic() < deadline:
            pending = [op for op in operations if max_examples is None or done[op] < max_examples]
            if not pending:
                break
            for operation in pending:
                if time.monotonic() >= deadline:
                    break
                examples = (
                    CHUNK_EXAMPLES if max_examples is None else min(CHUNK_EXAMPLES, max_examples - done[operation])
                )
                chunk_seed = int.from_bytes(
                    hashlib.sha256(f"{base_seed}:{operation}:{round_index}".encode()).digest()[:8], "big"
                )
                started = time.monotonic()
                found = len(self.findings)
                self.run_chunk(operation, examples, chunk_seed, deadline)
                done[operation] += examples
                if self.verbose:
                    print(
                        f"  {operation} round {round_index}: {time.monotonic() - started:.1f}s"
                        f"{' (new divergence)' if len(self.findings) > found else ''}",
                        file=sys.stderr,
                        flush=True,
                    )
            round_index += 1


REFERENCE_CRASH_NOTE = "Fix the reference adapter or mppx, or allowlist it with kind reference_crash."


def render_finding(divergence: Divergence) -> str:
    vector_file = VECTOR_FILES[divergence.operation]
    lines = [
        f"✗ {divergence.describe()}",
        f"  input:     {json.dumps(divergence.input, ensure_ascii=False)}",
        f"  {REFERENCE + ':':<10} {json.dumps(divergence.reference, ensure_ascii=False)}",
        f"  {divergence.adapter + ':':<10} {json.dumps(divergence.actual, ensure_ascii=False)}",
        f"  vector scenario for vectors/{vector_file}:",
    ]
    scenario = vector_scenario(divergence)
    if scenario is None:
        lines[-1] = (
            f"  no vector scenario: {REFERENCE} crashed, so there is no result to expect. {REFERENCE_CRASH_NOTE}"
        )
    else:
        lines.extend("    " + line for line in pretty_json(scenario).splitlines())
    return "\n".join(lines)


class DivergenceReport(TypedDict):
    """One new divergence in the JSON report."""

    operation: FuzzOperation
    adapter: str
    kind: DivergenceKind
    fields: list[str]
    input: JsonValue
    reference: AdapterResponse
    actual: AdapterResponse
    vectorFile: str
    scenario: Scenario | None
    note: NotRequired[str]


class Report(TypedDict):
    """The JSON report --report writes."""

    seed: int
    adapters: list[str]
    buildErrors: dict[str, str]
    elapsedSeconds: float
    cases: dict[str, int]
    allowlisted: dict[str, int]
    divergences: list[DivergenceReport]


def divergence_report(divergence: Divergence) -> DivergenceReport:
    """A divergence as the JSON report lists it."""
    row: DivergenceReport = {
        "operation": divergence.operation,
        "adapter": divergence.adapter,
        "kind": divergence.kind,
        "fields": list(divergence.fields),
        "input": divergence.input,
        "reference": divergence.reference,
        "actual": divergence.actual,
        "vectorFile": VECTOR_FILES[divergence.operation],
        "scenario": vector_scenario(divergence),
    }
    if divergence.kind == "reference_crash":
        row["note"] = REFERENCE_CRASH_NOTE
    return row


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Differential fuzzing of conformance adapters against mppx.")
    parser.add_argument("--adapters", help="Comma-separated adapters to compare (default: all)")
    parser.add_argument("--operations", help=f"Comma-separated operations (default: {','.join(OPERATIONS)})")
    parser.add_argument(
        "--budget", type=float, help="Stop after this many seconds (default: 60 without --max-examples)"
    )
    parser.add_argument("--max-examples", type=int, help="Examples per operation")
    parser.add_argument("--seed", type=int, help="Seed for reproducible runs (default: random)")
    parser.add_argument("--allowlist", type=Path, default=ALLOWLIST_PATH, help="Known-differences file")
    parser.add_argument("--report", type=Path, help="Write a JSON report to this path")
    parser.add_argument("--build", action="store_true", help="Run adapter build commands first")
    parser.add_argument("--verbose", "-v", action="store_true", help="Log each batch to stderr")
    args = parser.parse_args(argv)
    if args.budget is None and args.max_examples is None:
        args.budget = 60.0
    return args


def main(argv: list[str] | None = None) -> int:
    from harness import build_adapter

    args = parse_args(argv)
    discovered = discover_adapters()
    names = args.adapters.split(",") if args.adapters else sorted(discovered)
    unknown = sorted(set(names) - set(discovered))
    if unknown:
        print(f"Unknown adapters: {', '.join(unknown)}", file=sys.stderr)
        return 2
    if REFERENCE not in names:
        names.append(REFERENCE)
    requested = args.operations.split(",") if args.operations else list(OPERATIONS)
    unknown = sorted(set(requested) - set(OPERATIONS))
    if unknown:
        print(f"Unsupported operations: {', '.join(unknown)}", file=sys.stderr)
        return 2
    operations = [operation for name in requested if (operation := as_choice(name, OPERATIONS))]
    allowlist = load_allowlist(args.allowlist)
    base_seed = args.seed if args.seed is not None else secrets.randbelow(2**32)

    adapters: dict[str, AdapterConfig] = {}
    build_errors: dict[str, str] = {}
    for name in names:
        error = build_adapter(discovered[name]) if args.build else None
        if not error:
            # An adapter that cannot answer a trivial request would read as a
            # crash on every case; report it once instead.
            probe = AdapterClient(discovered[name]).call("base64url.encode", {"text": "a"})
            if not probe["ok"]:
                error = f"adapter did not start: {error_message(probe)[:300]}"
        if error:
            build_errors[name] = error
            print(f"✗ {name}: {error}", file=sys.stderr)
        else:
            adapters[name] = discovered[name]
    if REFERENCE not in adapters:
        return 1

    print(f"diff-fuzz seed={base_seed} adapters={','.join(sorted(adapters))}", flush=True)
    fuzzer = Fuzzer(adapters, allowlist, verbose=args.verbose)
    started = time.monotonic()
    try:
        fuzzer.run(operations, budget=args.budget, max_examples=args.max_examples, base_seed=base_seed)
    finally:
        fuzzer.close()
    elapsed = time.monotonic() - started

    print(f"\nCases ({elapsed:.0f}s): " + ", ".join(f"{op}={fuzzer.cases[op]}" for op in sorted(fuzzer.cases)))
    if fuzzer.allowlisted:
        print("Allowlisted: " + ", ".join(f"{key}={count}" for key, count in sorted(fuzzer.allowlisted.items())))
    for finding in fuzzer.findings:
        print("\n" + render_finding(finding))
    print(f"\n{len(fuzzer.findings)} new divergence(s). Reproduce with --seed {base_seed}.")

    if args.report:
        report: Report = {
            "seed": base_seed,
            "adapters": sorted(adapters),
            "buildErrors": build_errors,
            "elapsedSeconds": round(elapsed, 1),
            "cases": dict(fuzzer.cases),
            "allowlisted": dict(fuzzer.allowlisted),
            "divergences": [divergence_report(d) for d in fuzzer.findings],
        }
        args.report.write_text(pretty_json(report) + "\n", encoding="utf-8")
    return 1 if fuzzer.findings or build_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
