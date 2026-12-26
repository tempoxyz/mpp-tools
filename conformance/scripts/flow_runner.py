#!/usr/bin/env python3
"""Flow conformance runner using the shared adapter ABI."""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from email.message import Message
from pathlib import Path
from threading import Barrier
from typing import Literal, NotRequired, Required, TypedDict, cast, overload

from ci_coverage import write_coverage
from conformance_checks import make_check
from harness import (
    AdapterClient,
    AdapterConfig,
    AdapterSession,
    build_adapter,
    discover_adapters,
    load_flow_case_file,
    load_flow_result_file,
    load_json,
    write_flow_results,
)
from models import AdapterResponse, FlowCase, FlowResult, JsonInput, JsonObject
from pydantic import JsonValue, TypeAdapter
from results import Result, compute_diff, verdict

SCRIPT_DIR = Path(__file__).parent
CONFORMANCE_DIR = SCRIPT_DIR.parent
FLOW_DIR = CONFORMANCE_DIR / "flows"
FLOW_CASES = FLOW_DIR / "flows.json"
FLOW_RESULTS = FLOW_DIR / "golden-results.json"

OutputFormat = Literal["text", "json"]
"""How the runner reports: text for people, json for CI."""


class FlowOutcomeRecord(TypedDict):
    """How a flow case ended (flow-results.schema.json#/$defs/Outcome)."""

    ok: bool
    status: int
    error_type: NotRequired[str]
    content_type: NotRequired[str]
    skipped: NotRequired[bool]
    requires: NotRequired[str]


class ChallengeRecord(TypedDict):
    """The challenge fields a flow result records, as the credential sent them."""

    id: JsonValue
    method: JsonValue
    intent: JsonValue
    realm: JsonValue
    request: JsonValue


class CredentialRecord(TypedDict):
    """The credential payload a flow result records."""

    payload: JsonObject | None


class ProblemDetailsRecord(TypedDict):
    """The problem details members of an error response, as the server sent them."""

    type: JsonValue
    title: JsonValue
    status: JsonValue
    detail: NotRequired[JsonValue]


class FlowResultRecord(TypedDict, total=False):
    """One flow case's result, written to golden-results.json and compared with it.

    Fields copied from a response body keep the body's JSON values; the
    golden file's schema checks them when it is written.
    """

    name: Required[str]
    outcome: Required[FlowOutcomeRecord]
    challenge: ChallengeRecord
    credential: CredentialRecord
    receipt: JsonObject | None
    problem_details: ProblemDetailsRecord | None
    concurrent_statuses: list[int]
    accept_payment_observed: JsonValue
    authorization_observed: JsonValue
    body_preserved: bool
    discovery_valid: bool
    idempotency_key_observed: JsonValue
    initial_cache_control: str | None
    json_rpc_receipt: bool
    ok: JsonValue
    payment_receipt_observed: bool
    receipt_on_error: bool
    response_name: JsonValue
    retry_after: str | None
    retry_cache_control: str | None
    side_effect_count: JsonValue


class HttpResponseValue(TypedDict):
    """The value of a successful http.payment_request (protocol.schema.json#/$defs/HttpResponse)."""

    status: int
    headers: dict[str, str]
    body: str


class HeaderValue(TypedDict):
    """The value of a successful credential.format (protocol.schema.json#/$defs/HeaderOutput)."""

    header: str


# AdapterClient.call checked these values against their schemas, so validating them only types them.
HTTP_RESPONSE = TypeAdapter(HttpResponseValue)
HEADER = TypeAdapter(HeaderValue)


@dataclass(frozen=True, slots=True)
class GoldenResult:
    """One golden flow result: its model, and its document, whose key order the diff output follows."""

    result: FlowResult
    document: JsonObject


@overload
def normalize_error_type(value: str) -> str: ...
@overload
def normalize_error_type(value: None) -> None: ...
def normalize_error_type(value: str | None) -> str | None:
    if value is None:
        return None
    # The exception text after this category is specific to each SDK parser.
    return "challenge_parse_error" if value.startswith("challenge_parse_error:") else value


def normalize_result(entry: Mapping[str, object]) -> JsonObject:
    normalized: JsonObject = json.loads(json.dumps(entry))
    outcome = normalized.get("outcome")
    if isinstance(outcome, dict):
        # Golden outcomes are schema-checked and the runner builds its own, so error_type is a string or absent.
        error_type = outcome.get("error_type")
        outcome["error_type"] = normalize_error_type(error_type) if isinstance(error_type, str) else None
    # Dynamic IDs in Problem Details are already replaced by mask_nonce_bound_detail.
    # Keep the wire status, type, detail and media type under comparison.
    return normalized


@dataclass(frozen=True, slots=True)
class RunResult:
    adapter: str
    name: str
    passed: bool
    error: str | None = None
    skipped: bool = False

    def to_check(self) -> Mapping[str, object]:
        return make_check(
            id_parts=["flow", self.name, self.adapter],
            name=f"{self.adapter} flow {self.name}",
            description=f"End-to-end 402 payment flow conformance for {self.name}",
            passed=self.passed,
            spec_ref="draft-ietf-httpauth-payment",
            details={
                "adapter": self.adapter,
                "flow": self.name,
            },
            error=self.error,
        )


def start_server(
    cmd: list[str],
    env: dict[str, str],
    verbose: bool,
    output_format: OutputFormat,
    ready: Path,
) -> tuple[subprocess.Popen[str], str]:
    output = sys.stderr if output_format == "json" else None
    # Use a file rather than a pipe so a noisy child cannot block before it listens.
    with tempfile.TemporaryFile() as startup:
        server = subprocess.Popen(
            cmd,
            stdout=output if verbose else subprocess.DEVNULL,
            stderr=output if verbose else startup,
            text=True,
            cwd=CONFORMANCE_DIR,
            env={**env, "MPP_FLOW_READY": str(ready)},
        )
        try:
            base_url = wait_for_server(ready, process=server)
        except BaseException as exc:
            stop_server(server)
            # The monitor copies failures into public issues. Never include raw stderr.
            startup.seek(0)
            diagnostic = re.search(
                rb"\b(EADDRINUSE|EACCES|ENOENT|ERR_MODULE_NOT_FOUND|MODULE_NOT_FOUND|"
                rb"ERR_PACKAGE_PATH_NOT_EXPORTED|SyntaxError|TypeError|RangeError|ReferenceError)\b",
                startup.read(16384),
            )
            if diagnostic:
                exc.add_note(f"Flow server startup: {diagnostic[0].decode()}")
            raise
        return server, base_url


def stop_server(server: subprocess.Popen[str]) -> None:
    server.terminate()
    try:
        server.wait(timeout=5)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait()


def wait_for_server(ready: Path, timeout: int = 60, process: subprocess.Popen[str] | None = None) -> str:
    """Wait for both listeners of this child, never an unrelated server on a reused port."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise RuntimeError(f"Server exited with status {process.returncode} before starting")
        if ready.exists():
            port = int(ready.read_text())
            if not 0 < port <= 65535:
                raise RuntimeError("Invalid flow server port")
            return f"http://127.0.0.1:{port}"
        time.sleep(0.1)
    raise RuntimeError("Server did not start")


def load_flow_cases() -> list[FlowCase]:
    return load_flow_case_file(FLOW_CASES).cases


def flow_case_url(base_url: str, flow_case: FlowCase, *, retry: bool = False) -> str:
    query = flow_case.retry_query if retry else flow_case.initial_query
    if retry and query is None:
        query = flow_case.initial_query
    if query is None:
        query = ""
    return f"{base_url}{flow_case.path}{query}"


def load_golden_results() -> list[GoldenResult]:
    if not FLOW_RESULTS.exists():
        raise RuntimeError(
            f"Missing flow golden file: {FLOW_RESULTS}. Run scripts/flow_runner.py --update-golden to create it."
        )
    results = load_flow_result_file(FLOW_RESULTS).results
    # The models order keys by field, so the diffs read the documents as written.
    documents: list[JsonObject] = load_json(FLOW_RESULTS)["results"]
    return [GoldenResult(result, document) for result, document in zip(results, documents, strict=True)]


def json_member(value: JsonValue, key: str, default: JsonValue = None) -> JsonValue:
    """value[key] of a JSON object, or default; any other value fails as dict.get on it would."""
    if not isinstance(value, dict):
        raise AttributeError(f"{type(value).__name__!r} object has no attribute 'get'")
    return value.get(key, default)


def parse_problem_details(headers: Message, body_bytes: bytes) -> tuple[ProblemDetailsRecord | None, str | None]:
    content_type = headers.get("Content-Type") or headers.get("content-type")
    if not content_type or "application/problem+json" not in content_type:
        return None, None

    try:
        body: JsonValue = json.loads(body_bytes.decode("utf-8"))
    except Exception:
        return None, content_type

    problem: ProblemDetailsRecord = {
        "type": json_member(body, "type"),
        "title": json_member(body, "title"),
        "status": json_member(body, "status"),
    }
    if json_member(body, "detail") is not None:
        problem["detail"] = json_member(body, "detail")
    return problem, content_type


def perform_request(
    url: str,
    flow_case: FlowCase,
    auth_header: str | None = None,
    retry: bool = False,
    client_name: str = "python",
) -> tuple[int, Message, bytes]:
    method = flow_case.http_method or "GET"
    body = (flow_case.retry_body if flow_case.retry_body is not None else flow_case.body) if retry else flow_case.body
    data = body.encode("utf-8") if body is not None and method in {"POST", "PUT", "PATCH"} else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("X-Flow-Client", client_name)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if flow_case.accept_payment:
        request.add_header("Accept-Payment", flow_case.accept_payment)
    if flow_case.idempotency_key:
        request.add_header("Idempotency-Key", flow_case.idempotency_key)
    if auth_header is not None:
        request.add_header("Authorization", auth_header)

    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def perform_json_request(url: str, payload: JsonInput) -> tuple[int, Message, bytes]:
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="POST")
    request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def adapter_error_message(response: AdapterResponse, fallback: str) -> str:
    if response["ok"]:
        return fallback
    return response["error"]["message"] or fallback


def flow_error(name: str, status: int, error_type: str) -> FlowResultRecord:
    return {
        "name": name,
        "outcome": {"ok": False, "status": status, "error_type": error_type},
    }


def skipped_flow(name: str, capability: str) -> FlowResultRecord:
    return {
        "name": name,
        "outcome": {"ok": True, "status": 0, "skipped": True, "requires": capability},
    }


# Opaque keys an SDK reserves for fresh per-issuance randomness. The nonce is
# bound into the challenge HMAC, so every issued id is unique by design and
# cannot match a recorded golden. The id derivation is checked by the
# challenge-id vectors, and success flows show the server accepts its own ids.
ISSUANCE_NONCE_KEYS = frozenset({"_mpp_nonce", "_mppx_nonce"})
NONCE_BOUND_ID = "<nonce-bound>"


def has_issuance_nonce(challenge: Mapping[str, JsonValue]) -> bool:
    opaque = challenge.get("opaque")
    if not isinstance(opaque, str):
        return False
    try:
        meta: JsonValue = json.loads(base64.urlsafe_b64decode(opaque + "=" * (-len(opaque) % 4)))
    except (binascii.Error, ValueError):
        return False
    return isinstance(meta, dict) and not ISSUANCE_NONCE_KEYS.isdisjoint(meta)


def mask_nonce_bound_detail(
    problem: ProblemDetailsRecord | None, challenge_id: JsonValue
) -> ProblemDetailsRecord | None:
    """Replace a nonce-bound challenge id quoted in a problem detail, which differs on every run."""
    if not problem or not isinstance(challenge_id, str) or not challenge_id:
        return problem
    detail = problem.get("detail")
    if not isinstance(detail, str):
        return problem
    return {**problem, "detail": detail.replace(challenge_id, NONCE_BOUND_ID)}


def challenge_result(challenge: Mapping[str, JsonValue], *, nonce_bound: bool = False) -> ChallengeRecord:
    return {
        "id": NONCE_BOUND_ID if nonce_bound else challenge.get("id"),
        "method": challenge.get("method"),
        "intent": challenge.get("intent"),
        "realm": challenge.get("realm"),
        "request": challenge.get("request"),
    }


def credential_result(payload: JsonObject | None) -> CredentialRecord:
    return {"payload": payload if payload is not None else None}


def parse_receipt(client: AdapterClient, header: str | None) -> JsonObject | None:
    if not header:
        return None
    response = client.call("receipt.parse", {"header": header})
    if not response["ok"]:
        return None
    receipt = response["value"]
    ordered: JsonObject = {
        key: receipt[key] for key in ["status", "reference", "method", "timestamp"] if key in receipt
    }
    for key, value in receipt.items():
        if key not in ordered:
            ordered[key] = value
    return ordered


def header_value(headers: Mapping[str, str], name: str) -> str | None:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def parse_json_body(body_bytes: bytes) -> JsonValue:
    try:
        return json.loads(body_bytes.decode("utf-8"))
    except Exception:
        return None


def wire_observations(base_url: str) -> tuple[int, int, list[str]]:
    """Read fixture labels, not adapter claims or raw request data."""
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with direct.open(f"{base_url}/_observations", timeout=5) as response:
        data = json.load(response)
    return data["requests"], data["authorized"], data["recent"]


def observations(base_url: str) -> tuple[int, int]:
    requests, authorized, _ = wire_observations(base_url)
    return requests, authorized


def payment_request(client: AdapterClient, url: str, flow_case: FlowCase, *, observe: bool) -> AdapterResponse:
    headers = dict(flow_case.headers or {})
    if flow_case.idempotency_key:
        headers["X-Flow-Client"] = "native-" + client.adapter.name
        headers["Idempotency-Key"] = flow_case.idempotency_key
    return client.call(
        "http.payment_request",
        {
            "url": url,
            "method": flow_case.http_method or "GET",
            "headers": headers,
            "body": flow_case.body,
            "payment": {
                "payload": flow_case.payload or {},
                "source": flow_case.source,
            },
            "mode": flow_case.mode or "payment",
            "observeCredentialCalls": observe,
        },
        context={"caseName": flow_case.name, "timeoutMs": 10000},
        timeout=15,
    )


# Retain the codec checks. Exercise the same endpoints independently through
# the public payment clients, without constructing the retry in Python.
NATIVE_SDKS = frozenset({"typescript", "python", "go", "rust"})
# Source case -> (HTTP status or client refusal, synthetic method invocations).
NATIVE_CASES: dict[str, tuple[int | None, int]] = {
    "success_charge": (200, 1),
    "post_body_preserved_on_retry": (200, 1),
    "idempotent_post_side_effect": (200, 1),
    "no_receipt_header": (200, 1),
    "verification_error": (402, 3),
    "invalid_www_authenticate": (None, 0),
    "expired_challenge": (None, 0),
    "free_endpoint": (200, 0),
    "non_402_error": (500, 0),
}


# A deleted, skipped or reclassified case must not silently lower CI coverage.
# Keep these names independent of the execution plan.
REQUIRED_NATIVE = frozenset(
    {
        "same_origin_payment_request",
        "same_origin_post_payment_request",
        "cross_origin_redirect_before_402_rejected",
        "native_success_charge",
        "native_post_body_preserved_on_retry",
        "native_idempotent_post_side_effect",
        "native_no_receipt_header",
        "native_verification_error",
        "native_invalid_www_authenticate",
        "native_expired_challenge",
        "native_free_endpoint",
        "native_non_402_error",
    }
)


def missing_native(rows: list[RunResult], paths: Mapping[str, str]) -> list[str]:
    executed = {r.name for r in rows if not r.skipped and paths.get(r.name) == "sdk-client"}
    return sorted(REQUIRED_NATIVE - executed)


class NativeMismatch(Exception):
    """A fixed diagnostic safe to include in reports."""


def check_native(client: AdapterClient, base_url: str, case: FlowCase, *, repeat: bool = False) -> None:
    status, calls = NATIVE_CASES[case.name]
    if case.mode or case.server_only:
        raise NativeMismatch("expected a payment client fixture")
    before, auth_before, _ = wire_observations(base_url)
    response = payment_request(client, flow_case_url(base_url, case), case, observe=True)
    after, auth_after, recent = wire_observations(base_url)
    if status == 402:
        limit = calls
        # A client may stop after the first refusal. Never require extra payments.
        calls = auth_after - auth_before
        if not 1 <= calls <= limit:
            raise NativeMismatch("verification refusal outside retry budget")
    expected = [case.name + ":initial"] + [case.name + ":credential"] * calls
    if case.idempotency_key and not repeat:
        expected[-1] += ":created"
    if after - before != len(expected) or auth_after - auth_before != calls or recent[-len(expected) :] != expected:
        raise NativeMismatch("unexpected request sequence, body, or idempotency key")
    if type(response.get("credentialCalls")) is not int or response.get("credentialCalls") != calls:
        raise NativeMismatch("unexpected payment method invocation count")
    if not response["ok"]:
        if status is None and response["error"]["type"] == "http_error":
            return
        raise NativeMismatch("unexpected client error")
    value = HTTP_RESPONSE.validate_python(response["value"])
    if value["status"] != status:
        raise NativeMismatch("unexpected client response status")
    receipt = header_value(value["headers"], "Payment-Receipt")
    if case.receipt:
        parsed = parse_receipt(client, receipt)
        if not parsed or parsed.get("status") != "success" or parsed.get("reference") != case.receipt.reference:
            raise NativeMismatch("missing or incorrect payment receipt")
    elif receipt is not None:
        raise NativeMismatch("unexpected payment receipt")
    if status == 200:
        body = parse_json_body(value["body"].encode())
        if not isinstance(body, dict) or body.get("name") != case.name or body.get("ok") is not True:
            raise NativeMismatch("unexpected resource response")
        if case.idempotency_key and (
            body.get("idempotency_key_observed") != case.idempotency_key
            or type(body.get("side_effect_count")) is not int
            or body.get("side_effect_count") != 1
        ):
            raise NativeMismatch("unexpected idempotency result")


def native_results(
    adapter: AdapterConfig, base_url: str, cases: list[FlowCase], scenario: str | None
) -> list[RunResult]:
    by_name = {case.name: case for case in cases}
    results = []
    with AdapterSession(adapter) as client:
        for source in NATIVE_CASES:
            name = "native_" + source
            if scenario and scenario != name:
                continue
            try:
                case = by_name[source]
                check_native(client, base_url, case)
                if case.idempotency_key:
                    check_native(client, base_url, case, repeat=True)
            except NativeMismatch as exc:
                results.append(RunResult(adapter.name, name, False, str(exc)))
            except Exception:
                results.append(RunResult(adapter.name, name, False, "native fixture or adapter error"))
            else:
                results.append(RunResult(adapter.name, name, True))
    return results


def run_client_http_flow_case(
    client: AdapterClient,
    base_url: str,
    flow_case: FlowCase,
    verbose: bool,
) -> FlowResultRecord:
    name = flow_case.name
    capability = "http.payment_request"
    if capability not in client.adapter.capabilities:
        return skipped_flow(name, capability)

    url = flow_case_url(base_url, flow_case)
    if verbose:
        print(f"[{client.adapter.name}] {name}: client request {url}", file=sys.stderr)

    response = payment_request(client, url, flow_case, observe=False)
    if not response["ok"]:
        if flow_case.expect_no_authorization:
            expected_error = flow_case.expect_error_type
            actual_error = normalize_error_type(response["error"]["type"])
            actual_message = response["error"]["message"]
            expected_message = flow_case.expect_error_message_contains
            expected_response_name = flow_case.expect_response_name
            if expected_error and actual_error != expected_error:
                return {
                    "name": name,
                    "outcome": {
                        "ok": False,
                        "status": 0,
                        "error_type": actual_error,
                    },
                    "authorization_observed": False,
                }
            # Compare the SDK's own refusal, not a translated adapter message.
            redirect_refusal = flow_case.redirect_to is not None and "refusing cross-origin redirect" in actual_message
            if expected_message and expected_message not in actual_message and not redirect_refusal:
                return {
                    "name": name,
                    "outcome": {
                        "ok": False,
                        "status": 0,
                        "error_type": "unexpected_error_message",
                    },
                    "authorization_observed": False,
                }
            if expected_response_name:
                return {
                    "name": name,
                    "outcome": {
                        "ok": False,
                        "status": 0,
                        "error_type": "missing_expected_response",
                    },
                    "authorization_observed": False,
                }
            return {
                "name": name,
                "outcome": {"ok": True, "status": 0},
                "authorization_observed": False,
            }
        return {
            "name": name,
            "outcome": {
                "ok": False,
                "status": 0,
                "error_type": normalize_error_type(response["error"]["type"]),
            },
        }

    value = HTTP_RESPONSE.validate_python(response["value"])
    status = value["status"]
    body = parse_json_body(value["body"].encode("utf-8"))
    outcome: FlowOutcomeRecord = {"ok": 200 <= status < 300, "status": status}
    result: FlowResultRecord = {"name": name, "outcome": outcome}
    if flow_case.expect_payment_receipt:
        receipt_observed = bool(header_value(value["headers"], "payment-receipt"))
        result["payment_receipt_observed"] = receipt_observed
        outcome["ok"] = bool(outcome["ok"] and receipt_observed)
    if isinstance(body, dict):
        if "authorization_observed" in body:
            result["authorization_observed"] = body["authorization_observed"]
        if "ok" in body:
            result["ok"] = body["ok"]
        if "name" in body:
            result["response_name"] = body["name"]
    if flow_case.verify_body_preserved:
        body_preserved = bool(isinstance(body, dict) and body.get("received_body") == flow_case.body)
        result["body_preserved"] = body_preserved
        outcome["ok"] = bool(outcome["ok"] and body_preserved)
    if flow_case.expect_no_authorization:
        expected_response_name = flow_case.expect_response_name
        if expected_response_name and result.get("response_name") != expected_response_name:
            outcome["ok"] = False
            result.setdefault("authorization_observed", False)
            return result
        explicit_error_expected = bool(
            flow_case.expect_error_type or flow_case.expect_error_message_contains or expected_response_name
        )
        if status == 402 and not result.get("authorization_observed") and not explicit_error_expected:
            expected_result: FlowResultRecord = {
                "name": name,
                "outcome": {"ok": True, "status": 0},
                "authorization_observed": False,
            }
            if expected_response_name:
                expected_result["response_name"] = expected_response_name
            return expected_result
        outcome["ok"] = False
        result.setdefault("authorization_observed", False)
    return result


def run_discovery_flow_case(base_url: str, flow_case: FlowCase) -> FlowResultRecord:
    name = flow_case.name
    status, _headers, body_bytes = perform_request(f"{base_url}{flow_case.path}", flow_case)
    body = parse_json_body(body_bytes) or {}
    operation = json_member(json_member(json_member(body, "paths", {}), "/charge/success", {}), "get", {})
    payment_info = json_member(operation, "x-payment-info", {})
    offers = json_member(payment_info, "offers")
    return {
        "name": name,
        "outcome": {"ok": 200 <= status < 300, "status": status},
        "discovery_valid": (
            json_member(body, "openapi") == "3.1.0"
            and bool(json_member(body, "x-service-info"))
            and isinstance(offers, list)
            and len(offers) > 0
            and any(isinstance(offer, dict) and offer.get("amount") is None for offer in offers)
        ),
    }


def run_json_rpc_flow_case(base_url: str, flow_case: FlowCase) -> FlowResultRecord:
    name = flow_case.name
    url = f"{base_url}{flow_case.path}"
    initial_payload: JsonObject = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "paid"},
    }
    _status, _headers, body_bytes = perform_json_request(url, initial_payload)
    body = parse_json_body(body_bytes) or {}
    challenges = json_member(json_member(json_member(body, "error", {}), "data", {}), "challenges", [])
    # Any truthy value is indexed: a malformed one fails here, and a string passes its first character.
    challenge: JsonValue = cast(list[JsonValue], challenges)[0] if challenges else {}
    retry_payload: JsonObject = {
        **initial_payload,
        "_meta": {
            "org.paymentauth/credential": {
                "challenge": challenge,
                "payload": flow_case.payload or {},
            }
        },
    }
    retry_status, _retry_headers, retry_body = perform_json_request(url, retry_payload)
    retry_json = parse_json_body(retry_body) or {}
    receipt = json_member(json_member(json_member(retry_json, "result", {}), "_meta", {}), "org.paymentauth/receipt")
    return {
        "name": name,
        "outcome": {"ok": 200 <= retry_status < 300, "status": retry_status},
        "json_rpc_receipt": bool(receipt),
    }


def flow_path(case: FlowCase) -> str:
    """Separate actual payment clients from bare HTTP controls and fixture-owned behavior."""
    if case.discovery or case.json_rpc or case.concurrent_replay or case.mode == "plain":
        return "server-fixture"
    if not case.client_flow and (case.no_payment or (case.force_status is not None and case.force_status != 402)):
        return "server-fixture"
    return "sdk-client" if case.client_flow else "harness-http"


def run_flow_case(
    client: AdapterClient,
    base_url: str,
    flow_case: FlowCase,
    cases_by_path: Mapping[str, FlowCase],
    verbose: bool,
) -> FlowResultRecord:
    name = flow_case.name
    url = flow_case_url(base_url, flow_case)
    challenge_case = flow_case
    challenge_path = flow_case.challenge_path
    if challenge_path:
        found = cases_by_path.get(challenge_path)
        if found is None:
            return flow_error(name, 0, f"missing_challenge_case:{challenge_path}")
        challenge_case = found
        url = flow_case_url(base_url, challenge_case)
    if flow_case.discovery:
        return run_discovery_flow_case(base_url, flow_case)
    if flow_case.json_rpc:
        return run_json_rpc_flow_case(base_url, flow_case)
    if flow_case.client_flow:
        if "http.payment_request" not in client.adapter.capabilities:
            return skipped_flow(name, "http.payment_request")
        before, auth_before = observations(base_url)
        result = run_client_http_flow_case(client, base_url, flow_case, verbose)
        after, auth_after = observations(base_url)
        if after <= before:
            raise ValueError("fixture server observed no request")
        if (flow_case.expect_no_authorization or flow_case.mode == "plain") and auth_after != auth_before:
            raise ValueError("fixture server observed unexpected authorization")
        if flow_case.expect_payment_receipt and auth_after <= auth_before:
            raise ValueError("fixture server observed no authorized request")
        return result
    if verbose:
        print(f"[{client.adapter.name}] {name}: initial request {url}", file=sys.stderr)

    status, headers, body_bytes = perform_request(url, challenge_case, client_name=client.adapter.name)
    initial_cache_control = headers.get("Cache-Control") or headers.get("cache-control")
    if verbose:
        print(f"[{client.adapter.name}] {name}: initial status {status}", file=sys.stderr)

    if flow_case.no_payment:
        return {"name": name, "outcome": {"ok": status < 400, "status": status}}

    if status != 402:
        return flow_error(name, status, "unexpected_status")

    initial_problem, initial_content_type = parse_problem_details(headers, body_bytes)
    www_auth = headers.get("WWW-Authenticate") or headers.get("www-authenticate")
    if not www_auth:
        return flow_error(name, status, "missing_challenge")

    parsed = client.call("challenge.parse", {"header": www_auth})
    if not parsed["ok"]:
        if (
            flow_case.invalid_www_authenticate
            and client.adapter.name in NATIVE_SDKS
            and parsed["error"]["type"] != "parse_error"
        ):
            return flow_error(name, status, "unexpected_parser_failure")
        message = adapter_error_message(parsed, "challenge parse failed")
        outcome: FlowOutcomeRecord = {
            "ok": False,
            "status": status,
            "error_type": f"challenge_parse_error: {message}",
        }
        if initial_content_type:
            outcome["content_type"] = initial_content_type
        return {"name": name, "outcome": outcome, "problem_details": initial_problem}

    challenge = dict(parsed["value"])
    request = challenge.get("request")
    if flow_case.mismatch_request and isinstance(request, dict):
        challenge["request"] = {**request, "amount": "1"}
    if flow_case.invalid_challenge_id:
        challenge["id"] = "invalid-challenge-id"
    if flow_case.omit_challenge_expires:
        challenge.pop("expires", None)

    payload = flow_case.payload
    credential: JsonObject = {"challenge": challenge, "payload": payload if payload is not None else {}}
    formatted = client.call("credential.format", credential)
    if not formatted["ok"]:
        return flow_error(
            name, status, f"credential_format: {adapter_error_message(formatted, 'credential format failed')}"
        )

    retry_auth = None if flow_case.skip_authorization else HEADER.validate_python(formatted["value"])["header"]
    if verbose:
        print(f"[{client.adapter.name}] {name}: retry request", file=sys.stderr)
    # A deliberately replaced id is fixed, so it is still compared.
    challenge_payload = challenge_result(
        challenge,
        nonce_bound=has_issuance_nonce(challenge) and not flow_case.invalid_challenge_id,
    )
    credential_payload = credential_result(payload)

    if flow_case.concurrent_replay:
        retry_url = flow_case_url(base_url, flow_case, retry=True)
        gate = Barrier(2, timeout=10)

        def retry() -> int:
            gate.wait()
            return perform_request(retry_url, flow_case, retry_auth, retry=True, client_name=client.adapter.name)[0]

        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = [pool.submit(retry) for _ in range(2)]
            statuses = sorted(future.result() for future in pending)
        return {
            "name": name,
            "outcome": {"ok": statuses == [200, 402], "status": statuses[0]},
            "challenge": challenge_payload,
            "credential": credential_payload,
            "concurrent_statuses": statuses,
        }

    retry_url = flow_case_url(base_url, flow_case, retry=True)
    retry_status, retry_headers, retry_body = perform_request(
        retry_url,
        flow_case,
        retry_auth,
        retry=True,
        client_name=client.adapter.name,
    )
    if verbose:
        print(f"[{client.adapter.name}] {name}: retry status {retry_status}", file=sys.stderr)

    if retry_status == 402:
        retry_problem, retry_content_type = parse_problem_details(retry_headers, retry_body)
        if challenge_payload["id"] == NONCE_BOUND_ID:
            retry_problem = mask_nonce_bound_detail(retry_problem, challenge.get("id"))
        outcome: FlowOutcomeRecord = {"ok": False, "status": retry_status, "error_type": "payment_required"}
        if retry_content_type:
            outcome["content_type"] = retry_content_type
        result: FlowResultRecord = {
            "name": name,
            "outcome": outcome,
            "challenge": challenge_payload,
            "credential": credential_payload,
            "problem_details": retry_problem,
        }
        if flow_case.check_cache_headers:
            result["initial_cache_control"] = initial_cache_control
            result["retry_cache_control"] = retry_headers.get("Cache-Control") or retry_headers.get("cache-control")
            result["retry_after"] = retry_headers.get("Retry-After") or retry_headers.get("retry-after")
            result["receipt_on_error"] = bool(
                retry_headers.get("Payment-Receipt") or retry_headers.get("payment-receipt")
            )
        return result

    response_json = parse_json_body(retry_body)
    result: FlowResultRecord = {
        "name": name,
        "outcome": {"ok": retry_status < 400, "status": retry_status},
        "challenge": challenge_payload,
        "credential": credential_payload,
        "receipt": parse_receipt(
            client,
            retry_headers.get("Payment-Receipt") or retry_headers.get("payment-receipt"),
        ),
    }
    if flow_case.verify_body_preserved and flow_case.body:
        result["body_preserved"] = (
            isinstance(response_json, dict) and response_json.get("received_body") == flow_case.body
        )
    if flow_case.check_cache_headers:
        result["initial_cache_control"] = initial_cache_control
        result["retry_cache_control"] = retry_headers.get("Cache-Control") or retry_headers.get("cache-control")
    if isinstance(response_json, dict):
        if "accept_payment_observed" in response_json:
            result["accept_payment_observed"] = response_json["accept_payment_observed"]
        if "side_effect_count" in response_json:
            result["side_effect_count"] = response_json["side_effect_count"]
        if "idempotency_key_observed" in response_json:
            result["idempotency_key_observed"] = response_json["idempotency_key_observed"]
    return result


def run_flow_case_safely(
    client: AdapterClient,
    base_url: str,
    flow_case: FlowCase,
    cases_by_path: Mapping[str, FlowCase],
    verbose: bool,
) -> FlowResultRecord:
    """Contain per-case crashes so one bad response cannot void the whole suite.

    AdapterClient.call raises (rather than returning an error response) when an
    adapter's output fails schema validation; without this boundary that single
    case would abort every remaining flow for the adapter.
    """
    name = flow_case.name
    try:
        return run_flow_case(client, base_url, flow_case, cases_by_path, verbose)
    except Exception as exc:
        if verbose:
            print(f"[{client.adapter.name}] {name}: case error {exc}", file=sys.stderr)
        return flow_error(name, 0, f"case_error: {exc}")


def run_adapter_flows(
    adapter: AdapterConfig, base_url: str, verbose: bool, scenario: str | None = None
) -> list[FlowResultRecord]:
    build_error = build_adapter(adapter)
    if build_error:
        raise RuntimeError(build_error)
    flow_cases = load_flow_cases()
    cases_by_path = {flow_case.path: flow_case for flow_case in flow_cases}
    with AdapterSession(adapter) as client:
        return [
            run_flow_case_safely(client, base_url, flow_case, cases_by_path, verbose)
            for flow_case in flow_cases
            if not flow_case.server_only and (not scenario or flow_case.name == scenario)
        ]


def update_golden_results(adapters: dict[str, AdapterConfig], base_url: str, verbose: bool) -> list[FlowResultRecord]:
    results = run_adapter_flows(adapters["typescript"], base_url, verbose)
    if not results or any(
        r["outcome"].get("skipped") or (r["outcome"].get("error_type") or "").startswith("case_error:") for r in results
    ):
        raise RuntimeError("refusing to record an empty, skipped or crashed reference flow")
    write_flow_results(results, FLOW_RESULTS)
    return results


def record_adapter_failure(results: list[RunResult], adapter: str, exc: Exception) -> None:
    results.append(RunResult(adapter=adapter, name="adapter-run", passed=False, error=str(exc)))


def guard_no_results(results: list[RunResult], adapter: str) -> None:
    """An empty result set must fail: zero executed checks is not conformance."""
    if not results:
        record_adapter_failure(
            results,
            adapter,
            RuntimeError("No flow conformance checks were executed"),
        )


def compare_results(
    expected: list[GoldenResult],
    actual: list[FlowResultRecord],
    adapter: str,
) -> list[RunResult]:
    expected_map = {entry.result.name: entry for entry in expected}
    results: list[RunResult] = []
    unmatched = set(expected_map.keys())
    for entry in actual:
        name = entry["name"]
        if name not in expected_map:
            results.append(RunResult(adapter=adapter, name=str(name), passed=False, error="missing golden case"))
            continue
        golden = expected_map[name]
        if entry["outcome"].get("skipped") and not golden.result.outcome.skipped:
            requires = entry["outcome"].get("requires")
            # Temporarily keep the cross-SDK HTTP client rollout non-blocking.
            # Remove this exemption when https://github.com/tempoxyz/mpp-tools/issues/93 closes.
            if requires == "http.payment_request":
                results.append(RunResult(adapter=adapter, name=str(name), passed=True, skipped=True))
                unmatched.discard(name)
                continue

            # Other required capabilities remain hard conformance failures.
            results.append(
                RunResult(
                    adapter=adapter,
                    name=str(name),
                    passed=False,
                    error=f"adapter skipped a case the golden reference did not skip "
                    f"(missing required capability: {requires})",
                )
            )
            unmatched.discard(name)
            continue
        want, got = normalize_result(golden.document), normalize_result(entry)
        got_challenge = got.get("challenge")
        if isinstance(got_challenge, dict) and got_challenge.get("id") == NONCE_BOUND_ID:
            for side in (want, got):
                side_challenge = side.get("challenge")
                if isinstance(side_challenge, dict):
                    side_challenge.pop("id", None)
        diff = compute_diff(want, got)
        results.append(
            RunResult(
                adapter=adapter,
                name=str(name),
                passed=diff == "",
                error=diff or None,
                skipped=bool(entry["outcome"].get("skipped")),
            )
        )
        unmatched.discard(name)
    for name in sorted(unmatched):
        results.append(RunResult(adapter=adapter, name=str(name), passed=False, error="missing adapter case"))
    return results


def selected_adapters(name: str, adapters: dict[str, AdapterConfig]) -> list[str]:
    if name == "all":
        return sorted(adapters)
    return [name]


def log(message: str = "", output_format: OutputFormat = "text", *, end: str = "\n", flush: bool = False) -> None:
    print(message, file=sys.stderr if output_format == "json" else sys.stdout, end=end, flush=flush)


def output_json(results: list[RunResult], passed: int, failed: int, total: int) -> None:
    errors = [
        {
            "adapter": result.adapter,
            "flow": result.name,
            "error": result.error,
        }
        for result in results
        if not result.passed
    ]
    print(
        json.dumps(
            {
                "status": "pass" if failed == 0 else "fail",
                "num_checks": passed + failed,
                "unsupported": [r.name for r in results if r.passed and r.skipped],
                "passed": passed,
                "failed": failed,
                "checks": [result.to_check() for result in results if not (result.skipped and result.passed)],
                "errors": errors,
            },
            indent=2,
        )
    )


def main(argv: list[str] | None = None, *, report: list[Result] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run flow conformance tests")
    parser.add_argument("--adapter", default="all")
    parser.add_argument("--port", type=int, default=0, help="Use this port and the next, or 0 for automatic ports")
    parser.add_argument("--update-golden", action="store_true", help="Regenerate flow golden results only")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show adapter and server subprocess output")
    parser.add_argument(
        "--output",
        "-o",
        choices=["text", "json"],
        default="text",
        help="Output format: text (default) or json",
    )
    parser.add_argument("--scenario", help="Run one exact case name")
    args = parser.parse_args(argv)

    try:
        cases = load_flow_cases()
        native_names = {"native_" + name for name in NATIVE_CASES}
        if args.scenario and (
            args.update_golden
            or (
                args.scenario not in native_names
                and not any(c.name == args.scenario and not c.server_only for c in cases)
            )
        ):
            parser.error("Select an existing runnable flow without --update-golden")
        adapters = discover_adapters()
    except Exception as exc:
        if args.output != "json":
            raise
        results = [
            RunResult(
                adapter=args.adapter,
                name="data-validation",
                passed=False,
                error=str(exc),
            )
        ]
        output_json(results, passed=0, failed=1, total=1)
        return 1
    env = os.environ.copy()
    env["MPP_FLOW_PORT"] = str(args.port)
    env["MPP_FLOW_CASES"] = str(FLOW_CASES)

    log("Waiting for flow server...", args.output)
    with tempfile.TemporaryDirectory() as directory:
        server, base_url = start_server(
            ["node", "--import", "tsx", str(FLOW_DIR / "compliance-server.ts")],
            env,
            args.verbose,
            args.output,
            Path(directory) / "ready",
        )
    try:
        if args.update_golden:
            log("Updating TypeScript flow golden...", args.output)
            update_golden_results(adapters, base_url, args.verbose)
            log(f"Updated {FLOW_RESULTS}", args.output)
            return 0

        log("Loading flow golden...", args.output)
        golden = load_golden_results()
        if args.scenario:
            golden = [g for g in golden if g.result.name == args.scenario]

        paths = {c.name: flow_path(c) for c in cases}
        if native_names.intersection(paths):
            raise ValueError("native case name conflicts with an existing flow")
        paths.update(dict.fromkeys(native_names, "sdk-client"))
        results: list[RunResult] = []
        for adapter_name in selected_adapters(args.adapter, adapters):
            adapter = adapters.get(adapter_name)
            if adapter is None:
                record_adapter_failure(results, adapter_name, RuntimeError(f"Unknown adapter: {adapter_name}"))
                continue
            log(f"Running {adapter_name} flow...", args.output, end="", flush=True)
            try:
                adapter_results = compare_results(
                    golden, run_adapter_flows(adapter, base_url, args.verbose, args.scenario), adapter_name
                )
                if adapter_name in NATIVE_SDKS and (not args.scenario or args.scenario in native_names):
                    adapter_results.extend(native_results(adapter, base_url, cases, args.scenario))
                elif args.scenario in native_names:
                    adapter_results.append(RunResult(adapter_name, args.scenario, True, skipped=True))
                missing: list[str] = []
                if not args.scenario and adapter_name in NATIVE_SDKS:
                    missing = missing_native(adapter_results, paths)
                    if missing:
                        adapter_results.append(
                            RunResult(
                                adapter_name, "native-coverage", False, "Missing native cases: " + ", ".join(missing)
                            )
                        )
                results.extend(adapter_results)
                failed = sum(1 for result in adapter_results if not result.passed)
                unsupported = sum(r.passed and r.skipped for r in adapter_results)
                passed_paths = [paths.get(r.name) for r in adapter_results if r.passed and not r.skipped]
                write_coverage(
                    "Flows",
                    {
                        adapter_name: {
                            "SDK client": passed_paths.count("sdk-client"),
                            **(
                                {"Native cases missing": len(missing)}
                                if adapter_name in NATIVE_SDKS and not args.scenario
                                else {}
                            ),
                            "Harness HTTP": passed_paths.count("harness-http"),
                            "Fixture only": passed_paths.count("server-fixture"),
                            "Failed": failed,
                            "Unsupported": unsupported,
                        }
                        if adapter_results
                        else None
                    },
                )
                log(" ok" if failed == 0 else " failed", args.output)
            except Exception as exc:
                log(" failed", args.output)
                record_adapter_failure(results, adapter_name, exc)

        guard_no_results(results, args.adapter)
        if report is not None:
            for result in results:
                report.append(
                    Result(
                        "flow",
                        result.adapter,
                        result.name,
                        verdict(
                            result.passed,
                            infrastructure=result.name not in paths,
                            unsupported=result.skipped,
                            harness=paths.get(result.name) == "server-fixture",
                        ),
                        paths.get(result.name, "runner"),
                    )
                )

        passed = sum(1 for r in results if r.passed and not r.skipped)
        failed = sum(1 for r in results if not r.passed)
        total = len(results)

        if args.output == "json":
            output_json(results, passed, failed, total)
            return 0 if failed == 0 else 1

        print("")
        print("-" * 60)
        if failed > 0:
            print(f"FAILED: {passed} passed, {failed} failed, {total - passed - failed} unsupported, {total} total")
            print("")
            print("Failures:")
            print("")
            failure_num = 0
            for result in results:
                if result.passed:
                    continue
                failure_num += 1
                print(f"  {failure_num}) {result.adapter}::{result.name}")
                if result.error:
                    for line in result.error.split("\n"):
                        print(f"       {line}")
                print("")
            return 1

        print(f"PASSED: {passed} passed, {total - passed - failed} unsupported, {total} total")
        return 0
    finally:
        stop_server(server)


if __name__ == "__main__":
    sys.exit(main())
