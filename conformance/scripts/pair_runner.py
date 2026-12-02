#!/usr/bin/env python3
"""Client-server pair conformance runner.

Starts each server adapter's http.server for a scenario, drives it with a
client adapter (its payment-aware HTTP client, plus its challenge.parse,
challenge.id and credential.format for hand-built credentials), and compares
normalized wire snapshots of every step with pairs/snapshots.json, which only
the TypeScript client and server regenerate (--update). Steps a TypeScript
server expected failure covers are written by hand from the specification, and
--update keeps them.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import ssl
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Callable
from urllib.parse import urlsplit

from deepdiff import DeepDiff

from harness import (
    AdapterClient,
    AdapterConfig,
    build_adapter,
    discover_adapters,
    load_json,
    read_output,
    stop_adapter_process,
    validate_value,
)
from pair_origins import OriginUnavailable, ProxyOrigin, ca_env, client_ssl_context, non_loopback_address, test_ca
from sdk_version import installed_version
from version_constraints import matches_constraint


SCRIPT_DIR = Path(__file__).parent
CONFORMANCE_DIR = SCRIPT_DIR.parent
PAIRS_DIR = CONFORMANCE_DIR / "pairs"
SCENARIOS_PATH = PAIRS_DIR / "scenarios.json"
SNAPSHOTS_PATH = PAIRS_DIR / "snapshots.json"

REFERENCE = "typescript"
SERVER_CAPABILITY = "http.server"
CLIENT_CAPABILITIES = ("http.payment_request", "challenge.parse", "challenge.id", "credential.format")
SECRET_KEY = "pair-conformance-secret-key-32-bytes-minimum"
# The secret a restart step rotates to; SECRET_KEY then stays as the previous secret.
ROTATED_SECRET_KEY = "pair-conformance-rotated-secret-key-32-bytes"
DEFAULT_SIGNATURE = "0xabc123"
MASK = "<masked>"
# Adapter calls start a fresh SDK process each; leave room for loaded CI runners.
ADAPTER_TIMEOUT = 60

# SDK-reserved challenge extensions that are not compared: per-issuance nonces
# and the route scope in opaque (mppx's framework middlewares and mpp-go bind
# _mppx_scope there), and pympp's route scope in the request. Their effect,
# rejecting credentials outside the route they were issued for, is what the
# scenarios check.
RESERVED_OPAQUE_KEYS = frozenset({"_mpp_nonce", "_mppx_nonce", "_mppx_scope"})
RESERVED_REQUEST_KEYS = frozenset({"_mppx_scope"})
# The environment variable that turns on an SDK's HTTPS-only mode (mppx's
# requireHttps). Every adapter gets it, 0 unless the scenario's httpsOnly turns
# it on for that side, so a value in the runner's environment changes nothing.
HTTPS_ONLY_ENV = "MPP_REQUIRE_HTTPS"
# Base64url tokens long enough to hold a Payment credential.
TOKEN = re.compile(r"[A-Za-z0-9_-]{32,}")
# Per-step server counters of scenarios with server.counters: paid resource
# responses the routes produced, and settlements the stand-in method made.
COUNTERS = ("handled", "settled")


class ScenarioSkipped(Exception):
    """The server adapter cannot run this scenario, such as an SDK too old for http.server."""


class StepFailed(Exception):
    """A step raised; carries the snapshots of the steps before it."""

    def __init__(self, step: str, completed: list[dict[str, Any]], error: Exception, logged: bool = False):
        super().__init__(f"{type(error).__name__}: {error}")
        self.step = step
        self.completed = completed
        # Whether the server logged a Payment credential during the scenario.
        self.logged = logged

    def __str__(self) -> str:
        message = super().__str__()
        return f"{message}; the server logged a Payment credential" if self.logged else message


@dataclass
class PairResult:
    client: str
    server: str
    scenario: str
    status: str  # pass, fail, xfail, xpass, skip
    detail: str | None = None

    @property
    def failed(self) -> bool:
        return self.status in {"fail", "xpass"}


def load_scenarios(path: Path = SCENARIOS_PATH) -> list[dict[str, Any]]:
    document = load_json(path)
    validate_value(document, "pair-scenarios.schema.json", str(path))
    names: set[str] = set()
    for scenario in document["scenarios"]:
        name = scenario["name"]
        if name in names:
            raise ValueError(f"{path} contains duplicate pair scenario name: {name}")
        names.add(name)
        # Earlier step names and kinds: replay and credential.from read the
        # request a request step sent or the response it received.
        seen: dict[str, str] = {}
        for step in scenario["steps"]:
            for reference in (step.get("replay"), step.get("credential", {}).get("from")):
                if reference is not None and reference not in seen:
                    raise ValueError(f"{path} scenario {name} step {step['name']} refers to {reference}, not an earlier step")
                if reference is not None and seen[reference] != "request":
                    raise ValueError(f"{path} scenario {name} step {step['name']} refers to {reference}, not a request step")
            if step["name"] in seen:
                raise ValueError(f"{path} scenario {name} contains duplicate step name: {step['name']}")
            seen[step["name"]] = step["kind"]
        for entry in scenario.get("expectedFailures", []):
            unknown = sorted(set(entry["steps"]) - set(seen))
            if unknown:
                raise ValueError(f"{path} scenario {name} expected failure names unknown steps: {', '.join(unknown)}")
            unknown = sorted(set(entry.get("sdkVersions", {})) - set(discover_adapters()))
            if unknown:
                raise ValueError(f"{path} scenario {name} expected failure sdkVersions names unknown adapters: {', '.join(unknown)}")
        # Requirement claims (read by gap_report.py) name the steps that decide them.
        # The client adapter takes part only in pay steps and in request steps that
        # send a credential it builds, so a client claim on another step decides nothing.
        steps = {step["name"]: step for step in scenario["steps"]}
        for side, claims in scenario.get("requirements", {}).items():
            for claim in claims:
                unknown = sorted(set(claim["steps"]) - set(seen))
                if unknown:
                    raise ValueError(f"{path} scenario {name} {side} requirement claim names unknown steps: {', '.join(unknown)}")
                if side == "client":
                    passive = [
                        step
                        for step in claim["steps"]
                        if not (steps[step]["kind"] == "pay" or (steps[step]["kind"] == "request" and "credential" in steps[step]))
                    ]
                    if passive:
                        raise ValueError(
                            f"{path} scenario {name} client requirement claim names request steps the client adapter takes no part in: {', '.join(passive)}"
                        )
    return document["scenarios"]


def load_snapshots(path: Path = SNAPSHOTS_PATH) -> dict[str, list[dict[str, Any]]]:
    if not path.exists():
        raise RuntimeError(f"Missing pair snapshots: {path}. Run scripts/pair_runner.py --update to create them.")
    document = load_json(path)
    validate_value(document, "pair-snapshots.schema.json", str(path))
    return document["scenarios"]


def write_snapshots(snapshots: dict[str, list[dict[str, Any]]], path: Path = SNAPSHOTS_PATH) -> None:
    document = {"$schema": "../schemas/pair-snapshots.schema.json", "scenarios": snapshots}
    validate_value(document, "pair-snapshots.schema.json", str(path))
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def b64url_json(value: str) -> Any:
    return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))


# auth-param: token "=" ( token / quoted-string ), RFC 9110 section 11.2.
AUTH_PARAM = re.compile(r'\s*([A-Za-z0-9_.-]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^\s,]*)\s*')
SCHEME = re.compile(r"\s*Payment(?:\s+|$)", re.IGNORECASE)


def split_challenges(header: str) -> list[dict[str, str]]:
    """Parse the Payment challenges of one WWW-Authenticate value.

    A value may hold several challenges, such as a framework joining repeated
    headers with commas. Challenges of other schemes are skipped.
    """
    challenges: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    position = 0
    while position < len(header):
        scheme = SCHEME.match(header, position)
        if scheme:
            current = {}
            challenges.append(current)
            position = scheme.end()
            continue
        param = AUTH_PARAM.match(header, position)
        if param and param.group(0).strip():
            value = param.group(2)
            if value.startswith('"'):
                value = re.sub(r"\\(.)", r"\1", value[1:-1])
            if current is not None:
                current[param.group(1).lower()] = value
            position = param.end()
        else:
            # Another scheme's token, or stray text: skip to the next comma.
            current = None
            next_comma = header.find(",", position)
            position = len(header) if next_comma < 0 else next_comma
        if header.startswith(",", position):
            position += 1
    return challenges


def quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def digest_matches_body(digest: str | None, body: str) -> bool:
    """Whether a challenge's digest has a sha-256 Byte Sequence equal to the SHA-256 of body.

    It reads only the base64 between "sha-256=:" and the next ':'.
    """
    if digest is None or "sha-256=:" not in digest:
        return False
    encoded = digest.split("sha-256=:", 1)[1].split(":", 1)[0]
    try:
        value = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
    except (binascii.Error, ValueError):
        return False
    return value == hashlib.sha256(body.encode("utf-8")).digest()


def normalize_challenge(params: dict[str, str], request_body: str | None = None) -> dict[str, Any]:
    """The snapshot of one challenge. For a request with a body, digest is
    replaced by digestMatchesBody, whether it binds that body."""
    challenge: dict[str, Any] = dict(params)
    if "id" in challenge:
        challenge["id"] = MASK
    if request_body is not None:
        challenge["digestMatchesBody"] = digest_matches_body(challenge.pop("digest", None), request_body)
    if "request" in challenge:
        try:
            request = b64url_json(challenge["request"])
            if isinstance(request, dict):
                request = {key: value for key, value in request.items() if key not in RESERVED_REQUEST_KEYS}
            challenge["request"] = request
        except (binascii.Error, ValueError):
            pass
    if "opaque" in challenge:
        try:
            opaque = b64url_json(challenge["opaque"])
            if isinstance(opaque, dict):
                opaque = {key: value for key, value in opaque.items() if key not in RESERVED_OPAQUE_KEYS}
                if not opaque:
                    del challenge["opaque"]
                    return challenge
            challenge["opaque"] = opaque
        except (binascii.Error, ValueError):
            pass
    return challenge


def header_values(headers: Any, name: str) -> list[str]:
    """All values of a header from an http.client message, a list of pairs or a dict."""
    if hasattr(headers, "get_all"):
        return list(headers.get_all(name) or [])
    items = headers.items() if isinstance(headers, dict) else headers
    return [str(value) for key, value in items if str(key).lower() == name.lower()]


def normalize_response(status: int, headers: Any, body: bytes | str, request_body: str | None = None) -> dict[str, Any]:
    """The snapshot of one HTTP response, with volatile values masked."""
    snapshot: dict[str, Any] = {"status": status}
    challenges = [
        normalize_challenge(challenge, request_body)
        for value in header_values(headers, "WWW-Authenticate")
        for challenge in split_challenges(value)
    ]
    if challenges:
        snapshot["challenges"] = challenges
    receipts = header_values(headers, "Payment-Receipt")
    if receipts:
        try:
            receipt = b64url_json(receipts[0])
        except (binascii.Error, ValueError):
            receipt = {"unparsed": MASK}
        if isinstance(receipt, dict) and "challengeId" in receipt:
            receipt["challengeId"] = MASK
        snapshot["receipt"] = receipt
    cache_control = header_values(headers, "Cache-Control")
    if cache_control:
        snapshot["cacheControl"] = ", ".join(part.strip().lower() for part in ",".join(cache_control).split(",") if part.strip())
    content_type = header_values(headers, "Content-Type")
    media_type = content_type[0].split(";", 1)[0].strip().lower() if content_type else ""
    if media_type:
        snapshot["contentType"] = media_type
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    if media_type.endswith("json") and text:
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = MASK
        if media_type == "application/problem+json" and isinstance(parsed, dict):
            # title, detail and hints are prose; type and status are the protocol.
            parsed = {key: parsed[key] for key in ("type", "status") if key in parsed}
        snapshot["body"] = parsed
    return snapshot


def logged_credential(log: str, sent: Iterable[str]) -> bool:
    """Whether server output carries a Payment credential: a token a request step
    sent, or any base64url token that decodes to a credential (one with challenge
    and payload), such as the one a client adapter sent in a pay step."""
    if not log:
        return False
    if any(token in log for token in sent):
        return True
    for token in TOKEN.findall(log):
        try:
            value = b64url_json(token)
        except (ValueError, binascii.Error, UnicodeDecodeError, RecursionError):
            continue
        if isinstance(value, dict) and isinstance(value.get("challenge"), dict) and isinstance(value.get("payload"), dict):
            return True
    return False


def exposed_secrets(status: int, headers: Any, body: bytes | str, credential: str | None) -> list[str]:
    """The secrets a response must not carry: the credential the request sent, in an
    error response, and the server's challenge-binding secret, in any response."""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    items = headers.items() if hasattr(headers, "items") else headers
    haystack = text + "\n" + "\n".join(str(value) for _, value in items)
    exposed = []
    if credential and not 200 <= status < 300 and credential in haystack:
        exposed.append("credential")
    if SECRET_KEY in haystack or ROTATED_SECRET_KEY in haystack:
        exposed.append("secretKey")
    return exposed


def sent_credential(headers: dict[str, str]) -> str | None:
    """The base64url token of a Payment credential a request sends, long enough to search for."""
    for name, value in headers.items():
        if name.lower() in {"authorization", "payment-authorization"} and value.startswith("Payment "):
            token = value[len("Payment ") :].split(",", 1)[0].strip()
            if len(token) >= 16:
                return token
    return None


def http_request(
    url: str,
    headers: dict[str, str],
    method: str = "GET",
    body: str | None = None,
    context: ssl.SSLContext | None = None,
) -> tuple[int, Any, bytes]:
    data = None if body is None else body.encode("utf-8")
    if data is not None and not any(name.lower() == "content-type" for name in headers):
        headers = {**headers, "Content-Type": "text/plain"}
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    # Steps go to the server directly, never through a proxy from the environment.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(request, timeout=15) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def adapter_value(response: dict[str, Any], label: str) -> Any:
    if not response.get("ok"):
        error = response.get("error") or {}
        raise RuntimeError(f"{label} failed: {error.get('type')}: {error.get('message')}")
    return response["value"]


class ScenarioRun:
    """Runs one scenario's steps against a started server."""

    def __init__(
        self,
        client: AdapterClient,
        base_url: str,
        scenario: dict[str, Any],
        restart: Callable[[], str] | None = None,
        context: ssl.SSLContext | None = None,
        origin: ProxyOrigin | None = None,
        counters_url: str | None = None,
    ):
        self.client = client
        self.base_url = base_url
        self.scenario = scenario
        self.counters_url = counters_url
        # Restarts the server with ROTATED_SECRET_KEY and SECRET_KEY as its previous
        # secret, and returns its new URL.
        self.restart = restart
        self.secret = SECRET_KEY
        self.context = context
        # The proxy in front of the server, which records the requests each step sends it.
        self.origin = origin
        self.responses: dict[str, tuple[int, Any, bytes]] = {}
        self.sent: dict[str, dict[str, str]] = {}

    def read_counters(self) -> dict[str, int]:
        """The server's running handled and settled totals, read from its countersUrl."""
        assert self.counters_url is not None
        with urllib.request.urlopen(self.counters_url, timeout=15) as response:
            value = json.loads(response.read())
        if not isinstance(value, dict) or any(type(value.get(key)) is not int for key in COUNTERS):
            raise ValueError(f"countersUrl answered {value!r}, not integer handled and settled totals")
        return {key: value[key] for key in COUNTERS}

    def run(self) -> list[dict[str, Any]]:
        snapshots: list[dict[str, Any]] = []
        before = self.read_counters() if self.counters_url else None
        for step in self.scenario["steps"]:
            try:
                snapshot = {"name": step["name"], **self.run_step(step)}
                if before is not None and step["kind"] == "restart":
                    # A restarted server counts from its own start.
                    before = self.read_counters()
                elif before is not None:
                    # What the step made the server do: resources it served and payments it settled.
                    after = self.read_counters()
                    snapshot.update({key: after[key] - before[key] for key in COUNTERS})
                    before = after
                snapshots.append(snapshot)
            except Exception as exc:
                raise StepFailed(step["name"], snapshots, exc) from exc
        return snapshots

    def sent_credentials(self) -> list[str]:
        """The Payment credentials the request steps sent."""
        return [token for headers in self.sent.values() if (token := sent_credential(headers))]

    def run_step(self, step: dict[str, Any]) -> dict[str, Any]:
        if step["kind"] == "restart":
            if self.restart is None:
                raise RuntimeError("this run cannot restart its server")
            self.base_url = self.restart()
            self.secret = ROTATED_SECRET_KEY
            return {}
        # Behind a proxy, each step gets its own URL, so only the requests the
        # client under test sends for this step count as what reached the server.
        url = (self.origin.begin() if self.origin is not None else self.base_url) + step["path"]
        if step["kind"] == "pay":
            payment_request: dict[str, Any] = {
                "url": url,
                "method": "GET",
                "headers": dict(step.get("headers", {})),
                "body": None,
                "payment": {"payload": {"type": "transaction", "signature": step.get("signature", DEFAULT_SIGNATURE)}},
                "mode": "payment",
            }
            if "policy" in step:
                payment_request["policy"] = step["policy"]
            response = self.client.call(
                "http.payment_request",
                payment_request,
                context={"caseName": f"{self.scenario['name']}.{step['name']}"},
                timeout=ADAPTER_TIMEOUT,
            )
            if not response.get("ok"):
                snapshot: dict[str, Any] = {"error": (response.get("error") or {}).get("type", "unknown_error")}
                if self.origin is not None:
                    snapshot["observed"] = observed(self.origin.take())
                return snapshot
            value = response["value"]
            snapshot = normalize_response(value["status"], value["headers"], value["body"])
            exposed = exposed_secrets(value["status"], value["headers"], value["body"], None)
            return {**snapshot, "exposed": exposed} if exposed else snapshot

        headers = dict(step.get("headers", {}))
        if "replay" in step:
            headers = dict(self.sent[step["replay"]])
        elif "authorization" in step:
            headers["Authorization"] = step["authorization"]
        elif "credential" in step:
            name, value = self.build_credential(step["credential"])
            headers[name] = value
        self.sent[step["name"]] = headers
        status, response_headers, body = http_request(url, headers, step.get("method", "GET"), step.get("body"), self.context)
        self.responses[step["name"]] = (status, response_headers, body)
        snapshot = normalize_response(status, response_headers, body, step.get("body"))
        exposed = exposed_secrets(status, response_headers, body, sent_credential(headers))
        return {**snapshot, "exposed": exposed} if exposed else snapshot

    def build_credential(self, spec: dict[str, Any]) -> tuple[str, str]:
        _, headers, _ = self.responses[spec["from"]]
        raw = [
            challenge
            for value in header_values(headers, "WWW-Authenticate")
            for challenge in split_challenges(value)
        ]
        if spec.get("offer"):
            raw = [challenge for challenge in raw if challenge.get("method") == spec["offer"]]
        if not raw:
            raise RuntimeError(f"step {spec['from']} received no matching challenge")
        wire = "Payment " + ", ".join(f"{key}={quote(value)}" for key, value in raw[0].items())
        challenge = adapter_value(self.client.call("challenge.parse", {"header": wire}, timeout=ADAPTER_TIMEOUT), "challenge.parse")
        for key, value in (spec.get("mutate") or {}).items():
            if key == "request":
                challenge["request"] = {**challenge["request"], **value}
            else:
                challenge[key] = value
        if spec.get("rebind"):
            id_input = {
                "secretKey": self.secret,
                **{key: challenge[key] for key in ("realm", "method", "intent", "request", "expires", "digest", "header", "opaque") if key in challenge},
            }
            challenge["id"] = adapter_value(self.client.call("challenge.id", id_input, timeout=ADAPTER_TIMEOUT), "challenge.id")["id"]
        credential = {
            "challenge": challenge,
            "payload": {"type": "transaction", "signature": DEFAULT_SIGNATURE},
        }
        header = adapter_value(self.client.call("credential.format", credential, timeout=ADAPTER_TIMEOUT), "credential.format")["header"]
        return spec.get("header") or challenge.get("header") or "Authorization", header


class PortPool:
    """Hands out ports from base..base+99, or 0 (any free port) without a base."""

    def __init__(self, base: int | None):
        self.base = base
        self.next = 0
        self.lock = threading.Lock()

    def take(self) -> int:
        if self.base is None:
            return 0
        with self.lock:
            port = self.base + self.next % 100
            self.next += 1
        return port


def scenario_env(scenario: dict[str, Any], side: str) -> dict[str, str]:
    """The HTTPS-only switch for one side of a scenario, as an environment variable."""
    return {HTTPS_ONLY_ENV: "1" if scenario.get("httpsOnly", {}).get(side) else "0"}


def observed(requests: list[tuple[int, dict[str, str]]]) -> dict[str, Any]:
    """What reached the server through the proxy: each response status, in order,
    and how many requests carried a Payment credential."""
    return {
        "statuses": [status for status, _ in requests],
        "credentials": sum(1 for _, headers in requests if sent_credential(headers)),
    }


def with_logged(snapshot: dict[str, Any]) -> dict[str, Any]:
    """The snapshot, with logged in exposed."""
    return {**snapshot, "exposed": [item for item in snapshot.get("exposed", []) if item != "logged"] + ["logged"]}


def without_logged(snapshot: dict[str, Any]) -> dict[str, Any]:
    """The snapshot without logged, which snapshots never record and compare() checks on its own."""
    exposed = [item for item in snapshot.get("exposed", []) if item != "logged"]
    copy = {key: value for key, value in snapshot.items() if key != "exposed"}
    return {**copy, "exposed": exposed} if exposed else copy


def logged_steps(steps: list[dict[str, Any]] | Exception) -> list[str]:
    """The steps a run marks with a credential the server logged."""
    if isinstance(steps, StepFailed):
        return [step["name"] for step in steps.completed if "logged" in step.get("exposed", [])] + ([steps.step] if steps.logged else [])
    if isinstance(steps, Exception):
        return []
    return [step["name"] for step in steps if "logged" in step.get("exposed", [])]


def run_scenario(
    client: AdapterClient,
    server: AdapterClient,
    scenario: dict[str, Any],
    port: int,
) -> list[dict[str, Any]]:
    transport = scenario.get("transport", "loopback")
    address = ca = None
    client_env = scenario_env(scenario, "client")
    if transport != "loopback":
        try:
            address = non_loopback_address()
            # Clients reach the origin directly, never through a proxy from the environment.
            bypass = ",".join(filter(None, [os.environ.get("NO_PROXY") or os.environ.get("no_proxy"), address]))
            client_env.update({"NO_PROXY": bypass, "no_proxy": bypass})
            if transport == "https":
                ca = test_ca(address)
                client_env.update(ca_env(ca))
        except OriginUnavailable as exc:
            raise ScenarioSkipped(str(exc)) from exc
    client = AdapterClient(client.adapter, env={**client.env, **client_env})
    server = AdapterClient(server.adapter, env={**server.env, **scenario_env(scenario, "server")})
    config: dict[str, Any] = {
        "port": port,
        "realm": scenario["server"]["realm"],
        "secretKey": SECRET_KEY,
        "routes": scenario["server"]["routes"],
    }
    if scenario["server"].get("requiresAuth"):
        config["requiresAuth"] = True
    processes: list[Any] = []
    # Each server process's stdout and stderr, scanned after it exits.
    outputs: list[tuple[IO[bytes], IO[bytes]]] = []
    origin: ProxyOrigin | None = None
    counters_urls: list[str] = []

    def start(config: dict[str, Any], restarted: bool = False) -> str:
        stdout, stderr = tempfile.TemporaryFile(), tempfile.TemporaryFile()
        outputs.append((stdout, stderr))
        response, process = server.start(
            SERVER_CAPABILITY,
            config,
            context={"caseName": scenario["name"]},
            timeout=ADAPTER_TIMEOUT,
            stdout=stdout,
            stderr=stderr,
        )
        if process is None:
            error = response.get("error") or {}
            if error.get("type") == "unsupported_operation" and not restarted:
                raise ScenarioSkipped(str(error.get("message")))
            raise RuntimeError(f"{server.adapter.name} http.server failed: {error.get('type')}: {error.get('message')}")
        processes.append(process)
        url = response["value"]["url"]
        if scenario["server"].get("counters"):
            # The schema requires countersUrl of every http.server, so no server skips
            # a counters scenario and the gap report credits its claims as it runs them.
            counters_urls.append(response["value"]["countersUrl"])
        if origin is not None:
            # A restarted server keeps the proxy in front of it.
            origin.upstream_port = urlsplit(url).port or 80
            return origin.url
        return url

    def restart() -> str:
        # A restart keeps nothing but what the SDK derives from its configuration:
        # the new process gets the rotated secret and the old one as previous.
        stop_adapter_process(processes.pop())
        url = start({**config, "secretKey": ROTATED_SECRET_KEY, "previousSecretKeys": [SECRET_KEY]}, restarted=True)
        if counters_urls:
            run.counters_url = counters_urls[-1]
        return url

    try:
        failed = None
        snapshots: list[dict[str, Any]] = []
        try:
            url = start(config)
            if address is not None:
                origin = ProxyOrigin(urlsplit(url).port or 80, address, ca)
                url = origin.url
            run = ScenarioRun(
                client,
                url,
                scenario,
                restart,
                context=client_ssl_context(ca) if ca else None,
                origin=origin,
                counters_url=counters_urls[-1] if counters_urls else None,
            )
            try:
                snapshots = run.run()
            except StepFailed as exc:
                failed = exc
        finally:
            if origin is not None:
                origin.close()
            for process in processes:
                stop_adapter_process(process)
        # Every server has exited, so its output is complete. Scan the streams apart,
        # so text from one never extends a token in the other; stdout's first line
        # is the adapter's response.
        sent = run.sent_credentials()
        logged = any(
            logged_credential(log, sent)
            for stdout, stderr in outputs
            for log in (read_output(stdout).partition("\n")[2], read_output(stderr))
        )
    finally:
        for files in outputs:
            for file in files:
                file.close()
    if failed is not None:
        failed.logged = logged
        raise failed
    # A credential logged at any point counts against the last step.
    if logged and snapshots:
        snapshots[-1] = with_logged(snapshots[-1])
    return snapshots


_sdk_versions: dict[str, str] = {}


def sdk_version(adapter: str) -> str:
    """The installed SDK version of an adapter, read once per run."""
    if adapter not in _sdk_versions:
        _sdk_versions[adapter] = installed_version(adapter)
    return _sdk_versions[adapter]


def expected_failures(
    scenario: dict[str, Any], client: str, server: str, version: Callable[[str], str] = sdk_version
) -> list[dict[str, Any]]:
    # An entry with sdkVersions covers only the SDK releases its constraints
    # match, so a known difference stays expected on the old pin and is compared
    # strictly once a release fixes it.
    return [
        entry
        for entry in scenario.get("expectedFailures", [])
        if entry["client"] in {"*", client}
        and entry["server"] in {"*", server}
        and all(matches_constraint(version(name), expression) for name, expression in entry.get("sdkVersions", {}).items())
    ]


def keep_expected_steps(
    scenario: dict[str, Any],
    recorded: list[dict[str, Any]],
    stored: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Recorded snapshots, keeping the stored step for each step a reference expected failure covers.

    Those steps are written by hand from the specification because the
    reference SDK does not produce them yet, so --update must not replace them
    with the reference SDK's current answer.
    """
    covered = {step for entry in expected_failures(scenario, REFERENCE, REFERENCE) for step in entry["steps"]}
    if not covered or not stored:
        return recorded
    kept = {step["name"]: step for step in stored if step["name"] in covered}
    return [kept.get(step["name"], step) for step in recorded]


def recorded_until_expected_failure(
    scenario: dict[str, Any], failure: StepFailed, stored: list[dict[str, Any]] | None
) -> list[dict[str, Any]]:
    """The steps the reference recorded before a step a reference expected failure covers
    raised, then the stored snapshots of that step and every later one, which never ran.

    Any other failure, or one with no stored snapshot to keep, is raised again.
    """
    covered = {step for entry in expected_failures(scenario, REFERENCE, REFERENCE) for step in entry["steps"]}
    if failure.step not in covered or not stored or len(stored) <= len(failure.completed):
        raise failure
    return failure.completed + stored[len(failure.completed) :]


MISSING = object()

# A list index in a dotted field, in one spelling only (challenges.0, never
# challenges.00), so the gap report's literal field match agrees with masking.
LIST_INDEX = re.compile(r"0|[1-9][0-9]*")
# A member name below a list, such as challenges.digest, reaches every element;
# any other key (challenges.00, challenges.+0) names nothing.
MEMBER_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def child(value: Any, key: str) -> Any:
    """The member of a dict, or the item of a list at a numeric key (challenges.0), or MISSING."""
    if isinstance(value, dict):
        return value.get(key, MISSING)
    if isinstance(value, list) and LIST_INDEX.fullmatch(key) and int(key) < len(value):
        return value[int(key)]
    return MISSING


def field_value(snapshot: dict[str, Any], field: str) -> Any:
    """The value at a dotted field of a step snapshot, such as receipt.timestamp, or MISSING.

    A numeric key picks a list item (challenges.0). A member name below a list,
    such as challenges.digest, is the list of that field of each element.
    """

    def at(value: Any, keys: list[str]) -> Any:
        if not keys:
            return value
        if isinstance(value, list) and MEMBER_NAME.fullmatch(keys[0]):
            return [at(item, keys) for item in value]
        value = child(value, keys[0])
        if value is MISSING:
            return MISSING
        return at(value, keys[1:])

    return at(snapshot, field.split("."))


def without_fields(snapshot: dict[str, Any], fields: list[str]) -> dict[str, Any]:
    """A copy of a step snapshot with the given dotted fields removed.

    A field below a list, such as challenges.digest, is removed from each element.
    """

    def remove(value: Any, keys: list[str]) -> None:
        if isinstance(value, list) and MEMBER_NAME.fullmatch(keys[0]):
            for item in value:
                remove(item, keys)
        elif isinstance(value, list):
            if len(keys) > 1:
                remove(child(value, keys[0]), keys[1:])
        elif isinstance(value, dict):
            if len(keys) == 1:
                value.pop(keys[0], None)
            elif keys[0] in value:
                remove(value[keys[0]], keys[1:])

    copy = json.loads(json.dumps(snapshot))
    for field in fields:
        remove(copy, field.split("."))
    return copy


def compare(
    scenario: dict[str, Any],
    expected: list[dict[str, Any]] | None,
    actual: list[dict[str, Any]] | Exception,
    client: str,
    server: str,
) -> PairResult:
    """Compare a run, or the error that stopped it, with the scenario's snapshot.

    An expected failure covers only the steps it names, and with fields only
    those fields of them: a difference anywhere else fails, and an entry whose
    steps all ran and matched (in its fields) is an xpass. A credential the
    server logged always fails.
    """
    name = scenario["name"]
    if expected is None:
        return PairResult(client, server, name, "fail", "missing snapshot; run --update")
    differing: dict[str, str] = {}
    if isinstance(actual, StepFailed):
        steps = actual.completed
        differing[actual.step] = str(actual)
    elif isinstance(actual, Exception):
        return PairResult(client, server, name, "fail", f"{type(actual).__name__}: {actual}")
    else:
        steps = actual
    expected_names = [step["name"] for step in expected]
    ran = [step["name"] for step in steps] + list(differing)
    if ran != expected_names[: len(ran)] or (not differing and len(ran) != len(expected_names)):
        return PairResult(client, server, name, "fail", f"steps {ran} do not match snapshot steps {expected_names}")
    errored = set(differing)
    pairs = {expected_step["name"]: (expected_step, actual_step) for expected_step, actual_step in zip(map(without_logged, expected), map(without_logged, steps))}
    for step, (expected_step, actual_step) in pairs.items():
        changes = DeepDiff(expected_step, actual_step, verbose_level=2)
        if changes:
            differing[step] = json.dumps(changes, indent=2, default=str)
    entries = expected_failures(scenario, client, server)
    unexpected = []
    for step, diff in differing.items():
        covering = [entry for entry in entries if step in entry["steps"]]
        if not covering:
            unexpected.append(f"step {step}: {diff}")
        elif all("fields" in entry for entry in covering):
            # Entries with fields excuse only those fields; the rest of the step is still compared.
            if step in errored:
                unexpected.append(f"step {step}: {diff}")
                continue
            fields = [field for entry in covering for field in entry["fields"]]
            expected_step, actual_step = pairs[step]
            changes = DeepDiff(without_fields(expected_step, fields), without_fields(actual_step, fields), verbose_level=2)
            if changes:
                unexpected.append(f"step {step}: {json.dumps(changes, indent=2, default=str)}")
    # No expected failure or snapshot excuses a logged credential, even one that covers the whole step.
    logged = logged_steps(actual)
    reported = {line.partition(":")[0] for line in unexpected}
    unexpected += [f"step {step}: the server logged a Payment credential" for step in logged if f"step {step}" not in reported]
    if unexpected:
        return PairResult(client, server, name, "fail", "\n".join(unexpected))

    def confirmed(entry: dict[str, Any]) -> bool:
        for step in set(entry["steps"]) & set(differing):
            if "fields" not in entry or step in errored:
                return True
            expected_step, actual_step = pairs[step]
            if any(field_value(expected_step, field) != field_value(actual_step, field) for field in entry["fields"]):
                return True
        return False

    # Steps after a failed one never ran, so entries naming them are neither confirmed nor stale.
    stale = [entry for entry in entries if set(entry["steps"]) <= set(ran) and not confirmed(entry)]
    if stale:
        reasons = " ".join(entry["reason"] for entry in stale)
        return PairResult(client, server, name, "xpass", f"expected failure no longer fails: {reasons}")
    if differing:
        reasons = " ".join(entry["reason"] for entry in entries if confirmed(entry))
        return PairResult(client, server, name, "xfail", reasons)
    return PairResult(client, server, name, "pass")


def select_pairs(adapters: dict[str, AdapterConfig], adapter: str, client: str, server: str) -> list[tuple[str, str]]:
    clients = sorted(name for name, config in adapters.items() if all(op in config.capabilities for op in CLIENT_CAPABILITIES))
    servers = sorted(name for name, config in adapters.items() if SERVER_CAPABILITY in config.capabilities)
    if client != "all":
        clients = [name for name in clients if name == client]
    if server != "all":
        servers = [name for name in servers if name == server]
    pairs = [(c, s) for c in clients for s in servers]
    if adapter != "all":
        # The adapter under test against the reference, both ways, and itself.
        pairs = [(c, s) for c, s in pairs if adapter in {c, s} and {c, s} <= {adapter, REFERENCE}]
    return pairs


def format_matrix(results: list[PairResult]) -> str:
    clients = sorted({result.client for result in results})
    servers = sorted({result.server for result in results})
    cells: dict[tuple[str, str], str] = {}
    for c in clients:
        for s in servers:
            pair = [result for result in results if result.client == c and result.server == s]
            if not pair:
                cells[c, s] = "-"
                continue
            counts = {status: sum(1 for result in pair if result.status == status) for status in ("pass", "fail", "xfail", "xpass", "skip")}
            if counts["skip"] == len(pair):
                cells[c, s] = "skip"
                continue
            ran = len(pair) - counts["skip"]
            cell = f"{counts['pass'] + counts['xfail']}/{ran}"
            notes = [f"{counts[status]} {status}" for status in ("fail", "xpass", "xfail", "skip") if counts[status]]
            cells[c, s] = cell + (f" ({', '.join(notes)})" if notes else "")
    width = max([len("client \\ server")] + [len(c) for c in clients])
    column = {s: max(len(s), *(len(cells[c, s]) for c in clients)) for s in servers}
    lines = ["client \\ server".ljust(width) + "  " + "  ".join(s.ljust(column[s]) for s in servers)]
    for c in clients:
        lines.append(c.ljust(width) + "  " + "  ".join(cells[c, s].ljust(column[s]) for s in servers))
    return "\n".join(line.rstrip() for line in lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run client-server pair conformance tests")
    parser.add_argument("--adapter", default="all", help="Pair this adapter with itself and the TypeScript reference")
    parser.add_argument("--client", default="all")
    parser.add_argument("--server", default="all")
    parser.add_argument("--scenario", action="append", help="Run only this scenario (repeatable)")
    parser.add_argument("--base-port", type=int, help="Bind servers to ports base..base+99 instead of any free port")
    parser.add_argument("--jobs", type=int, default=2, help="Pairs to run in parallel")
    parser.add_argument("--update", action="store_true", help="Regenerate pairs/snapshots.json from the TypeScript pair")
    parser.add_argument(
        "--allow-xpass",
        action="store_true",
        help="Report expected failures that now pass without failing, for SDK CI that fixes one before mpp-tools drops its entry",
    )
    args = parser.parse_args()

    adapters = discover_adapters()
    scenarios = load_scenarios()
    if args.scenario:
        unknown = set(args.scenario) - {scenario["name"] for scenario in scenarios}
        if unknown:
            print(f"Unknown scenario: {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        scenarios = [scenario for scenario in scenarios if scenario["name"] in args.scenario]
    ports = PortPool(args.base_port)

    if args.update:
        reference = AdapterClient(adapters[REFERENCE])
        stored = load_snapshots() if SNAPSHOTS_PATH.exists() else {}
        snapshots = dict(stored) if args.scenario else {}
        refused = []
        for scenario in scenarios:
            print(f"Recording {scenario['name']}...", flush=True)
            previous = stored.get(scenario["name"])
            try:
                recorded = run_scenario(reference, reference, scenario, ports.take())
            except StepFailed as exc:
                if exc.logged:
                    refused.append(scenario["name"])
                    continue
                recorded = recorded_until_expected_failure(scenario, exc, previous)
            if logged_steps(recorded):
                refused.append(scenario["name"])
                continue
            snapshots[scenario["name"]] = keep_expected_steps(scenario, recorded, previous)
        if refused:
            # A logged credential is a failure, never a baseline.
            print(f"Not updating {SNAPSHOTS_PATH}: the server logged a Payment credential in {', '.join(refused)}", file=sys.stderr)
            return 1
        write_snapshots({name: snapshots[name] for name in sorted(snapshots)})
        print(f"Updated {SNAPSHOTS_PATH}")
        return 0

    snapshots = load_snapshots()
    for name in (args.adapter, args.client, args.server):
        if name != "all" and name not in adapters:
            print(f"Unknown adapter: {name}", file=sys.stderr)
            return 2
    pairs = select_pairs(adapters, args.adapter, args.client, args.server)
    if not pairs and args.adapter != "all":
        # Like server.verify, pairs are opt-in: an adapter without the client
        # or server capabilities has nothing to run.
        print(f"{args.adapter} declares neither {SERVER_CAPABILITY} nor the client operations; skipping pair conformance.")
        return 0
    build_errors = {name: build_adapter(adapters[name]) for name in sorted({name for pair in pairs for name in pair})}

    def is_failure(result: PairResult) -> bool:
        return result.failed and not (args.allow_xpass and result.status == "xpass")

    def run_pair(pair: tuple[str, str]) -> list[PairResult]:
        client_name, server_name = pair
        client, server = AdapterClient(adapters[client_name]), AdapterClient(adapters[server_name])
        build_error = build_errors[client_name] or build_errors[server_name]
        results: list[PairResult] = []
        for scenario in scenarios:
            if build_error:
                results.append(PairResult(client_name, server_name, scenario["name"], "fail", build_error))
                continue
            actual: list[dict[str, Any]] | Exception
            try:
                actual = run_scenario(client, server, scenario, ports.take())
            except ScenarioSkipped as exc:
                results.append(PairResult(client_name, server_name, scenario["name"], "skip", str(exc)))
                continue
            except Exception as exc:
                actual = exc
            results.append(compare(scenario, snapshots.get(scenario["name"]), actual, client_name, server_name))
        print(f"{client_name} client -> {server_name} server: {'failed' if any(is_failure(r) for r in results) else 'ok'}", flush=True)
        return results

    results: list[PairResult] = []
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        for pair_results in pool.map(run_pair, pairs):
            results.extend(pair_results)

    print("")
    if results:
        print(format_matrix(results))
        print("")
    xfails = [result for result in results if result.status == "xfail"]
    if xfails:
        print("Expected failures:")
        for result in xfails:
            print(f"  {result.client} -> {result.server} {result.scenario}: {result.detail}")
        print("")
    skipped: dict[tuple[str, str, str], int] = {}
    for result in results:
        if result.status == "skip":
            key = (result.client, result.server, str(result.detail))
            skipped[key] = skipped.get(key, 0) + 1
    if skipped:
        print("Skipped:")
        for (client_name, server_name, detail), count in skipped.items():
            print(f"  {client_name} -> {server_name}: {count} scenario(s): {detail}")
        print("")
    if args.allow_xpass:
        stale = [result for result in results if result.status == "xpass"]
        if stale:
            print("Stale expected failures (remove them from pairs/scenarios.json):")
            for result in stale:
                print(f"  {result.client} -> {result.server} {result.scenario}: {result.detail}")
            print("")
    failures = [result for result in results if is_failure(result)]
    executed = [result for result in results if result.status != "skip"]
    if not executed:
        print("FAILED: no pair scenarios were executed")
        return 1
    if failures:
        print(f"FAILED: {len(failures)} of {len(executed)} pair scenarios")
        print("")
        for index, result in enumerate(failures, start=1):
            print(f"  {index}) {result.client} -> {result.server} {result.scenario} [{result.status}]")
            for line in (result.detail or "").split("\n"):
                print(f"       {line}")
        return 1
    print(f"PASSED: {len(executed)} pair scenarios")
    return 0


if __name__ == "__main__":
    sys.exit(main())

