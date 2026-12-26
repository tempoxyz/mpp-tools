"""Reference-server probes. Only deliberately invalid or replayed messages are hand-built."""

from __future__ import annotations

import base64
import binascii
import json
import sys
import urllib.error
import urllib.request
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from threading import Barrier
from typing import NotRequired, Required, TypedDict, cast

from harness import AdapterClient
from models import AdapterResponse, FlowCase, JsonInput, JsonObject
from pydantic import JsonValue, TypeAdapter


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


class HeaderValue(TypedDict):
    """The value of a successful credential.format (protocol.schema.json#/$defs/HeaderOutput)."""

    header: str


HEADER = TypeAdapter(HeaderValue)


def flow_case_url(base_url: str, flow_case: FlowCase, *, retry: bool = False) -> str:
    query = flow_case.retry_query if retry else flow_case.initial_query
    if retry and query is None:
        query = flow_case.initial_query
    if query is None:
        query = ""
    return f"{base_url}{flow_case.path}{query}"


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


def parse_json_body(body_bytes: bytes) -> JsonValue:
    try:
        return json.loads(body_bytes.decode("utf-8"))
    except Exception:
        return None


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


def run_server_probe(
    client: AdapterClient, base_url: str, flow_case: FlowCase, cases_by_path: Mapping[str, FlowCase], verbose: bool
) -> FlowResultRecord:
    name = flow_case.name
    challenge_case = cases_by_path[flow_case.challenge_path] if flow_case.challenge_path else flow_case
    url = flow_case_url(base_url, challenge_case)
    if flow_case.discovery:
        return run_discovery_flow_case(base_url, flow_case)
    if flow_case.json_rpc:
        return run_json_rpc_flow_case(base_url, flow_case)
    status, headers, body_bytes = perform_request(url, challenge_case, client_name=client.adapter.name)
    if verbose:
        print(f"[{client.adapter.name}] {name}: initial status {status}", file=sys.stderr)

    if status != 402:
        return flow_error(name, status, "unexpected_status")

    initial_problem, initial_content_type = parse_problem_details(headers, body_bytes)
    www_auth = headers.get("WWW-Authenticate") or headers.get("www-authenticate")
    if not www_auth:
        return flow_error(name, status, "missing_challenge")

    parsed = client.call("challenge.parse", {"header": www_auth})
    if not parsed["ok"]:
        if flow_case.invalid_www_authenticate and parsed["error"]["type"] != "parse_error":
            return flow_error(name, status, "unexpected_parser_failure")
        message = "malformed challenge"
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
        return result

    return flow_error(name, retry_status, "expected_rejection")
