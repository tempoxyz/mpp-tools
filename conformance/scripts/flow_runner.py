#!/usr/bin/env python3
"""Flow conformance runner using the shared adapter ABI."""

from __future__ import annotations

import argparse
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
from dataclasses import dataclass
from email.message import Message
from pathlib import Path
from typing import Literal, overload

from ci_coverage import write_coverage
from conformance_checks import make_check
from flow_server import (
    NONCE_BOUND_ID,
    FlowOutcomeRecord,
    FlowResultRecord,
    flow_case_url,
    flow_error,
    parse_json_body,
    parse_problem_details,
    run_server_probe,
)
from flow_support import deferred_client
from harness import (
    AdapterClient,
    AdapterConfig,
    AdapterSession,
    PaymentStep,
    build_adapter,
    discover_adapters,
    load_flow_case_file,
    load_flow_result_file,
    load_json,
    write_flow_results,
)
from models import AdapterResponse, FlowCase, FlowResult, HttpResponse, JsonObject
from results import Result, compute_diff, verdict

SCRIPT_DIR = Path(__file__).parent
CONFORMANCE_DIR = SCRIPT_DIR.parent
FLOW_DIR = CONFORMANCE_DIR / "flows"
FLOW_CASES = FLOW_DIR / "flows.json"
FLOW_RESULTS = FLOW_DIR / "golden-results.json"

OutputFormat = Literal["text", "json"]
"""How the runner reports: text for people, json for CI."""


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

    def to_check(self, path: str = "runner") -> Mapping[str, object]:
        return make_check(
            id_parts=["flow", self.name, self.adapter],
            name=f"{self.adapter} flow {self.name}",
            description=f"{path} check for {self.name}",
            passed=self.passed,
            spec_ref="draft-ietf-httpauth-payment",
            details={
                "adapter": self.adapter,
                "flow": self.name,
                "path": path,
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


def load_golden_results() -> list[GoldenResult]:
    if not FLOW_RESULTS.exists():
        raise RuntimeError(
            f"Missing flow golden file: {FLOW_RESULTS}. Run scripts/flow_runner.py --update-golden to create it."
        )
    results = load_flow_result_file(FLOW_RESULTS).results
    # The models order keys by field, so the diffs read the documents as written.
    documents: list[JsonObject] = load_json(FLOW_RESULTS)["results"]
    return [GoldenResult(result, document) for result, document in zip(results, documents, strict=True)]


def skipped_flow(name: str, capability: str) -> FlowResultRecord:
    return {
        "name": name,
        "outcome": {"ok": True, "status": 0, "skipped": True, "requires": capability},
    }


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


def wire_observations(base_url: str) -> tuple[int, int, list[str]]:
    """Read fixture labels, not adapter claims or raw request data."""
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with direct.open(f"{base_url}/_observations", timeout=5) as response:
        data = json.load(response)
    return data["requests"], data["authorized"], data["recent"]


def payment_request(client: AdapterClient, url: str, flow_case: FlowCase) -> AdapterResponse:
    headers = dict(flow_case.headers or {})
    if flow_case.accept_payment:
        headers["Accept-Payment"] = flow_case.accept_payment
    if flow_case.idempotency_key:
        headers["X-Flow-Client"] = "native-" + client.adapter.name
        headers["Idempotency-Key"] = flow_case.idempotency_key
    return PaymentStep(
        name=flow_case.name,
        method=flow_case.http_method or "GET",
        body=flow_case.body,
        headers=headers,
        payload=flow_case.payload or {},
        source=flow_case.source,
        mode=flow_case.mode or "payment",
    ).send(client, url, timeout=15, observe=True)


NATIVE_SDKS = frozenset({"typescript", "python", "go", "rust"})
# Keep the CI floor independent of fixture selection and capability skips.
REQUIRED_NATIVE = frozenset(
    {
        "success_charge",
        "verification_error",
        "invalid_payload",
        "expired_challenge",
        "no_receipt_header",
        "invalid_www_authenticate",
        "non_402_error",
        "free_endpoint",
        "problem_details_verification_failed",
        "post_body_charge",
        "post_body_preserved_on_retry",
        "body_digest_match",
        "cache_headers_success",
        "problem_details_retry_after_no_receipt",
        "accept_payment_preference",
        "same_origin_payment_request",
        "same_origin_post_payment_request",
        "cross_origin_redirect_before_402_rejected",
        "idempotent_post_side_effect",
        "route_bound_basic_charge",
        "query_bound_charge",
    }
)


def missing_native(rows: list[RunResult], paths: Mapping[str, str]) -> list[str]:
    executed = {r.name for r in rows if not r.skipped and paths.get(r.name) == "sdk-client"}
    return sorted(REQUIRED_NATIVE - executed)


class NativeMismatch(Exception):
    """A fixed diagnostic safe to include in reports."""


def check_native(client: AdapterClient, base_url: str, case: FlowCase, *, repeat: bool = False) -> FlowResultRecord:
    """The SDK owns the whole exchange. Inspect its response and the independent server trace."""
    plain = case.mode == "plain"
    refused = case.invalid_www_authenticate or case.check_expires
    declined = case.fail_verification or case.expect_rejection
    before, auth_before, _ = wire_observations(base_url)
    response = payment_request(client, flow_case_url(base_url, case), case)
    after, auth_after, recent = wire_observations(base_url)
    calls = auth_after - auth_before
    if case.expect_no_authorization:
        # Some clients stop at the redirect, others follow it without paying.
        if calls != 0 or after - before not in (1, 2) or recent[before - after] != case.name + ":initial":
            raise NativeMismatch("unexpected redirect exchange")
        if response["ok"] or response.get("credentialCalls") != 0:
            raise NativeMismatch("expected redirect refusal without a payment")
        error = response["error"]
        if error["type"] != case.expect_error_type or not (
            (case.expect_error_message_contains and case.expect_error_message_contains in error["message"])
            or "refusing cross-origin redirect" in error["message"]
        ):
            raise NativeMismatch("unexpected redirect error")
        return {"name": case.name, "outcome": {"ok": True, "status": 0}, "authorization_observed": False}
    if declined:
        if not 1 <= calls <= 3:
            raise NativeMismatch("verification refusal outside retry budget")
    elif calls != int(not (plain or refused or case.force_status or case.no_payment)):
        raise NativeMismatch("unexpected credential count")
    expected = [case.name + ":initial"] + [case.name + ":credential"] * calls
    if case.idempotency_key and not repeat:
        expected[-1] += ":created"
    if after - before != len(expected) or recent[-len(expected) :] != expected:
        raise NativeMismatch("unexpected request sequence, body, or idempotency key")
    if type(response.get("credentialCalls")) is not int or response.get("credentialCalls") != calls:
        raise NativeMismatch("unexpected payment method invocation count")
    if not response["ok"]:
        if refused and response["error"]["type"] == "http_error":
            # The URL itself can contain "expired". Require evidence about the
            # offered deadline, not just a substring or a generic client error.
            reason = response["error"].get("message", "")
            if case.check_expires:
                expires = (case.request or {}).get("expires")
                if not isinstance(expires, str) or f"payment expired at {expires}".lower() not in reason.lower():
                    raise NativeMismatch("client did not identify the expired offer")
            elif not (
                "Missing request parameter" in reason or "No method found for challenges: . Available:" in reason
            ):
                raise NativeMismatch("client did not report a missing or unusable challenge")
            return flow_error(case.name, 0, "http_error")
        raise NativeMismatch("unexpected client error")
    value = HttpResponse.model_validate(response["value"])
    status, headers = value.status, value.headers
    if plain:
        if status != 402 or header_value(headers, "Payment-Receipt") is not None:
            raise NativeMismatch("expected unpaid response")
        return {"name": case.name, "outcome": {"ok": False, "status": 402}}
    if refused or status != (case.force_status or (402 if declined else 200)):
        raise NativeMismatch("unexpected client response status")
    header = header_value(headers, "Payment-Receipt")
    if (declined or case.no_payment or case.force_status or case.omit_receipt) and header is not None:
        raise NativeMismatch("unexpected payment receipt")
    outcome: FlowOutcomeRecord = {"status": status, "ok": status == 200}
    result: FlowResultRecord = {"name": case.name, "outcome": outcome}
    if case.check_cache_headers:
        result["retry_cache_control"] = header_value(headers, "Cache-Control")
    if status == 402:
        message = Message()
        message["Content-Type"] = header_value(headers, "Content-Type") or ""
        problem, media = parse_problem_details(message, value.body.encode())
        if not problem or not media:
            raise NativeMismatch("missing problem details")
        outcome["content_type"] = media
        outcome["error_type"] = "payment_required"
        result["problem_details"] = problem
        if case.expect_retry_after:
            result["retry_after"] = header_value(headers, "Retry-After")
            result["receipt_on_error"] = header is not None
    if status == 200:
        body = parse_json_body(value.body.encode())
        if not isinstance(body, dict) or body.get("name") != case.name or body.get("ok") is not True:
            raise NativeMismatch("unexpected resource response")
        if case.expect_payment_receipt:
            if not header:
                raise NativeMismatch("missing payment receipt")
            result.update(payment_receipt_observed=True, ok=True, response_name=case.name)
        if case.receipt:
            parsed = parse_receipt(client, header)
            if not parsed or parsed.get("status") != "success" or parsed.get("reference") != case.receipt.reference:
                raise NativeMismatch("missing or incorrect payment receipt")
            result["receipt"] = parsed
        if case.verify_body_preserved:
            result["body_preserved"] = body.get("received_body") == case.body
            if not result["body_preserved"]:
                raise NativeMismatch("retry body changed")
        if case.accept_payment:
            result["accept_payment_observed"] = body.get("accept_payment_observed")
        if case.idempotency_key:
            result["idempotency_key_observed"] = body.get("idempotency_key_observed")
            result["side_effect_count"] = body.get("side_effect_count")
            if (
                body.get("idempotency_key_observed") != case.idempotency_key
                or type(body.get("side_effect_count")) is not int
                or body.get("side_effect_count") != 1
            ):
                raise NativeMismatch("unexpected idempotency result")
    return result


def flow_path(case: FlowCase) -> str:
    """Fail closed: a new endpoint must declare which side it exercises."""
    if case.server_only:
        if case.server_probe or case.client_flow:
            raise ValueError(f"{case.name}: endpoint cannot also be a test")
        return "endpoint"
    if bool(case.server_probe) == bool(case.client_flow):
        raise ValueError(f"{case.name}: select exactly one of client_flow and server_probe")
    if case.server_probe:
        if case.discovery or case.json_rpc or case.concurrent_replay:
            return "server-control"
        return "server-probe"
    return "server-fixture" if case.mode == "plain" else "sdk-client"


def run_flow_case(
    client: AdapterClient, base_url: str, flow_case: FlowCase, cases_by_path: Mapping[str, FlowCase], verbose: bool
) -> FlowResultRecord:
    flow_path(flow_case)
    if flow_case.server_probe:
        return run_server_probe(client, base_url, flow_case, cases_by_path, verbose)
    if "http.payment_request" not in client.adapter.capabilities:
        return skipped_flow(flow_case.name, "http.payment_request")
    result = check_native(client, base_url, flow_case)
    if flow_case.idempotency_key and check_native(client, base_url, flow_case, repeat=True) != result:
        raise NativeMismatch("repeat changed the idempotent response")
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


def selected(case: FlowCase, sdk: str, group: str) -> bool:
    # The reference server is independent of the SDK matrix. Run each probe once.
    if case.server_probe:
        return sdk == "typescript" and group != "clients"
    return group != "probes"


def run_adapter_flows(
    adapter: AdapterConfig, base_url: str, verbose: bool, scenario: str | None = None, *, group: str = "all"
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
            if not flow_case.server_only
            and (not scenario or flow_case.name == scenario)
            and selected(flow_case, adapter.name, group)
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
    """Keep capability skips visible, but never pass an unsupported-only selection."""
    if all(row.passed and row.skipped for row in results):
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


def passed_by_path(results: list[RunResult], paths: Mapping[str, str]) -> dict[str, int]:
    passed = [paths.get(r.name) for r in results if r.passed and not r.skipped]
    return {
        "SDK client": passed.count("sdk-client"),
        "Server probes": passed.count("server-probe"),
        "Fixture only": passed.count("server-fixture") + passed.count("server-control"),
    }


def output_json(
    results: list[RunResult], passed: int, failed: int, total: int, paths: Mapping[str, str] | None = None
) -> None:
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
                "status": "pass" if passed and not failed else "fail",
                "num_checks": passed + failed,
                "unsupported": [r.name for r in results if r.passed and r.skipped],
                "passed": passed,
                "failed": failed,
                "checks": [
                    result.to_check((paths or {}).get(result.name, "runner"))
                    for result in results
                    if not (result.skipped and result.passed)
                ],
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
    parser.add_argument("--group", choices=("clients", "probes", "all"), default="all")
    parser.add_argument("--scenario", help="Run one exact case name")
    args = parser.parse_args(argv)

    try:
        cases = load_flow_cases()
        if args.update_golden and args.group != "all":
            parser.error("Cannot update partial golden results")
        if args.scenario and (
            args.update_golden or not any(c.name == args.scenario and not c.server_only for c in cases)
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
    # The reusable CI matrix schedules vector-only adapters too. Report their
    # full job as not applicable; exact case requests still require execution.
    if (
        not args.update_golden
        and not args.scenario
        and args.group != "probes"
        and args.adapter in adapters
        and deferred_client(args.adapter)
    ):
        names = [c.name for c in cases if c.client_flow and not c.server_only]
        if not names or not REQUIRED_NATIVE.issubset(names):
            raise RuntimeError("Missing required client flow cases")
        write_coverage("Flows", {args.adapter: {"SDK client": 0, "Unsupported": len(names)}})
        if report is not None:
            report.extend(Result("flow", args.adapter, name, "unsupported", "http.payment_request") for name in names)
        if args.output == "json":
            print(
                json.dumps(
                    {
                        "status": "unsupported",
                        "num_checks": 0,
                        "passed": 0,
                        "failed": 0,
                        "unsupported": names,
                        "checks": [],
                        "errors": [],
                    }
                )
            )
        else:
            print(f"UNSUPPORTED: {args.adapter} has no native payment client ({len(names)} cases)")
        return 0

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
        probes = {c.name for c in cases if c.server_probe}
        results: list[RunResult] = []
        for adapter_name in selected_adapters(args.adapter, adapters):
            if args.group == "probes" and adapter_name != "typescript":
                continue
            adapter = adapters.get(adapter_name)
            if adapter is None:
                record_adapter_failure(results, adapter_name, RuntimeError(f"Unknown adapter: {adapter_name}"))
                continue
            log(f"Running {adapter_name} flow...", args.output, end="", flush=True)
            try:
                excluded = {c.name for c in cases if not selected(c, adapter_name, args.group)}
                adapter_results = compare_results(
                    [g for g in golden if g.result.name not in excluded],
                    run_adapter_flows(adapter, base_url, args.verbose, args.scenario, group=args.group),
                    adapter_name,
                )
                missing: list[str] = []
                if not args.scenario and args.group != "probes" and adapter_name in NATIVE_SDKS:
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
                coverage = passed_by_path(adapter_results, paths)
                write_coverage(
                    "Flows",
                    {
                        adapter_name: {
                            **coverage,
                            **(
                                {"Native cases missing": len(missing)}
                                if adapter_name in NATIVE_SDKS and not args.scenario and args.group != "probes"
                                else {}
                            ),
                            "Failed": failed,
                            "Unsupported": unsupported,
                        }
                        if adapter_results
                        else None
                    },
                )
                log(" failed" if failed else " ok" if any(coverage.values()) else " unsupported", args.output)
            except Exception as exc:
                log(" failed", args.output)
                record_adapter_failure(results, adapter_name, exc)

        guard_no_results(results, args.adapter)
        if report is not None:
            for result in results:
                report.append(
                    Result(
                        "server" if result.name in probes else "flow",
                        result.adapter,
                        result.name,
                        verdict(
                            result.passed,
                            infrastructure=result.name not in paths,
                            unsupported=result.skipped,
                            harness=paths.get(result.name) in ("server-fixture", "server-control"),
                        ),
                        paths.get(result.name, "runner"),
                    )
                )

        passed = sum(1 for r in results if r.passed and not r.skipped)
        failed = sum(1 for r in results if not r.passed)
        total = len(results)

        if args.output == "json":
            output_json(results, passed, failed, total, paths)
            return 0 if failed == 0 else 1

        print("")
        print("-" * 60)
        print(", ".join(f"{name}: {count}" for name, count in passed_by_path(results, paths).items()))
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
