#!/usr/bin/env python3
"""
Vector Test Runner for MPP conformance testing.

Reads test vectors from vectors/*.json, invokes each registered adapter,
compares outputs to expected results, and produces a pass/fail summary.

Usage:
    uv run --locked python scripts/vector_runner.py [--adapter NAME] [--verbose] [--vector NAME]

Options:
    --adapter NAME    Run only the specified adapter (default: all)
    --verbose         Show detailed output for each test
    --vector NAME     Run only tests from specified vector file (e.g., www-authenticate)
"""

from __future__ import annotations

import argparse
import base64
import json
import operator
import os
import sys
import threading
import time
from collections.abc import Callable, Container, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal, NotRequired, TypedDict, cast

from ci_coverage import VECTOR_TITLE, vector_counts, write_coverage
from conformance_checks import ConformanceCheck, make_check
from harness import (
    AdapterClient,
    AdapterConfig,
    AdapterSession,
    build_adapter,
    discover_adapters,
    load_vector_file,
    vector_input,
)
from models import (
    AdapterContext,
    AdapterName,
    AdapterResponse,
    AdapterSuccess,
    ErrorType,
    ExpandedWire,
    ExpectedError,
    FormatExpectation,
    JsonInput,
    JsonObject,
    VectorScenario,
    VectorTests,
)
from pydantic import JsonValue
from results import Result, compute_diff, verdict
from sdk_version import installed_version
from tempo_node import NODE_OPERATIONS, NodeError, SharedNode, node_requested, normalize_credential
from version_constraints import matches_constraint

SCRIPT_DIR = Path(__file__).parent


class TestType(StrEnum):
    """Enum for test types."""

    BUILD = "build"
    PARSE = "parse"
    FORMAT = "format"
    ROUNDTRIP = "roundtrip"
    GENERATE = "generate"
    OPERATION = "operation"


def test_label(test_type: TestType) -> str:
    """The name logs give a test type.

    TestType was a (str, Enum) whose str() was "TestType.PARSE"; tools that read
    the text logs, such as bump_reference_pins, match failures by that name.
    """
    return f"TestType.{test_type.name}"


def base64url_decode(s: str) -> bytes:
    """Decode base64url (no padding) to bytes."""
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def expects_failure(expectation: JsonValue | ExpectedError, result_key: str = "success") -> bool:
    """Return whether a vector explicitly expects an adapter error."""
    if isinstance(expectation, ExpectedError):
        return result_key == "success"
    return isinstance(expectation, dict) and expectation.get(result_key) is False


def by_adapter[V](values: Mapping[AdapterName, V] | None, adapter: str) -> V | None:
    """The value a scenario's per-adapter map holds for adapter, if any."""
    # Fixture keys are adapter names; a configured adapter's name is a plain str.
    return next((value for name, value in (values or {}).items() if name == adapter), None)


# Vector files leave expected (and an operation's input when it expects an error)
# open, so these reads keep the errors the runner raised when it read them as
# dicts; gap_report models the crashes that abort a vector file.
def _get(value: object, key: str, default: object = None) -> object:
    """value.get(key, default), raising AttributeError as dict.get on a non-object value did."""
    if not isinstance(value, Mapping):
        raise AttributeError(f"{type(value).__name__!r} object has no attribute 'get'")
    return value.get(key, default)


def _object(value: object) -> Mapping[str, object]:
    """value as a JSON object, raising AttributeError as reading a non-object value with get did."""
    if not isinstance(value, Mapping):
        raise AttributeError(f"{type(value).__name__!r} object has no attribute 'get'")
    return value


def _contains(container: object, item: object) -> bool:
    """item in container, with the in operator's own TypeError for a value that is no container."""
    return operator.contains(cast("Container[object]", container), item)


def _required(scenario: VectorScenario, field: Literal["expected", "input"]) -> JsonValue:
    """A scenario field its command needs; KeyError, as a missing dict key, when absent."""
    if field not in scenario.model_fields_set:
        raise KeyError(field)
    return scenario.expected if field == "expected" else scenario.input


class ExpectedErrorSpec(TypedDict):
    """The error a check expects: its type and, optionally, part of its message."""

    type: ErrorType
    messageContains: NotRequired[str]


class ExpectedSuccess(TypedDict):
    """A check's expected successful response."""

    ok: Literal[True]
    value: JsonValue


class ExpectedFailure(TypedDict):
    """A check's expected failed response."""

    ok: Literal[False]
    error: ExpectedErrorSpec


type ExpectedResponse = ExpectedSuccess | ExpectedFailure
"""The response a parse, format, roundtrip or generate check expects."""


class DecodeError(TypedDict):
    """Why a node credential result could not be turned into its comparable view."""

    type: Literal["decode_failed"]
    message: str


class DecodeFailure(TypedDict):
    """A successful node credential response whose result could not be decoded."""

    ok: Literal[False]
    error: DecodeError
    raw: JsonObject


type Outcome = AdapterResponse | DecodeFailure
"""What an operation check compares with its expectation."""

type ResponseView = Mapping[str, object]
"""A response read by key: an adapter's, or one a vector expects (vector files leave expected open)."""


CONFORMANCE_DIR = SCRIPT_DIR.parent
VECTORS_DIR = CONFORMANCE_DIR / "vectors"


def discover_vector_files() -> dict[str, Path]:
    """Auto-discover all vector JSON files in the vectors directory."""
    vectors: dict[str, Path] = {}
    for path in VECTORS_DIR.glob("*.json"):
        if path.stem == "package":
            continue
        vectors[path.stem] = path
    return vectors


class VectorSkip(TypedDict):
    """Scenarios of one vector file an adapter did not run, as the JSON report lists them."""

    adapter: str
    vector: str
    operation: str
    scenarios: int


class CheckDetails(TypedDict):
    """The details of a vector check."""

    adapter: str
    vector: str
    testType: str
    scenario: str
    evidence: NotRequired[str]
    tags: NotRequired[list[str]]
    expected: NotRequired[object]
    actual: NotRequired[object]


class VectorError(TypedDict):
    """A failed check, as the JSON report's errors list it."""

    adapter: str
    vector: str
    test_type: TestType
    test_name: str
    error: str | None
    expected: object
    actual: object
    infrastructure: bool


class VectorReport(TypedDict):
    """The JSON report of --output json; merge_vector_results and sdk_deltas read it."""

    status: Literal["pass", "fail"]
    num_checks: int
    harness_passed: NotRequired[int]
    passed: int
    failed: int
    skipped: int
    capability_skipped: int
    capability_skips: list[VectorSkip]
    node_skipped: int
    node_skips: list[VectorSkip]
    checks: list[ConformanceCheck]
    errors: list[VectorError]


@dataclass(frozen=True, slots=True)
class VectorContext:
    """What every scenario of one vector file shares."""

    vector_name: str
    spec_ref: str
    parse_cmd: str | None
    format_cmd: str | None
    generate_cmd: str | None
    operation: str | None
    is_base64url: bool


@dataclass(frozen=True, slots=True)
class TestResult:
    """Result of a single test case."""

    vector_file: str
    test_type: TestType
    test_name: str
    adapter: str
    passed: bool
    description: str | None = None
    tags: list[str] | None = None
    spec_ref: str | None = None
    # JSON values: a response, a message or a count.
    expected: object = None
    actual: object = None
    error: str | None = None
    # A local Tempo node failure says nothing about the SDK under test.
    node_unavailable: bool = False
    harness_only: bool = False

    def to_check(self) -> ConformanceCheck:
        details: CheckDetails = {
            "adapter": self.adapter,
            "vector": self.vector_file,
            "testType": self.test_type.value,
            "scenario": self.test_name,
        }
        if self.harness_only:
            details["evidence"] = "harness"
        if self.tags:
            details["tags"] = self.tags
        if not self.passed:
            details["expected"] = self.expected
            details["actual"] = self.actual

        return make_check(
            id_parts=[
                "vector",
                self.vector_file,
                self.test_name,
                self.test_type.value,
                self.adapter,
            ],
            name=f"{self.adapter} {self.vector_file} {self.test_name} {self.test_type.value}",
            description=self.description or f"{self.test_type.value} conformance for {self.test_name}",
            passed=self.passed,
            spec_ref=self.spec_ref,
            details=details,
            error=self.error,
        )


class VectorRunner:
    """Runs conformance tests against registered adapters."""

    def __init__(
        self,
        verbose: bool = False,
        output_format: str = "text",
        sdk_version_resolver: Callable[[str], str] | None = None,
        jobs: int | None = None,
        tempo_node: bool | None = None,
    ):
        self.scenario: str | None = None
        self.omitted: list[Result] = []
        self.verbose = verbose
        self.output_format = output_format
        self.jobs = max(1, jobs if jobs is not None else (os.cpu_count() or 1))
        # Scenario workers record into a per-thread list (see _run_scenarios).
        self._local = threading.local()
        self.results: list[TestResult] = []
        self.sdk_version_resolver = sdk_version_resolver or installed_version
        self.sdk_versions: dict[str, str] = {}
        self.version_skips = 0
        # Vector files skipped because the adapter does not advertise the
        # vector's operation; reported so they cannot vanish from a green run.
        self.capability_skips: list[VectorSkip] = []
        # Node vectors (tempo.charge.credential_node) run only when a Tempo
        # node is requested (--tempo-node or TEMPO_RPC_URL); otherwise they
        # are reported as skipped, like capability skips.
        self.tempo_node = tempo_node if tempo_node is not None else node_requested()
        self._shared_node = SharedNode()
        self.node_skips: list[VectorSkip] = []

    def stop_tempo_node(self) -> None:
        """Stop the Tempo node this run started, if any."""
        self._shared_node.stop()

    @property
    def capability_skipped(self) -> int:
        return sum(skip["scenarios"] for skip in self.capability_skips)

    def log(self, msg: str, end: str = "\n", flush: bool = False) -> None:
        """Print message only if output format is text."""
        if self.output_format == "text":
            print(msg, end=end, flush=flush)

    def run_operation_timed(
        self,
        adapter: AdapterConfig,
        operation: str,
        input_value: JsonInput,
        context: AdapterContext | None = None,
        timeout: float = 30,
        validate_input: bool = True,
    ) -> tuple[AdapterResponse, float]:
        start = time.perf_counter()
        result: AdapterResponse
        try:
            client: AdapterClient = getattr(self._local, "client", None) or AdapterClient(adapter)
            result = client.call(
                operation,
                input_value,
                context=context,
                timeout=timeout,
                validate_input=validate_input,
            )
        except Exception as exc:
            result = {"ok": False, "error": {"type": "unknown_error", "message": str(exc)}}
        elapsed_ms = (time.perf_counter() - start) * 1000
        return result, elapsed_ms

    def duration_limit_ms(self, scenario: VectorScenario, adapter: AdapterConfig) -> int | None:
        limit = by_adapter(scenario.max_duration_ms_by_adapter, adapter.name)
        return limit if limit is not None else scenario.max_duration_ms

    def scenario_version_applies(self, scenario: VectorScenario, adapter: AdapterConfig) -> tuple[bool, str | None]:
        expression = by_adapter(scenario.sdk_versions, adapter.name)
        if expression is None:
            return True, None

        if adapter.name not in self.sdk_versions:
            self.sdk_versions[adapter.name] = self.sdk_version_resolver(adapter.name)
        version = self.sdk_versions[adapter.name]
        applies = matches_constraint(version, expression)
        if applies:
            return True, None
        return False, f"{adapter.name}@{version} does not satisfy {expression}"

    def compare_duration(self, limit_ms: int | None, elapsed_ms: float) -> tuple[bool, str | None]:
        if limit_ms is None or elapsed_ms <= limit_ms:
            return True, None
        return False, f"duration exceeded: expected <= {limit_ms} ms, got {elapsed_ms:.1f} ms"

    def command_timeout_seconds(self, duration_limit_ms: int | None) -> float:
        if duration_limit_ms is None:
            return 30.0
        return max(1.0, (duration_limit_ms / 1000) + 1.0)

    def scenario_wire(self, scenario: VectorScenario) -> str | None:
        wire = scenario.wire
        if not isinstance(wire, ExpandedWire):
            return wire
        return f"{wire.prefix}{wire.repeat * wire.count}{wire.suffix or ''}"

    def _record_result(
        self,
        *,
        vector_file: str,
        test_type: TestType,
        test_name: str,
        adapter: str,
        passed: bool,
        expected: object,
        actual: object,
        error: str | None,
        description: str | None = None,
        tags: list[str] | None = None,
        spec_ref: str | None = None,
        node_unavailable: bool = False,
        harness_only: bool = False,
    ) -> None:
        target: list[TestResult] = getattr(self._local, "results", self.results)
        target.append(
            TestResult(
                vector_file=vector_file,
                test_type=test_type,
                test_name=test_name,
                adapter=adapter,
                passed=passed,
                description=description,
                tags=tags,
                spec_ref=spec_ref,
                node_unavailable=node_unavailable,
                harness_only=harness_only,
                expected=expected,
                actual=actual,
                error=error,
            )
        )

        if self.verbose:
            status = "✓" if passed else "✗"
            self.log(f"    {status} {test_name}")
            if not passed and error:
                self.log(f"      {error}")

    def compare_adapter_response(self, expected: ResponseView, actual: ResponseView) -> tuple[bool, str | None]:
        expected_ok = expected.get("ok")
        actual_ok = actual.get("ok")
        if expected_ok is not actual_ok:
            return False, f"ok mismatch: expected {expected_ok}, got {actual_ok}"

        if expected_ok is False:
            expected_error = expected.get("error", {})
            actual_error = actual.get("error", {})
            expected_type = _get(expected_error, "type")
            actual_type = _get(actual_error, "type")
            if expected_type != actual_type:
                return False, f"error.type mismatch: expected {expected_type}, got {actual_type}"
            expected_message = _get(expected_error, "messageContains")
            if expected_message is not None:
                actual_message = str(_get(actual_error, "message", ""))
                # A messageContains that is not a string raises the in operator's TypeError.
                if not _contains(actual_message, expected_message):
                    return False, (
                        f"error.message mismatch: expected to contain {expected_message!r}, got {actual_message!r}"
                    )
            return True, None

        expected_value = expected.get("value")
        actual_value = actual.get("value")
        if diff := compute_diff(expected_value, actual_value):
            return False, f"value mismatch:\n{diff}"
        return True, None

    def normalize_credential_result(self, result: object) -> object:
        """Normalize a credential result for semantic comparison.

        Handles the case where some SDKs keep request as base64 string while
        others decode it to an object.
        """
        if not isinstance(result, dict):
            return result

        normalized: dict[str, object] = dict(result)  # shallow copy
        if "challenge" in normalized and isinstance(normalized["challenge"], dict):
            challenge: dict[str, object] = dict(normalized["challenge"])
            request = challenge.get("request")
            if "request" in challenge and isinstance(request, str):
                # Decode the request field
                try:
                    decoded = base64url_decode(request)
                    challenge["request"] = json.loads(decoded)
                except Exception:
                    pass
            normalized["challenge"] = challenge
        return normalized

    def compare_parse_results_semantic(
        self, expected: ResponseView, actual: ResponseView, operation: str
    ) -> tuple[bool, str | None]:
        """Credential requests may be encoded or decoded by different SDKs."""
        if operation == "credential.parse" and expected.get("ok") and actual.get("ok"):
            expected = {"ok": True, "value": self.normalize_credential_result(expected["value"])}
            actual = {"ok": True, "value": self.normalize_credential_result(actual["value"])}
        return self.compare_adapter_response(expected, actual)

    def compare_format_results(
        self,
        adapter: AdapterConfig,
        expected: ExpectedResponse,
        actual: AdapterResponse,
        format_command: str,
        parse_command: str | None,
        *,
        exact: bool,
        fixture: JsonValue = None,
    ) -> tuple[bool, str | None]:
        """Compare exact bytes or check the emitted header against the independent fixture object."""
        if exact or not parse_command or format_command == "base64url.encode" or not actual["ok"]:
            return self.compare_adapter_response(expected, actual)
        if not expected["ok"]:
            # Format checks that expect an error compare responses directly; this
            # keeps the KeyError reading a failure's value raised.
            raise KeyError("value")
        reference, _ = self.run_operation_timed(adapter, parse_command, expected["value"])
        if not reference["ok"]:
            return False, f"semantic expected parse failed: {reference['error']}"
        matches, reason = self.compare_parse_results_semantic({"ok": True, "value": fixture}, reference, parse_command)
        if not matches:
            return False, reason
        parsed, _ = self.run_operation_timed(adapter, parse_command, actual["value"])
        if not parsed["ok"]:
            return False, f"semantic actual parse failed: {parsed['error']}"
        return self.compare_parse_results_semantic({"ok": True, "value": fixture}, parsed, parse_command)

    def run_vector_file(self, adapter: AdapterConfig, vector_path: Path, tag_filter: str | None = None) -> None:
        """Run all tests from a single vector file (v2 scenario format)."""
        vector_name = vector_path.stem
        if not vector_path.exists():
            self.log(f"  ⚠ Vector file not found: {vector_path}")
            return

        vectors = load_vector_file(vector_path)

        commands = vectors.commands
        spec_ref = vectors.spec_ref
        parse_cmd = commands.parse
        format_cmd = commands.format
        generate_cmd = commands.generate
        operation = commands.operation

        if not operation and not parse_cmd and not format_cmd and not generate_cmd:
            self.log(f"  ⚠ No commands defined in {vector_name}.json")
            return

        if self.verbose:
            self.log(f"  {vector_name}.json")

        is_base64url = bool(parse_cmd and parse_cmd.startswith("base64url."))

        runnable: list[VectorScenario] = []
        for scenario in vectors.scenarios:
            name = scenario.name
            if self.scenario and name != self.scenario:
                continue
            scenario_adapters = scenario.adapters
            if scenario_adapters and adapter.name not in scenario_adapters:
                continue

            if tag_filter and tag_filter not in scenario.tags:
                continue

            applies, reason = self.scenario_version_applies(scenario, adapter)
            if not applies:
                self.omitted.append(Result("vectors", adapter.name, name, "skip", vector_name, "version"))
                self.version_skips += 1
                if self.verbose:
                    self.log(f"  {vector_name}::{name} SKIPPED ({reason})")
                continue

            runnable.append(scenario)

        if operation and operation not in adapter.capabilities:
            # Scenarios already excluded by adapter, tag or SDK-version filters
            # are not capability skips; only count the ones that would run.
            if runnable:
                self.omitted.extend(
                    Result("vectors", adapter.name, item.name, "unsupported", vector_name, "capability")
                    for item in runnable
                )
                self.capability_skips.append(
                    {
                        "adapter": adapter.name,
                        "vector": vector_name,
                        "operation": operation,
                        "scenarios": len(runnable),
                    }
                )
                self.log(
                    f"  {vector_name}.json SKIPPED ({adapter.name} lacks {operation}, {len(runnable)} scenario(s))"
                )
            return

        if operation in NODE_OPERATIONS and not self.tempo_node:
            if runnable:
                self.omitted.extend(
                    Result("vectors", adapter.name, item.name, "skip", vector_name, "node") for item in runnable
                )
                self.node_skips.append(
                    {
                        "adapter": adapter.name,
                        "vector": vector_name,
                        "operation": operation,
                        "scenarios": len(runnable),
                    }
                )
                self.log(
                    f"  {vector_name}.json SKIPPED (needs a Tempo node: pass --tempo-node, {len(runnable)} scenario(s))"
                )
            return

        context = VectorContext(
            vector_name=vector_name,
            spec_ref=spec_ref,
            parse_cmd=parse_cmd,
            format_cmd=format_cmd,
            generate_cmd=generate_cmd,
            operation=operation,
            is_base64url=is_base64url,
        )
        self._run_scenarios(adapter, runnable, context)

    def _run_scenarios(
        self,
        adapter: AdapterConfig,
        scenarios: list[VectorScenario],
        context: VectorContext,
    ) -> None:
        """Run scenarios concurrently and record results in scenario order.

        Reuse one process per worker for stateless codecs only. Timing checks
        include startup and run alone after the workers have closed.
        """

        def run_batch(indices: list[int]) -> None:
            with AdapterSession(adapter) as session:
                self._local.client = session
                try:
                    for i in indices:
                        run_one(i)
                finally:
                    del self._local.client

        def run_one(i: int) -> None:
            self._local.results = []
            try:
                self._run_scenario(adapter, scenarios[i], context)
                results[i] = self._local.results
            finally:
                del self._local.results

        # Node scenarios share one payer account on one chain: run them one
        # at a time so an SDK's nonces and broadcasts never race each other.
        sequential = context.operation in NODE_OPERATIONS
        timed = [sequential or self.duration_limit_ms(s, adapter) is not None for s in scenarios]
        results: list[list[TestResult] | None] = [None] * len(scenarios)
        parallel = [i for i, is_timed in enumerate(timed) if not is_timed]
        operations = {context.parse_cmd, context.format_cmd, context.generate_cmd, context.operation}
        reuse = adapter.serve_command and operations <= {
            None,
            "challenge.parse",
            "challenge.format",
            "challenge.id",
            "credential.parse",
            "credential.format",
            "receipt.parse",
            "receipt.format",
            "base64url.encode",
            "base64url.decode",
        }
        if parallel:
            workers = min(self.jobs, len(parallel))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                if reuse:
                    list(pool.map(run_batch, [parallel[i::workers] for i in range(workers)]))
                else:
                    list(pool.map(run_one, parallel))
        for i, is_timed in enumerate(timed):
            if is_timed:
                run_one(i)
        for scenario_results in results:
            self.results.extend(scenario_results or [])

    def _run_scenario(self, adapter: AdapterConfig, scenario: VectorScenario, context: VectorContext) -> None:
        """Run one scenario's checks and record their results."""
        vector_name = context.vector_name
        spec_ref = context.spec_ref
        parse_cmd = context.parse_cmd
        format_cmd = context.format_cmd
        generate_cmd = context.generate_cmd
        operation = context.operation
        is_base64url = context.is_base64url
        name = scenario.name
        description = scenario.description
        tags = scenario.tags
        tests = scenario.tests or VectorTests()
        duration_limit_ms = self.duration_limit_ms(scenario, adapter)
        command_timeout = self.command_timeout_seconds(duration_limit_ms)

        if operation:
            expected = _required(scenario, "expected")
            input_value: JsonInput = _required(scenario, "input")
            node = None
            if operation in NODE_OPERATIONS:
                try:
                    node = self._shared_node.get()
                except NodeError as exc:
                    self._record_result(
                        vector_file=vector_name,
                        test_type=TestType.OPERATION,
                        test_name=name,
                        adapter=adapter.name,
                        passed=False,
                        expected=expected,
                        actual=None,
                        error=f"Tempo node unavailable: {exc}",
                        node_unavailable=True,
                    )
                    return
                if not isinstance(input_value, Mapping):
                    raise TypeError(f"{type(input_value).__name__!r} object is not a mapping")
                input_value = {**input_value, "rpcUrl": node.url}
            response, elapsed_ms = self.run_operation_timed(
                adapter,
                operation,
                input_value,
                context={"caseName": name, "vectorName": vector_name},
                timeout=command_timeout,
                validate_input=not expects_failure(expected, "ok"),
            )
            result: Outcome = response
            # Session adapters return observations, not credentials to decode or broadcast.
            if (
                node is not None
                and response["ok"]
                and operation
                not in (
                    "tempo.session.open_node",
                    "tempo.session.top_up_node",
                    "tempo.session.settle_node",
                    "tempo.session.access_node",
                )
            ):
                try:
                    expected_tx = _get(_get(expected, "value") or {}, "transaction") or {}
                    expires = _get(_get(input_value, "challenge") or {}, "expires")
                    view = normalize_credential(
                        node,
                        response["value"],
                        # Handed over as the vector has it: normalize_credential fails on a
                        # non-string expires, and the failure becomes this check's result.
                        cast("str | None", expires),
                        check_valid_before=_contains(expected_tx, "validBeforeWithinExpires"),
                    )
                    success: AdapterSuccess = {**response, "value": view}
                    result = success
                except Exception as exc:
                    result = {
                        "ok": False,
                        "error": {"type": "decode_failed", "message": f"{type(exc).__name__}: {exc}"},
                        "raw": response["value"],
                    }
            passed, error = self.compare_adapter_response(_object(expected), result)
            if passed:
                passed, error = self.compare_duration(duration_limit_ms, elapsed_ms)
            self._record_result(
                vector_file=vector_name,
                test_type=TestType.OPERATION,
                test_name=name,
                adapter=adapter.name,
                passed=passed,
                expected=expected,
                actual=result,
                error=error,
            )
            return

        def check(kind: TestType, op: str, value: JsonInput, test: FormatExpectation, output: JsonValue) -> None:
            negative = isinstance(test, ExpectedError)
            expected: ExpectedResponse = (
                {"ok": False, "error": {"type": test.error_type}} if negative else {"ok": True, "value": output}
            )
            result, elapsed_ms = self.run_operation_timed(
                adapter,
                op,
                vector_input(op, value),
                timeout=command_timeout,
                validate_input=not negative,
            )
            if negative or kind == TestType.GENERATE:
                passed, error = self.compare_adapter_response(expected, result)
            elif kind == TestType.PARSE:
                passed, error = self.compare_parse_results_semantic(expected, result, op)
            else:
                passed, error = self.compare_format_results(
                    adapter,
                    expected,
                    result,
                    op,
                    parse_cmd,
                    exact=test == "exact",
                    fixture=scenario.object,
                )
            if passed:
                passed, error = self.compare_duration(duration_limit_ms, elapsed_ms)
            self._record_result(
                vector_file=vector_name,
                test_type=kind,
                # The adapters enforce the secret-length precondition themselves.
                # Java has no public ID generator for a custom credential header.
                # TypeScript verifies a fixture ID for received header variants;
                # it cannot issue that spelling. Do not credit that as generation.
                harness_only=op == "challenge.id"
                and (
                    (negative and "secret-key" in tags)
                    or (
                        adapter.name == "typescript"
                        and isinstance(value, dict)
                        and str(value.get("header", "")).lower() == "payment-authorization"
                        and value.get("header") != "Payment-Authorization"
                    )
                    or (
                        adapter.name == "java"
                        and isinstance(value, dict)
                        and str(value.get("header", "Authorization")).lower() != "authorization"
                    )
                ),
                test_name=name,
                adapter=adapter.name,
                passed=passed,
                description=description,
                tags=tags,
                spec_ref=spec_ref,
                expected=expected,
                actual=result,
                error=error,
            )

        if generate_cmd:
            test = tests.generate if tests.generate is not None else True
            value: JsonValue = None if expects_failure(test) else _required(scenario, "expected")
            if generate_cmd == "challenge.id":
                value = {"id": value}
            check(TestType.GENERATE, generate_cmd, _required(scenario, "input"), test, value)
            return

        obj = scenario.decoded if is_base64url else scenario.object
        wire = scenario.encoded if is_base64url else self.scenario_wire(scenario)

        parse_test = tests.parse
        if parse_test is not None and parse_cmd and wire is not None:
            check(TestType.PARSE, parse_cmd, wire, parse_test, {"text": obj} if is_base64url else obj)

        format_test = tests.format
        if format_test is not None and format_cmd and obj is not None:
            check(TestType.FORMAT, format_cmd, obj, format_test, {"text" if is_base64url else "header": wire})

        # Roundtrip test
        if tests.roundtrip is True and parse_cmd and format_cmd and obj is not None:
            result, _ = self.run_operation_timed(
                adapter,
                format_cmd,
                vector_input(format_cmd, obj),
                timeout=command_timeout,
            )
            expected: ExpectedSuccess = {"ok": True, "value": {"text": obj} if is_base64url else obj}
            if result["ok"]:
                result, _ = self.run_operation_timed(adapter, parse_cmd, result["value"], timeout=command_timeout)
                passed, error = self.compare_parse_results_semantic(expected, result, parse_cmd)
            else:
                passed, error = False, f"format failed: {result['error']}"
            self._record_result(
                vector_file=vector_name,
                test_type=TestType.ROUNDTRIP,
                test_name=name,
                adapter=adapter.name,
                passed=passed,
                description=description,
                tags=tags,
                spec_ref=spec_ref,
                expected=expected,
                actual=result,
                error=error,
            )

    def run(
        self,
        adapter_names: list[str] | None = None,
        vector_names: list[str] | None = None,
        tag_filter: str | None = None,
    ) -> bool:
        """Run all conformance tests."""
        adapters = discover_adapters()
        if adapter_names is None:
            adapter_names = list(adapters.keys())

        # Auto-discover vector files
        all_vectors = discover_vector_files()
        if vector_names is None:
            vector_names = sorted(all_vectors.keys())
        if self.scenario:
            matches = [
                (name, scenario)
                for name in vector_names
                if name in all_vectors
                for scenario in load_vector_file(all_vectors[name]).scenarios
                if scenario.name == self.scenario
            ]
            vector_names = sorted({name for name, _ in matches})
            adapter_names = [
                sdk for sdk in adapter_names if any(not case.adapters or sdk in case.adapters for _, case in matches)
            ]

        self.log("=" * 60)
        self.log("MPP Conformance Test Runner")
        self.log("=" * 60)

        for adapter_name in adapter_names:
            if adapter_name not in adapters:
                self.log(f"Unknown adapter: {adapter_name}")
                self._record_result(
                    vector_file="adapter",
                    test_type=TestType.BUILD,
                    test_name="unknown_adapter",
                    adapter=adapter_name,
                    passed=False,
                    description="Requested adapter is registered before running conformance vectors",
                    expected=f"one of {sorted(adapters.keys())}",
                    actual=adapter_name,
                    error=f"Unknown adapter: {adapter_name}",
                )
                continue

            adapter = adapters[adapter_name]
            self.log(f"\n{adapter.name}", flush=True)

            if adapter.build_command:
                build_error = build_adapter(adapter)
                if build_error:
                    self.log("  build FAILED")
                    self._record_result(
                        vector_file="adapter",
                        test_type=TestType.BUILD,
                        test_name="build",
                        adapter=adapter.name,
                        passed=False,
                        description="Adapter builds successfully before running conformance vectors",
                        expected="adapter builds successfully",
                        actual=None,
                        error=build_error,
                    )
                    continue

            for vector_name in vector_names:
                if vector_name not in all_vectors:
                    self.log(f"  {vector_name}: SKIPPED (not found)")
                    continue
                before_count = len(self.results)
                try:
                    self.run_vector_file(adapter, all_vectors[vector_name], tag_filter=tag_filter)
                except Exception as exc:
                    # Record under the "runner" tag so audits treat the target as
                    # unhealthy: scenarios after the crash never produced results.
                    self._record_result(
                        vector_file="runner",
                        test_type=TestType.BUILD,
                        test_name=f"{vector_name}_vector_file_error",
                        adapter=adapter.name,
                        passed=False,
                        description="Vector file loads and its scenarios run without crashing the runner",
                        expected="vector file parses and runs",
                        actual=None,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                # Print results for this vector file
                for r in self.results[before_count:]:
                    status = "PASS" if r.passed else "FAIL"
                    self.log(f"  {r.vector_file}::{test_label(r.test_type)}::{r.test_name} ... {status}")
                    if not r.passed and r.error and self.verbose:
                        for line in r.error.split("\n"):
                            self.log(f"    {line}")

        if not self.results:
            skip_reasons = []
            if self.version_skips:
                skip_reasons.append(f"{self.version_skips} scenario(s) were version-skipped")
            if self.capability_skipped:
                skip_reasons.append(f"{self.capability_skipped} scenario(s) need unadvertised capabilities")
            skip_detail = f" ({'; '.join(skip_reasons)})" if skip_reasons else ""
            self._record_result(
                vector_file="runner",
                test_type=TestType.BUILD,
                test_name="no_checks",
                adapter="runner",
                passed=False,
                description="Runner executes at least one conformance check",
                expected="at least one conformance check",
                actual=0,
                error=f"No conformance checks were executed{skip_detail}",
            )

        # Compute summary
        helper_passes = sum(r.harness_only and r.passed for r in self.results)
        passed = sum(r.passed for r in self.results) - helper_passes
        failed = sum(1 for r in self.results if not r.passed)
        total = len(self.results)
        if len(adapter_names) == 1:
            infra = sum(not r.passed and (r.test_type == TestType.BUILD or r.node_unavailable) for r in self.results)
            write_coverage(
                VECTOR_TITLE,
                {
                    adapter_names[0]: vector_counts(
                        passed,
                        failed,
                        infra,
                        self.version_skips,
                        sum(skip["scenarios"] for skip in self.node_skips),
                        self.capability_skipped,
                        helper_passes,
                    )
                },
            )

        if self.output_format == "json":
            self._output_json(passed, failed, total, helper_passes)
        else:
            self._output_text(passed, failed, total, helper_passes)

        return failed == 0

    def _output_json(self, passed: int, failed: int, total: int, helpers: int = 0) -> None:
        """Output results in JSON format."""
        errors: list[VectorError] = []
        for r in self.results:
            if not r.passed:
                errors.append(
                    {
                        "adapter": r.adapter,
                        "vector": r.vector_file,
                        "test_type": r.test_type,
                        "test_name": r.test_name,
                        "error": r.error,
                        "expected": r.expected,
                        "actual": r.actual,
                        "infrastructure": r.test_type == TestType.BUILD or r.node_unavailable,
                    }
                )

        output: VectorReport = {
            "status": "pass" if failed == 0 else "fail",
            "num_checks": total,
            "passed": passed,
            "harness_passed": helpers,
            "failed": failed,
            "skipped": self.version_skips,
            "capability_skipped": self.capability_skipped,
            "capability_skips": self.capability_skips,
            "node_skipped": sum(skip["scenarios"] for skip in self.node_skips),
            "node_skips": self.node_skips,
            "checks": [r.to_check() for r in self.results],
            "errors": errors,
        }
        print(json.dumps(output, indent=2))

    def _output_text(self, passed: int, failed: int, total: int, helpers: int = 0) -> None:
        """Output results in text format."""
        self.log("")
        self.log("-" * 60)

        extra = f", {helpers} harness only" if helpers else ""
        if failed > 0:
            self.log(f"FAILED: {passed} passed{extra}, {failed} failed, {total} total")
            self.log("")
            self.log("Failures:")
            self.log("")
            failure_num = 0
            for r in self.results:
                if not r.passed:
                    failure_num += 1
                    self.log(f"  {failure_num}) {r.adapter}::{r.vector_file}::{test_label(r.test_type)}::{r.test_name}")
                    if r.error:
                        for line in r.error.split("\n"):
                            self.log(f"       {line}")
                    self.log("")
        else:
            self.log(f"PASSED: {passed} passed{extra}, {total} total")

        if self.capability_skips:
            self.log("")
            self.log(f"Skipped: {self.capability_skipped} scenario(s) for unadvertised capabilities")
            for skip in self.capability_skips:
                self.log(
                    f"  {skip['adapter']}::{skip['vector']} ({skip['scenarios']} scenario(s)) needs {skip['operation']}"
                )

        if self.node_skips:
            self.log("")
            self.log(
                f"Skipped: {sum(skip['scenarios'] for skip in self.node_skips)} scenario(s) "
                "that need a Tempo node (run with --tempo-node)"
            )
            for skip in self.node_skips:
                self.log(f"  {skip['adapter']}::{skip['vector']} ({skip['scenarios']} scenario(s))")


def main(argv: list[str] | None = None, *, report: list[Result] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run conformance tests for MPP tooling")
    parser.add_argument(
        "--adapter",
        type=str,
        action="append",
        dest="adapters",
        help="Run only specified adapter(s) - can be used multiple times (typescript, go, rust, python, ruby, java)",
    )
    parser.add_argument(
        "--vector",
        type=str,
        help="Run only the specified vector (www-authenticate, authorization, receipt, base64url)",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Show detailed output for each test",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=str,
        choices=["text", "json"],
        default="text",
        help="Output format: text (default) or json",
    )
    parser.add_argument(
        "--jobs",
        "-j",
        type=int,
        default=None,
        help="Scenarios to run at once (default: CPU count)",
    )
    parser.add_argument(
        "--tempo-node",
        action="store_true",
        default=None,
        help="Run node vectors against a local Tempo dev node (docker, or TEMPO_RPC_URL)",
    )
    parser.add_argument(
        "--tag",
        type=str,
        help="Run only scenarios with the specified tag",
    )
    parser.add_argument("--scenario", help="Run one exact case name")
    args = parser.parse_args(argv)

    adapter_names = args.adapters if args.adapters else None
    vector_names = [args.vector] if args.vector else None

    runner = VectorRunner(verbose=args.verbose, output_format=args.output, jobs=args.jobs, tempo_node=args.tempo_node)
    runner.scenario = args.scenario
    try:
        success = runner.run(adapter_names=adapter_names, vector_names=vector_names, tag_filter=args.tag)
    finally:
        runner.stop_tempo_node()
    if report is not None:
        report.extend(runner.omitted)
        for check in runner.results:
            infra = check.test_type == TestType.BUILD or check.node_unavailable
            report.append(
                Result(
                    "vectors",
                    check.adapter,
                    check.test_name,
                    verdict(check.passed, infrastructure=infra, harness=check.harness_only),
                    f"{check.vector_file}/{check.test_type.value}",
                )
            )
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
