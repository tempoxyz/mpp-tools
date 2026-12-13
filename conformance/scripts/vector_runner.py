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
import os
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from conformance_checks import make_check
from deepdiff import DeepDiff
from harness import (
    AdapterClient,
    AdapterConfig,
    AdapterSession,
    build_adapter,
    discover_adapters,
    load_vector,
    vector_input,
)
from sdk_version import installed_version
from tempo_node import NODE_OPERATIONS, NodeError, SharedNode, node_requested, normalize_credential
from version_constraints import matches_constraint

SCRIPT_DIR = Path(__file__).parent


class DiffType(StrEnum):
    """Enum for DeepDiff dictionary keys."""

    VALUES_CHANGED = "values_changed"
    DICTIONARY_ITEM_ADDED = "dictionary_item_added"
    DICTIONARY_ITEM_REMOVED = "dictionary_item_removed"
    TYPE_CHANGES = "type_changes"
    ITERABLE_ITEM_ADDED = "iterable_item_added"
    ITERABLE_ITEM_REMOVED = "iterable_item_removed"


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


def expects_failure(expectation: Any, result_key: str = "success") -> bool:
    """Return whether a vector explicitly expects an adapter error."""
    return isinstance(expectation, dict) and expectation.get(result_key) is False


def compute_diff(expected: Any, actual: Any) -> str:
    """Compute a human-readable diff between expected and actual values."""
    diff = DeepDiff(expected, actual, ignore_order=True, verbose_level=2)
    if not diff:
        return ""
    lines = []
    if DiffType.VALUES_CHANGED in diff:
        for path, change in diff[DiffType.VALUES_CHANGED].items():
            lines.append(f"  {path}: {change['old_value']!r} → {change['new_value']!r}")
    if DiffType.DICTIONARY_ITEM_ADDED in diff:
        for path in diff[DiffType.DICTIONARY_ITEM_ADDED]:
            value = diff[DiffType.DICTIONARY_ITEM_ADDED][path]
            lines.append(f"  + {path}: {value!r}")
    if DiffType.DICTIONARY_ITEM_REMOVED in diff:
        for path in diff[DiffType.DICTIONARY_ITEM_REMOVED]:
            value = diff[DiffType.DICTIONARY_ITEM_REMOVED][path]
            lines.append(f"  - {path}: {value!r}")
    if DiffType.TYPE_CHANGES in diff:
        for path, change in diff[DiffType.TYPE_CHANGES].items():
            lines.append(f"  {path}: type {change['old_type'].__name__} → {change['new_type'].__name__}")
            lines.append(f"    {change['old_value']!r} → {change['new_value']!r}")
    if DiffType.ITERABLE_ITEM_ADDED in diff:
        for path in diff[DiffType.ITERABLE_ITEM_ADDED]:
            lines.append(f"  + {path}: {diff[DiffType.ITERABLE_ITEM_ADDED][path]!r}")
    if DiffType.ITERABLE_ITEM_REMOVED in diff:
        for path in diff[DiffType.ITERABLE_ITEM_REMOVED]:
            lines.append(f"  - {path}: {diff[DiffType.ITERABLE_ITEM_REMOVED][path]!r}")
    return "\n".join(lines)


def format_mismatch_error(expected: Any, actual: Any, label: str = "result") -> str:
    """Format a mismatch error with both full shapes and diff."""
    diff_str = compute_diff(expected, actual)
    error_parts = [
        f"{label} mismatch:",
        f"  expected: {json.dumps(expected, sort_keys=True, indent=2)}",
        f"  actual:   {json.dumps(actual, sort_keys=True, indent=2)}",
    ]
    if diff_str:
        error_parts.append("  diff:")
        for line in diff_str.split("\n"):
            error_parts.append(f"  {line}")
    return "\n".join(error_parts)


CONFORMANCE_DIR = SCRIPT_DIR.parent
VECTORS_DIR = CONFORMANCE_DIR / "vectors"


def discover_vector_files() -> dict[str, Path]:
    """Auto-discover all vector JSON files in the vectors directory."""
    vectors = {}
    for path in VECTORS_DIR.glob("*.json"):
        if path.stem == "package":
            continue
        vectors[path.stem] = path
    return vectors


@dataclass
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
    expected: Any = None
    actual: Any = None
    error: str | None = None
    # A local Tempo node failure says nothing about the SDK under test.
    node_unavailable: bool = False

    def to_check(self) -> dict[str, Any]:
        details: dict[str, Any] = {
            "adapter": self.adapter,
            "vector": self.vector_file,
            "testType": self.test_type.value,
            "scenario": self.test_name,
        }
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
        self.verbose = verbose
        self.output_format = output_format
        self.jobs = max(1, jobs if jobs is not None else (os.cpu_count() or 1))
        # Scenario workers record into a per-thread list (see _run_scenarios).
        self._local = threading.local()
        self.results: list[TestResult] = []
        self.sdk_version_resolver = sdk_version_resolver or installed_version
        self.sdk_versions: dict[str, str] = {}
        self.known_adapter_names: set[str] | None = None
        self.version_skips = 0
        # Vector files skipped because the adapter does not advertise the
        # vector's operation; reported so they cannot vanish from a green run.
        self.capability_skips: list[dict[str, Any]] = []
        # Node vectors (tempo.charge.credential_node) run only when a Tempo
        # node is requested (--tempo-node or TEMPO_RPC_URL); otherwise they
        # are reported as skipped, like capability skips.
        self.tempo_node = tempo_node if tempo_node is not None else node_requested()
        self._shared_node = SharedNode()
        self.node_skips: list[dict[str, Any]] = []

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
        input_value: Any,
        context: dict[str, Any] | None = None,
        timeout: float = 30,
        validate_input: bool = True,
    ) -> tuple[dict[str, Any], float]:
        start = time.perf_counter()
        try:
            client = getattr(self._local, "client", None) or AdapterClient(adapter)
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

    def duration_limit_ms(self, scenario: dict[str, Any], adapter: AdapterConfig) -> int | None:
        per_adapter = scenario.get("maxDurationMsByAdapter", {})
        if isinstance(per_adapter, dict) and adapter.name in per_adapter:
            return int(per_adapter[adapter.name])
        value = scenario.get("maxDurationMs")
        return int(value) if value is not None else None

    def scenario_version_constraints(self, scenario: dict[str, Any]) -> dict[str, str]:
        constraints = scenario.get("sdkVersions")
        if constraints is None:
            return {}
        if not isinstance(constraints, dict):
            raise ValueError("sdkVersions must be an object keyed by adapter name")

        if self.known_adapter_names is None:
            self.known_adapter_names = set(discover_adapters())
        unknown_adapters = set(constraints) - self.known_adapter_names
        if unknown_adapters:
            names = ", ".join(sorted(unknown_adapters))
            raise ValueError(f"sdkVersions contains unknown adapter keys: {names}")

        for adapter_name, expression in constraints.items():
            if not isinstance(expression, str):
                raise ValueError(f"sdkVersions.{adapter_name} must be a string")
        return constraints

    def scenario_adapters(self, scenario: dict[str, Any]) -> list[str] | None:
        adapter_names = scenario.get("adapters")
        if adapter_names is None:
            return None
        if self.known_adapter_names is None:
            self.known_adapter_names = set(discover_adapters())
        unknown_adapters = set(adapter_names) - self.known_adapter_names
        if unknown_adapters:
            names = ", ".join(sorted(unknown_adapters))
            raise ValueError(f"adapters contains unknown names: {names}")
        return adapter_names

    def scenario_version_applies(self, scenario: dict[str, Any], adapter: AdapterConfig) -> tuple[bool, str | None]:
        constraints = self.scenario_version_constraints(scenario)

        expression = constraints.get(adapter.name)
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

    def scenario_wire(self, scenario: dict[str, Any]) -> str | None:
        wire = scenario.get("wire")
        if not isinstance(wire, dict):
            return wire

        prefix = wire.get("prefix", "")
        repeat = wire.get("repeat", "")
        count = int(wire.get("count", 0))
        suffix = wire.get("suffix", "")
        return f"{prefix}{repeat * count}{suffix}"

    def _record_result(
        self,
        *,
        vector_file: str,
        test_type: TestType,
        test_name: str,
        adapter: str,
        passed: bool,
        expected: Any,
        actual: Any,
        error: str | None,
        description: str | None = None,
        tags: list[str] | None = None,
        spec_ref: str | None = None,
        node_unavailable: bool = False,
    ) -> None:
        target = getattr(self._local, "results", self.results)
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

    def compare_adapter_response(self, expected: dict[str, Any], actual: dict[str, Any]) -> tuple[bool, str | None]:
        expected_ok = expected.get("ok")
        actual_ok = actual.get("ok")
        if expected_ok != actual_ok:
            return False, f"ok mismatch: expected {expected_ok}, got {actual_ok}"

        if expected_ok is False:
            expected_error = expected.get("error", {})
            actual_error = actual.get("error", {})
            expected_type = expected_error.get("type")
            actual_type = actual_error.get("type")
            if expected_type != actual_type:
                return False, f"error.type mismatch: expected {expected_type}, got {actual_type}"
            expected_message = expected_error.get("messageContains")
            if expected_message is not None:
                actual_message = str(actual_error.get("message", ""))
                if expected_message not in actual_message:
                    return False, (
                        f"error.message mismatch: expected to contain {expected_message!r}, got {actual_message!r}"
                    )
            return True, None

        expected_value = expected.get("value")
        actual_value = actual.get("value")
        if expected_value != actual_value:
            return False, format_mismatch_error(expected_value, actual_value, "value")
        return True, None

    def normalize_credential_result(self, result: dict[str, Any]) -> dict[str, Any]:
        """Normalize a credential result for semantic comparison.

        Handles the case where some SDKs keep request as base64 string while
        others decode it to an object.
        """
        if not isinstance(result, dict):
            return result

        result = dict(result)  # shallow copy
        if "challenge" in result and isinstance(result["challenge"], dict):
            challenge = dict(result["challenge"])
            if "request" in challenge and isinstance(challenge["request"], str):
                # Decode the request field
                try:
                    decoded = base64url_decode(challenge["request"])
                    challenge["request"] = json.loads(decoded)
                except Exception:
                    pass
            result["challenge"] = challenge
        return result

    def compare_parse_results_semantic(
        self, expected: dict[str, Any], actual: dict[str, Any], operation: str
    ) -> tuple[bool, str | None]:
        """Credential requests may be encoded or decoded by different SDKs."""
        if operation == "credential.parse" and expected.get("ok") and actual.get("ok"):
            expected = {"ok": True, "value": self.normalize_credential_result(expected["value"])}
            actual = {"ok": True, "value": self.normalize_credential_result(actual["value"])}
        return self.compare_adapter_response(expected, actual)

    def compare_format_results(
        self,
        adapter: AdapterConfig,
        expected: dict[str, Any],
        actual: dict[str, Any],
        format_command: str,
        parse_command: str | None,
        *,
        exact: bool,
    ) -> tuple[bool, str | None]:
        """Compare exact bytes or parse both headers with the same SDK."""
        if exact or not parse_command or format_command == "base64url.encode" or not actual.get("ok"):
            return self.compare_adapter_response(expected, actual)
        left, _ = self.run_operation_timed(adapter, parse_command, expected["value"])
        right, _ = self.run_operation_timed(adapter, parse_command, actual["value"])
        if not left.get("ok"):
            return False, f"semantic expected parse failed: {left.get('error')}"
        if not right.get("ok"):
            return False, f"semantic actual parse failed: {right.get('error')}"
        return self.compare_parse_results_semantic(left, right, parse_command)

    def run_vector_file(self, adapter: AdapterConfig, vector_path: Path, tag_filter: str | None = None) -> None:
        """Run all tests from a single vector file (v2 scenario format)."""
        vector_name = vector_path.stem
        if not vector_path.exists():
            self.log(f"  ⚠ Vector file not found: {vector_path}")
            return

        vectors = load_vector(vector_path)

        commands = vectors.get("commands", {})
        spec_ref = vectors.get("spec_ref")
        parse_cmd = commands.get("parse")
        format_cmd = commands.get("format")
        generate_cmd = commands.get("generate")
        operation = commands.get("operation")

        if not operation and not parse_cmd and not format_cmd and not generate_cmd:
            self.log(f"  ⚠ No commands defined in {vector_name}.json")
            return

        if self.verbose:
            self.log(f"  {vector_name}.json")

        is_base64url = parse_cmd and parse_cmd.startswith("base64url.")

        runnable: list[dict[str, Any]] = []
        for scenario in vectors.get("scenarios", []):
            self.scenario_version_constraints(scenario)
            name = scenario["name"]
            scenario_adapters = self.scenario_adapters(scenario)
            if scenario_adapters and adapter.name not in scenario_adapters:
                continue

            if tag_filter and tag_filter not in scenario.get("tags", []):
                continue

            applies, reason = self.scenario_version_applies(scenario, adapter)
            if not applies:
                self.version_skips += 1
                if self.verbose:
                    self.log(f"  {vector_name}::{name} SKIPPED ({reason})")
                continue

            runnable.append(scenario)

        if operation and operation not in adapter.capabilities:
            # Scenarios already excluded by adapter, tag or SDK-version filters
            # are not capability skips; only count the ones that would run.
            if runnable:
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

        context = dict(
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
        scenarios: list[dict[str, Any]],
        context: dict[str, Any],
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
                self._run_scenario(adapter, scenarios[i], **context)
                results[i] = self._local.results
            finally:
                del self._local.results

        # Node scenarios share one payer account on one chain: run them one
        # at a time so an SDK's nonces and broadcasts never race each other.
        sequential = context.get("operation") in NODE_OPERATIONS
        timed = [sequential or self.duration_limit_ms(s, adapter) is not None for s in scenarios]
        results: list[list[TestResult] | None] = [None] * len(scenarios)
        parallel = [i for i, is_timed in enumerate(timed) if not is_timed]
        operations = {context[key] for key in ("parse_cmd", "format_cmd", "generate_cmd", "operation")}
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

    def _run_scenario(
        self,
        adapter: AdapterConfig,
        scenario: dict[str, Any],
        *,
        vector_name: str,
        spec_ref: str | None,
        parse_cmd: str | None,
        format_cmd: str | None,
        generate_cmd: str | None,
        operation: str | None,
        is_base64url: bool,
    ) -> None:
        """Run one scenario's checks and record their results."""
        name = scenario["name"]
        description = scenario.get("description")
        tags = scenario.get("tags", [])
        tests = scenario.get("tests", {})
        duration_limit_ms = self.duration_limit_ms(scenario, adapter)
        command_timeout = self.command_timeout_seconds(duration_limit_ms)

        if operation:
            expected: Any = scenario["expected"]
            input_value: Any = scenario["input"]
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
                node_input: dict[str, Any] = {**input_value, "rpcUrl": node.url}
                input_value = node_input
            result, elapsed_ms = self.run_operation_timed(
                adapter,
                operation,
                input_value,
                context={"caseName": name, "vectorName": vector_name},
                timeout=command_timeout,
                validate_input=not expects_failure(expected, "ok"),
            )
            if node is not None and result.get("ok") is True:
                try:
                    expected_tx = (expected.get("value") or {}).get("transaction") or {}
                    result = {
                        **result,
                        "value": normalize_credential(
                            node,
                            result.get("value") or {},
                            (input_value.get("challenge") or {}).get("expires"),
                            check_valid_before="validBeforeWithinExpires" in expected_tx,
                        ),
                    }
                except Exception as exc:
                    result = {
                        "ok": False,
                        "error": {"type": "decode_failed", "message": f"{type(exc).__name__}: {exc}"},
                        "raw": result.get("value"),
                    }
            passed, error = self.compare_adapter_response(expected, result)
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

        def check(kind: TestType, op: str, value: Any, test: Any, output: Any) -> None:
            negative = expects_failure(test)
            expected = (
                {"ok": False, "error": {"type": test["error_type"]}} if negative else {"ok": True, "value": output}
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
                )
            if passed:
                passed, error = self.compare_duration(duration_limit_ms, elapsed_ms)
            self._record_result(
                vector_file=vector_name,
                test_type=kind,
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
            test = tests.get("generate", True)
            value = None if expects_failure(test) else scenario["expected"]
            if generate_cmd == "challenge.id":
                value = {"id": value}
            check(TestType.GENERATE, generate_cmd, scenario["input"], test, value)
            return

        obj = scenario.get("decoded" if is_base64url else "object")
        wire = scenario.get("encoded") if is_base64url else self.scenario_wire(scenario)

        parse_test = tests.get("parse")
        if parse_test is not None and parse_cmd and wire is not None:
            check(TestType.PARSE, parse_cmd, wire, parse_test, {"text": obj} if is_base64url else obj)

        format_test = tests.get("format")
        if format_test is not None and format_cmd and obj is not None:
            check(TestType.FORMAT, format_cmd, obj, format_test, {"text" if is_base64url else "header": wire})

        # Roundtrip test
        if tests.get("roundtrip") is True and parse_cmd and format_cmd and obj is not None:
            result, _ = self.run_operation_timed(
                adapter,
                format_cmd,
                vector_input(format_cmd, obj),
                timeout=command_timeout,
            )
            expected = {"ok": True, "value": {"text": obj} if is_base64url else obj}
            if result.get("ok"):
                result, _ = self.run_operation_timed(adapter, parse_cmd, result["value"], timeout=command_timeout)
                passed, error = self.compare_parse_results_semantic(expected, result, parse_cmd)
            else:
                passed, error = False, f"format failed: {result.get('error')}"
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
        self.known_adapter_names = set(adapters)
        if adapter_names is None:
            adapter_names = list(adapters.keys())

        # Auto-discover vector files
        all_vectors = discover_vector_files()
        if vector_names is None:
            vector_names = sorted(all_vectors.keys())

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
        passed = sum(1 for r in self.results if r.passed)
        failed = sum(1 for r in self.results if not r.passed)
        total = len(self.results)

        if self.output_format == "json":
            self._output_json(passed, failed, total)
        else:
            self._output_text(passed, failed, total)

        return failed == 0

    def _output_json(self, passed: int, failed: int, total: int) -> None:
        """Output results in JSON format."""
        errors = []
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

        output = {
            "status": "pass" if failed == 0 else "fail",
            "num_checks": total,
            "passed": passed,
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

    def _output_text(self, passed: int, failed: int, total: int) -> None:
        """Output results in text format."""
        self.log("")
        self.log("-" * 60)

        if failed > 0:
            self.log(f"FAILED: {passed} passed, {failed} failed, {total} total")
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
            self.log(f"PASSED: {passed} passed, {total} total")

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


def main():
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
    args = parser.parse_args()

    adapter_names = args.adapters if args.adapters else None
    vector_names = [args.vector] if args.vector else None

    runner = VectorRunner(verbose=args.verbose, output_format=args.output, jobs=args.jobs, tempo_node=args.tempo_node)
    try:
        success = runner.run(adapter_names=adapter_names, vector_names=vector_names, tag_filter=args.tag)
    finally:
        runner.stop_tempo_node()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
