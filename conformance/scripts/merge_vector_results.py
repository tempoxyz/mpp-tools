#!/usr/bin/env python3
"""Merge per-adapter vector conformance result artifacts."""

from __future__ import annotations

import argparse
import json
import os
import secrets
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Literal, TypedDict

from ci_coverage import VECTOR_TITLE, vector_counts, write_coverage


class RunnerFailure(TypedDict):
    """An error entry for an artifact that is missing, unreadable or vacuous."""

    adapter: str
    vector: str
    test_type: str
    test_name: str
    error: str


class MergedVectorResults(TypedDict):
    """The merged vector results; skips and errors are the artifacts' entries as they are."""

    status: Literal["pass", "fail"]
    num_checks: int
    passed: int
    harness_passed: int
    failed: int
    skipped: int
    capability_skipped: int
    capability_skips: list[object]
    node_skipped: int
    node_skips: list[object]
    errors: list[Mapping[str, object]]


def output(values: dict[str, str]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            if "\n" in value:
                # A random delimiter, so no line of the value can end it early.
                delimiter = f"EOF_{secrets.token_hex(16)}"
                handle.write(f"{key}<<{delimiter}\n{value}\n{delimiter}\n")
            else:
                handle.write(f"{key}={value}\n")


def adapters(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def format_errors(errors: Sequence[Mapping[str, object]]) -> str:
    lines: list[str] = []
    for error in errors[:20]:
        lines.append(
            "- {adapter}::{vector}::{test_type}::{test_name}".format(
                adapter=error.get("adapter", "unknown"),
                vector=error.get("vector", "runner"),
                test_type=error.get("test_type", "build"),
                test_name=error.get("test_name", "runner"),
            )
        )
        detail = str(error.get("error") or "")
        if detail:
            lines.append(f"  {detail[:200]}")
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapters", required=True)
    parser.add_argument("--result-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    merged: MergedVectorResults = {
        "status": "pass",
        "num_checks": 0,
        "passed": 0,
        "harness_passed": 0,
        "failed": 0,
        "skipped": 0,
        "capability_skipped": 0,
        "capability_skips": [],
        "node_skipped": 0,
        "node_skips": [],
        "errors": [],
    }
    errors = merged["errors"]

    def record_runner_failure(adapter: str, message: str) -> None:
        merged["failed"] += 1
        merged["num_checks"] += 1
        failure: RunnerFailure = {
            "adapter": adapter,
            "vector": "runner",
            "test_type": "build",
            "test_name": "runner",
            "error": message,
        }
        errors.append(failure)

    adapter_names = adapters(args.adapters)
    coverage: dict[str, dict[str, int] | None] = dict.fromkeys(adapter_names)
    for adapter in adapter_names:
        result_path = args.result_dir / f"results-{adapter}.json"
        stderr_path = args.result_dir / f"stderr-{adapter}.log"
        try:
            result: object = json.loads(result_path.read_text(encoding="utf-8"))
            if not isinstance(result, dict):
                raise ValueError("results payload is not a JSON object")
            # Read here so a malformed count is a runner failure, not a crash below.
            passed = int(result.get("passed", 0))
            helpers = int(result.get("harness_passed", 0))
            adapter_failed = int(result.get("failed", 0))
            adapter_checks = int(result.get("num_checks", 0))
            adapter_status = result.get("status")
        except Exception as exc:
            stderr = stderr_path.read_text(encoding="utf-8").strip() if stderr_path.exists() else ""
            record_runner_failure(adapter, stderr or f"Could not read {result_path}: {exc}")
            continue

        merged["passed"] += passed
        merged["harness_passed"] += helpers
        merged["failed"] += int(result.get("failed", 0))
        merged["skipped"] += int(result.get("skipped", 0))
        merged["capability_skipped"] += int(result.get("capability_skipped", 0))
        merged["capability_skips"].extend(result.get("capability_skips", []))
        merged["node_skipped"] += int(result.get("node_skipped", 0))
        merged["node_skips"].extend(result.get("node_skips", []))
        merged["num_checks"] += int(result.get("num_checks", 0))
        errors.extend(result.get("errors", []))

        if (
            adapter_checks > 0
            and passed + helpers + adapter_failed == adapter_checks
            and (adapter_failed or adapter_status == "pass")
        ):
            infra = sum(bool(e.get("infrastructure")) for e in result.get("errors", []) if isinstance(e, dict))
            coverage[adapter] = vector_counts(
                passed,
                adapter_failed,
                infra,
                int(result.get("skipped", 0)),
                int(result.get("node_skipped", 0)),
                int(result.get("capability_skipped", 0)),
                helpers,
            )

        # A readable artifact can still be vacuous or self-inconsistent; do not
        # let it merge into an overall pass without contributing real checks.
        if adapter_checks == 0:
            record_runner_failure(adapter, f"{result_path} reported zero conformance checks")
        elif adapter_status != "pass" and adapter_failed == 0:
            record_runner_failure(
                adapter,
                f"{result_path} reported status {adapter_status!r} but no failing checks",
            )

    write_coverage(VECTOR_TITLE, coverage)
    if not adapter_names:
        record_runner_failure("runner", "No adapters were provided to merge")

    if merged["failed"]:
        merged["status"] = "fail"

    args.output.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    error_text = format_errors(errors)
    output(
        {
            "status": str(merged["status"]),
            "passed": str(merged["passed"]),
            "failed": str(merged["failed"]),
            "total": str(merged["num_checks"]),
            "errors": error_text,
        }
    )
    print(f"Vector status: {merged['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
