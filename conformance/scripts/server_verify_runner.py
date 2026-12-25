#!/usr/bin/env python3
"""Server verification conformance runner."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ci_coverage import write_coverage
from harness import (
    AdapterClient,
    AdapterConfig,
    build_adapter,
    discover_adapters,
    load_model,
)
from models import ServerVerificationCase, ServerVerificationFile
from results import Result, compute_diff, verdict
from sdk_version import installed_version
from version_constraints import matches_constraint

SCRIPT_DIR = Path(__file__).parent
CONFORMANCE_DIR = SCRIPT_DIR.parent
CASE_FILE = CONFORMANCE_DIR / "server-verification" / "cases.json"


@dataclass(frozen=True, slots=True)
class RunResult:
    """The outcome of one server verification case on one adapter."""

    adapter: str
    name: str
    passed: bool
    error: str | None = None


def load_cases(path: Path = CASE_FILE) -> list[ServerVerificationCase]:
    """Load the server verification cases, rejecting duplicate names."""
    cases = load_model(path, "server-verification-cases.schema.json", ServerVerificationFile).cases
    seen: set[str] = set()
    for case in cases:
        name = case.name
        if name in seen:
            raise ValueError(f"{path} contains duplicate server verification case name: {name}")
        seen.add(name)
    return cases


def selected_adapters(name: str, adapters: dict[str, AdapterConfig]) -> list[str]:
    if name != "all":
        return [name]
    selected = [
        adapter_name for adapter_name, adapter in sorted(adapters.items()) if "server.verify" in adapter.capabilities
    ]
    if not selected:
        raise RuntimeError("No adapters declare server.verify")
    return selected


def guard_no_results(results: list[RunResult], adapter: str) -> None:
    """An empty result set must fail: zero executed checks is not conformance."""
    if not results:
        results.append(
            RunResult(
                adapter=adapter,
                name="no-checks",
                passed=False,
                error="No server verification checks were executed",
            )
        )


def version_skip(case: ServerVerificationCase, adapter: str, resolve_version: Callable[[], str]) -> str | None:
    """Why case does not apply to adapter's installed SDK version, or None when it applies."""
    expression = next((value for name, value in (case.sdk_versions or {}).items() if name == adapter), None)
    if expression is None:
        return None
    version = resolve_version()
    if matches_constraint(version, expression):
        return None
    return f"{adapter}@{version} does not satisfy {expression}"


def run_adapter(
    adapter: AdapterConfig,
    cases: list[ServerVerificationCase],
    version_resolver: Callable[[str], str] = installed_version,
) -> tuple[list[RunResult], list[str]]:
    """Run every case that applies to adapter; returns the results and the skipped cases' reasons."""
    build_error = build_adapter(adapter)
    if build_error:
        raise RuntimeError(build_error)

    client = AdapterClient(adapter)
    results: list[RunResult] = []
    skips: list[str] = []
    versions: dict[str, str] = {}

    def resolve_version() -> str:
        if adapter.name not in versions:
            versions[adapter.name] = version_resolver(adapter.name)
        return versions[adapter.name]

    for case in cases:
        name = case.name
        skip = version_skip(case, adapter.name, resolve_version)
        if skip is not None:
            skips.append(f"{name}: {skip}")
            continue
        try:
            response = client.call(
                "server.verify",
                case.input,
                context={"caseName": name},
            )
        except Exception as exc:
            # Schema-validation failures raise out of call(); keep them scoped
            # to the case instead of aborting the adapter's remaining cases.
            results.append(
                RunResult(
                    adapter=adapter.name,
                    name=name,
                    passed=False,
                    error=str(exc),
                )
            )
            continue
        if not response["ok"]:
            error = response["error"]
            results.append(
                RunResult(
                    adapter=adapter.name,
                    name=name,
                    passed=False,
                    error=str(error["message"] or error),
                )
            )
            continue

        diff = compute_diff(case.expected, response["value"])
        results.append(RunResult(adapter=adapter.name, name=name, passed=diff == "", error=diff or None))
    return results, skips


def main(argv: list[str] | None = None, *, report: list[Result] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run server verification conformance tests")
    parser.add_argument("--adapter", default="all")
    parser.add_argument("--scenario", help="Run one exact case name")
    args = parser.parse_args(argv)

    adapters = discover_adapters()
    cases = load_cases()
    if args.scenario:
        cases = [c for c in cases if c.name == args.scenario]
        if not cases:
            parser.error(f"Unknown server case: {args.scenario}")
    results: list[RunResult] = []

    try:
        adapter_names = selected_adapters(args.adapter, adapters)
        if report is not None:
            for name, config in adapters.items():
                if args.adapter in ("all", name) and "server.verify" not in config.capabilities:
                    report.extend(Result("server", name, c.name, "unsupported", "server.verify") for c in cases)
        if args.adapter in adapters and "server.verify" not in adapters[args.adapter].capabilities:
            print(f"{args.adapter} does not support server.verify")
            return 0 if report is not None else 1
    except Exception as exc:
        results.append(RunResult(adapter=args.adapter, name="adapter-selection", passed=False, error=str(exc)))
        adapter_names = []

    coverage: dict[str, dict[str, int] | None] = dict.fromkeys(adapter_names)
    if args.adapter == "all":
        for name, config in adapters.items():
            if "server.verify" not in config.capabilities:
                coverage[name] = {"Unsupported": len(cases)}
    for adapter_name in adapter_names:
        adapter = adapters.get(adapter_name)
        if adapter is None:
            results.append(RunResult(adapter=adapter_name, name="adapter-run", passed=False, error="Unknown adapter"))
            continue
        print(f"Running {adapter_name} server verification...", end="", flush=True)
        try:
            adapter_results, skips = run_adapter(adapter, cases)
            results.extend(adapter_results)
            if report is not None:
                report.extend(
                    Result("server", adapter_name, reason.split(": ", 1)[0], "skip", "server.verify", "version")
                    for reason in skips
                )
            failed = sum(1 for result in adapter_results if not result.passed)
            coverage[adapter_name] = {
                "Passed": len(adapter_results) - failed,
                "Failed": failed,
                "Version skips": len(skips),
            }
            print(" ok" if failed == 0 else " failed", end="")
            print(f" ({len(skips)} skipped by sdkVersions)" if skips else "")
            for skip in skips:
                print(f"  skipped {skip}")
        except Exception as exc:
            print(" failed")
            results.append(RunResult(adapter=adapter_name, name="adapter-run", passed=False, error=str(exc)))

    write_coverage("Server verification", coverage)
    guard_no_results(results, args.adapter)
    if report is not None:
        for result in results:
            report.append(
                Result(
                    "server",
                    result.adapter,
                    result.name,
                    verdict(
                        result.passed, infrastructure=result.name in {"adapter-selection", "adapter-run", "no-checks"}
                    ),
                    "server.verify",
                )
            )

    passed = sum(1 for result in results if result.passed)
    failed = sum(1 for result in results if not result.passed)
    total = len(results)

    print("")
    print("-" * 60)
    if failed:
        print(f"FAILED: {passed} passed, {failed} failed, {total} total")
        print("")
        print("Failures:")
        print("")
        for index, result in enumerate((result for result in results if not result.passed), start=1):
            print(f"  {index}) {result.adapter}::{result.name}")
            if result.error:
                for line in result.error.split("\n"):
                    print(f"       {line}")
            print("")
        return 1

    print(f"PASSED: {passed} passed, {total} total")
    return 0


if __name__ == "__main__":
    sys.exit(main())
