"""One local entry point for the same four suite implementations CI uses."""

import argparse
import json
import sys
from pathlib import Path

import flow_runner
import pair_runner
import server_verify_runner
import vector_runner
from harness import discover_adapters, load_vector_file
from results import Result, summary

SUITES = {
    "vectors": vector_runner.main,
    "flow": flow_runner.main,
    "server": server_verify_runner.main,
    "pairs": pair_runner.main,
}


def matching_suites(case: str, suites: list[str]) -> list[str]:
    """A name can occur in multiple suites. Run all matches, never silently pick one."""
    names = {
        "vectors": lambda: (
            s.name for path in vector_runner.discover_vector_files().values() for s in load_vector_file(path).scenarios
        ),
        "flow": lambda: (
            {s.name for s in flow_runner.load_flow_cases() if not s.server_only}
            | {"native_" + name for name in flow_runner.NATIVE_CASES}
        ),
        "server": lambda: (s.name for s in server_verify_runner.load_cases()),
        "pairs": lambda: (s.name for s in pair_runner.load_scenarios()),
    }
    return [suite for suite in suites if case in names[suite]()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", choices=sorted(discover_adapters()))
    parser.add_argument("--suite", choices=SUITES)
    parser.add_argument("--case")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--tempo-node", action="store_true")
    args = parser.parse_args(argv)
    suites = [args.suite] if args.suite else list(SUITES)
    if args.case:
        suites = matching_suites(args.case, suites)
        if not suites:
            parser.error(f"no matching case: {args.case}")

    rows: list[Result] = []
    failed = False
    for suite in suites:
        flags = ["--adapter", args.sdk] if args.sdk else []
        if args.case:
            flags.extend(["--scenario", args.case])
        if suite == "vectors" and args.tempo_node:
            flags.append("--tempo-node")
        try:
            status = SUITES[suite](flags, report=rows)
        except Exception as exc:
            print(f"{suite} setup failed: {exc}", file=sys.stderr)
            rows.append(Result(suite, args.sdk or "all", "setup", "error", "runner"))
            status = 1
        failed |= status != 0
    if args.report:
        args.report.write_text(json.dumps(summary(rows), indent=2) + "\n", encoding="utf-8")
    if not any(r.status in {"pass", "fail", "xfail", "xpass"} for r in rows):
        print("No SDK checks executed for this selection.", file=sys.stderr)
        return 1
    return int(failed or any(r.status in {"error", "fail", "xpass"} for r in rows))


if __name__ == "__main__":
    sys.exit(main())
