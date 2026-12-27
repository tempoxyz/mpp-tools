"""One local entry point for the MPP conformance scenarios."""

import argparse
import json
import os
import sys
from pathlib import Path

import flow_runner
import pair_runner
import server_verify_runner
import settlement
import vector_runner
from harness import discover_adapters, load_vector_file
from results import Result, summary


def server_suite(flags: list[str], *, report: list[Result]) -> int:
    """Route reference-only probes separately from adapter server.verify cases."""
    case = flags[flags.index("--scenario") + 1] if "--scenario" in flags else None
    sdk = flags[flags.index("--adapter") + 1] if "--adapter" in flags else "all"
    probes = {c.name for c in flow_runner.load_flow_cases() if c.server_probe}
    if case in probes and sdk not in ("typescript", "all"):
        report.append(Result("server", sdk, case, "unsupported", "server-probe"))
        return 1
    status = 0
    if case is None or case not in probes:
        status = server_verify_runner.main(flags, report=report)
    if sdk in ("typescript", "all") and (not case or case in probes):
        status |= flow_runner.main([*flags, "--group", "probes"], report=report)
    return status


SUITES = {
    "vectors": vector_runner.main,
    "flow": flow_runner.main,
    "server": server_suite,
    "pairs": pair_runner.main,
    "settlement": settlement.main,
}


def matching_suites(case: str, suites: list[str]) -> list[str]:
    """A name can occur in multiple suites. Run all matches, never silently pick one."""
    names = {
        "vectors": lambda: (
            s.name for path in vector_runner.discover_vector_files().values() for s in load_vector_file(path).scenarios
        ),
        "flow": lambda: (s.name for s in flow_runner.load_flow_cases() if s.client_flow and not s.server_only),
        "server": lambda: (
            {s.name for s in server_verify_runner.load_cases()}
            | {s.name for s in flow_runner.load_flow_cases() if s.server_probe}
        ),
        "settlement": lambda: ("settle_" + m for m in settlement.MODES),
        "pairs": lambda: (s.name for s in pair_runner.load_scenarios()),
    }
    return [suite for suite in suites if case in names[suite]()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", choices=sorted(discover_adapters()))
    parser.add_argument("--suite", choices=[*SUITES, "payments"])
    parser.add_argument("--case")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--tempo-node", action="store_true")
    args = parser.parse_args(argv)
    if args.suite == "payments":
        suites = ["flow", "pairs", "settlement"]
    elif args.suite:
        suites = [args.suite]
    else:
        local_node = args.tempo_node and not os.environ.get("TEMPO_RPC_URL")
        if args.tempo_node and not local_node and not args.case:
            print(
                "External RPC selected: settlement requires an isolated Docker node; unset TEMPO_RPC_URL to include it.",
                file=sys.stderr,
            )
        suites = [s for s in SUITES if s != "settlement" or local_node or args.case]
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
        if suite == "flow":
            flags.extend(["--group", "clients"])
        if suite == "vectors" and args.tempo_node:
            flags.append("--tempo-node")
        try:
            status = SUITES[suite](flags, report=rows)
        except Exception as exc:
            reason = str(exc) if isinstance(exc, settlement.Mismatch) else type(exc).__name__
            print(f"{suite} setup failed: {reason}", file=sys.stderr)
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
