"""Advisory SDK execution summaries, independent of conformance decisions."""

import os
import re
import sys
from pathlib import Path


def write_coverage(suite: str, rows: dict[str, dict[str, int] | None]) -> None:
    """Only render fixed counters and SDK names, never test output."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path or not rows or os.environ.get("MPP_COVERAGE") != "1":
        return
    columns = list(dict.fromkeys(key for counts in rows.values() if counts for key in counts))
    lines = [f"### {suite}", ""]
    if columns:
        lines.extend(["| SDK | " + " | ".join(columns) + " |", "| --- |" + " ---: |" * len(columns)])
    missing = []
    for sdk, counts in rows.items():
        name = sdk if re.fullmatch(r"[a-z0-9_-]+(?: → [a-z0-9_-]+)?", sdk) else "unknown"
        if counts is None:
            missing.append(name)
        else:
            lines.append(f"| {name} | " + " | ".join(str(counts.get(key, 0)) for key in columns) + " |")
    if missing:
        lines.extend(["", "No usable results: " + ", ".join(missing)])
    try:
        with Path(path).open("a", encoding="utf-8") as out:
            print("\n".join(lines), file=out)
    except OSError:
        print("Could not append SDK coverage summary", file=sys.stderr)


VECTOR_TITLE = "Vectors · skips and unsupported count scenarios, not checks"


def vector_counts(
    passed: int, failed: int, infra: int, version: int, node: int, unsupported: int, helpers: int = 0
) -> dict[str, int] | None:
    """Infrastructure failures are not failed assertions."""
    if min(passed, failed - infra, infra, version, node, unsupported) < 0:
        return None
    return {
        "Passed checks": passed,
        **({"Harness only": helpers} if helpers else {}),
        "Failed checks": failed - infra,
        "Setup errors": infra,
        "Version skips": version,
        "Node skips": node,
        "Unsupported": unsupported,
    }
