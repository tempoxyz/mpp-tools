"""Render advisory evidence labels without changing mandatory audit status."""

import json
import re
import sys
from collections import Counter
from pathlib import Path

LABELS = {
    "req-core-068": "Deployment",
    "req-core-084": "Deployment",
    "req-stripe-charge-016": "Deployment",
    "req-stripe-charge-020": "Deployment",
    "tempo-session#dos-mitigation:521d5d5c": "Deployment",
    "transport-mcp#credential-confidentiality:c4c3f868": "Deployment",
    "transport-mcp#transport-security:fb9a94ce": "Deployment",
    "req-core-058": "Documentation",
    "req-intent-charge-006": "Documentation",
    "tempo-session#request-idempotency:1b1298d0": "Documentation",
    "req-core-021": "Pending spec",
    "tempo-session#access-control:0163caca": "Pending spec",
    "tempo-session#idempotency:17d9655d": "Pending spec",
    "tempo-session#idempotency:619ca074": "Pending spec",
    "tempo-session#topup-payload:a3bf53f5": "Pending spec",
    "tempo-session#voucher-verification:42bc7280": "Pending spec",
    "transport-mcp#capability-advertisement:71675e74": "Pending spec",
    "transport-mcp#error-code-mapping:63087a49": "Pending spec",
}


def summary(report: dict) -> str:
    """List outstanding rules and reconcile the counts before publishing them."""
    groups: dict[str, list[str]] = {name: [] for name in ("SDK", "Deployment", "Documentation", "Pending spec")}
    rows = report["rules"]
    keys = {row["key"] for row in rows}
    counts = Counter(row["status"] for row in rows)
    if len(keys) != len(rows) or counts != report["totals"] or counts.keys() - {"claimed", "open", "exempt"}:
        raise ValueError("Inconsistent mandatory report")
    if LABELS.keys() - keys:
        raise ValueError("Stale mandatory evidence labels")
    for row in rows:
        if row["status"] == "open":
            key = row["key"]
            if not re.fullmatch(r"[a-zA-Z0-9_:#.-]+", key):
                raise ValueError("Unexpected rule key")
            groups[LABELS.get(key, "SDK")].append(f"`{key}`")
    lines = [
        "## Mandatory rules (six drafts, advisory)",
        "",
        f"{len(rows)} total · {counts['claimed']} linked · {counts['exempt']} exempt · {counts['open']} open · Warnings: {len(report['warnings'])}",
        "",
        "Linked means a test cites the rule, not that all SDKs pass it.",
        "",
        "| Evidence needed | Open | Rules |",
        "| --- | ---: | --- |",
    ]
    for name, items in groups.items():
        lines.append(f"| {name} | {len(items)} | {', '.join(sorted(items)) or '—'} |")
    return "\n".join(lines)


if __name__ == "__main__":
    print(summary(json.loads(Path(sys.argv[1]).read_text())))
