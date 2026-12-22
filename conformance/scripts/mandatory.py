"""Audit every mandatory clause, including table rows, without inheriting broad exclusions."""

from __future__ import annotations

import argparse
import json
import shlex
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path

import gap_report as gap
from pydantic import BaseModel, ConfigDict, Field

MANDATORY = {"MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT"}
LEDGER = Path(__file__).resolve().parents[1] / "mandatory.json"


class Ledger(BaseModel):
    """Supplement explicit fixture IDs with untagged rules and individual exemptions."""

    model_config = ConfigDict(extra="forbid", strict=True)
    vectors: dict[str, list[str]]
    exemptions: dict[str, str] = Field(default_factory=dict)


def audit(
    rules: list[gap.Requirement],
    claims: list[gap.Claim],
    ledger: Ledger,
    adapters: Mapping[str, Sequence[str]],
    warnings: list[str] | None = None,
) -> list[dict[str, object]]:
    """Require a runnable source or an explicit reason; missing support stays open."""
    mandatory = [rule for rule in rules if MANDATORY.intersection(rule.keywords)]
    counts = Counter(rule.key for rule in mandatory)
    keys = set(counts)
    invalid = [
        f"{r.file}:{r.line}: {r.key} ({r.id_problem or 'duplicate key'})"
        for r in mandatory
        if counts[r.key] > 1 or r.id_problem
    ]
    if invalid:
        raise ValueError("Invalid mandatory rules: " + "; ".join(invalid))
    known = {rule.key for rule in rules}
    for claim in claims:
        missing = set(claim.requirements) - known
        if missing:
            raise ValueError(f"{claim.source}: unknown fixture references: {sorted(missing)}")
    for name, ids in ledger.vectors.items():
        if not ids or len(set(ids)) != len(ids):
            raise ValueError(f"{name}: expected a nonempty list of unique requirements")
    stale = set(ledger.vectors) - {claim.source for claim in claims}
    if stale:
        raise ValueError(f"Unknown scenarios: {sorted(stale)}")
    mapped = {key for ids in ledger.vectors.values() for key in ids}
    unknown = (mapped | ledger.exemptions.keys()) - keys
    if unknown:
        raise ValueError(f"Unknown mandatory rules: {sorted(unknown)}")
    evidence: dict[str, dict[str, list[str]]] = defaultdict(dict)
    unresolved: set[str] = set()
    if warnings is None:
        warnings = []
    version = gap.version_checker(warnings, gap.pinned_version, unresolved)
    for claim in claims:
        if gap.rejected_by_runner(claim, warnings):
            continue
        targets = (
            ["reference server"]
            if claim.flow_mode == "raw_http"
            else [name for name, ops in sorted(adapters.items()) if gap.claim_applies(claim, name, ops, version)]
        )
        if not targets:
            continue
        for key in claim.requirements:
            evidence[key][claim.source] = targets
    if unresolved:
        raise ValueError(f"Cannot resolve adapter versions: {sorted(unresolved)}")
    rows: list[dict[str, object]] = []
    for rule in mandatory:
        sources = evidence.get(rule.key, {})
        reason = ledger.exemptions.get(rule.key)
        if reason is not None and (sources or not reason.strip()):
            raise ValueError(f"{rule.key}: exemption must have a reason and no runnable claim")
        rows.append(
            {
                "key": rule.key,
                "draft": rule.draft,
                "section": rule.section,
                "file": rule.file,
                "text": rule.text,
                "sources": sources,
                "exemption": reason,
                "status": "claimed" if sources else "exempt" if reason else "open",
            }
        )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--specs", type=Path, required=True)
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--kramdown-rfc", type=shlex.split, help="renderer command, as in gap_report.py")
    args = parser.parse_args()
    try:
        return run(args)
    except (OSError, ValueError) as error:
        parser.error(str(error))


def run(args: argparse.Namespace) -> int:
    ledger = Ledger.model_validate_json(LEDGER.read_bytes())
    renderer = gap.checked_renderer(args.specs, args.kramdown_rfc)
    rules, warnings, _, _ = gap.extract_all(args.specs, renderer, include_tables=True)
    claims = gap.load_claims(
        pair_scenarios_path=gap.PAIR_SCENARIOS_PATH,
        server_verification_path=gap.SERVER_VERIFICATION_PATH,
        vector_rules=ledger.vectors,
    )
    rows = audit(rules, claims, ledger, gap.load_capabilities(), warnings)
    totals = Counter(row["status"] for row in rows)
    args.json.write_text(
        json.dumps(
            {"specs": gap.git_commit(args.specs), "totals": totals, "warnings": warnings, "rules": rows}, indent=2
        )
        + "\n"
    )
    print(dict(totals))
    return int(bool(totals["open"] or warnings))


if __name__ == "__main__":
    raise SystemExit(main())
