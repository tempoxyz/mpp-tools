"""Audit mandatory clauses and table rows in the six supported drafts."""

from __future__ import annotations

import argparse
import json
import re
import shlex
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path

import gap_report as gap
from pydantic import BaseModel, ConfigDict, Field

DRAFTS = frozenset({"core", "intent-charge", "tempo-charge", "tempo-session", "stripe-charge", "transport-mcp"})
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

    # gap_report uses ordinal suffixes for display. Those ordinals move when
    # a duplicate disappears, so only stable IDs can distinguish repeated rules.
    def base_key(rule: gap.Requirement) -> str:
        return re.sub(r"-[0-9]+$", "", rule.fallback_key)

    occurrences = Counter(base_key(rule) for rule in rules if rule.fallback_key)
    ambiguous = {rule.key for rule in mandatory if not rule.req_id and occurrences[base_key(rule)] > 1}
    references = set(ledger.exemptions).union(*ledger.vectors.values(), *(claim.requirements for claim in claims))
    if ambiguous & references:
        raise ValueError(f"Repeated rules need stable IDs: {sorted(ambiguous & references)}")
    sources_count = Counter(claim.source for claim in claims)
    known = {rule.key for rule in rules}
    for claim in claims:
        missing = set(claim.requirements) - known
        if missing:
            raise ValueError(f"{claim.source}: unknown fixture references: {sorted(missing)}")
    for name, ids in ledger.vectors.items():
        if sources_count[name] > 1:
            raise ValueError(f"{name}: ambiguous scenario name")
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


def load_ledger(path: Path) -> Ledger:
    ledger = Ledger.model_validate_json(path.read_bytes())
    # Additional scenario mappings travel with the Tempo fixtures they cite.
    tempo = path.with_name("mandatory-tempo.json")
    if tempo.exists():
        additions = Ledger.model_validate_json(tempo.read_bytes())
        if additions.exemptions or additions.vectors.keys() & ledger.vectors.keys():
            raise ValueError("Tempo supplement must contain only distinct scenario mappings")
        ledger.vectors.update(additions.vectors)
    return ledger


def scoped_claims(claims: list[gap.Claim]) -> list[gap.Claim]:
    """Keep mixed scenarios, but not their IDs for drafts we did not render."""
    scoped = []
    for claim in claims:
        ids = [key for key in claim.requirements if not gap.skipped_draft(key, DRAFTS)]
        if ids:
            scoped.append(replace(claim, requirements=ids))
    return scoped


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
    ledger = load_ledger(LEDGER)
    renderer = gap.checked_renderer(args.specs, args.kramdown_rfc)
    rules, warnings, _, paths = gap.extract_all(args.specs, renderer, drafts=DRAFTS, include_tables=True)
    if missing := DRAFTS - paths.keys():
        raise ValueError(f"Missing mandatory drafts: {sorted(missing)}")
    claims = gap.load_claims(
        pair_scenarios_path=gap.PAIR_SCENARIOS_PATH,
        server_verification_path=gap.SERVER_VERIFICATION_PATH,
        vector_rules=ledger.vectors,
    )
    rows = audit(rules, scoped_claims(claims), ledger, gap.load_capabilities(), warnings)
    totals = Counter(row["status"] for row in rows)
    args.json.write_text(
        json.dumps(
            {
                "specs": gap.git_commit(args.specs),
                "drafts": sorted(DRAFTS),
                "totals": totals,
                "warnings": warnings,
                "rules": rows,
            },
            indent=2,
        )
        + "\n"
    )
    print(dict(totals))
    return int(bool(totals["open"] or warnings))


if __name__ == "__main__":
    raise SystemExit(main())
