"""Audit mandatory clauses and table rows in the six supported drafts."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import replace
from functools import cache, partial
from pathlib import Path

import gap_report as gap
from pydantic import BaseModel, ConfigDict, Field

DRAFTS = frozenset({"core", "intent-charge", "tempo-charge", "tempo-session", "stripe-charge", "transport-mcp"})
MANDATORY = {"MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT"}
RULE_COLUMNS = ("Field", "Type", "Required", "Description")
PRESENCE = {"Yes": True, "REQUIRED": True, "REQUIRED for v2": True, "No": False, "OPTIONAL": False}
# Complete ordered headers of the non-rule tables in the six drafts.
# Never infer a table's meaning from individual labels or example values.
REFERENCE_HEADERS = {
    ("Action", "Description"),
    ("Code", "HTTP", "Description"),
    ("Code", "Name", "Description"),
    ("Condition", "Code", "Description"),
    ("Condition", "Status", "Response"),
    ("Field", "Encoding", "Example"),
    ("Field", "Type", "Description"),
    ("Field", "Type", "Value"),
    ("Field Name", "Status", "Reference"),
    ("Format", "Example", "Description"),
    ("Function", "Caller", "Description"),
    ("Intent", "Applicable Methods", "Description", "Reference"),
    ("Intent", "Description", "Reference"),
    ("Method Identifier", "Description", "Reference"),
    ("Network", "Chain ID", "Contract Address"),
    ("Offset", "Length", "Value"),
    ("Parameter", "Type", "Description"),
    ("Proof Type", "Description", "Example Methods"),
    ("Property", "Value"),
    ("Slot", "Field", "Value"),
    ("Status", "When"),
    ("Stripe parameter", "Description"),
    ("Type", "Length", "Example"),
    ("Type URI", "Description"),
    ("Type URI", "Title", "Status", "Reference"),
    ("Value", "Channel backend", "Description"),
    ("Version", "Bytes 25-31", "Status"),
    ("Version", "Proof fields", "Description"),
}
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
    if tagged := mapped & {rule.req_id for rule in mandatory if rule.req_id}:
        raise ValueError(f"Cite stable IDs in the fixture instead: {sorted(tagged)}")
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
                **({"heading": rule.heading} if rule.heading else {}),
                "sources": sources,
                "exemption": reason,
                "status": "claimed" if sources else "exempt" if reason else "open",
            }
        )
    return rows


def linked_digests(content: dict[str, str], edges: dict[str, set[str]]) -> dict[str, str]:
    """Hash each mutually referencing group once, after the groups it cites."""
    # Iterative Kosaraju: neither link cycles nor long chains recurse.
    reverse: dict[str, list[str]] = {name: [] for name in content}
    for name, targets in edges.items():
        for target in targets:
            reverse[target].append(name)
    seen: set[str] = set()
    order: list[str] = []
    for start in content:
        stack = [(start, False)]
        while stack:
            name, done = stack.pop()
            if done:
                order.append(name)
            elif name not in seen:
                seen.add(name)
                stack.append((name, True))
                stack.extend((node, False) for node in reverse[name])

    result: dict[str, str] = {}
    for start in reversed(order):
        if start in result:
            continue
        group: set[str] = set()
        dependencies: set[str] = set()
        pending = [start]
        while pending:
            name = pending.pop()
            if name in result:
                dependencies.add(name)
            elif name not in group:
                group.add(name)
                pending.extend(edges[name])
        if len(group) == 1 and not dependencies:
            result[start] = content[start]
            continue
        parts = [sorted((name, content[name]) for name in group), sorted((name, result[name]) for name in dependencies)]
        digest = hashlib.sha256(json.dumps(parts).encode()).hexdigest()
        result.update(dict.fromkeys(group, digest))
    return result


def rule_context(
    root: ET.Element,
    parents: dict[ET.Element, ET.Element],
    relative: str,
    draft: str,
    requirements: list[gap.Requirement],
    *,
    specs: Path | None = None,
) -> gap.RuleContext:
    """Bind untagged claims to their XML context during the gap report's normal walk."""
    fingerprints: dict[ET.Element, str] = {}
    local_targets: dict[ET.Element, str] = {}

    def markup(node: ET.Element) -> str:
        """Hash children before their parent, coalescing text across source markers."""
        stack = [(node, False)]
        while stack:
            current, ready = stack.pop()
            if current in fingerprints:
                continue
            if not ready:
                stack.append((current, True))
                stack.extend((item, False) for item in current if gap.is_element(item))
                continue
            parts: list[str] = []
            run = [current.text or ""]
            for item in current:
                if gap.is_element(item):
                    parts.extend(("".join(run), fingerprints[item]))
                    run.clear()
                if item.tail:
                    run.append(item.tail)
            parts.append("".join(run))
            if digest := local_targets.get(current):
                parts.append(digest)
            encoded = json.dumps([current.tag, current.attrib, parts], sort_keys=True).encode()
            fingerprints[current] = hashlib.sha256(encoded).hexdigest()
        return fingerprints[node]

    prefixes: dict[ET.Element, bytes] = {}
    sibling_prose: dict[ET.Element, bytes] = {}

    def prose_sibling(item: ET.Element) -> bool:
        return (
            gap.is_element(item)
            and item.tag not in gap.TABLE_TAGS
            and item.tag not in ("section", "references", "displayreference")
        )

    def prefix(child: ET.Element) -> bytes:
        """Index each sibling list once, preserving mixed text around inline elements."""
        if child not in prefixes:
            parent = parents[child]
            # Source markers can split a text run at any character. Coalesce
            # their tails into the preceding text without changing the XML.
            runs: dict[ET.Element | None, list[str]] = {None: [parent.text or ""]}
            previous = None
            for sibling in parent:
                if gap.is_element(sibling):
                    previous = sibling
                    runs[previous] = []
                if sibling.tail:
                    runs[previous].append(sibling.tail)
            lead = "".join(runs[None]) or None
            seed = json.dumps([parent.tag, parent.attrib, lead], sort_keys=True).encode()
            # A prefix alone cannot distinguish the first of two identical
            # anonymous tables from the survivor after one is removed.
            twins = Counter(markup(item) for item in parent if item.tag in gap.TABLE_TAGS and not item.get("anchor"))
            prose = hashlib.sha256(seed)
            with_tables = prose.copy()
            for item in parent:
                # Only anonymous tables depend on earlier tables for their identity.
                anonymous = item.tag in gap.TABLE_TAGS and not item.get("anchor")
                prefixes[item] = (with_tables if anonymous else prose).digest()
                if anonymous and (copies := twins[markup(item)]) > 1:
                    prefixes[item] += f":copies={copies}".encode()
                if gap.is_element(item) and item.tag not in ("section", "references", "displayreference"):
                    token = b"\0element:" + markup(item).encode()
                    with_tables.update(token)
                    if prose_sibling(item):
                        prose.update(token)
                text = "".join(runs.get(item, []))
                if text.strip():
                    tail = b"\0tail:" + text.encode()
                    prose.update(tail)
                    with_tables.update(tail)
            # Qualifiers may follow a table or its enclosing block. Keep
            # the final prose digest as well as the positional prefix.
            sibling_prose[parent] = prose.digest()
        return prefixes[child]

    ancestors: dict[ET.Element, bytes] = {}

    @cache
    def has_document_prose(container: ET.Element) -> bool:
        return container.tag in ("middle", "back", "rfc") and any(item.tag in gap.BLOCK_TAGS for item in container)

    def block_context(block: ET.Element) -> str:
        """Share each enclosing path across its descendants, excluding the block itself."""
        path = []
        node = block
        while node not in ancestors:
            parent = parents.get(node)
            # Direct tables in a fragment still need their surrounding prose.
            if parent is None or (
                parent.tag in ("middle", "front", "back", "rfc")
                and node.tag in ("section", "abstract", "note", "middle", "front", "back")
                and not has_document_prose(parent)
            ):
                ancestors[node] = b""
                break
            path.append(node)
            node = parent

        for child in reversed(path):
            parent = parents[child]
            context = [prefix(child), sibling_prose[parent]]
            if ancestors[parent]:
                context.append(ancestors[parent])
            ancestors[child] = hashlib.sha256(b"\0".join(context)).digest()

        content = markup(block).encode()
        if ancestors[block]:
            content += b"\0" + ancestors[block]
        return hashlib.sha256(content).hexdigest()

    prose_contexts: dict[ET.Element, str] = {}

    def prose_scope(block: ET.Element) -> ET.Element:
        while block in parents and block.tag not in ("section", "abstract", "note", "middle", "back"):
            block = parents[block]
        return block

    def prose_context(element: ET.Element) -> str:
        # The meaning of a paragraph can depend on a following list, a term
        # or inline markup. Bind untagged prose to its entire enclosing section.
        block = prose_scope(element)
        if block not in prose_contexts:
            prose_contexts[block] = block_context(block)
        # Same visible label, different link targets within this section.
        return prose_contexts[block] + markup(element)

    # Renderer line markers locate sections, not individual tables.
    source = gap.SourceLines((specs / relative).read_text(encoding="utf-8")) if specs else None

    @cache
    def table_group(parent: ET.Element) -> str:
        # Fields can delegate to other tables or subsections without explicit links.
        parts = [markup(item) for item in parent if item.tag in gap.TABLE_TAGS or item.tag == "section"]
        return hashlib.sha256("".join(parts).encode()).hexdigest() if len(parts) > 1 else ""

    def count_table(table: ET.Element, section: str, pi_line: int) -> int:
        """Only field tables carry mandatory rows in the six drafts."""
        headers = table.findall("ttcol")
        names = tuple(gap.normalize(gap.inline_text(h)[0]) for h in headers)
        if source:
            pi_line = source.locate(" ".join(names), pi_line)
        error = ValueError(f"line {pi_line}: unsupported mandatory table; expected {' | '.join(RULE_COLUMNS)}")
        cells = table.findall("c")
        if (
            table.tag != "texttable"
            or MANDATORY.intersection(gap.keywords_in(table.get("title", "")))
            or not headers
            or not cells
            or len(cells) % len(headers)
            or list(table) != headers + cells
            or (table.text or "").strip()
            or any((child.tail or "").strip() for child in table)
            or any(n is not c and n.tag not in gap.SPAN_TAGS for c in table for n in c.iter())
        ):
            raise error
        if names in REFERENCE_HEADERS:
            if any(MANDATORY.intersection(gap.keywords_in(gap.inline_text(cell)[1])) for cell in cells):
                raise error
            return 0
        if names != RULE_COLUMNS or table.get("title") or parents.get(table) is not prose_scope(table):
            raise error
        context = block_context(table) + table_group(parents[table])
        count = 0
        for position, start in enumerate(range(0, len(cells), 4), 1):
            elements = cells[start : start + 4]
            answer = gap.normalize(gap.inline_text(elements[2])[0])
            if answer not in PRESENCE:
                raise error
            keywords = set(gap.keywords_in(" ".join(gap.inline_text(cell)[1] for cell in elements)))
            if PRESENCE[answer]:
                keywords.add("REQUIRED")
            if keywords:
                count += 1
                text = gap.normalize(" | ".join(gap.inline_text(cell)[0] for cell in elements))
                identity = json.dumps([context, position, [markup(cell) for cell in elements]])
                digest = hashlib.sha256(identity.encode()).hexdigest()[:12]
                requirements.append(
                    gap.Requirement(
                        draft=draft,
                        file=relative,
                        line=pi_line,
                        section=section,
                        text=text,
                        keywords=sorted(keywords),
                        fallback_key=f"{draft}#{section}:table:{digest}",
                        heading=" | ".join(RULE_COLUMNS),
                    )
                )
        return count

    # Collect only resolved local links. An ambiguous destination cannot
    # safely carry forward a claim made against either copy.
    anchors: dict[str, ET.Element] = {}
    duplicates: set[str] = set()
    for item in root.iter():
        if anchor := item.get("anchor"):
            if anchor in anchors:
                duplicates.add(anchor)
            anchors[anchor] = item
    links: dict[ET.Element, str] = {}
    for ref in root.iter():
        target = ref.get("target", "")
        if ref.tag == "eref" and target.startswith("#"):
            target = urllib.parse.unquote(target[1:])
        elif ref.tag != "xref":
            continue
        if target in duplicates:
            raise ValueError(f"{relative}: duplicate local link target {target}")
        if target in anchors:
            links[ref] = target

    # A citation depends on its own entry, not neighboring bibliography
    # entries. Local rules also depend on their enclosing qualifiers.
    set_of_targets = set(links.values())
    # An anchored prose rule can delegate its content to the following
    # table. Include the same enclosing scope as a direct prose rule.
    for name in set_of_targets:
        item = anchors[name]
        if item.tag in gap.BLOCK_TAGS or item.tag in gap.SPAN_TAGS:
            anchors[name] = prose_scope(item)
    content = {
        name: markup(item) if item.tag in ("reference", "referencegroup") else block_context(item)
        for name, item in anchors.items()
        if name in set_of_targets
    }
    # Serialize shared link sets as graph nodes rather than copying every
    # qualifier's links into each descendant. NUL cannot occur in an XML ID.
    edges: dict[str, set[str]] = {name: set() for name in content}

    def bundle(deps: set[str]) -> str:
        if not deps:
            return ""
        if len(deps) == 1:
            return next(iter(deps))
        key = "\0" + hashlib.sha256(json.dumps(sorted(deps)).encode()).hexdigest()
        edges[key] = deps
        content[key] = key
        return key

    # Track the links inside each subtree, even when its enclosing
    # paragraph has no anchor of its own.
    inside: dict[ET.Element, str] = {}
    for item in reversed(list(root.iter())):
        deps = {inside[child] for child in item if inside[child]}
        if item in links:
            deps.add(links[item])
        inside[item] = bundle(deps)

    # Mirror block_context's parent boundaries and prefix's prose filter.
    # All children share the same sibling prose. Only anonymous tables
    # also depend on earlier tables in that group.
    scopes: dict[ET.Element, str] = {}
    for item in root.iter():
        if item not in sibling_prose:
            continue
        prose_links = {inside[child] for child in item if inside[child] and prose_sibling(child)}
        if inherited_scope := scopes.get(item):
            prose_links.add(inherited_scope)
        shared = bundle(prose_links)
        previous = shared
        for child in item:
            anonymous = child.tag in gap.TABLE_TAGS and not child.get("anchor")
            if ancestors.get(child):
                scopes[child] = previous if anonymous else shared
            if child.tag in gap.TABLE_TAGS and inside[child]:
                previous = bundle({previous, inside[child]} - {""})

    for name in set_of_targets:
        item = anchors[name]
        if inside[item]:
            edges[name].add(inside[item])
        if item.tag not in ("reference", "referencegroup") and scopes.get(item):
            edges[name].add(scopes[item])
    digests = linked_digests(content, edges)
    local_targets = {ref: digests[name] for ref, name in links.items()}
    # The first pass used unresolved links in both markup and its surrounding
    # prose. Rebuild all dependent caches with the frozen target contexts.
    fingerprints.clear()
    prefixes.clear()
    sibling_prose.clear()
    ancestors.clear()
    return gap.RuleContext(prose_context, count_table)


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
    ledger = Ledger.model_validate_json(LEDGER.read_bytes())
    renderer = gap.checked_renderer(args.specs, args.kramdown_rfc, DRAFTS)
    rules, warnings, _, paths = gap.extract_all(
        args.specs, renderer, drafts=DRAFTS, context_factory=partial(rule_context, specs=args.specs)
    )
    if missing := DRAFTS - paths.keys():
        raise ValueError(f"Missing mandatory drafts: {sorted(missing)}")
    claims = gap.load_claims(
        pair_scenarios_path=gap.PAIR_SCENARIOS_PATH,
        server_verification_path=gap.SERVER_VERIFICATION_PATH,
        vector_rules=ledger.vectors,
    )
    rows = audit(rules, scoped_claims(claims), ledger, gap.load_capabilities(), warnings)
    totals = Counter(row["status"] for row in rows)
    report = json.dumps(
        {
            "specs": gap.git_commit(args.specs),
            "drafts": sorted(DRAFTS),
            "totals": totals,
            "warnings": warnings,
            "rules": rows,
        },
        indent=2,
    )
    # Publish the complete report in one rename, without truncating an existing target.
    with tempfile.TemporaryDirectory(dir=args.json.parent) as directory:
        output = Path(directory) / "report.json"
        output.write_text(report + "\n", encoding="utf-8")
        output.replace(args.json)
    print(dict(totals))
    return int(bool(totals["open"] or warnings))


if __name__ == "__main__":
    raise SystemExit(main())
