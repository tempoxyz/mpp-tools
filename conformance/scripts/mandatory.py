"""Audit mandatory clauses and table rows in the six supported drafts."""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import re
import shlex
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from functools import cache
from itertools import groupby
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


def interval_lookup(spans: Iterable[tuple[int, int]]) -> Callable[[int, int], bool]:
    """Index half-open column intervals without expanding their widths."""
    pairs = list(spans)
    starts = sorted(left for left, _ in pairs)
    ends = sorted(right for _, right in pairs)

    def overlaps(left: int, right: int) -> bool:
        # More spans started before right than finished by left.
        return bisect_left(starts, right) > bisect_right(ends, left)

    return overlaps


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


def cell_text(cell: ET.Element) -> tuple[str, str]:
    """Keep nested v3 paragraphs and list items in both the row key and keyword scan."""
    parts = []
    pending = list(reversed(gap.inline_items(cell)))
    while pending:
        item = pending.pop()
        if isinstance(item, tuple):
            parts.append(item)
        elif item.tag == "figure":
            # Match standalone figures: include surrounding prose but not captions or art.
            pending.extend(child for child in reversed(item) if child.tag in ("preamble", "postamble"))
        elif item.tag not in gap.CODE_TAGS and item.tag not in gap.TABLE_TAGS:
            pending.extend(reversed(gap.inline_items(item)))
    return " ".join(text for text, _ in parts), " ".join(prose for _, prose in parts)


def rule_context(
    root: ET.Element,
    parents: dict[ET.Element, ET.Element],
    relative: str,
    draft: str,
    requirements: list[gap.Requirement],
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

    def column_starts(physical_rows: list[ET.Element]) -> dict[ET.Element, int]:
        """Locate cells by logical column without expanding large span counts."""
        starts: dict[ET.Element, int] = {}
        # Use the same row boundaries as the inheritance pass, including
        # fragments whose tr children are not wrapped in a tbody.
        for _, group_rows in groupby(physical_rows, key=parents.__getitem__):
            # Each expired span returns a free interval. Take the leftmost
            # interval instead of walking past every live span on each row.
            # Each cell releases at most one interval, and each heap entry
            # is consumed once, even for a wide colspan across many holes.
            releases: dict[int, list[tuple[int, int]]] = {}
            free: list[tuple[int, int]] = []
            frontier = 0
            for number, row in enumerate(group_rows):
                for interval in releases.pop(number, []):
                    heapq.heappush(free, interval)
                for cell in row:
                    if not gap.is_element(cell):
                        continue
                    column = free[0][0] if free else frontier
                    starts[cell] = column
                    end = column + max(1, int(cell.get("colspan", "1")))
                    cursor = column
                    while free and free[0][0] < end:
                        left, right = heapq.heappop(free)
                        if left != cursor:
                            raise ValueError("colspan overlaps an active rowspan")
                        if right > end:
                            heapq.heappush(free, (end, right))
                        cursor = right
                    if cursor < end and cursor != frontier:
                        raise ValueError("colspan overlaps an active rowspan")
                    frontier = max(frontier, end)
                    height = max(1, int(cell.get("rowspan", "1")))
                    releases.setdefault(number + height, []).append((column, end))
        return starts

    # In a presence answer these words describe an absence or a past rule,
    # not an additional obligation. Keep unrelated keywords in the same cell.
    inactive_presence = re.compile(
        r"\b(?:not|never|formerly|previously|no longer|no more)\s+"
        r"(?:(?:strictly|currently|explicitly|actually|presently|otherwise|normally|generally|usually|ordinarily|necessarily|yet)\s+)*"
        r"(?:required|mandatory)\b",
        re.I,
    )

    def presence_label(cell: ET.Element) -> bool:
        label = gap.normalize(cell_text(cell)[1]).rstrip("?: ").strip()
        return bool(re.fullmatch(r"REQUIRED(?: ?\(.+\)| (?:for|when|if|in|on) .+)?", label))

    def field_label(cell: ET.Element) -> bool:
        return gap.normalize(cell_text(cell)[1]).casefold() in {
            "field",
            "parameter",
            "name",
            "property",
            "header",
            "member",
            "key",
            "claim",
        }

    def caption_field(cell: ET.Element) -> bool:
        return field_label(cell) and gap.normalize(cell_text(cell)[1]).istitle()

    def count_table(table: ET.Element, section: str, pi_line: int) -> int:
        """Classify each caption's answers separately, but walk rowspans across the whole table."""

        def presence_value(cell: ET.Element) -> str:
            # A leading code token can be the answer itself. A literal inside
            # its explanation is not a new exception or affirmative branch.
            text, prose = read_cell(cell)
            leading = re.match(
                r"\s*`(yes|no|true|false|required|mandatory|optional|n/a|none|never|not applicable)`", text, re.I
            )
            if leading:
                prose = leading[1] + " " + prose
            elif (literal := re.match(r"\s*`([^`]+)`", text)) and (
                literal[1].strip() in {"-", "\u2013", "—"} or inactive_presence.fullmatch(literal[1].strip())
            ):
                prose = "no " + prose
            return gap.normalize(prose).casefold() or ("literal" if text.strip() else "")

        answer = re.compile(
            r"^(yes|true|required|mandatory|no|false|optional)(?:$| (?:if|when|for|in|unless|except)(?: |$)| ?[;,(.:/\u2013\u2014-])",
        )
        starts: dict[ET.Element, int] = {}

        def bounds(cell: ET.Element) -> tuple[int, int]:
            left = starts[cell]
            return left, left + max(1, int(cell.get("colspan", "1")))

        def marked_caption(cells: list[ET.Element]) -> bool:
            # An explicit heading can name the field column in the draft's own terms.
            return any(c.tag == "th" and presence_label(c) for c in cells) and any(
                c.tag == "th" and not presence_label(c) and read_cell(c)[1].strip() for c in cells
            )

        physical_rows: list[ET.Element] = []
        boundaries = [0]
        body_headers: dict[int, list[ET.Element]] = {}
        if table.tag == "texttable":
            headers = table.findall("ttcol")
            cells = table.findall("c")
            width = max(1, len(headers))
            rows = [headers] + [cells[i : i + width] for i in range(0, len(cells), width)]
            read_cell = gap.inline_text
            starts = {cell: index for row in rows for index, cell in enumerate(row)}
        else:
            physical_rows = [row for group in table for row in ([group] if group.tag == "tr" else group.findall("tr"))]
            rows = [[cell for cell in row if gap.is_element(cell)] for row in physical_rows]
            read_cell = cache(cell_text)
            starts = column_starts(physical_rows)
            headers = [
                c for row, cells in zip(physical_rows, rows, strict=True) if parents[row].tag == "thead" for c in cells
            ]
            has_layout = any(presence_label(c) for c in headers)
            # A body caption can put Field beside a group title and REQUIRED
            # on the next line. Keep the stub until its rowspan ends.
            stub: ET.Element | None = None
            stub_end = 0
            for index, cells in enumerate(rows):
                if parents[physical_rows[index]].tag not in ("tbody", "table"):
                    continue
                if stub is not None and (
                    index >= stub_end or parents[parents[stub]] is not parents[physical_rows[index]]
                ):
                    stub = None
                if stub is not None and any(c.tag == "th" and presence_label(c) for c in cells):
                    cells = [stub, *cells]
                for cell in rows[index]:
                    if cell.tag == "th" and caption_field(cell) and int(cell.get("rowspan", "1")) > 1:
                        stub = cell
                        stub_end = index + int(cell.get("rowspan", "1"))
                # A marked answer beside a data field such as "name" is not a new caption.
                fields = [c for c in cells if field_label(c)]
                captions = [c for c in cells if presence_label(c)]
                if not captions:
                    continue
                # Under an existing heading a lowercase wire name such as
                # "name" can itself be styled as a row header.
                if has_layout and not any(
                    c.tag == "th" and not presence_label(c) and read_cell(c)[1].istitle() for c in cells
                ):
                    continue
                if not marked_caption(cells) and (has_layout or not any(caption_field(c) for c in fields)):
                    continue
                if cells is not rows[index]:
                    body_headers[index] = cells
                if index:
                    boundaries.append(index)
                has_layout = True

        context = block_context(table)
        heading_cells: set[ET.Element] = set()
        all_labels: set[ET.Element] = set()
        affirmative: set[ET.Element] = set()
        negative: set[ET.Element] = set()

        def heading_prose(cell: ET.Element, label: bool) -> str:
            prose = read_cell(cell)[1]
            # Only the first REQUIRED is a column label, not any clause that follows it.
            return prose.lstrip().removeprefix("REQUIRED") if label else prose

        global_words = gap.keywords_in(" ".join(heading_prose(c, presence_label(c)) for c in headers))

        def layout(rows: list[list[ET.Element]], headings: list[ET.Element]) -> tuple[str, set[str]]:
            if not headings and rows:
                captions = [c for c in rows[0] if presence_label(c)]
                if marked_caption(rows[0]):
                    headings = rows[0]
                elif captions and any(caption_field(c) for c in rows[0]):
                    overlaps = interval_lookup(bounds(cell) for cell in captions)
                    if any(
                        overlaps(*bounds(cell))
                        and (token := answer.match(presence_value(cell))) is not None
                        and token[1] in {"yes", "no", "true", "false"}
                        for row in rows[1:]
                        if row and parents[parents[row[0]]].tag != "tfoot"
                        for cell in row
                    ):
                        headings = rows[0]
            heading_cells.update(headings)
            labels: set[ET.Element] = set()
            candidates = [h for h in headings if presence_label(h)]
            if candidates:
                positive_tokens = {"yes", "true", "required", "mandatory"}
                presence = positive_tokens | {"no", "false", "optional"}

                # Index each physical cell once. A yes/no value applies to
                # every heading it overlaps, including across column spans.
                # A divider spanning the field and its answer is not a field.
                width = max(bounds(h)[1] for h in headings)
                dividers = {row[0] for row in rows if len(row) == 1 and width > 1 and bounds(row[0]) == (0, width)}
                values: list[tuple[int, int]] = []
                positives: dict[ET.Element, tuple[int, int]] = {}
                negatives: dict[ET.Element, tuple[int, int]] = {}
                other: dict[ET.Element, tuple[int, int]] = {}
                # A row of subheadings can start with a td (e.g. Role | Clients).
                # Identify the stub once per row rather than re-scanning for each cell.
                subheadings = {
                    parents[row[0]]
                    for row in rows
                    if row
                    and gap.normalize(read_cell(row[0])[1]) == "Role"
                    and any(cell.tag == "th" for cell in row[1:])
                }
                leading_field = any(field_label(h) and starts[h] == 0 for h in headings)
                absent = re.compile(r"^(?:n/a|none|never|not applicable)\b")
                for cell in (c for row in rows for c in row):
                    if cell in heading_cells or cell in dividers or cell.tag not in ("td", "th", "c"):
                        continue
                    # Footer summaries can carry their own normative prose,
                    # but they do not describe the presence of a field.
                    if cell.tag != "c" and parents[parents[cell]].tag == "tfoot":
                        continue
                    # A leading field can span the answer column, even
                    # when its name happens to be a token such as "yes".
                    if leading_field and starts[cell] == 0 and bounds(cell)[1] > 1:
                        continue
                    value = inactive_presence.sub("no", presence_value(cell))
                    # Keep later branches so "N/A for guests; yes for members" still counts.
                    value = absent.sub("no", value)
                    if value in {"", "-", "—", "\u2013"}:
                        value = "no"
                    # Keep the qualifier in the text. A negative with an exception
                    # ("no unless signed") still imposes a conditional obligation.
                    # A standalone answer may be followed by an explanatory paragraph.
                    paragraphs = cell.findall("t")
                    # Negative answers can take arbitrary qualifiers, e.g.
                    # "N/A in this version". Still inspect later branches.
                    match = re.match(r"^(no|false|optional)\b", value) or answer.match(value)
                    if not match and len(paragraphs) > 1:
                        match = answer.match(presence_value(paragraphs[0]))
                    if match:
                        # A later affirmative branch can qualify an initial negative:
                        # "no for guests; yes for members".
                        later_positive = re.search(
                            r"(?:[;(,.:/\u2013\u2014-]|\b(?:but|or|and|otherwise|once)\b)\s*(?:yes|true|required|mandatory)(?:$|\s*\(|\s+(?:only\s+)?(?:for|when|if|in|unless|except)\b|[;),.:/\u2013\u2014-])",
                            value,
                        )
                        condition_first = re.search(
                            r"(?:[;,.]|\bbut\b)\s*(?:for|if|when)\b[^;.]*?\b(?:is|are) (?:required|mandatory)\b",
                            value,
                        )
                        alternate = re.search(r"(?<!\bnot)\s(?:yes|true|required|mandatory) (?:for|when|if|in) ", value)
                        # Restore a quoted answer only at a branch boundary, not
                        # in an explanation such as "no (e.g., `yes`)".
                        coded_branch = re.search(
                            r"(?:[;/]|\b(?:but|or|and|otherwise)\b)\s*`(?:yes|true|required|mandatory)`(?:$|\s*\(|\s+(?:only\s+)?(?:for|when|if|in)\b)",
                            read_cell(cell)[0],
                            re.I,
                        )
                        # A later advisory cancels an exception in the same clause.
                        # Scan each word once, even when "unless" repeats.
                        exception = False
                        # A relative clause describes the excepted group, not permission to omit the field.
                        for token in re.finditer(
                            r"[,;.]|\b(?:unless|except|that|who|which|may|should|optional|recommended)\b", value
                        ):
                            if token[0] in {",", ";", ".", "that", "who", "which"}:
                                if exception:
                                    break
                            else:
                                exception = token[0] in {"unless", "except"}
                        # Distinct paragraphs can supply opposite branches without punctuation.
                        positive_paragraph = any(
                            (branch := answer.match(presence_value(part))) and branch[1] in positive_tokens
                            for part in paragraphs[1:]
                        )
                        value = (
                            "yes"
                            if exception
                            or later_positive
                            or condition_first
                            or alternate
                            or coded_branch
                            or positive_paragraph
                            else match[1]
                        )
                    if value in presence:
                        values.append(bounds(cell))
                        if value in positive_tokens:
                            positives[cell] = bounds(cell)
                        else:
                            negatives[cell] = bounds(cell)
                    elif parents[cell] not in subheadings and not gap.keywords_in(
                        re.split(r"[;.]|\s+—\s+", read_cell(cell)[1], maxsplit=1)[0]
                    ):
                        other[cell] = bounds(cell)

                overlaps_value = interval_lookup(values)
                labels.update(h for h in candidates if overlaps_value(*bounds(h)))
                # Explicit questions also govern columns with only conditional answers.
                labels.update(h for h in candidates if read_cell(h)[1].rstrip().endswith("?"))
                overlaps_label = interval_lookup(bounds(h) for h in labels)
                affirmative.update(cell for cell, span in positives.items() if overlaps_label(*span))
                negative.update(cell for cell, span in negatives.items() if overlaps_label(*span))

                # A merged answer can start at column zero if the field
                # comes last. A leading field spanning into REQUIRED is
                # still the row label, not a second answer.
                trailing_field = max((starts[h] for h in headings if field_label(h)), default=-1)
                affirmative.update(
                    cell
                    for cell, (left, right) in other.items()
                    if (left > 0 or overlaps_label(0, 1) or trailing_field >= right) and overlaps_label(left, right)
                )
            all_labels.update(labels)
            title = gap.normalize(" | ".join(read_cell(c)[0] for c in headings))
            prose = " ".join(heading_prose(cell, cell in labels) for cell in headings)
            return title, set(gap.keywords_in(prose)).union(global_words)

        # A caption changes only the mapping from columns to answers. Only a
        # row group boundary resets the active cells and their logical positions.
        layouts = {
            start: layout(rows[start:end], headers if start == 0 else body_headers.get(start, []))
            for start, end in zip(boundaries, [*boundaries[1:], len(rows)], strict=True)
        }
        heading_text, heading_keywords = layouts[0]
        # Track active cells in insertion order, but expand them only for
        # emitted rows. Each cell enters and leaves the keyword counts once.
        active: dict[ET.Element, set[str]] = {}
        ending: dict[int, list[ET.Element]] = {}
        inherited: Counter[str] = Counter()
        # A yes answer implies REQUIRED only under its original caption.
        # Literal keywords in the same cell survive a caption change.
        required_until = 0
        group = None
        count = 0
        for position, elements in enumerate(rows):
            if position in layouts:
                heading_text, heading_keywords = layouts[position]
                required_until = 0
            if table.tag != "texttable":
                parent = parents[physical_rows[position]]
                if parent is not group:
                    group = parent
                    active.clear()
                    ending.clear()
                    inherited.clear()
                    required_until = 0
            for expired in ending.pop(position, []):
                inherited.subtract(active.pop(expired))
            keywords = {word for word, n in inherited.items() if n > 0}
            if position < required_until:
                keywords.add("REQUIRED")
            pending = []
            for cell in elements:
                prose = heading_prose(cell, cell in all_labels)
                if cell in negative:
                    prose = inactive_presence.sub(" ", prose)
                words = set(gap.keywords_in(prose))
                if cell in affirmative:
                    keywords.add("REQUIRED")
                keywords.update(words)
                if group is not None and group.tag in ("thead", "tbody", "tfoot", "table"):
                    height = int(cell.get("rowspan", "1"))
                    if height > 1:
                        pending.append((cell, words, position + height))
                        if cell in affirmative:
                            required_until = max(required_until, position + height)
            body_row = (bool(active) and group is not None and group.tag != "thead") or any(
                cell not in heading_cells for cell in elements
            )
            if body_row and (group is None or group.tag != "tfoot"):
                keywords.update(heading_keywords)
            if keywords:
                elements = [*active, *elements]
            for cell, words, end in pending:
                active[cell] = words
                ending.setdefault(end, []).append(cell)
                inherited.update(words)
            if keywords:
                count += 1
                text = gap.normalize(" | ".join(read_cell(cell)[0] for cell in elements))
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
                        heading=heading_text if body_row and (group is None or group.tag != "tfoot") else "",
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
        if item.tag in gap.RULE_TAGS:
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
    rules, warnings, _, paths = gap.extract_all(args.specs, renderer, drafts=DRAFTS, context_factory=rule_context)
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
