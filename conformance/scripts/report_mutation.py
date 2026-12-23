#!/usr/bin/env python3
"""Keep the one surviving-mutant issue in step with the weekly mutation run.

The Mutation workflow runs scripts/mutation.py per SDK in jobs without write
access and uploads each JSON report. A separate job passes the report
directory here; this script runs no SDK or adapter code and treats the reports
as data.

The issue lists every mutant a run has seen survive, per SDK, with the SDK
line it changes. A later run that kills (or cannot build) a listed mutant
drops it, and a new pin drops that SDK's earlier entries, whose line numbers
no longer apply. Each run sees a different sample, so the list grows until
scenarios kill its entries. The issue gets a comment when new mutants survive
and closes once none are listed. The script exits 1 only when a report is
missing or unreadable.

Environment: REPORTS (directory of mutation-report-<adapter>.json), RUN_URL,
and GH_TOKEN and GH_REPO for gh.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict, cast

LABEL = "surviving-mutant"
LABEL_COLOR = "D93F0B"
LABEL_DESCRIPTION = "A mutant of SDK payment code that the shared suites do not kill"
TITLE = "Mutants of SDK payment code survive the shared suites"
MARKER = re.compile(r"<!-- surviving-mutants:(?P<data>[A-Za-z0-9+/=]*) -->")
ADAPTERS = ("typescript", "python", "go", "rust")
# Keeps bodies well under GitHub's 65536-character limit.
MAX_LINES = 150

type JsonValue = dict[str, JsonValue] | list[JsonValue] | str | int | float | bool | None
"""A JSON value from a report (this script runs on the system Python, without models)."""


class OpenIssue(TypedDict):
    """An issue as gh issue list --json number,body prints it."""

    number: int
    body: str


def _text(value: object, limit: int = 120) -> str:
    """A report value as one short line of Markdown-safe text (reports are untrusted)."""
    text = re.sub(r"[^\w .,:;()/+*=#<>!&|-]", "?", str(value))
    text = text.replace("|", "\\|")
    return text if len(text) <= limit else text[: limit - 1] + "…"


@dataclass
class Sdk:
    """One SDK's listed survivors, keyed by mutant id, at the version they were seen in."""

    repository: str = ""
    version: str = ""
    survivors: dict[str, dict[str, str]] = field(default_factory=dict)
    tested: int = 0
    killed: int = 0


def decode(body: str | None) -> dict[str, Sdk]:
    """The survivors an issue body recorded (empty without a readable marker)."""
    match = MARKER.search(body or "")
    if not match:
        return {}
    try:
        data = json.loads(base64.b64decode(match["data"]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {}
    out: dict[str, Sdk] = {}
    for name, entry in data.items() if isinstance(data, dict) else []:
        if name in ADAPTERS and isinstance(entry, dict):
            out[name] = Sdk(
                repository=str(entry.get("repository", "")),
                version=str(entry.get("version", "")),
                survivors={str(k): v for k, v in (entry.get("survivors") or {}).items() if isinstance(v, dict)},
            )
    return out


def encode(sdks: dict[str, Sdk]) -> str:
    data = {
        name: {"repository": sdk.repository, "version": sdk.version, "survivors": sdk.survivors}
        for name, sdk in sorted(sdks.items())
    }
    return base64.b64encode(json.dumps(data, sort_keys=True).encode("utf-8")).decode("ascii")


def merge(previous: dict[str, Sdk], reports: dict[str, dict[str, JsonValue]]) -> tuple[dict[str, Sdk], list[str]]:
    """Fold this run's reports into the listed survivors; return them and the newly listed ids."""
    current = {name: Sdk(sdk.repository, sdk.version, dict(sdk.survivors)) for name, sdk in previous.items()}
    new: list[str] = []
    for name, report in reports.items():
        version = _text(report.get("version"), 40)
        sdk = current.get(name) or Sdk()
        if sdk.version != version:
            # A new pin moves lines: entries from the earlier version no longer apply.
            sdk = Sdk()
        sdk.repository, sdk.version = _text(report.get("repository"), 60), version
        mutants = report.get("mutants")
        for row in mutants if isinstance(mutants, list) else []:
            if not isinstance(row, dict):
                continue
            key = _text(row.get("id"), 200)
            sdk.tested += 1
            if row.get("outcome") == "survived":
                if key not in sdk.survivors:
                    new.append(f"{name} {key}")
                sdk.survivors[key] = {
                    "change": f"{_text(row.get('original'), 20)} → {_text(row.get('mutated'), 20)}",
                    "line": str(row.get("line")) if isinstance(row.get("line"), int) else "",
                    "file": _text(row.get("file"), 120),
                    "source": _text(row.get("source"), 160),
                }
            else:
                sdk.killed += row.get("outcome") == "killed"
                sdk.survivors.pop(key, None)
        current[name] = sdk
    return current, new


def link(sdk: Sdk, entry: dict[str, str]) -> str:
    """A link to the mutated line at the tested version."""
    tag = f"mppx@{sdk.version}" if sdk.repository == "wevm/mppx" else f"v{sdk.version.removeprefix('v')}"
    return f"https://github.com/{sdk.repository}/blob/{tag}/{entry['file']}#L{entry['line']}"


def issue_body(sdks: dict[str, Sdk], run_url: str) -> str:
    total = sum(len(sdk.survivors) for sdk in sdks.values())
    lines = [
        f"The weekly mutation run lists {total} mutants of SDK payment-decision code that no shared suite kills.",
        "Each one changes a single operator; the suites pass anyway, so each needs a scenario that tells it apart.",
        "",
        f"**Latest run:** {run_url}",
        "",
        "| SDK | Version | Tested this run | Killed this run | Listed survivors |",
        "| --- | --- | --- | --- | --- |",
    ]
    lines += [
        f"| {name} | {sdk.version} | {sdk.tested} | {sdk.killed} | {len(sdk.survivors)} |"
        for name, sdk in sorted(sdks.items())
    ]
    shown = 0
    for name, sdk in sorted(sdks.items()):
        if not sdk.survivors:
            continue
        lines += ["", f"### {name} ({sdk.repository} {sdk.version})", ""]
        for key, entry in sorted(sdk.survivors.items()):
            if shown >= MAX_LINES:
                break
            lines.append(f"- [{key}]({link(sdk, entry)}): {entry['change']} in {chr(96)}{entry['source']}{chr(96)}")
            shown += 1
    if shown < total:
        lines += ["", f"… and {total - shown} more in the run's report artifacts."]
    lines += [
        "",
        "Replay one with scripts/mutation.py --adapter <sdk> --sdk-path <checkout> --mutant <id>.",
        "",
        f"<!-- surviving-mutants:{encode(sdks)} -->",
    ]
    return "\n".join(lines) + "\n"


def load_reports(directory: Path) -> dict[str, dict[str, JsonValue]] | None:
    """Each adapter's report, or None when any is missing or unreadable."""
    out: dict[str, dict[str, JsonValue]] = {}
    for name in ADAPTERS:
        path = directory / f"mutation-report-{name}.json"
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(report, dict):
            return None
        out[name] = cast(dict[str, JsonValue], report)
    return out


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def main() -> int:
    run_url = os.environ["RUN_URL"]
    reports = load_reports(Path(os.environ.get("REPORTS", "")))
    open_issues: list[OpenIssue] = json.loads(
        gh("issue", "list", "--label", LABEL, "--state", "open", "--limit", "1", "--json", "number,body")
    )
    number = str(open_issues[0]["number"]) if open_issues else None
    if reports is None:
        message = f"The mutation run did not report for every SDK. Run: {run_url}\n"
        if number:
            gh("issue", "comment", number, "--body", message)
        print(message, file=sys.stderr)
        return 1
    sdks, new = merge(decode(open_issues[0]["body"] if open_issues else None), reports)
    total = sum(len(sdk.survivors) for sdk in sdks.values())
    if total == 0:
        if number:
            gh("issue", "close", number, "--comment", f"No listed mutant survives: {run_url}")
        return 0
    body = issue_body(sdks, run_url)
    if number is None:
        gh("label", "create", LABEL, "--color", LABEL_COLOR, "--description", LABEL_DESCRIPTION, "--force")
        print(gh("issue", "create", "--title", TITLE, "--body", body, "--label", LABEL).strip())
        return 0
    gh("issue", "edit", number, "--body", body)
    if new:
        shown = new[:MAX_LINES]
        comment = [f"{len(new)} newly surviving mutants, {total} listed. Run: {run_url}", ""]
        comment += [f"- {key}" for key in shown]
        gh("issue", "comment", number, "--body", "\n".join(comment) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
