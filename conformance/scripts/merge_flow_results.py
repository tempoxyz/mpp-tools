#!/usr/bin/env python3
"""Merge per-adapter flow conformance result artifacts."""

from __future__ import annotations

import argparse
import json
import os
import secrets
from pathlib import Path
from typing import Literal, TypedDict

from flow_support import deferred_client
from write_flow_result import FlowArtifact


class MergedFlowResults(TypedDict):
    """The merged flow results the conformance workflow reports."""

    status: Literal["pass", "fail", "unsupported"]
    results: list[FlowArtifact]


def output(values: dict[str, str]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            if "\n" in value:
                # A random delimiter, so no line of the value can end it early.
                delimiter = f"EOF_{secrets.token_hex(16)}"
                handle.write(f"{key}<<{delimiter}\n{value}\n{delimiter}\n")
            else:
                handle.write(f"{key}={value}\n")


def adapters(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapters", required=True)
    parser.add_argument("--result-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    status: Literal["pass", "fail"] = "pass"
    errors: list[str] = []
    sdk_summaries: list[str] = []
    merged: list[FlowArtifact] = []

    deferred: list[str] = []
    selected = adapters(args.adapters)
    for adapter in selected:
        result_path = args.result_dir / f"flow-{adapter}.json"
        try:
            result: FlowArtifact = json.loads(result_path.read_text(encoding="utf-8"))
        except Exception as exc:
            status = "fail"
            errors.append(f"- {adapter}::flow\n  Could not read {result_path}: {exc}")
            continue

        merged.append(result)
        optional = deferred_client(adapter)
        if result.get("adapter") == adapter and result.get("status") == "unsupported" and optional:
            deferred.append(adapter)
        elif result.get("adapter") != adapter or result.get("status") != "pass" or optional:
            status = "fail"
            detail = str(result.get("errors") or "")
            errors.append(f"- {adapter}::flow")
            if detail:
                errors.append(f"  {detail[:200]}")
        if result.get("sdk_summary"):
            sdk_summaries.append(str(result["sdk_summary"]))

    if not selected:
        status = "fail"
    # The workflow gate is binary. Preserve actual execution status in the
    # merged artifact and summary, including a vector-only selection.
    document: MergedFlowResults = {
        "status": "unsupported" if status == "pass" and len(deferred) == len(merged) else status,
        "results": merged,
    }
    if deferred:
        note = "Unsupported payment clients: " + ", ".join(deferred)
        print(note)
        if path := os.getenv("GITHUB_STEP_SUMMARY"):
            with Path(path).open("a", encoding="utf-8") as summary:
                print(note, file=summary)
    args.output.write_text(json.dumps(document, indent=2), encoding="utf-8")
    output(
        {
            "status": status,
            "errors": "\n".join(errors[:40]),
            "sdk_summary": " ".join(sdk_summaries),
        }
    )
    print(f"Flow status: {document['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
