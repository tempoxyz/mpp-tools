#!/usr/bin/env python3
"""Write a flow conformance result artifact."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Literal, TypedDict

from flow_support import deferred_client


class FlowArtifact(TypedDict):
    """One adapter's flow result artifact; merge_flow_results reads it."""

    adapter: str
    status: Literal["pass", "fail", "unsupported"]
    errors: str
    sdk_summary: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", required=True)
    parser.add_argument("--status-code", required=True, type=int)
    parser.add_argument("--log", required=True, type=Path)
    parser.add_argument("--sdk-summary", default="")
    parser.add_argument("--output", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    lines = args.log.read_text(encoding="utf-8", errors="replace").splitlines() if args.log.exists() else []
    status: Literal["pass", "fail", "unsupported"] = "fail" if args.status_code else "pass"
    if not args.status_code and deferred_client(args.adapter):
        status = "unsupported" if lines and lines[-1].startswith(f"UNSUPPORTED: {args.adapter} ") else "fail"
    result: FlowArtifact = {
        "adapter": args.adapter,
        "status": status,
        "errors": "\n".join(lines[:60]) if args.status_code else "",
        "sdk_summary": args.sdk_summary,
    }
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Flow status for {args.adapter}: {result['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
