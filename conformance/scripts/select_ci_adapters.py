#!/usr/bin/env python3
"""Select conformance adapters affected by a pull request."""

from __future__ import annotations

import argparse
import json
import os
import re
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TypedDict


# This runs before dependencies are installed. Only safe manifest names may
# become make targets; deleting an adapter must not silently shrink the matrix.
def adapter_names(root: Path) -> list[str]:
    names = []
    for path in sorted(root.glob("adapters/*/adapter.json")):
        name = path.parent.name
        if not re.fullmatch(r"[a-z][a-z0-9]*", name) or json.loads(path.read_text())["name"] != name:
            raise ValueError(f"invalid adapter name: {path}")
        names.append(name)
    declared = json.loads((root / "schemas/protocol.schema.json").read_text())["$defs"]["AdapterName"]["enum"]
    if not names or set(names) != set(declared):
        raise ValueError(f"adapter manifests {names} disagree with the protocol schema {declared}")
    return names


ADAPTER_ORDER = adapter_names(Path(__file__).resolve().parents[1])
ADAPTER_PATTERNS = {name: [f"conformance/adapters/{name}/**"] for name in ADAPTER_ORDER}
ADAPTER_PATTERNS["typescript"].append("conformance/golden/**")

FULL_PATTERNS = [
    ".github/actions/**",
    ".github/workflows/**",
    "conformance/Makefile",
    "conformance/examples/**",
    "conformance/flows/**",
    "conformance/operations.json",
    "conformance/pairs/**",
    "conformance/package-lock.json",
    "conformance/package.json",
    "conformance/pyproject.toml",
    "conformance/uv.lock",
    "conformance/schemas/**",
    "conformance/scripts/**",
    "conformance/server-verification/**",
    "conformance/tsconfig.json",
    "conformance/vectors/**",
]


def path_matches(path: str, pattern: str) -> bool:
    normalized = path.strip("/")
    normalized_pattern = pattern.lstrip("/")
    if normalized_pattern.endswith("/**/"):
        # "dir/**/" covers everything below dir, as "dir/**" does.
        normalized_pattern = normalized_pattern[:-1]
    if normalized_pattern.endswith("/**"):
        prefix = normalized_pattern[:-3].rstrip("/")
        return normalized == prefix or normalized.startswith(prefix + "/")
    if normalized_pattern.endswith("/"):
        # A glob prefix such as "src/*/" matches every file below the matched directories.
        if any(char in normalized_pattern for char in "*?["):
            return fnmatchcase(normalized, normalized_pattern + "*")
        return normalized.startswith(normalized_pattern)
    return fnmatchcase(normalized, normalized_pattern)


def read_changed_files(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# One job of the conformance workflow's adapter matrix.
MatrixEntry = TypedDict("MatrixEntry", {"adapter": str, "install-target": str})


def matrix(adapters: list[str]) -> list[MatrixEntry]:
    return [
        {"adapter": adapter, "install-target": "install-ts" if adapter == "typescript" else f"install-{adapter}"}
        for adapter in adapters
    ]


def output(values: dict[str, str]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as handle:
            for key, value in values.items():
                handle.write(f"{key}={value}\n")
    for key, value in values.items():
        print(f"{key}={value}")


def select_adapters(event_name: str, changed_files: list[str]) -> tuple[list[str], str]:
    # The reusable workflow inherits the monitor's trigger. Keep Ruby in PR and push CI.
    if event_name in ("schedule", "workflow_dispatch"):
        return [name for name in ADAPTER_ORDER if name != "ruby"], "SDK monitor excludes Ruby"
    if event_name != "pull_request":
        return ADAPTER_ORDER, "non-PR event runs the full suite"
    if not changed_files:
        return ADAPTER_ORDER, "no changed file list; running the full suite"
    if any(any(path_matches(path, pattern) for pattern in FULL_PATTERNS) for path in changed_files):
        return ADAPTER_ORDER, "shared conformance files changed"

    selected = [
        adapter
        for adapter in ADAPTER_ORDER
        if any(path_matches(path, pattern) for path in changed_files for pattern in ADAPTER_PATTERNS[adapter])
    ]
    if selected:
        return selected, "adapter-specific conformance files changed"
    return [], "no conformance-affecting files changed"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event-name", required=True)
    parser.add_argument("--changed-files", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    adapters, reason = select_adapters(args.event_name, read_changed_files(args.changed_files))
    output(
        {
            "adapters_csv": ",".join(adapters),
            "adapters_json": json.dumps(matrix(adapters), separators=(",", ":")),
            "run_conformance": "true" if adapters else "false",
            "reason": reason,
        }
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
