"""List version-skipped vectors. Add --latest to install and test stable releases in a temporary copy."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Required, TypedDict

from harness import load_vector_file
from models import VectorScenario
from sdk_version import GO_MODULE, pinned_version
from vector_runner import CONFORMANCE_DIR, VectorReport, by_adapter, discover_vector_files
from version_constraints import matches_constraint

ADAPTERS = ("typescript", "python", "rust", "go")

type Vectors = Mapping[str, Sequence[VectorScenario]]
"""Each discovered vector file's scenarios, by file name."""


class PinChange(TypedDict, total=False):
    """The record bump_reference_pins writes to --changes for one adapter."""

    to: str
    newest: str
    changed: bool


class SdkRow(TypedDict, total=False):
    """One SDK's report; --json prints these with keys in the order they were set."""

    sdk: Required[str]
    pin: str
    pin_skips: dict[str, str]
    latest: str | None
    latest_skips: dict[str, str]
    error: str
    passed: int
    capability_skips: int
    node_skips: int
    failures: list[str]


def skips(adapter: str, version: str, vectors: Vectors) -> dict[str, str]:
    """Apply the runner's adapter filter before its version filter."""
    found: dict[str, str] = {}
    for vector, scenarios in vectors.items():
        seen: dict[str, int] = {}
        for case in scenarios:
            # Scenario names need not be unique: number repeats by position, so
            # the same scenario has the same key at every version.
            seen[case.name] = seen.get(case.name, 0) + 1
            if case.adapters and adapter not in case.adapters:
                continue
            rule = by_adapter(case.sdk_versions, adapter)
            if not rule or matches_constraint(version, rule):
                continue
            count = seen[case.name]
            found[f"{vector}::{case.name}" + (f" #{count}" if count > 1 else "")] = rule
    return found


def command(root: Path, *args: str | Path) -> subprocess.CompletedProcess[str]:
    """Keep package-manager output and raw vector values out of the report."""
    env = os.environ.copy()
    for key in ("VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT", "CARGO_TARGET_DIR", "TEMPO_RPC_URL", "CONFORMANCE_PREBUILT"):
        env.pop(key, None)
    if "scripts/vector_runner.py" in args and "python" in args:
        # Only the local node is needed. Some HTTP clients parse IPv6 CIDRs
        # in inherited proxy exclusions as ports before making any request.
        env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1"
    env["GOWORK"] = "off"
    env["npm_config_ignore_scripts"] = "true"
    return subprocess.run(args, cwd=root, env=env, capture_output=True, text=True, check=False)


def check_latest(root: Path, adapter: str, row: SdkRow, vectors: Vectors) -> None:
    """Resolve a release with the pin workflow and verify the actual installation."""
    row["error"] = "release lookup or lock update"
    changes = root / "changes.json"
    bump = command(
        root,
        sys.executable,
        "scripts/bump_reference_pins.py",
        "bump",
        "--adapters",
        adapter,
        "--min-age-days",
        "0",
        "--changes",
        changes,
    )
    records: list[PinChange] = json.loads(changes.read_text())
    (record,) = records
    row["latest"] = record.get("newest", record.get("to"))
    if bump.returncode or not row["latest"] or "newest" in record:
        return
    row["latest_skips"] = skips(adapter, row["latest"], vectors)
    row["error"] = "installation"
    if adapter == "typescript" and not record["changed"] and command(root, "npm", "ci", "--ignore-scripts").returncode:
        return
    installed = command(root, sys.executable, "scripts/sdk_version.py", "--adapter", adapter)
    if installed.returncode or installed.stdout.strip().split("@")[-1] != row["latest"]:
        return
    if adapter == "go":
        # go list reports the required version even with a local replacement.
        module = command(root / "adapters/go", "go", "list", "-m", "-json", GO_MODULE)
        if module.returncode or json.loads(module.stdout).get("Replace"):
            row["error"] = "cannot verify Go module source (check replace directives)"
            return
    row["error"] = "vector runner"
    run = command(
        root, sys.executable, "scripts/vector_runner.py", "--adapter", adapter, "--tempo-node", "--output", "json"
    )
    report: VectorReport = json.loads(run.stdout)
    if (
        run.returncode != int(bool(report["failed"]))
        or not report["num_checks"]
        or report["skipped"] != len(row["latest_skips"])
    ):
        return
    row["passed"] = report["passed"]
    row["capability_skips"] = report["capability_skipped"]
    row["node_skips"] = report["node_skipped"]
    failures: list[str] = []
    row["failures"] = failures
    for failure in report["errors"]:
        if failure.get("infrastructure", True):
            row["error"] = "build, runner or local node"
            return
        failures.append(f"{failure['vector']}::{failure['test_name']} ({failure['test_type']})")
    if not report["node_skipped"] and len(failures) == report["failed"]:
        del row["error"]


def copy_checkout(root: Path, vectors: Vectors) -> None:
    """Copy tracked harness files and exactly the vectors discovered on disk."""
    paths = command(CONFORMANCE_DIR, "git", "ls-files", "-z")
    paths.check_returncode()
    files = {path for path in paths.stdout.split("\0") if path and not path.startswith("vectors/")}
    files.update(f"vectors/{name}.json" for name in vectors)
    for path in files:
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(CONFORMANCE_DIR / path, root / path)


def inspect(adapter: str, vectors: Vectors, latest: bool) -> SdkRow:
    """Use fresh tracked files per SDK so one failed install cannot taint the next."""
    if latest:
        # use-local-sdk rewrites these manifests. A version alone cannot
        # identify the registry release when a local path is in effect.
        manifests = {
            "typescript": ("package.json", "package-lock.json"),
            "python": ("adapters/python/pyproject.toml", "adapters/python/uv.lock"),
            "rust": ("adapters/rust/Cargo.toml", "adapters/rust/Cargo.lock"),
            "go": ("adapters/go/go.mod", "adapters/go/go.sum"),
        }
        diff = command(CONFORMANCE_DIR, "git", "diff", "--quiet", "HEAD", "--", *manifests[adapter])
        if diff.returncode:
            return {"sdk": adapter, "error": "expected clean SDK manifests and locks; check local overrides"}
    try:
        version = pinned_version(adapter)
        row: SdkRow = {"sdk": adapter, "pin": version, "pin_skips": skips(adapter, version, vectors)}
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, RuntimeError) as exc:
        return {"sdk": adapter, "error": f"pinned version or version gates ({type(exc).__name__})"}
    if latest:
        row["error"] = "copy checkout"
        try:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                copy_checkout(root, vectors)
                check_latest(root, adapter, row, vectors)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError) as exc:
            row["error"] += f" ({type(exc).__name__})"
    return row


def render(row: SdkRow) -> str:
    """Separate skipped scenarios from measured failures."""
    if "pin" not in row:
        return f"{row['sdk']}  NOT VERIFIED: {row['error']}"
    lines = [f"{row['sdk']}  pin {row['pin']}  skipped {len(row['pin_skips'])}"]
    if "latest" in row:
        lines[0] += f"  latest {row['latest'] or '?'}"
    if "error" in row:
        lines[0] += f"  NOT VERIFIED: {row['error']}"
    elif "failures" in row:
        lines[0] += (
            f"  passed {row['passed']}  failed {len(row['failures'])}"
            f"  version skips {len(row['latest_skips'])}  capability skips {row['capability_skips']}"
        )
    for case in row.get("failures", []):
        lines.append(f"  FAIL    {case}")
    for case, rule in row["pin_skips"].items():
        label = "BOTH" if case in row.get("latest_skips", {}) else "PIN"
        lines.append(f"  {label} SKIP  {case}  requires {rule}")
    for case, rule in row.get("latest_skips", {}).items():
        if case not in row["pin_skips"]:
            lines.append(f"  LATEST SKIP  {case}  requires {rule}")
    return "\n".join(lines)


def main() -> int:
    """Exit 2 on incomplete checks, 1 on vector failures, otherwise 0."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", choices=ADAPTERS, action="append")
    parser.add_argument("--latest", action="store_true", help="Requires SDK toolchains and Docker")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    vectors = {name: load_vector_file(path).scenarios for name, path in sorted(discover_vector_files().items())}
    rows: list[SdkRow] = []
    for adapter in args.adapter or ADAPTERS:
        if args.latest:
            print(f"Checking {adapter}...", file=sys.stderr, flush=True)
        row = inspect(adapter, vectors, args.latest)
        rows.append(row)
        if not args.json:
            print(render(row), flush=True)
    if args.json:
        print(json.dumps(rows, indent=2))
    return 2 if any("error" in row for row in rows) else int(any(row.get("failures") for row in rows))


if __name__ == "__main__":
    sys.exit(main())
