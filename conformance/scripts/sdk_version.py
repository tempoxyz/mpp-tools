#!/usr/bin/env python3
"""Print the pinned SDK package version for an adapter."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tomllib
from pathlib import Path
from typing import TypedDict

ROOT = Path(__file__).resolve().parents[1]


class CargoPackage(TypedDict):
    """A package in cargo metadata's output."""

    name: str
    version: str


class CargoMetadata(TypedDict):
    """The part of cargo metadata --format-version 1 this script reads."""

    packages: list[CargoPackage]


def run(command: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        command,
        cwd=cwd or ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def typescript_version() -> str:
    version = run(["node", "-p", "require('./node_modules/mppx/package.json').version"])
    return f"mppx@{version}"


def rust_version() -> str:
    output = run(
        [
            "cargo",
            "metadata",
            "--locked",
            "--manifest-path",
            "adapters/rust/Cargo.toml",
            "--format-version",
            "1",
        ]
    )
    data: CargoMetadata = json.loads(output)
    version = next(package["version"] for package in data["packages"] if package["name"] == "mpp")
    return f"mpp@{version}"


def python_version() -> str:
    version = run(
        [
            "uv",
            "run",
            "--locked",
            "--python",
            "3.12",
            "python",
            "-c",
            "import importlib.metadata; print(importlib.metadata.version('pympp'))",
        ],
        cwd=ROOT / "adapters/python",
    )
    return f"pympp@{version}"


def go_version() -> str:
    version = run(
        ["go", "list", "-m", "-f", "{{.Version}}", "github.com/tempoxyz/mpp-go"],
        cwd=ROOT / "adapters/go",
    )
    return f"github.com/tempoxyz/mpp-go@{version}"


def ruby_version() -> str:
    env = {**os.environ, "BUNDLE_PATH": "vendor/bundle"}
    version = run(
        ["bundle", "exec", "ruby", "-e", "puts Gem.loaded_specs.fetch('mpp-rb').version"],
        cwd=ROOT / "adapters/ruby",
        env=env,
    )
    return f"mpp-rb@{version}"


def java_version() -> str:
    text = (ROOT / "adapters/java/build.gradle").read_text(encoding="utf-8")
    match = re.search(r"com\.(stripe|github\.stripe):mpp-java:([^'\"]+)", text)
    if not match:
        raise RuntimeError("Could not find mpp-java dependency in adapters/java/build.gradle")
    group = f"com.{match.group(1)}:mpp-java"
    return f"{group}@{match.group(2)}"


VERSIONS = {
    "typescript": typescript_version,
    "rust": rust_version,
    "python": python_version,
    "go": go_version,
    "ruby": ruby_version,
    "java": java_version,
}


def installed_version(adapter: str) -> str:
    """Return only the installed SDK version for constraint evaluation."""
    summary = VERSIONS[adapter]()
    _, separator, version = summary.rpartition("@")
    if not separator or not version:
        raise RuntimeError(f"Could not parse SDK version from {summary!r}")
    return version


def _only(versions: list[object], package: str, path: Path) -> str:
    """The one version a lockfile pins for package, or RuntimeError."""
    if not all(isinstance(version, str) and version for version in versions):
        raise RuntimeError(f"Expected {package} versions in {path} to be strings")
    if len(set(versions)) != 1:
        found = ", ".join(sorted(set(map(str, versions)))) or "none"
        raise RuntimeError(f"Expected one {package} version in {path}, found {found}")
    return str(versions[0])


def _typescript_pinned() -> str:
    path = ROOT / "package-lock.json"
    # Any JSON: the checks below reject a lockfile of another shape.
    data: object = json.loads(path.read_text(encoding="utf-8"))
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, dict):
        raise RuntimeError(f"Expected a packages object in {path}")
    package = packages.get("node_modules/mppx")
    # A file: dependency (use_local_sdk.py) installs as a link stub; the version is on
    # the entry it resolves to.
    if isinstance(package, dict) and package.get("link") is True and isinstance(package.get("resolved"), str):
        package = packages.get(package["resolved"])
    return _only([package["version"]] if isinstance(package, dict) and "version" in package else [], "mppx", path)


def _toml_packages(path: Path) -> list[dict[str, object]]:
    """The [[package]] tables of a Cargo.lock or uv.lock, or RuntimeError."""
    packages = tomllib.loads(path.read_text(encoding="utf-8")).get("package", [])
    if not isinstance(packages, list) or not all(isinstance(p, dict) for p in packages):
        raise RuntimeError(f"Expected [[package]] tables in {path}")
    return packages


def _cargo_pinned() -> str:
    path = ROOT / "adapters/rust/Cargo.lock"
    packages = _toml_packages(path)
    return _only([p.get("version") for p in packages if p.get("name") == "mpp"], "mpp", path)


def _python_pinned() -> str:
    path = ROOT / "adapters/python/uv.lock"
    packages = _toml_packages(path)
    return _only([p["version"] for p in packages if p.get("name") == "pympp" and "version" in p], "pympp", path)


GO_MODULE = "github.com/tempoxyz/mpp-go"

# The start of a go.mod directive block, such as "require (".
GO_BLOCK_RE = re.compile(r"^([a-z]+)\s*\($")


def _go_pinned() -> str:
    # Only require directives: go list -m reports the version go.mod requires, also
    # when a replace directive points the module elsewhere, and exclude or retract
    # entries name versions the build never selects.
    path = ROOT / "adapters/go/go.mod"
    versions: list[object] = []
    block: str | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if block is not None:
            if line == ")":
                block = None
                continue
            directive, fields = block, line.split()
        else:
            start = GO_BLOCK_RE.match(line)
            if start:
                block = start.group(1)
                continue
            directive, *fields = line.split()
        if directive == "require" and len(fields) >= 2 and fields[0] == GO_MODULE:
            versions.append(fields[1])
    return _only(versions, GO_MODULE, path)


def _ruby_pinned() -> str:
    # The resolved gem in the GEM specs, indented four spaces; DEPENDENCIES and
    # CHECKSUMS lines are indented two.
    path = ROOT / "adapters/ruby/Gemfile.lock"
    versions = re.findall(r"(?m)^ {4}mpp-rb \(([^)\s]+)\)$", path.read_text(encoding="utf-8"))
    return _only(versions, "mpp-rb", path)


def _java_pinned() -> str:
    return installed_version("java")


PINNED = {
    "typescript": _typescript_pinned,
    "rust": _cargo_pinned,
    "python": _python_pinned,
    "go": _go_pinned,
    "ruby": _ruby_pinned,
    "java": _java_pinned,
}


def pinned_version(adapter: str) -> str:
    """Return the SDK version an adapter's lockfile pins, without its toolchain.

    The CI installs resolve these same files with --locked or frozen installs, so this
    is the version installed_version reports there. It needs no node_modules, cargo, go,
    uv environment or bundle, so a job that only reads the fixtures (the gap report)
    gets the version a conformance job would test. Raises RuntimeError, OSError,
    KeyError or ValueError when the file is missing or does not pin exactly one version.
    """
    return PINNED[adapter]()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", required=True, choices=sorted(VERSIONS))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    print(VERSIONS[args.adapter]())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
