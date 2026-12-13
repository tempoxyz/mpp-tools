#!/usr/bin/env python3
"""Tests for SDK version reporting helpers."""

from __future__ import annotations

import tempfile
import unittest
import unittest.mock
from pathlib import Path

import sdk_version


class InstalledVersionTest(unittest.TestCase):
    def test_extracts_version_from_summary(self) -> None:
        original = sdk_version.VERSIONS["python"]
        sdk_version.VERSIONS["python"] = lambda: "pympp@0.9.1"
        try:
            self.assertEqual(sdk_version.installed_version("python"), "0.9.1")
        finally:
            sdk_version.VERSIONS["python"] = original

    def test_rejects_malformed_summary(self) -> None:
        original = sdk_version.VERSIONS["python"]
        sdk_version.VERSIONS["python"] = lambda: "pympp"
        try:
            with self.assertRaisesRegex(RuntimeError, "Could not parse SDK version"):
                sdk_version.installed_version("python")
        finally:
            sdk_version.VERSIONS["python"] = original


class PinnedVersionTest(unittest.TestCase):
    def test_reads_every_adapter_lockfile(self) -> None:
        for adapter in sdk_version.VERSIONS:
            with self.subTest(adapter=adapter):
                self.assertRegex(sdk_version.pinned_version(adapter), r"^v?[0-9]+\.[0-9]+")

    def test_go_reads_require_not_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "adapters/go").mkdir(parents=True)
            (root / "adapters/go/go.mod").write_text(
                "module m\n\nrequire (\n\tgithub.com/tempoxyz/mpp-go v0.11.0\n)\n\n"
                "replace (\n\tgithub.com/tempoxyz/mpp-go => github.com/tempoxyz/mpp-go v0.12.0\n)\n",
                encoding="utf-8",
            )
            with unittest.mock.patch.object(sdk_version, "ROOT", root):
                self.assertEqual(sdk_version.pinned_version("go"), "v0.11.0")

    def test_go_ignores_exclude_and_retract(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "adapters/go").mkdir(parents=True)
            (root / "adapters/go/go.mod").write_text(
                "module m\n\nrequire github.com/tempoxyz/mpp-go v0.11.0 // indirect\n\n"
                "exclude (\n\tgithub.com/tempoxyz/mpp-go v0.10.0\n)\n\n"
                "exclude github.com/tempoxyz/mpp-go v0.9.0\n"
                "retract v0.1.0\n",
                encoding="utf-8",
            )
            with unittest.mock.patch.object(sdk_version, "ROOT", root):
                self.assertEqual(sdk_version.pinned_version("go"), "v0.11.0")

    def test_typescript_follows_a_linked_package(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "package-lock.json").write_text(
                '{"packages": {"node_modules/mppx": {"resolved": "../mppx", "link": true},'
                ' "../mppx": {"name": "mppx", "version": "0.23.0"}}}',
                encoding="utf-8",
            )
            with unittest.mock.patch.object(sdk_version, "ROOT", root):
                self.assertEqual(sdk_version.pinned_version("typescript"), "0.23.0")

    def test_typescript_rejects_malformed_lockfiles(self) -> None:
        for lockfile in (
            '{"packages": null}',
            "[]",
            '{"packages": {"node_modules/mppx": {"version": null}}}',
            '{"packages": {"node_modules/mppx": {"version": 1}}}',
        ):
            with self.subTest(lockfile=lockfile), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "package-lock.json").write_text(lockfile, encoding="utf-8")
                with (
                    unittest.mock.patch.object(sdk_version, "ROOT", root),
                    self.assertRaisesRegex(RuntimeError, "mppx|packages"),
                ):
                    sdk_version.pinned_version("typescript")

    def test_toml_rejects_malformed_package_arrays(self) -> None:
        for lockfile in ('package = "mpp"\n', "package = [1]\n", '[[package]]\nname = "mpp"\nversion = 1\n'):
            with self.subTest(lockfile=lockfile), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "adapters/rust").mkdir(parents=True)
                (root / "adapters/rust/Cargo.lock").write_text(lockfile, encoding="utf-8")
                with unittest.mock.patch.object(sdk_version, "ROOT", root), self.assertRaises(RuntimeError):
                    sdk_version.pinned_version("rust")

    def test_rejects_missing_or_ambiguous_pins(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "adapters/rust").mkdir(parents=True)
            (root / "adapters/rust/Cargo.lock").write_text(
                '[[package]]\nname = "mpp"\nversion = "0.1.0"\n\n'
                '[[package]]\nname = "mpp"\nversion = "0.2.0"\n',
                encoding="utf-8",
            )
            with unittest.mock.patch.object(sdk_version, "ROOT", root):
                with self.assertRaisesRegex(RuntimeError, "Expected one mpp version"):
                    sdk_version.pinned_version("rust")
                with self.assertRaises(OSError):
                    sdk_version.pinned_version("ruby")


if __name__ == "__main__":
    unittest.main()
