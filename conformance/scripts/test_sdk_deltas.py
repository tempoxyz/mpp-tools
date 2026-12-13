"""Regression tests for SDK version gates and live vector reports."""

import json
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import sdk_deltas as report
from models import JsonObject, VectorScenario
from pydantic import JsonValue


def scenarios(*cases: JsonObject) -> list[VectorScenario]:
    """Vector scenarios from their distinguishing fields, with a placeholder description and tags."""
    return [VectorScenario.model_validate({"description": "d", "tags": [], **case}) for case in cases]


class DeltaTest(unittest.TestCase):
    def test_versions_and_adapter_scope(self):
        cases = {
            "charge": scenarios(
                {"name": "old", "sdkVersions": {"go": "<0.13.1"}},
                {"name": "new", "sdkVersions": {"go": ">=0.13.1"}},
                {"name": "other", "adapters": ["rust"], "sdkVersions": {"go": ">1.0.0"}},
                {"name": "always"},
            )
        }
        self.assertEqual(report.skips("go", "v0.13.0", cases), {"charge::new": ">=0.13.1"})
        self.assertEqual(report.skips("go", "v0.13.1", cases), {"charge::old": "<0.13.1"})

    def live(self, result: JsonObject, installed: str = "0.31.2") -> report.SdkRow:
        """Run check_latest on a vector runner report (result) of a partial shape."""
        row: report.SdkRow = {"sdk": "python", "pin": "0.31.0", "pin_skips": {}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "changes.json").write_text('[{"to":"0.31.2","changed":true}]')
            with patch.object(
                report,
                "command",
                side_effect=[
                    CompletedProcess([], 0),
                    CompletedProcess([], 0, f"pympp@{installed}"),
                    CompletedProcess([], 1, json.dumps(result)),
                ],
            ):
                report.check_latest(root, "python", row, {})
        return row

    def test_reports_vector_names_not_values(self):
        row = self.live(
            dict(
                num_checks=3,
                passed=2,
                failed=1,
                skipped=0,
                capability_skipped=4,
                node_skipped=0,
                errors=[
                    dict(
                        vector="charge",
                        test_name="memo",
                        test_type="operation",
                        error="mismatch",
                        actual="private",
                        infrastructure=False,
                    )
                ],
            )
        )
        self.assertNotIn("error", row)
        self.assertIn("FAIL    charge::memo (operation)", report.render(row))
        self.assertNotIn("private", json.dumps(row))

    def test_unverified_is_not_a_pass_or_a_vector_mismatch(self):
        self.assertIn("NOT VERIFIED", report.render(self.live({}, installed="0.31.0")))
        row = self.live(
            dict(
                num_checks=1,
                passed=0,
                failed=1,
                skipped=0,
                capability_skipped=0,
                node_skipped=0,
                errors=[dict(vector="adapter")],
            )
        )
        self.assertIn("NOT VERIFIED", report.render(row))
        self.assertNotIn("FAIL ", report.render(row))

    def test_runner_flag_decides_infrastructure_not_names_or_text(self):
        failures: list[JsonValue] = [
            dict(
                vector="runner",
                test_name="a",
                test_type="operation",
                infrastructure=False,
                error="Tempo node unavailable: echoed by the SDK",
            ),
            dict(vector="charge", test_name="b", test_type="operation", infrastructure=False, error="x"),
        ]
        row = self.live(
            dict(num_checks=2, passed=0, failed=2, skipped=0, capability_skipped=0, node_skipped=0, errors=failures)
        )
        self.assertNotIn("error", row)
        self.assertEqual(row["failures"], ["runner::a (operation)", "charge::b (operation)"])
        row = self.live(
            dict(
                num_checks=1,
                passed=0,
                failed=1,
                skipped=0,
                capability_skipped=0,
                node_skipped=0,
                errors=[dict(vector="charge", infrastructure=True)],
            )
        )
        self.assertIn("NOT VERIFIED", report.render(row))

    def test_counts_same_named_scenarios(self):
        cases = {
            "charge": scenarios(
                {"name": "dup", "sdkVersions": {"go": ">=1.0.0"}},
                {"name": "dup", "sdkVersions": {"go": ">=2.0.0"}},
            )
        }
        found = report.skips("go", "v0.13.0", cases)
        self.assertEqual(found, {"charge::dup": ">=1.0.0", "charge::dup #2": ">=2.0.0"})
        cases = {
            "charge": scenarios(
                {"name": "dup", "sdkVersions": {"go": "<1.0.0"}},
                {"name": "dup", "sdkVersions": {"go": ">=1.0.0"}},
            )
        }
        self.assertEqual(report.skips("go", "v0.9.0", cases), {"charge::dup #2": ">=1.0.0"})
        self.assertEqual(report.skips("go", "v1.0.0", cases), {"charge::dup": "<1.0.0"})

    def test_malformed_gate_is_incomplete_not_a_crash(self):
        with patch.object(report, "pinned_version", return_value="v0.13.0"):
            row = report.inspect("go", {"charge": scenarios({"name": "a", "sdkVersions": {"go": " "}})}, False)
        self.assertIn("NOT VERIFIED", report.render(row))
        self.assertIn("ValueError", row["error"])
        with patch.object(report, "pinned_version", side_effect=RuntimeError("two pins")):
            self.assertIn("RuntimeError", report.inspect("go", {}, False)["error"])

    def test_distinguishes_shared_and_changed_skips(self):
        text = report.render(
            dict(
                sdk="go",
                pin="v0.13.0",
                latest="v0.13.1",
                pin_skips={"new": ">=0.13.1", "both": "<0.12.0"},
                latest_skips={"old": "<0.13.1", "both": "<0.12.0"},
            )
        )
        self.assertIn("PIN SKIP  new", text)
        self.assertIn("LATEST SKIP  old", text)
        self.assertIn("BOTH SKIP  both", text)
        self.assertEqual(text.count("both"), 1)

    def test_offline_reads_no_registry(self):
        with patch.object(report, "command", side_effect=AssertionError):
            row = report.inspect("rust", {}, False)
        self.assertNotIn("latest", row)
        self.assertNotIn("passed", row)

    def test_copy_includes_new_vectors_and_omits_deleted_ones(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            (source / "vectors").mkdir()
            (source / "vectors/new.json").write_text("{}")
            target = source / "copy"
            tracked = CompletedProcess([], 0, "vectors/deleted.json\0")
            with patch.object(report, "CONFORMANCE_DIR", source), patch.object(report, "command", return_value=tracked):
                report.copy_checkout(target, {"new": []})
            self.assertEqual(list((target / "vectors").iterdir()), [target / "vectors/new.json"])

    def test_local_manifests_are_not_releases(self):
        for adapter in report.ADAPTERS:
            with self.subTest(adapter=adapter), patch.object(report, "command", return_value=CompletedProcess([], 1)):
                row = report.inspect(adapter, {}, True)
                self.assertIn("NOT VERIFIED", report.render(row))
                self.assertNotIn("latest", row)

    def test_go_replace_is_not_the_required_release(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "changes.json").write_text('[{"to":"v0.13.1","changed":true}]')
            row: report.SdkRow = {"sdk": "go"}
            with patch.object(
                report,
                "command",
                side_effect=[
                    CompletedProcess([], 0),
                    CompletedProcess([], 0, "github.com/tempoxyz/mpp-go@v0.13.1"),
                    CompletedProcess([], 0, '{"Replace":{"Path":"../local"}}'),
                ],
            ):
                report.check_latest(root, "go", row, {})
            self.assertIn("replace", row["error"])
