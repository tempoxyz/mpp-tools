#!/usr/bin/env python3
"""Tests for loading the server verification fixtures."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

import server_verify_runner
from models import ServerVerificationCase


class LoadCasesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.document = json.loads(server_verify_runner.CASE_FILE.read_text(encoding="utf-8"))

    def load(self, document: object) -> list[ServerVerificationCase]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            return server_verify_runner.load_cases(path)

    def test_checked_in_cases_are_valid(self) -> None:
        cases = server_verify_runner.load_cases()
        self.assertEqual(len(cases), len(self.document["cases"]))

    def test_missing_expected_is_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        del document["cases"][0]["expected"]
        with self.assertRaisesRegex(ValueError, "failed schema validation"):
            self.load(document)

    def test_sdk_versions_for_an_unknown_adapter_are_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        document["cases"][0]["sdkVersions"] = {"cobol": ">1.0.0"}
        with self.assertRaisesRegex(ValueError, "failed schema validation"):
            self.load(document)

    def test_sdk_versions_skip_a_case_only_below_the_constraint(self) -> None:
        document = copy.deepcopy(self.document)
        document["cases"][0]["sdkVersions"] = {"go": ">0.14.1"}
        case = self.load(document)[0]
        self.assertEqual(
            server_verify_runner.version_skip(case, "go", lambda: "0.14.1"),
            "go@0.14.1 does not satisfy >0.14.1",
        )
        self.assertIsNone(server_verify_runner.version_skip(case, "go", lambda: "0.14.2"))
        self.assertIsNone(server_verify_runner.version_skip(case, "python", lambda: "0.0.1"))

    def test_unknown_error_type_is_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        document["cases"][1]["expected"] = {"ok": False, "errorType": "nope"}
        with self.assertRaisesRegex(ValueError, "failed schema validation"):
            self.load(document)

    def test_malformed_input_is_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        del document["cases"][0]["input"]["credential"]
        with self.assertRaisesRegex(ValueError, "failed schema validation"):
            self.load(document)

    def test_empty_cases_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "failed schema validation"):
            self.load({"cases": []})

    def test_duplicate_case_names_are_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        document["cases"].append(copy.deepcopy(document["cases"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate server verification case name"):
            self.load(document)


if __name__ == "__main__":
    unittest.main()
