#!/usr/bin/env python3
"""Tests for per-case error containment in the flow runner."""

from __future__ import annotations

import unittest
from unittest import mock

import flow_runner
from flow_runner import FlowResultRecord
from harness import AdapterClient, AdapterConfig
from models import FlowCase


class RunFlowCaseSafelyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.client = AdapterClient(AdapterConfig(name="go", command=["true"], capabilities=[]))
        self.flow_case = FlowCase.model_validate({"name": "charge-success", "path": "/charge/success"})

    def test_exception_becomes_per_case_failure(self) -> None:
        error = ValueError("go challenge.parse value failed schema validation")
        with mock.patch.object(flow_runner, "run_flow_case", side_effect=error):
            result = flow_runner.run_flow_case_safely(
                self.client, "http://127.0.0.1:1", self.flow_case, {}, verbose=False
            )

        self.assertEqual(result["name"], "charge-success")
        self.assertFalse(result["outcome"]["ok"])
        self.assertIn("case_error", result["outcome"]["error_type"])
        self.assertIn("schema validation", result["outcome"]["error_type"])

    def test_successful_case_passes_through_unchanged(self) -> None:
        expected: FlowResultRecord = {"name": "charge-success", "outcome": {"ok": True, "status": 200}}
        with mock.patch.object(flow_runner, "run_flow_case", return_value=expected):
            result = flow_runner.run_flow_case_safely(
                self.client, "http://127.0.0.1:1", self.flow_case, {}, verbose=False
            )

        self.assertIs(result, expected)


if __name__ == "__main__":
    unittest.main()
