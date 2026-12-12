#!/usr/bin/env python3
"""Tests for vector runner helpers."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from harness import AdapterConfig
from vector_runner import VectorRunner, expects_failure


class VectorRunnerHelperTest(unittest.TestCase):
    def setUp(self) -> None:
        self.resolved_adapters: list[str] = []

        def resolve_version(adapter: str) -> str:
            self.resolved_adapters.append(adapter)
            return "0.9.1"

        self.runner = VectorRunner(
            output_format="json", sdk_version_resolver=resolve_version
        )
        self.adapter = AdapterConfig(name="python", command=["python"], capabilities=[])

    def test_duration_limit_prefers_adapter_specific_value(self) -> None:
        scenario = {
            "maxDurationMs": 10000,
            "maxDurationMsByAdapter": {
                "python": 5000,
            },
        }

        self.assertEqual(self.runner.duration_limit_ms(scenario, self.adapter), 5000)

    def test_expected_failure_detection(self) -> None:
        cases = [
            ({"success": False}, "success", True),
            ({"success": True}, "success", False),
            ({"ok": False}, "ok", True),
            (True, "success", False),
        ]

        for expectation, result_key, expected in cases:
            with self.subTest(expectation=expectation, result_key=result_key):
                self.assertEqual(
                    expects_failure(expectation, result_key),
                    expected,
                )

    def test_command_timeout_leaves_room_for_reporting_duration_failure(self) -> None:
        self.assertEqual(self.runner.command_timeout_seconds(None), 30.0)
        self.assertEqual(self.runner.command_timeout_seconds(5000), 6.0)
        self.assertEqual(self.runner.command_timeout_seconds(100), 1.1)

    def test_compare_duration_reports_budget_exceeded(self) -> None:
        passed, error = self.runner.compare_duration(5000, 5000.1)

        self.assertFalse(passed)
        self.assertEqual(error, "duration exceeded: expected <= 5000 ms, got 5000.1 ms")

    def test_scenario_version_constraint_applies_when_matching(self) -> None:
        scenario = {"sdkVersions": {"python": ">0.9.0 <1.0.0"}}

        applies, reason = self.runner.scenario_version_applies(scenario, self.adapter)

        self.assertTrue(applies)
        self.assertIsNone(reason)
        self.assertEqual(self.resolved_adapters, ["python"])

    def test_scenario_version_constraint_skips_when_not_matching(self) -> None:
        scenario = {"sdkVersions": {"python": ">0.9.1"}}

        applies, reason = self.runner.scenario_version_applies(scenario, self.adapter)

        self.assertFalse(applies)
        self.assertEqual(reason, "python@0.9.1 does not satisfy >0.9.1")

    def test_scenario_version_constraint_excludes_last_unsupported_release(self) -> None:
        scenario = {"sdkVersions": {"rust": ">0.12.0"}}
        adapter = AdapterConfig(name="rust", command=["adapter"], capabilities=[])

        for version, expected in (("0.12.0", False), ("0.12.1", True)):
            with self.subTest(version=version):
                runner = VectorRunner(
                    output_format="json", sdk_version_resolver=lambda _: version
                )
                applies, _ = runner.scenario_version_applies(scenario, adapter)
                self.assertEqual(applies, expected)

    def test_scenario_version_constraint_ignores_unspecified_adapter(self) -> None:
        scenario = {"sdkVersions": {"rust": ">=0.12.0"}}

        applies, reason = self.runner.scenario_version_applies(scenario, self.adapter)

        self.assertTrue(applies)
        self.assertIsNone(reason)
        self.assertEqual(self.resolved_adapters, [])

    def test_scenario_version_resolver_is_cached_per_adapter(self) -> None:
        scenario = {"sdkVersions": {"python": ">=0.9.0"}}

        self.runner.scenario_version_applies(scenario, self.adapter)
        self.runner.scenario_version_applies(scenario, self.adapter)

        self.assertEqual(self.resolved_adapters, ["python"])

    def test_scenario_version_constraints_require_an_object(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "sdkVersions must be an object keyed by adapter name"
        ):
            self.runner.scenario_version_applies(
                {"sdkVersions": ">=0.9.0"}, self.adapter
            )

    def test_scenario_version_constraints_reject_unknown_adapter(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "sdkVersions contains unknown adapter keys: pyhton"
        ):
            self.runner.scenario_version_applies(
                {"sdkVersions": {"pyhton": ">=0.9.0"}}, self.adapter
            )

    def test_scenario_version_constraint_requires_a_string(self) -> None:
        with self.assertRaisesRegex(ValueError, "sdkVersions.python must be a string"):
            self.runner.scenario_version_applies(
                {"sdkVersions": {"python": 0.9}}, self.adapter
            )

    def test_scenario_version_constraints_validate_every_adapter_value(self) -> None:
        with self.assertRaisesRegex(ValueError, "sdkVersions.rust must be a string"):
            self.runner.scenario_version_applies(
                {"sdkVersions": {"rust": 0.12}}, self.adapter
            )

    def test_scenario_adapters_reject_unknown_name(self) -> None:
        self.runner.known_adapter_names = {"python", "rust"}

        with self.assertRaisesRegex(ValueError, "adapters contains unknown names: pyhton"):
            self.runner.scenario_adapters({"adapters": ["pyhton"]})

    def test_scenario_adapters_accept_registered_names(self) -> None:
        self.runner.known_adapter_names = {"python", "rust"}

        self.assertEqual(
            self.runner.scenario_adapters({"adapters": ["python"]}),
            ["python"],
        )

    def test_generate_requires_expected_before_calling_adapter(self) -> None:
        vector = {
            "commands": {"generate": "challenge.id"},
            "scenarios": [{"name": "missing", "input": {}, "tests": {"generate": True}}],
        }
        with mock.patch("vector_runner.load_vector", return_value=vector), \
                mock.patch.object(self.runner, "run_operation_timed") as call:
            with self.assertRaisesRegex(KeyError, "expected"):
                self.runner.run_vector_file(self.adapter, Path(__file__))
            call.assert_not_called()

    def test_codec_sessions_close_before_timed_checks_and_keep_order(self) -> None:
        runner = VectorRunner(jobs=1)
        self.adapter.serve_command = ["serve"]
        vector = {
            "commands": {"parse": "challenge.parse"},
            "scenarios": [
                {"name": name, "wire": name, "object": {}, "tests": {"parse": True}, **extra}
                for name, extra in [("first", {}), ("timed", {"maxDurationMs": 5000}), ("last", {})]
            ],
        }
        response = {"ok": True, "value": {}}
        with mock.patch("vector_runner.load_vector", return_value=vector), \
                mock.patch("vector_runner.AdapterSession") as session, \
                mock.patch("vector_runner.AdapterClient") as client:
            worker = session.return_value.__enter__.return_value
            worker.call.return_value = response

            def timed(op, value, **kwargs):
                session.return_value.__exit__.assert_called_once()
                self.assertEqual(value, {"header": "timed"})
                return response

            client.return_value.call.side_effect = timed
            runner.run_vector_file(self.adapter, Path(__file__))
            session.assert_called_once_with(self.adapter)
            self.assertEqual([c.args[1]["header"] for c in worker.call.call_args_list], ["first", "last"])
            client.return_value.call.assert_called_once()
        self.assertEqual([r.test_name for r in runner.results], ["first", "timed", "last"])
        self.assertTrue(all(r.passed for r in runner.results))

    def test_run_vector_file_skips_nonmatching_sdk_version(self) -> None:
        vector = {
            "version": "2.0.0",
            "description": "SDK version filtering fixture",
            "spec_ref": "test",
            "commands": {"parse": "challenge.parse"},
            "scenarios": [
                {
                    "name": "future_rule",
                    "description": "Only applies to a future SDK version",
                    "tags": ["version"],
                    "object": {},
                    "wire": "unused",
                    "tests": {"parse": True},
                    "sdkVersions": {"python": ">0.9.1"},
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            vector_path = Path(tmp) / "sample.json"
            vector_path.write_text(json.dumps(vector), encoding="utf-8")

            self.runner.run_vector_file(self.adapter, vector_path)

        self.assertEqual(self.runner.results, [])
        self.assertEqual(self.runner.version_skips, 1)

    def test_compare_adapter_response_checks_error_message_substring(self) -> None:
        expected = {
            "ok": False,
            "error": {
                "type": "verification_error",
                "messageContains": "sponsor policy",
            },
        }
        actual = {
            "ok": False,
            "error": {
                "type": "verification_error",
                "message": "Invalid transaction: gas limit exceeds sponsor policy",
            },
        }

        passed, error = self.runner.compare_adapter_response(expected, actual)

        self.assertTrue(passed)
        self.assertIsNone(error)

    def test_compare_adapter_response_rejects_wrong_error_message(self) -> None:
        expected = {
            "ok": False,
            "error": {
                "type": "verification_error",
                "messageContains": "access list",
            },
        }
        actual = {
            "ok": False,
            "error": {
                "type": "verification_error",
                "message": "Invalid transaction: gas limit exceeds sponsor policy",
            },
        }

        passed, error = self.runner.compare_adapter_response(expected, actual)

        self.assertFalse(passed)
        self.assertEqual(
            error,
            "error.message mismatch: expected to contain 'access list', "
            "got 'Invalid transaction: gas limit exceeds sponsor policy'",
        )

    def test_scenario_wire_expands_repeat_shorthand(self) -> None:
        scenario = {
            "wire": {
                "prefix": "a",
                "repeat": "bc",
                "count": 3,
                "suffix": "d",
            },
        }

        self.assertEqual(self.runner.scenario_wire(scenario), "abcbcbcd")

    def test_exact_format_comparison_rejects_semantically_equivalent_wire(self) -> None:
        expected = {"ok": True, "value": 'description="\\u2014"'}
        actual = {"ok": True, "value": 'description="—"'}

        passed, error = self.runner.compare_format_results(
            self.adapter,
            expected,
            actual,
            "challenge.format",
            "challenge.parse",
            exact=True,
        )

        self.assertFalse(passed)
        self.assertIn("value mismatch", error or "")


class VectorRunnerCapabilitySkipTest(unittest.TestCase):
    VECTOR = {
        "version": "2.0.0",
        "description": "Operation fixture",
        "spec_ref": "test",
        "commands": {"operation": "tempo.fee_payer.cosign"},
        "scenarios": [
            {"name": "one", "description": "d", "tags": ["a"], "input": {}, "expected": {}},
            {"name": "two", "description": "d", "tags": ["b"], "input": {}, "expected": {}},
        ],
    }

    def run_skipping_file(self, output_format: str, tag_filter: str | None = None) -> tuple[VectorRunner, str]:
        runner = VectorRunner(output_format=output_format)
        adapter = AdapterConfig(name="python", command=["python"], capabilities=[])
        with tempfile.TemporaryDirectory() as tmp:
            vector_path = Path(tmp) / "cosign.json"
            vector_path.write_text(json.dumps(self.VECTOR), encoding="utf-8")
            stdout = io.StringIO()
            with mock.patch("vector_runner.load_vector", return_value=self.VECTOR), contextlib.redirect_stdout(stdout):
                runner.run_vector_file(adapter, vector_path, tag_filter=tag_filter)
        return runner, stdout.getvalue()

    def test_unadvertised_operation_is_recorded(self) -> None:
        runner, _ = self.run_skipping_file("json")
        self.assertEqual(
            runner.capability_skips,
            [{"adapter": "python", "vector": "cosign", "operation": "tempo.fee_payer.cosign", "scenarios": 2}],
        )
        self.assertEqual(runner.capability_skipped, 2)

    def test_unadvertised_operation_is_logged_without_verbose(self) -> None:
        _, output = self.run_skipping_file("text")
        self.assertIn("cosign.json SKIPPED (python lacks tempo.fee_payer.cosign, 2 scenario(s))", output)

    def test_tag_filter_limits_counted_scenarios(self) -> None:
        runner, _ = self.run_skipping_file("json", tag_filter="a")
        self.assertEqual(runner.capability_skipped, 1)

    def test_version_excluded_scenarios_are_not_capability_skips(self) -> None:
        vector = dict(self.VECTOR)
        vector["scenarios"] = [
            dict(self.VECTOR["scenarios"][0], sdkVersions={"python": ">1.0.0"}),
            self.VECTOR["scenarios"][1],
        ]
        runner = VectorRunner(output_format="json", sdk_version_resolver=lambda _: "0.9.1")
        adapter = AdapterConfig(name="python", command=["python"], capabilities=[])
        with tempfile.TemporaryDirectory() as tmp:
            vector_path = Path(tmp) / "cosign.json"
            vector_path.write_text(json.dumps(vector), encoding="utf-8")
            with mock.patch("vector_runner.load_vector", return_value=vector), contextlib.redirect_stdout(io.StringIO()):
                runner.run_vector_file(adapter, vector_path)
        self.assertEqual(runner.capability_skipped, 1)
        self.assertEqual(runner.version_skips, 1)

    def test_json_artifact_reports_capability_skips(self) -> None:
        runner, _ = self.run_skipping_file("json")
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            runner._output_json(0, 0, 0)
        output = json.loads(stdout.getvalue())
        self.assertEqual(output["capability_skipped"], 2)
        self.assertEqual(output["capability_skips"][0]["operation"], "tempo.fee_payer.cosign")


class VectorRunnerTempoNodeTest(unittest.TestCase):
    VECTOR = {
        "version": "1.0.0",
        "description": "Node fixture",
        "spec_ref": "test",
        "commands": {"operation": "tempo.charge.credential_node"},
        "scenarios": [
            {
                "name": "one", "description": "d", "tags": ["a"],
                "input": {"challenge": {"id": "x"}},
                "expected": {"ok": True, "value": {"type": "hash", "transaction": {"calls": []}, "settled": True}},
            },
        ],
    }
    ADAPTER = AdapterConfig(name="python", command=["python"], capabilities=["tempo.charge.credential_node"])

    def run_file(self, runner: VectorRunner) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vector_path = Path(tmp) / "tempo-charge-client.json"
            vector_path.write_text(json.dumps(self.VECTOR), encoding="utf-8")
            with mock.patch("vector_runner.load_vector", return_value=self.VECTOR), contextlib.redirect_stdout(io.StringIO()):
                runner.run_vector_file(self.ADAPTER, vector_path)

    def test_node_vectors_skip_without_a_node(self) -> None:
        runner = VectorRunner(output_format="json", tempo_node=False)
        self.run_file(runner)
        self.assertEqual(runner.results, [])
        self.assertEqual(runner.node_skips, [{
            "adapter": "python", "vector": "tempo-charge-client",
            "operation": "tempo.charge.credential_node", "scenarios": 1,
        }])

    def test_node_vectors_pass_the_node_url_and_compare_the_decoded_view(self) -> None:
        runner = VectorRunner(output_format="json", tempo_node=True, jobs=1)
        node = mock.Mock(url="http://127.0.0.1:1")
        calls = []

        def fake_call(adapter, operation, input_value, **kwargs):
            calls.append(input_value)
            return {"ok": True, "value": {"payload": {"type": "hash", "hash": "0x01"}}}, 1.0

        view = {"type": "hash", "transaction": {"calls": []}, "settled": True}
        with mock.patch.object(runner._shared_node, "get", return_value=node), \
                mock.patch.object(runner, "run_operation_timed", side_effect=fake_call), \
                mock.patch("vector_runner.normalize_credential", return_value=view) as normalize:
            self.run_file(runner)
        self.assertEqual(calls, [{"challenge": {"id": "x"}, "rpcUrl": "http://127.0.0.1:1"}])
        normalize.assert_called_once()
        self.assertEqual([r.passed for r in runner.results], [True])


class VectorRunnerJsonArtifactTest(unittest.TestCase):
    """The json output format must stay machine-readable on stdout."""

    def setUp(self) -> None:
        self.runner = VectorRunner(output_format="json")
        self.adapter = AdapterConfig(name="python", command=["python"], capabilities=[])

    def run_vector_file_capturing_stdout(self, content: str) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            vector_path = Path(tmp) / "sample.json"
            vector_path.write_text(content, encoding="utf-8")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.runner.run_vector_file(self.adapter, vector_path)
            return stdout.getvalue()

    def test_invalid_vector_does_not_write_to_stdout(self) -> None:
        stdout = io.StringIO()
        with self.assertRaisesRegex(ValueError, "failed schema validation"):
            with contextlib.redirect_stdout(stdout):
                self.run_vector_file_capturing_stdout(json.dumps({"scenarios": []}))

        self.assertEqual(stdout.getvalue(), "")

    def test_missing_vector_file_does_not_write_to_stdout(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.runner.run_vector_file(self.adapter, Path("/nonexistent/vectors/missing.json"))

        self.assertEqual(stdout.getvalue(), "")

    def test_malformed_vector_file_is_reported_not_fatal(self) -> None:
        import vector_runner as vector_runner_module

        fake_adapter = AdapterConfig(name="fake", command=["true"], capabilities=[])
        with tempfile.TemporaryDirectory() as tmp:
            vectors_dir = Path(tmp)
            (vectors_dir / "broken.json").write_text("{not json", encoding="utf-8")

            original_discover_vectors = vector_runner_module.discover_vector_files
            original_discover_adapters = vector_runner_module.discover_adapters
            vector_runner_module.discover_vector_files = lambda: {"broken": vectors_dir / "broken.json"}
            vector_runner_module.discover_adapters = lambda: {"fake": fake_adapter}
            try:
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    success = self.runner.run(adapter_names=["fake"], vector_names=["broken"])
            finally:
                vector_runner_module.discover_vector_files = original_discover_vectors
                vector_runner_module.discover_adapters = original_discover_adapters

        self.assertFalse(success)
        output = json.loads(stdout.getvalue())
        self.assertEqual(output["status"], "fail")
        failing = [check for check in output["checks"] if check["status"] == "FAILURE"]
        self.assertTrue(any("vector-file-error" in check["id"] for check in failing))
        crash = next(check for check in failing if "vector-file-error" in check["id"])
        # Audits only flag a target unhealthy for "runner"/"adapter" checks.
        self.assertEqual(crash["details"]["vector"], "runner")
        self.assertEqual(crash["details"]["scenario"], "broken_vector_file_error")

    def test_all_version_skipped_selection_fails(self) -> None:
        import vector_runner as vector_runner_module

        fake_adapter = AdapterConfig(name="fake", command=["true"], capabilities=[])
        vector = {
            "version": "2.0.0",
            "description": "SDK version filtering fixture",
            "spec_ref": "test",
            "commands": {"parse": "challenge.parse"},
            "scenarios": [
                {
                    "name": "future_rule",
                    "description": "Only applies to a future SDK version",
                    "tags": ["version"],
                    "object": {},
                    "wire": "unused",
                    "tests": {"parse": True},
                    "sdkVersions": {"fake": ">0.9.1"},
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            vector_path = Path(tmp) / "future.json"
            vector_path.write_text(json.dumps(vector), encoding="utf-8")
            original_discover_vectors = vector_runner_module.discover_vector_files
            original_discover_adapters = vector_runner_module.discover_adapters
            vector_runner_module.discover_vector_files = lambda: {"future": vector_path}
            vector_runner_module.discover_adapters = lambda: {"fake": fake_adapter}
            runner = VectorRunner(
                output_format="json", sdk_version_resolver=lambda _: "0.9.1"
            )
            try:
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    success = runner.run(
                        adapter_names=["fake"], vector_names=["future"]
                    )
            finally:
                vector_runner_module.discover_vector_files = original_discover_vectors
                vector_runner_module.discover_adapters = original_discover_adapters

        self.assertFalse(success)
        output = json.loads(stdout.getvalue())
        self.assertEqual(output["status"], "fail")
        self.assertEqual(output["num_checks"], 1)
        self.assertEqual(output["skipped"], 1)
        failing = [c for c in output["checks"] if c["status"] == "FAILURE"]
        self.assertEqual(len(failing), 1)
        self.assertIn("version-skipped", failing[0]["errorMessage"])


if __name__ == "__main__":
    unittest.main()
