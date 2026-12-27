"""Regression checks for evidence that previously looked like a pass."""

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import flow_runner
import pair_runner
import run
import server_verify_runner
from harness import AdapterConfig
from models import VectorFile
from vector_runner import VectorRunner


class RunnerTest(unittest.TestCase):
    def test_help_only_lists_supported_shortcuts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Makefile").write_bytes((Path(__file__).parents[1] / "Makefile").read_bytes())
            extra = root / "adapters" / "not-a-shortcut"
            extra.mkdir(parents=True)
            (extra / "adapter.json").write_text("{}")
            help_text = subprocess.check_output(["make", "help"], cwd=root, text=True)
            self.assertNotIn(extra.name, help_text)
            self.assertIn("typescript", help_text)

    def test_nonfinite_response_is_a_mismatch_even_against_itself(self) -> None:
        for n in (float("inf"), float("-inf"), float("nan")):
            self.assertTrue(pair_runner.compute_diff({"amount": 0}, {"amount": n}))
            self.assertTrue(pair_runner.compute_diff([n], [n]))

    def test_boolean_is_not_a_number(self) -> None:
        self.assertTrue(server_verify_runner.compute_diff({"valid": True}, {"valid": 1}))
        runner = VectorRunner()
        self.assertFalse(runner.compare_adapter_response({"ok": True, "value": [True]}, {"ok": True, "value": [1]})[0])

    def test_flow_does_not_lose_array_order_or_multiplicity(self) -> None:
        self.assertTrue(flow_runner.compute_diff(["first", "second"], ["second", "first"]))
        self.assertTrue(flow_runner.compute_diff(["one"], ["one", "one"]))

    def test_parser_and_formatter_cannot_agree_to_drop_a_field(self) -> None:
        fixture = VectorFile.model_validate(
            {
                "version": "2.1.0",
                "description": "format only",
                "spec_ref": "core",
                "commands": {"parse": "challenge.parse", "format": "challenge.format"},
                "scenarios": [
                    {
                        "name": "drops_realm",
                        "description": "d",
                        "tags": [],
                        "object": {"realm": "shop"},
                        "wire": 'Payment realm="shop"',
                        "tests": {"format": True},
                    }
                ],
            }
        )
        runner = VectorRunner(output_format="json", jobs=1)
        adapter = AdapterConfig(name="python", command=["unused"], capabilities=["challenge.format", "challenge.parse"])

        def broken(_adapter, op, *_args, **_kwargs):
            value = {"header": "Payment"} if op == "challenge.format" else {}
            return {"ok": True, "value": value}, 1

        with (
            patch("vector_runner.load_vector_file", return_value=fixture),
            patch.object(runner, "run_operation_timed", side_effect=broken),
        ):
            runner.run_vector_file(adapter, Path(__file__))
        self.assertEqual(len(runner.results), 1)
        self.assertFalse(runner.results[0].passed)

    def test_typo_is_not_an_unsupported_pair(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(pair_runner.main(["--adapter", "typo"]), 2)

    def test_unsupported_is_not_a_pass(self) -> None:
        with (
            tempfile.TemporaryDirectory() as d,
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            report = Path(d) / "report.json"
            self.assertNotEqual(
                run.main(["--sdk", "go", "--suite", "server", "--case", "mismatched_request", "--report", str(report)]),
                0,
            )
            self.assertEqual(set(json.loads(report.read_text())["counts"]["server"]["go"]), {"unsupported"})

    def test_selection(self) -> None:
        self.assertEqual(run.matching_suites("replay_rejected", ["pairs"]), ["pairs"])
        self.assertEqual(run.matching_suites("success_charge", ["flow"]), ["flow"])
        self.assertEqual(run.matching_suites("does_not_exist", list(run.SUITES)), [])

    def test_nightly_is_the_full_matrix_without_duplicates(self) -> None:
        adapters = run.discover_adapters()
        full = pair_runner.select_pairs(adapters, "all", "all", "all")
        nightly = [
            pair
            for name in adapters
            for pair in pair_runner.select_pairs(adapters, name, "all", "all", include_cross=name == "rust")
        ]
        self.assertCountEqual(nightly, full)
        self.assertIn(("python", "go"), nightly)
        self.assertNotIn(("python", "go"), pair_runner.select_pairs(adapters, "rust", "all", "all"))

    def test_no_client_can_claim_success_without_an_exchange(self) -> None:
        from unittest.mock import MagicMock

        adapter = MagicMock()
        adapter.adapter.capabilities = ["http.payment_request"]
        cases = {case.name: case for case in flow_runner.load_flow_cases()}
        paid = cases["same_origin_payment_request"]
        redirect = cases["cross_origin_redirect_before_402_rejected"]
        for case, counts in [
            (paid, (0, 0, [])),
            (paid, (1, 0, ["same_origin_payment_request:initial"])),
            (redirect, (2, 1, ["redirect", "unexpected"])),
        ]:
            with (
                self.subTest(case=case.name),
                patch("flow_runner.wire_observations", side_effect=[(0, 0, []), counts]),
                self.assertRaises(flow_runner.NativeMismatch),
            ):
                flow_runner.run_flow_case(adapter, "http://localhost", case, {}, False)

    def test_skipped_flows_do_not_create_success_checks(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            flow_runner.output_json([flow_runner.RunResult("java", "missing", True, skipped=True)], 0, 0, 1)
        data = json.loads(output.getvalue())
        self.assertEqual(data["checks"], [])
        self.assertEqual(data["num_checks"], 0)
        self.assertEqual(data["unsupported"], ["missing"])
        self.assertEqual(data["status"], "fail")

    def test_unsupported_settlement_writes_report_without_starting_node(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch("settlement.matrix") as matrix:
            for sdk, cases in [("java", ["settle_push", "settle_pull"]), ("ruby", ["settle_pull"])]:
                path = Path(tmp) / f"{sdk}.json"
                args = ["--suite", "settlement", "--sdk", sdk, "--report", str(path)]
                if len(cases) == 1:
                    args.extend(["--case", cases[0]])
                with self.subTest(sdk=sdk), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(run.main(args), 1)
                    rows = json.loads(path.read_text())["results"]
                    self.assertEqual(
                        [(r["sdk"], r["case"], r["status"]) for r in rows],
                        [(sdk, case, "unsupported") for case in cases],
                    )
            matrix.assert_not_called()

    def test_deferred_flow_is_not_an_error_alongside_executed_vectors(self) -> None:
        def vectors(flags, *, report):
            report.append(run.Result("vectors", "java", "one", "pass", "adapter"))
            return 0

        with (
            patch.object(run, "SUITES", {"vectors": vectors, "flow": flow_runner.main}),
            patch("flow_runner.start_server", side_effect=AssertionError),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(run.main(["--sdk", "java"]), 0)
            self.assertIn("UNSUPPORTED", out.getvalue())

    def test_external_vector_node_does_not_start_implicit_settlement(self) -> None:
        def vectors(flags, *, report):
            self.assertIn("--tempo-node", flags)
            report.append(run.Result("vectors", "go", "one", "pass", "adapter"))
            return 0

        settle = Mock()
        with (
            patch.dict("os.environ", TEMPO_RPC_URL="http://example.invalid"),
            patch.object(run, "SUITES", {"vectors": vectors, "settlement": settle}),
            contextlib.redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(run.main(["--tempo-node"]), 0)
            self.assertIn("unset TEMPO_RPC_URL", err.getvalue())
            settle.assert_not_called()

    def test_explicit_settlement_explains_external_node_refusal(self) -> None:
        with (
            patch.dict("os.environ", TEMPO_RPC_URL="http://example.invalid"),
            contextlib.redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(run.main(["--suite", "settlement"]), 1)
            self.assertIn("unset TEMPO_RPC_URL", err.getvalue())
            self.assertNotIn("example.invalid", err.getvalue())

    def test_setup_failure_is_reported_without_payload(self) -> None:
        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict(run.SUITES, {"pairs": Mock(side_effect=RuntimeError("private details"))}),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            report = Path(d) / "report.json"
            self.assertEqual(run.main(["--suite", "pairs", "--report", str(report)]), 1)
            self.assertEqual(json.loads(report.read_text())["counts"], {"pairs": {"all": {"error": 1}}})
            self.assertNotIn("private details", report.read_text())

    def test_unexpected_pass_fails_even_if_suite_returns_success(self) -> None:
        def stale(_flags, *, report):
            report.append(run.Result("pairs", "go -> rust", "stale", "xpass", "http"))
            return 0

        with patch.dict(run.SUITES, {"pairs": stale}):
            self.assertEqual(run.main(["--suite", "pairs"]), 1)

    def test_only_dynamic_error_text_is_normalized(self) -> None:
        self.assertEqual(flow_runner.normalize_error_type("challenge_parse_error: details"), "challenge_parse_error")
        self.assertNotEqual(
            flow_runner.normalize_error_type("urn:mpp:one"), flow_runner.normalize_error_type("urn:mpp:two")
        )
        response = {
            "outcome": {"status": 402, "content_type": "application/problem+json"},
            "problem_details": {"type": "urn:mpp:one"},
        }
        changed = {"outcome": {"status": 402}, "problem_details": {"type": "urn:mpp:two"}}
        self.assertTrue(
            flow_runner.compute_diff(flow_runner.normalize_result(response), flow_runner.normalize_result(changed))
        )

    def test_missing_or_mismatched_manifest_fails_closed(self) -> None:
        import select_ci_adapters

        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            (base / "schemas").mkdir()
            (base / "schemas/protocol.schema.json").write_text(json.dumps({"$defs": {"AdapterName": {"enum": ["go"]}}}))
            with self.assertRaisesRegex(ValueError, "disagree"):
                select_ci_adapters.adapter_names(base)
            folder = base / "adapters/go"
            folder.mkdir(parents=True)
            (folder / "adapter.json").write_text('{"name":"rust"}')
            with self.assertRaisesRegex(ValueError, "invalid adapter name"):
                select_ci_adapters.adapter_names(base)

    def test_harness_checks_alone_are_not_sdk_conformance(self) -> None:
        def fixture(_flags, *, report):
            report.append(run.Result("flow", "go", "discovery_document", "harness", "server-fixture"))
            return 0

        with patch.dict(run.SUITES, {"flow": fixture}), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run.main(["--suite", "flow"]), 1)

    def test_golden_never_records_a_crash_or_omitted_case(self) -> None:
        for rows in [
            [],
            [flow_runner.skipped_flow("test", "example")],
            [flow_runner.flow_error("test", 0, "case_error: crash")],
        ]:
            with (
                self.subTest(rows=rows),
                patch("flow_runner.run_adapter_flows", return_value=rows),
                patch("flow_runner.write_flow_results") as write,
            ):
                with self.assertRaisesRegex(RuntimeError, "refusing to record"):
                    flow_runner.update_golden_results(
                        {"typescript": run.discover_adapters()["typescript"]}, "http://localhost", False
                    )
                write.assert_not_called()

    def test_bare_http_control_is_not_a_payment_client(self) -> None:
        cases = {c.name: flow_runner.flow_path(c) for c in flow_runner.load_flow_cases()}
        self.assertEqual(cases["free_endpoint"], "sdk-client")
        self.assertEqual(cases["non_402_error"], "sdk-client")
        self.assertEqual(cases["plain_payment_request"], "server-fixture")
        self.assertEqual(cases["same_origin_payment_request"], "sdk-client")
        self.assertEqual(cases["concurrent_replay_rejected"], "server-control")
        self.assertEqual(cases["success_charge"], "sdk-client")
