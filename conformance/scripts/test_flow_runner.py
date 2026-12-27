from __future__ import annotations

import base64
import contextlib
import io
import json
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import MagicMock, patch

from flow_runner import (
    FlowResultRecord,
    GoldenResult,
    NativeMismatch,
    RunResult,
    check_native,
    compare_results,
    main,
    passed_by_path,
    start_server,
    wait_for_server,
)
from flow_server import (
    NONCE_BOUND_ID,
    ProblemDetailsRecord,
    has_issuance_nonce,
    mask_nonce_bound_detail,
    perform_request,
    run_json_rpc_flow_case,
)
from models import FlowCase, FlowResult, JsonObject


def golden_results(*documents: JsonObject) -> list[GoldenResult]:
    return [GoldenResult(FlowResult.model_validate(document), document) for document in documents]


class PerformRequestTests(unittest.TestCase):
    def test_put_and_patch_send_configured_body(self) -> None:
        for method in ("PUT", "PATCH"):
            with self.subTest(method=method):
                response = MagicMock()
                response.__enter__.return_value.status = 200
                response.__enter__.return_value.headers = {}
                response.__enter__.return_value.read.return_value = b""

                with patch("flow_runner.urllib.request.urlopen", return_value=response) as urlopen:
                    perform_request(
                        "https://example.com/paid",
                        FlowCase.model_validate(
                            {"name": "paid", "path": "/paid", "http_method": method, "body": '{"amount":"1"}'}
                        ),
                    )

                request = urlopen.call_args.args[0]
                self.assertEqual(request.data, b'{"amount":"1"}')
                self.assertEqual(request.get_header("Content-type"), "application/json")


class ClientHttpFlowTests(unittest.TestCase):
    def test_paid_post_requires_the_adapter_to_preserve_the_body(self) -> None:
        body = '{"prompt":"expensive question"}'
        flow_case = FlowCase.model_validate(
            {
                "name": "same_origin_post_payment_request",
                "path": "/charge/same-origin-post-payment-request",
                "http_method": "POST",
                "body": body,
                "verify_body_preserved": True,
            }
        )
        client = MagicMock()
        client.adapter.capabilities = ["http.payment_request"]
        client.call.return_value = {
            "credentialCalls": 1,
            "ok": True,
            "value": {
                "status": 200,
                "headers": {},
                "body": json.dumps(
                    {
                        "name": "same_origin_post_payment_request",
                        "ok": True,
                        "received_body": body,
                    }
                ),
            },
        }

        trace = [(0, 0, []), (2, 1, [flow_case.name + ":initial", flow_case.name + ":credential"])]
        with patch("flow_runner.wire_observations", side_effect=trace):
            result = check_native(client, "http://127.0.0.1:3000", flow_case)

        self.assertTrue(result["outcome"]["ok"])
        self.assertTrue(result["body_preserved"])

        client.call.return_value["value"]["body"] = json.dumps(
            {
                "name": "same_origin_post_payment_request",
                "ok": True,
                "received_body": "",
            }
        )
        with (
            patch("flow_runner.wire_observations", side_effect=trace),
            self.assertRaisesRegex(NativeMismatch, "body changed"),
        ):
            check_native(client, "http://127.0.0.1:3000", flow_case)


class CompareResultsCapabilitySkipTests(unittest.TestCase):
    def test_missing_http_payment_request_is_temporarily_non_blocking(self) -> None:
        golden = golden_results(
            {
                "name": "plain_payment_request",
                "outcome": {"ok": True, "status": 200},
            }
        )
        actual: list[FlowResultRecord] = [
            {
                "name": "plain_payment_request",
                "outcome": {
                    "ok": True,
                    "status": 0,
                    "skipped": True,
                    "requires": "http.payment_request",
                },
            }
        ]

        results = compare_results(golden, actual, "broken-adapter")

        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].passed)
        self.assertTrue(results[0].skipped)

    def test_skipping_another_required_capability_still_fails(self) -> None:
        golden = golden_results({"name": "required_case", "outcome": {"ok": True, "status": 200}})
        actual: list[FlowResultRecord] = [
            {
                "name": "required_case",
                "outcome": {
                    "ok": True,
                    "status": 0,
                    "skipped": True,
                    "requires": "another.required_capability",
                },
            }
        ]

        results = compare_results(golden, actual, "broken-adapter")

        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].passed)
        self.assertIn("another.required_capability", results[0].error or "")

    def test_both_golden_and_actual_skipped_is_unaffected(self) -> None:
        golden = golden_results(
            {
                "name": "plain_payment_request",
                "outcome": {"ok": True, "status": 0, "skipped": True, "requires": "http.payment_request"},
            }
        )
        actual: list[FlowResultRecord] = [
            {
                "name": "plain_payment_request",
                "outcome": {"ok": True, "status": 0, "skipped": True, "requires": "http.payment_request"},
            }
        ]

        results = compare_results(golden, actual, "adapter")

        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].passed)
        self.assertTrue(results[0].skipped)


def opaque(meta: dict[str, str]) -> str:
    return base64.urlsafe_b64encode(json.dumps(meta).encode()).decode().rstrip("=")


def golden_charge(challenge_id: str, method: str) -> JsonObject:
    return {
        "name": "success_charge",
        "outcome": {"ok": True, "status": 200},
        "challenge": {"id": challenge_id, "method": method, "intent": "charge", "realm": "conformance", "request": {}},
    }


def actual_charge(challenge_id: str, method: str) -> FlowResultRecord:
    return {
        "name": "success_charge",
        "outcome": {"ok": True, "status": 200},
        "challenge": {"id": challenge_id, "method": method, "intent": "charge", "realm": "conformance", "request": {}},
    }


class IssuanceNonceTests(unittest.TestCase):
    def test_detects_reserved_nonce_in_opaque(self) -> None:
        self.assertTrue(has_issuance_nonce({"opaque": opaque({"_mppx_nonce": "0xabc", "order": "1"})}))
        self.assertTrue(has_issuance_nonce({"opaque": opaque({"_mpp_nonce": "AQIDBAUGBwgJCgsMDQ4PEA"})}))

    def test_ignores_other_or_missing_opaque(self) -> None:
        self.assertFalse(has_issuance_nonce({"opaque": opaque({"order": "1"})}))
        self.assertFalse(has_issuance_nonce({"opaque": "not base64url json!"}))
        self.assertFalse(has_issuance_nonce({}))

    def test_nonce_bound_id_is_not_compared(self) -> None:
        golden = golden_results(golden_charge("golden-id", "tempo"))
        actual = [actual_charge(NONCE_BOUND_ID, "tempo")]

        results = compare_results(golden, actual, "typescript")

        self.assertTrue(results[0].passed)

    def test_rest_of_a_nonce_bound_challenge_is_still_compared(self) -> None:
        golden = golden_results(golden_charge("golden-id", "tempo"))
        actual = [actual_charge(NONCE_BOUND_ID, "stripe")]

        results = compare_results(golden, actual, "typescript")

        self.assertFalse(results[0].passed)


class JsonRpcFlowTests(unittest.TestCase):
    flow_case = FlowCase.model_validate({"name": "json_rpc", "path": "/mcp/paid", "json_rpc": True})

    def echoed_challenge(self, challenges: object) -> object:
        """The challenge the retry echoes when the first response lists challenges."""
        body = json.dumps({"error": {"data": {"challenges": challenges}}}).encode()
        with patch("flow_server.perform_json_request", return_value=(402, Message(), body)) as request:
            run_json_rpc_flow_case("http://127.0.0.1:1", self.flow_case)
        return request.call_args_list[1].args[1]["_meta"]["org.paymentauth/credential"]["challenge"]

    def test_malformed_challenges_fail_the_case(self) -> None:
        with self.assertRaisesRegex(KeyError, "0"):
            self.echoed_challenge({"id": "x"})
        with self.assertRaisesRegex(TypeError, "'int' object is not subscriptable"):
            self.echoed_challenge(5)

    def test_first_challenge_is_echoed(self) -> None:
        self.assertEqual(self.echoed_challenge([{"id": "x"}, {"id": "y"}]), {"id": "x"})
        self.assertEqual(self.echoed_challenge("ab"), "a")


class FlowRunnerOutputTests(unittest.TestCase):
    def test_json_output_reports_early_data_validation_failure(self) -> None:
        stdout = io.StringIO()
        with (
            patch.object(sys, "argv", ["flow_runner.py", "--output", "json"]),
            patch("flow_runner.load_flow_cases", side_effect=ValueError("duplicate path")),
            patch("flow_runner.start_server") as start_server,
            contextlib.redirect_stdout(stdout),
        ):
            status = main()

        self.assertEqual(status, 1)
        self.assertFalse(start_server.called)
        output = json.loads(stdout.getvalue())
        self.assertEqual(output["status"], "fail")
        self.assertEqual(output["failed"], 1)
        self.assertIn("duplicate path", output["errors"][0]["error"])


class WaitForServerTests(unittest.TestCase):
    def test_startup_failure_reports_only_the_error_code(self) -> None:
        cmd = [sys.executable, "-c", "import sys; sys.exit('listen EADDRINUSE private detail')"]
        with (
            tempfile.TemporaryDirectory() as directory,
            self.assertRaisesRegex(RuntimeError, "exited with status 1") as caught,
        ):
            start_server(cmd, {}, False, "json", Path(directory) / "ready")
        self.assertEqual(caught.exception.__notes__, ["Flow server startup: EADDRINUSE"])

    def test_fails_fast_when_the_server_exits(self) -> None:
        process = MagicMock()
        process.poll.return_value = 1
        process.returncode = 1

        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(RuntimeError, "exited with status 1"):
            ready = Path(directory) / "ready"
            ready.write_text("43999")
            wait_for_server(ready, timeout=5, process=process)

    def test_uses_the_bound_port_of_this_child(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ready = Path(directory) / "ready"
            ready.write_text("51342")
            self.assertEqual(wait_for_server(ready), "http://127.0.0.1:51342")

    def test_rejects_unbound_port(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            self.assertRaisesRegex(RuntimeError, "Invalid flow server port"),
        ):
            ready = Path(directory) / "ready"
            ready.write_text("0")
            wait_for_server(ready)


class MaskNonceBoundDetailTests(unittest.TestCase):
    def test_masks_the_quoted_id(self) -> None:
        problem: ProblemDetailsRecord = {
            "type": "t",
            "title": None,
            "status": 402,
            "detail": 'Challenge "abc" is invalid: challenge was not issued by this server.',
        }
        self.assertEqual(
            mask_nonce_bound_detail(problem, "abc"),
            {**problem, "detail": 'Challenge "<nonce-bound>" is invalid: challenge was not issued by this server.'},
        )

    def test_leaves_other_details_alone(self) -> None:
        problem: ProblemDetailsRecord = {"type": "t", "title": None, "status": 402, "detail": "Payment is required."}
        self.assertEqual(mask_nonce_bound_detail(problem, "abc"), problem)
        self.assertIsNone(mask_nonce_bound_detail(None, "abc"))
        self.assertIs(mask_nonce_bound_detail(problem, None), problem)


class CoverageSummaryTest(unittest.TestCase):
    def test_controls_are_not_client_passes(self) -> None:
        rows = [
            RunResult("go", "pay", True),
            RunResult("go", "plain", True),
            RunResult("go", "probe", True),
            RunResult("go", "control", True),
            RunResult("rust", "pay", False),
            RunResult("java", "pay", True, skipped=True),
        ]
        paths = {"pay": "sdk-client", "plain": "server-fixture", "probe": "server-probe", "control": "server-control"}
        self.assertEqual(passed_by_path(rows, paths), {"SDK client": 1, "Server probes": 1, "Fixture only": 2})


if __name__ == "__main__":
    unittest.main()
