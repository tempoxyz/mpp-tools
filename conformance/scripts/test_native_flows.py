"""A final 200 or a plausible adapter error is not proof of a payment exchange."""

import unittest
from unittest.mock import Mock, patch

import flow_runner as flows
import run


class NativeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cases = {c.name: c for c in flows.load_flow_cases()}
        self.client = Mock()
        self.client.adapter.name = "go"

    def test_required_clients_and_sources(self) -> None:
        for sdk in ("typescript", "go", "python", "rust"):
            self.assertIn(sdk, flows.NATIVE_SDKS)
            self.assertIn("http.payment_request", run.discover_adapters()[sdk].capabilities)
        self.assertEqual(
            {name for name, c in self.cases.items() if flows.flow_path(c) == "sdk-client"}, flows.REQUIRED_NATIVE
        )
        for name in flows.REQUIRED_NATIVE:
            case = self.cases[name]
            self.assertFalse(case.server_only or case.mode == "plain")
            self.assertEqual(run.matching_suites(name, ["flow", "server"]), ["flow"])

    def test_coverage_regression_is_separate_from_an_assertion_failure(self) -> None:
        paths = {name: flows.flow_path(case) for name, case in self.cases.items()}
        rows = [flows.RunResult("go", name, True) for name in paths]
        self.assertEqual(flows.missing_native(rows, paths), [])
        name = "success_charge"
        rows = [r for r in rows if r.name != name]
        self.assertEqual(flows.missing_native(rows, paths), [name])
        self.assertEqual(flows.missing_native([*rows, flows.RunResult("go", name, False)], paths), [])
        self.assertEqual(flows.missing_native([*rows, flows.RunResult("go", name, True, skipped=True)], paths), [name])

    def test_acceptance_requires_the_original_request_then_one_credential(self) -> None:
        case = self.cases["no_receipt_header"]
        initial, paid = case.name + ":initial", case.name + ":credential"
        self.client.call.return_value = {
            "ok": True,
            "credentialCalls": 1,
            "value": {"status": 200, "headers": {}, "body": '{"name":"no_receipt_header","ok":true}'},
        }
        for trace in ([], [paid, initial], [initial, paid, paid], [initial, "unexpected"]):
            with (
                self.subTest(trace=trace),
                patch("flow_runner.wire_observations", side_effect=[(0, 0, []), (len(trace), 1, trace)]),
                self.assertRaises(flows.NativeMismatch),
            ):
                flows.check_native(self.client, "http://localhost", case)
        for change in ("receipt", "calls"):
            with (
                self.subTest(change=change),
                patch("flow_runner.wire_observations", side_effect=[(0, 0, []), (2, 1, [initial, paid])]),
                self.assertRaises(flows.NativeMismatch),
            ):
                if change == "receipt":
                    self.client.call.return_value["value"]["headers"] = {"payment-receipt": "unexpected"}
                else:
                    self.client.call.return_value["value"]["headers"] = {}
                    del self.client.call.return_value["credentialCalls"]
                flows.check_native(self.client, "http://localhost", case)

    def test_refusal_cannot_mask_a_credential_or_crash(self) -> None:
        case = self.cases["expired_challenge"]
        for calls, error in [(1, "http_error"), (0, "unknown_error")]:
            self.client.call.return_value = {"ok": False, "error": {"type": error}, "credentialCalls": calls}
            with (
                patch("flow_runner.wire_observations", side_effect=[(0, 0, []), (1, 0, [case.name + ":initial"])]),
                self.assertRaises(flows.NativeMismatch),
            ):
                flows.check_native(self.client, "http://localhost", case)

    def test_pair_success_requires_each_server_observation(self) -> None:
        import pair_runner as pairs

        snapshots = pairs.read_snapshots()
        scenarios = {s.name: s for s in pairs.load_scenarios()}
        for name in ("happy_path", "requires_auth", "multi_offer"):
            expected = snapshots[name]
            for field in ("challenged", "credentials", "handled", "settled"):
                with self.subTest(name=name, field=field):
                    self.assertEqual(expected[1]["name"], "pay")
                    self.assertEqual(expected[1].get(field), 1)
                    actual = list(expected)
                    actual[1] = {**actual[1], field: 0}
                    self.assertTrue(pairs.compare(scenarios[name], expected, actual, "go", "rust").failed)

    def test_idempotency_requires_one_creation_across_both_exchanges(self) -> None:
        case = self.cases["idempotent_post_side_effect"]
        self.client.call.return_value = {"ok": True, "credentialCalls": 1}
        for repeat, suffix in [(False, ""), (True, ":created")]:
            trace = [case.name + ":initial", case.name + ":credential" + suffix]
            with (
                self.subTest(repeat=repeat),
                patch("flow_runner.wire_observations", side_effect=[(0, 0, []), (2, 1, trace)]),
                self.assertRaisesRegex(flows.NativeMismatch, "sequence"),
            ):
                flows.check_native(self.client, "http://localhost", case, repeat=repeat)

    def test_probe_has_no_client_fallback(self) -> None:
        for case in self.cases.values():
            if case.server_probe:
                self.assertEqual(run.matching_suites(case.name, ["server", "flow"]), ["server"])
                self.assertFalse(flows.selected(case, "typescript", "clients"))
                self.assertFalse(flows.selected(case, "go", "all"))
                self.assertTrue(flows.selected(case, "typescript", "probes"))
            if case.client_flow:
                with patch("flow_runner.run_server_probe", side_effect=AssertionError):
                    self.client.adapter.capabilities = []
                    result = flows.run_flow_case(self.client, "http://localhost", case, {}, False)
                    self.assertTrue(result["outcome"]["skipped"])
        self.client.call.assert_not_called()

    def test_ambiguous_or_unclassified_cases_fail_closed(self) -> None:
        case = self.cases["success_charge"]
        for change in ({"client_flow": False}, {"server_probe": True}):
            with self.assertRaises(ValueError):
                flows.flow_path(case.model_copy(update=change))


class RefusalEvidence(unittest.TestCase):
    def test_expiry_requires_the_actual_deadline_not_a_transport_failure(self) -> None:
        case = next(c for c in flows.load_flow_cases() if c.name == "expired_challenge")
        client = Mock()
        for reason in ["timeout", "no method", "Payment expired at 2021-01-01T00:00:00Z.", ""]:
            client.call.return_value = {
                "ok": False,
                "credentialCalls": 0,
                "error": {"type": "http_error", "message": reason},
            }
            with (
                self.subTest(reason=reason),
                patch("flow_runner.wire_observations", side_effect=[(0, 0, []), (1, 0, [case.name + ":initial"])]),
                self.assertRaises(flows.NativeMismatch),
            ):
                flows.check_native(client, "http://localhost", case)
