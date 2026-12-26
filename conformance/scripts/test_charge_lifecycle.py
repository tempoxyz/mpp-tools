"""Check that broken exchange traces fail independently of installed SDKs."""

import unittest
from http.client import HTTPConnection
from types import SimpleNamespace
from unittest.mock import create_autospec, patch
from urllib.parse import urlsplit

import charge_lifecycle as lifecycle
from harness import AdapterSession


def fake_client() -> AdapterSession:
    """An adapter session whose exchanges the tests replace with canned traces."""
    client = create_autospec(AdapterSession, instance=True)
    client.adapter = SimpleNamespace(name="test")
    return client


class ChargeLifecycleTest(unittest.TestCase):
    def test_forwarded_fields_on_the_wire(self):
        client = fake_client()
        fields = []

        def read_challenge(op, payload, *, timeout, context):
            self.assertEqual(context["caseName"], scenario)
            url = urlsplit(payload["url"])
            conn = HTTPConnection(url.netloc, timeout=timeout)
            try:
                conn.request("GET", url.path)
                response = conn.getresponse()
                self.assertEqual(response.status, 402)
                fields.extend(response.headers.get_all("WWW-Authenticate", []))
                return {"ok": True, "value": {"status": response.status}}
            finally:
                conn.close()

        basic = 'Basic realm="catalog, public"'
        for scenario in lifecycle.FORWARDED:
            with self.subTest(scenario=scenario), patch.object(client, "call", side_effect=read_challenge):
                fields.clear()
                lifecycle.exercise(client, "GET", scenario, "hash", 1)
                self.assertEqual(len(fields), 2 if scenario == "split-fields" else 1)
                self.assertEqual(", ".join(fields).count('Payment id="offer"'), 1)
                if scenario == "split-fields":
                    self.assertEqual(fields[0], basic)
                elif scenario == "combined-first":
                    self.assertTrue(fields[0].endswith(", " + basic))
                else:
                    self.assertTrue(fields[0].startswith(basic + ", Payment "))

    def test_matching_id_alone_does_not_identify_the_offer(self):
        payload = {"type": "hash", "hash": "0x01"}
        for amount, sent, expected in [
            (1, payload, "new"),
            (2, payload, "unexpected"),
            (1, {"type": "zone", "hash": "0x01"}, "unexpected"),
            (1, {"type": "hash", "hash": "0x02"}, "unexpected"),
        ]:
            credential = {
                "challenge": {"id": "offer", "request": lifecycle.request(amount)},
                "payload": sent,
            }
            header = "Payment " + lifecycle.encode(credential)
            self.assertEqual(lifecycle.presentation(header, "original", 1, payload), expected)

    def test_trace_controls(self):
        client = fake_client()
        for scenario, seen, status in [
            ("success", ["none"], 200),
            ("success", ["none", "changed-request"], 200),
            ("success", ["none", "multiple-credentials"], 200),
            ("terminal", ["none", "new", "new"], 402),
            ("success", ["none", "unexpected"], 200),
            ("unavailable", ["none", "new", "new"], 503),
            ("attached", ["attached", "new"], 402),
            ("attached", ["none"], 402),
        ]:
            with self.subTest(scenario=scenario, seen=seen):
                result = {
                    "ok": True,
                    "value": {"status": status},
                    "credentialCalls": 0 if scenario == "attached" else 1,
                }
                with (
                    patch.object(lifecycle, "exercise", return_value=(seen, result)),
                    self.assertRaisesRegex(AssertionError, "presentations="),
                ):
                    lifecycle.check(client, ("GET", scenario, "hash", 1))

    def test_unrelated_http_error_is_not_a_terminal_payment_outcome(self):
        client = fake_client()
        result = {
            "ok": False,
            "credentialCalls": 0,
            "error": {"type": "http_error", "message": "timeout"},
        }
        with (
            patch.object(lifecycle, "exercise", return_value=(["attached"], result)),
            self.assertRaisesRegex(AssertionError, "error=http_error"),
        ):
            lifecycle.check(client, ("GET", "attached", "hash", 1))

    def test_extra_credential_not_sent_is_still_observed(self):
        client = fake_client()
        for scenario, seen, status, calls in [
            ("success", ["none", "new"], 200, 2),
            ("attached", ["attached"], 402, 1),
        ]:
            result = {"ok": True, "value": {"status": status}, "credentialCalls": calls}
            with (
                patch.object(lifecycle, "exercise", return_value=(seen, result)),
                self.assertRaisesRegex(AssertionError, "credentialCalls="),
            ):
                lifecycle.check(client, ("GET", scenario, "hash", 1))

    def test_missing_counter_is_not_zero(self):
        client = fake_client()
        result = {"ok": True, "value": {"status": 402}}
        with (
            patch.object(lifecycle, "exercise", return_value=(["attached"], result)),
            self.assertRaisesRegex(RuntimeError, "no credential count"),
        ):
            lifecycle.check(client, ("GET", "attached", "hash", 1))

    def test_harness_failure_is_not_a_missing_counter(self):
        client = fake_client()
        for reason in (
            "Timeout",
            "Adapter process exited with code 1",
            "Invalid JSON output",
        ):
            result = {
                "ok": False,
                "error": {"type": "unknown_error", "message": reason},
            }
            with (
                patch.object(lifecycle, "exercise", return_value=([], result)),
                self.assertRaisesRegex(RuntimeError, "unknown_error: " + reason.split()[0]),
            ):
                lifecycle.check(client, ("GET", "success", "hash", 1))

    def test_cap_boundaries_are_exact(self):
        amount = 2**53 + 1
        for scenario, cap in [
            ("below-limit", amount + 1),
            ("at-limit", amount),
            ("over-limit", amount - 1),
        ]:
            self.assertEqual(lifecycle.spending_policy(scenario, amount), {"maxAmount": str(cap)})

    def test_refusal_requires_the_expected_reason_and_no_credential(self):
        client = fake_client()
        for seen, calls, reason in [
            (["none"], 0, "timeout"),
            (["none"], 0, "currency not allowed"),
            (["none"], 1, "amount over the limit"),
            (["none", "new"], 0, "amount over the limit"),
        ]:
            result = {
                "ok": False,
                "error": {"type": "http_error", "message": reason},
                "credentialCalls": calls,
            }
            with (
                self.subTest(seen=seen, calls=calls, reason=reason),
                patch.object(lifecycle, "exercise", return_value=(seen, result)),
                self.assertRaises(AssertionError),
            ):
                lifecycle.check(client, ("GET", "over-limit", "hash", 2))

    def test_accepts_correct_policy_outcomes(self):
        client = fake_client()
        allowed = {"ok": True, "value": {"status": 200}, "credentialCalls": 1}
        refused = {
            "ok": False,
            "error": {"type": "http_error", "message": "amount over the limit"},
            "credentialCalls": 0,
        }
        for scenario, seen, result in [
            ("at-limit", ["none", "new"], allowed),
            ("over-limit", ["none"], refused),
        ]:
            with (
                self.subTest(scenario=scenario),
                patch.object(lifecycle, "exercise", return_value=(seen, result)),
            ):
                lifecycle.check(client, ("GET", scenario, "hash", 2))
