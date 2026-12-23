"""Tests for the pure logic of charge_race.py."""

import unittest

from charge_race import AMOUNT, EXPECTED, Outcome, balance_call, describe, verdict
from pydantic import JsonValue


class VerdictTest(unittest.TestCase):
    def test_one_settlement_and_one_refusal_passes(self) -> None:
        self.assertEqual(verdict(Outcome(EXPECTED, None, AMOUNT)), "pass")

    def test_two_successes_fail(self) -> None:
        twice: list[JsonValue] = [{"status": 200, "receipt": True}, {"status": 200, "receipt": True}]
        self.assertEqual(verdict(Outcome(twice, None, AMOUNT)), "fail")

    def test_a_refusal_with_a_receipt_fails(self) -> None:
        receipt: list[JsonValue] = [{"status": 200, "receipt": True}, {"status": 402, "receipt": True}]
        self.assertEqual(verdict(Outcome(receipt, None, AMOUNT)), "fail")

    def test_a_success_without_a_receipt_fails(self) -> None:
        bare: list[JsonValue] = [{"status": 200, "receipt": False}, {"status": 402, "receipt": False}]
        self.assertEqual(verdict(Outcome(bare, None, AMOUNT)), "fail")

    def test_two_refusals_fail(self) -> None:
        refused: list[JsonValue] = [{"status": 402, "receipt": False}, {"status": 402, "receipt": False}]
        self.assertEqual(verdict(Outcome(refused, None, AMOUNT)), "fail")

    def test_a_double_or_missing_payment_fails(self) -> None:
        self.assertEqual(verdict(Outcome(EXPECTED, None, 2 * AMOUNT)), "fail")
        self.assertEqual(verdict(Outcome(EXPECTED, None, 0)), "fail")

    def test_unsupported_never_passes(self) -> None:
        self.assertEqual(verdict(Outcome(None, "unsupported_operation", 0)), "unsupported")

    def test_an_adapter_error_fails(self) -> None:
        self.assertEqual(verdict(Outcome(None, "verification_error", AMOUNT)), "fail")


class FormatTest(unittest.TestCase):
    def test_balance_call_pads_the_address(self) -> None:
        address = "0x742D35CC6634C0532925A3B844BC9E7595F8FE00"
        self.assertEqual(balance_call(address), "0x70a08231" + "0" * 24 + address[2:].lower())

    def test_describe_omits_adapter_messages(self) -> None:
        self.assertEqual(describe(Outcome(None, "verification_error", 0)), "error=verification_error paid=0")
        self.assertEqual(describe(Outcome(EXPECTED, None, AMOUNT)), f"results={EXPECTED} paid={AMOUNT}")


if __name__ == "__main__":
    unittest.main()
