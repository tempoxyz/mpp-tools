"""Check relationships between method receipt fixtures without relying on codec normalization."""

import base64
import json
import unittest
from pathlib import Path


class MethodReceiptExamples(unittest.TestCase):
    def setUp(self) -> None:
        path = Path(__file__).resolve().parents[1] / "vectors" / "method-receipts.json"
        cases = json.loads(path.read_text())["scenarios"]
        self.receipts = {case["name"]: case["object"] for case in cases}
        self.assertEqual(len(self.receipts), len(cases))
        for case in cases:
            wire = case["wire"]
            decoded = json.loads(base64.urlsafe_b64decode(wire + "=" * (-len(wire) % 4)))
            self.assertEqual(decoded, case["object"], case["name"])

    def test_xrpl_transactions(self) -> None:
        charge = self.receipts["xrpl_charge"]
        self.assertEqual(charge["reference"], charge["txHash"])
        self.assertRegex(charge["txHash"], r"^[0-9A-F]{64}$")
        for action in ("open", "voucher", "deferred_close", "redeemed_close"):
            with self.subTest(action=action):
                receipt = self.receipts[f"xrpl_{action}"]
                self.assertRegex(receipt["channelId"], r"^[0-9A-Fa-f]{64}$")
                if action in ("open", "redeemed_close"):
                    self.assertRegex(receipt["txHash"], r"^[0-9A-F]{64}$")
                else:
                    self.assertNotIn("txHash", receipt)
                if action != "open":
                    self.assertRegex(receipt["cumulative"], r"^[0-9]+$")

    def test_nearintents_balances(self) -> None:
        opening, topup, close = (self.receipts[f"nearintents_{step}"] for step in ("open", "topup", "close"))
        self.assertNotEqual(opening["originTxHash"], topup["originTxHash"])
        self.assertGreater(int(topup["funded"]), int(opening["funded"]))
        for receipt in (opening, topup, close):
            self.assertEqual(receipt["reference"], opening["reference"])
            self.assertLessEqual(int(receipt["authorized"]), int(receipt["funded"]))
            self.assertLessEqual(int(receipt["spent"]), int(receipt["authorized"]))
            self.assertEqual(receipt["remaining"], str(int(receipt["authorized"]) - int(receipt["spent"])))
        self.assertIs(close["final"], True)
        self.assertEqual(close["refund"]["amount"], str(int(close["funded"]) - int(close["spent"])))

    def test_channel_totals(self) -> None:
        for method in ("evm", "solana"):
            receipt = self.receipts[f"{method}_session"]
            self.assertLessEqual(int(receipt["spent"]), int(receipt["acceptedCumulative"]))
        evm = self.receipts["evm_session"]
        self.assertEqual(evm["reference"], evm["channelId"])
        self.assertEqual(int(evm["acceptedCumulative"]) - int(evm["spent"]), 2)
        self.assertEqual(self.receipts["solana_session"]["idleTimeoutSeconds"], 3600)
