"""Cross-check the linked NEAR Intents examples independently of the SDK codecs."""

import base64
import json
import unittest
from pathlib import Path
from typing import Any


def fixture(file: str, name: str) -> dict[str, Any]:
    path = Path(__file__).resolve().parents[1] / "vectors" / f"{file}.json"
    (case,) = (s for s in json.loads(path.read_text())["scenarios"] if s["name"] == name)
    return case


class NearIntentsExamples(unittest.TestCase):
    def test_quote_legs(self) -> None:
        for origin, network, asset in (
            ("arbitrum", "eip155:42161", "erc20:0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),
            ("bitcoin", "bip122:000000000019d6689c085ae165831e93", "slip44:0"),
        ):
            with self.subTest(origin=origin):
                request = fixture("nearintents-challenges", origin)["object"]["request"]
                details = request["methodDetails"]
                self.assertEqual(request["currency"].split("/"), [network, asset])
                self.assertEqual(details["originNetwork"], network)
                self.assertEqual(details["destinationNetwork"], "near:mainnet")
                chain, token = details["destinationAsset"].split("/")
                self.assertEqual(chain, details["destinationNetwork"])
                self.assertRegex(token, r"^nep141:[0-9a-f]{64}$")
                self.assertEqual(details["credentialTypes"], ["hash"])
                self.assertEqual(details["amountOut"], "1000000")
                self.assertGreater(int(details["minAmountIn"]), 0)
                self.assertLess(int(details["minAmountIn"]), int(request["amount"]))

    def test_deposit_and_receipt(self) -> None:
        offer = fixture("nearintents-challenges", "arbitrum")
        credential = fixture("nearintents-credentials", "deposit_hash")
        receipt = fixture("method-receipts", "nearintents_charge")["object"]
        self.assertEqual(credential["object"]["challenge"], offer["object"])
        encoded = credential["wire"].removeprefix("Payment ")
        echoed = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))["challenge"]
        self.assertIn(f'request="{echoed["request"]}"', offer["wire"])
        self.assertEqual(receipt["challengeId"], offer["object"]["id"])
        self.assertEqual(
            receipt["destinationNetwork"], offer["object"]["request"]["methodDetails"]["destinationNetwork"]
        )
        self.assertEqual(credential["object"]["payload"], {"type": "hash", "hash": receipt["originTxHash"]})
        self.assertRegex(receipt["originTxHash"], r"^0x[0-9a-f]{64}$")
        self.assertNotEqual(receipt["originTxHash"], receipt["reference"])

    def test_funding_and_refund_terms(self) -> None:
        for name, origin in (("origin_refund", True), ("intents_only", False)):
            with self.subTest(name=name):
                request = fixture("nearintents-session-challenges", name)["object"]["request"]
                details = request["methodDetails"]
                funding = details["funding"]
                self.assertEqual(request["amount"], "10")
                self.assertEqual(funding["asset"].split("/")[0], funding["originNetwork"])
                self.assertEqual(
                    (funding["amount"], funding["minAmountIn"], funding["amountOut"]), ("5025000", "5010000", "5000000")
                )
                self.assertEqual(details["refundTypes"], ["intents", "origin"] if origin else ["intents"])
                if origin:
                    self.assertEqual(details["minOriginRefund"], "1000000")
                else:
                    self.assertNotIn("minOriginRefund", details)
