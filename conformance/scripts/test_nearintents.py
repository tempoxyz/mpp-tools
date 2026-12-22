"""Cross-check the linked NEAR Intents examples independently of the SDK codecs."""

import base64
import hashlib
import json
import unittest
from pathlib import Path
from typing import Any

from solana_fixtures import decode58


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
        for origin, proof, name in (
            ("arbitrum", "deposit_hash", "nearintents_charge"),
            ("bitcoin", "bitcoin_deposit", "nearintents_bitcoin"),
        ):
            with self.subTest(origin=origin):
                offer = fixture("nearintents-challenges", origin)
                credential = fixture("nearintents-credentials", proof)
                receipt = fixture("method-receipts", name)["object"]
                self.assertEqual(credential["object"]["challenge"], offer["object"])
                encoded = credential["wire"].removeprefix("Payment ")
                echoed = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))["challenge"]
                request = offer["object"]["request"]
                # These examples have ASCII keys and only safe integer numbers.
                canonical = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
                expected = base64.urlsafe_b64encode(canonical).decode().rstrip("=")
                self.assertEqual(echoed["request"], expected)
                self.assertIn(f'request="{expected}"', offer["wire"])
                self.assertEqual(receipt["challengeId"], offer["object"]["id"])
                self.assertEqual(receipt["destinationNetwork"], request["methodDetails"]["destinationNetwork"])
                self.assertEqual(credential["object"]["payload"], {"type": "hash", "hash": receipt["originTxHash"]})
                if origin == "bitcoin":
                    self.assertNotIn("source", credential["object"])
                    self.assertRegex(receipt["originTxHash"], r"^[0-9a-f]{64}\Z")
                    self.assertEqual(receipt["originTxHash"], "45" * 32)
                    expected_reference = bytes(range(32, 64))
                else:
                    self.assertRegex(receipt["originTxHash"], r"^0x[0-9a-f]{64}\Z")
                    expected_reference = bytes(range(1, 33))
                self.assertEqual(decode58(receipt["reference"], 32), expected_reference)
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

    def test_nep413_messages(self) -> None:
        # Independent digest constants from the draft's five NEP-413 test vectors.
        digests = {
            "voucher": "c2ce8a32fe61a25c19981b3665b6d0607a7a9b850addd2548ae8129ff1f27d3b",
            "open": "f15dae1de948f558e6130f88f916fedb67d2636c8e0499254127e44dc95fe628",
            "open_refund": "3bc4519d2d13ec9b2c61a8bf9bc3f0ea7253362de64ffe4386460ca2b4af01e4",
            "topup": "66b8a5259cef8fe6d8b7c2dba015a105bfc68d622ab7855a097f7b513ef377fc",
            "close": "415c95dc779ea24a70ed208bf6060211eb543e539ff3cfac6d68d7d58d9834b1",
        }
        cases = {key: fixture("nearintents-session-credentials", key)["object"] for key in digests}
        opening = cases["open"]["challenge"]
        funding = opening["request"]["methodDetails"]["funding"]
        reference = funding["originNetwork"] + ":" + funding["depositAddress"]
        first = cases["voucher"]["payload"]

        def sized(value: bytes) -> bytes:
            return len(value).to_bytes(4, "little") + value

        for name, expected in digests.items():
            with self.subTest(name=name):
                challenge = cases[name]["challenge"]
                message = cases[name]["payload"].copy()
                self.assertTrue(message.pop("signature").startswith("ed25519:"))
                if name == "topup":
                    new_funding = challenge["request"]["methodDetails"]["funding"]
                    self.assertNotEqual(new_funding["depositAddress"], funding["depositAddress"])
                    self.assertNotEqual(challenge["id"], opening["id"])
                    self.assertEqual(challenge["request"]["currency"], opening["request"]["currency"])
                else:
                    self.assertEqual(challenge, opening)
                if message["action"] == "open":
                    self.assertEqual(
                        message.pop("voucher"), {"cumulative": first["cumulative"], "signature": first["signature"]}
                    )
                else:
                    self.assertEqual(message["reference"], reference)
                if message["action"] in ("open", "topUp"):
                    message["challengeId"] = challenge["id"]
                if message["action"] == "voucher":
                    message["currency"] = opening["request"]["currency"]
                message.update(domain="mpp-nearintents-session-v1", realm=challenge["realm"])
                # These messages contain only ASCII keys and string values.
                raw = json.dumps(message, sort_keys=True, separators=(",", ":")).encode()
                recipient = challenge["request"]["recipient"].encode()
                payload = (
                    (2147484061).to_bytes(4, "little")
                    + sized(raw)
                    + hashlib.sha256(raw).digest()
                    + sized(recipient)
                    + b"\x00"
                )
                self.assertEqual(hashlib.sha256(payload).hexdigest(), expected)
