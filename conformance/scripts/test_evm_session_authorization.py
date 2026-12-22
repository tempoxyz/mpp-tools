"""Check the offline EIP-3009 open and top-up Credentials."""

import hashlib
import json
import unittest
from pathlib import Path


class SessionAuthorization(unittest.TestCase):
    def test_deposits(self) -> None:
        # Pin the full examples after checking the ABI-derived nonces,
        # channel IDs and EIP-712 signatures with viem and eth-account.
        answers = {
            "payer_open": "8a34d6c9c7f1af9556d0a8e14da0f443d52f01b373c0917061199ebe37b012d9",
            "payer_topUp": "11dd0d2800a8d52fd878e0216e287ea174f4490b768571d1a0238a7aa3f56020",
            "delegated_open": "7c94e0f67664fe85dc7f879bfbaaa9d7e4d00d49b1d86f0d936df2fa3632c63d",
            "delegated_topUp": "56bfad73ade67840bfcf64cb54501af6269bd2ae3fbec127e170789bc6c7e97b",
        }
        path = Path(__file__).resolve().parents[1] / "vectors" / "evm-session-authorization.json"
        scenarios = json.loads(path.read_text())["scenarios"]
        self.assertCountEqual([case["name"] for case in scenarios], list(answers))
        cases = {case["name"]: case["object"] for case in scenarios}
        nonces = set()
        for role in ("payer", "delegated"):
            opening = cases[role + "_open"]["payload"]
            for action in ("open", "topUp"):
                name = role + "_" + action
                with self.subTest(name=name):
                    obj = cases[name]
                    request = obj["challenge"]["request"]
                    details = request["methodDetails"]
                    payload = obj["payload"]
                    auth = payload["authorization"]
                    self.assertIs(details["feePayer"], True)
                    self.assertEqual(details["credentialTypes"], ["authorization"])
                    self.assertEqual(payload["type"], "authorization")
                    self.assertEqual(payload["action"], action)
                    self.assertEqual(payload["channelId"], opening["channelId"])
                    self.assertEqual(auth["from"], opening["authorization"]["from"])
                    self.assertEqual(auth["to"], details["escrowContract"])
                    self.assertEqual((auth["validAfter"], auth["validBefore"]), ("0", "1893456000"))
                    self.assertRegex(payload["salt"], r"^0x[0-9a-f]{64}\Z")
                    self.assertRegex(auth["nonce"], r"^0x[0-9a-f]{64}\Z")
                    self.assertNotIn(auth["nonce"], nonces)
                    nonces.add(auth["nonce"])
                    if action == "open":
                        self.assertEqual("authorizedSigner" in payload, role == "delegated")
                        self.assertEqual(auth["value"], "10000000")
                        self.assertEqual(payload["cumulativeAmount"], "0")
                        self.assertNotEqual(payload["voucherSignature"], payload["signature"])
                    else:
                        self.assertNotEqual(payload["salt"], opening["salt"])
                        self.assertEqual(details["channelId"], opening["channelId"])
                        self.assertEqual(payload["additionalDeposit"], auth["value"])
                    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
                    self.assertEqual(hashlib.sha256(encoded).hexdigest(), answers[name])
