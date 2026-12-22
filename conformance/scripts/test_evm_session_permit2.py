"""Check Permit2 relationships across synthetic session Credential examples."""

import json
import unittest
from pathlib import Path


class Permit2SessionExamples(unittest.TestCase):
    def test_witnesses(self) -> None:
        path = Path(__file__).resolve().parents[1] / "vectors" / "evm-session-permit2.json"
        scenarios = json.loads(path.read_text())["scenarios"]
        cases = {case["name"]: case["object"] for case in scenarios}
        nonces: set[str] = set()
        for role in ("payer", "delegated"):
            opening = cases[f"{role}_open"]["payload"]
            for action in ("open", "topUp"):
                with self.subTest(role=role, action=action):
                    case = cases[f"{role}_{action}"]
                    request = case["challenge"]["request"]
                    details = request["methodDetails"]
                    payload = case["payload"]
                    auth = payload["authorization"]
                    self.assertIs(details["feePayer"], True)
                    self.assertEqual(details["credentialTypes"], ["permit2"])
                    self.assertEqual(payload["type"], "permit2")
                    self.assertEqual(payload["action"], action)
                    self.assertEqual(payload["channelId"], opening["channelId"])
                    self.assertNotEqual(details["permit2Contract"], details["escrowContract"])
                    self.assertNotIn("spender", auth)
                    self.assertEqual(auth["from"], opening["authorization"]["from"])
                    self.assertEqual(auth["permitted"]["token"], request["currency"])
                    self.assertRegex(auth["nonce"], r"^[1-9][0-9]*\Z")
                    self.assertGreater(int(auth["nonce"]), 2**53)
                    self.assertNotIn(auth["nonce"], nonces)
                    nonces.add(auth["nonce"])
                    self.assertRegex(payload["signature"], r"^0x[0-9a-f]{130}\Z")
                    if action == "open":
                        self.assertEqual("authorizedSigner" in payload, role == "delegated")
                        signer = payload.get("authorizedSigner", "0x" + "00" * 20)
                        self.assertEqual(
                            auth["witness"],
                            {"payee": request["recipient"], "salt": payload["salt"], "authorizedSigner": signer},
                        )
                        self.assertEqual(payload["cumulativeAmount"], "0")
                        self.assertRegex(payload["voucherSignature"], r"^0x[0-9a-f]{130}\Z")
                    else:
                        self.assertNotIn("salt", payload)
                        self.assertEqual(details["channelId"], opening["channelId"])
                        self.assertEqual(auth["witness"], {"channelId": opening["channelId"]})
                        self.assertEqual(payload["additionalDeposit"], auth["permitted"]["amount"])
