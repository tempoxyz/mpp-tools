"""Check single and split Permit2 charge credentials without sending a transaction."""

import hashlib
import json
import unittest
from pathlib import Path


class Permit2Charge(unittest.TestCase):
    def test_transfers_and_witness(self) -> None:
        path = Path(__file__).resolve().parents[1] / "vectors" / "evm-charge-permit2.json"
        cases = {case["name"]: case["object"] for case in json.loads(path.read_text())["scenarios"]}
        self.assertEqual(set(cases), {"single", "split"})
        # Pin the inputs and signatures recovered offline with viem and eth-account.
        answers = {
            "single": "b0f1b0f1fddcf24cc825d46fef4e55c429e60086775163622d0c01d4d16d1c86",
            "split": "eabf23b570ed96e5a5d788e3e94f6fbf9e31e3c1a2223bc31ca99aab1b93674a",
        }
        for name, obj in cases.items():
            with self.subTest(name=name):
                challenge = obj["challenge"]
                request = challenge["request"]
                details = request["methodDetails"]
                payload = obj["payload"]
                self.assertEqual(payload["type"], "permit2")
                self.assertEqual(details["credentialTypes"], ["permit2"])
                self.assertEqual(challenge["realm"], "pay.example")
                self.assertEqual(challenge["id"], "permit_" + name)
                witness = payload["witness"]
                self.assertEqual(witness["externalId"], request.get("externalId", ""))
                self.assertRegex(witness["challengeHash"], r"^0x[0-9a-f]{64}\Z")
                self.assertRegex(payload["signature"], r"^0x[0-9a-f]{130}\Z")
                permit = payload["permit"]
                self.assertRegex(permit["nonce"], r"^[1-9][0-9]*\Z")
                self.assertGreater(int(permit["nonce"]), 2**53)
                self.assertEqual(permit["deadline"], "1893456000")
                splits = details.get("splits", [])
                self.assertEqual(len(splits), 2 if name == "split" else 0)
                self.assertEqual("externalId" in request, name == "split")
                total = int(request["amount"])
                for split in splits:
                    self.assertRegex(split["amount"], r"^[1-9][0-9]*\Z")
                primary = total - sum(int(s["amount"]) for s in splits)
                self.assertGreater(primary, 0)
                expected = [{"to": request["recipient"], "requestedAmount": str(primary)}]
                expected.extend({"to": s["recipient"], "requestedAmount": s["amount"]} for s in splits)
                self.assertEqual(payload["transferDetails"], expected)
                self.assertEqual(
                    permit["permitted"],
                    [{"token": request["currency"], "amount": t["requestedAmount"]} for t in expected],
                )
                canonical = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
                self.assertEqual(hashlib.sha256(canonical).hexdigest(), answers[name])
