"""Check the amounts and transaction references in the offline HTS examples."""

import json
import unittest
from pathlib import Path


class HederaChargeTest(unittest.TestCase):
    """Bind each serialized offer to its corresponding push proof and receipt."""

    def _examples(self, kind: str) -> dict[str, dict]:
        path = Path(__file__).resolve().parents[1] / "vectors" / f"hedera-charge-{kind}.json"
        rows = json.loads(path.read_text())["scenarios"]
        self.assertCountEqual([row["name"] for row in rows], ["testnet", "marketplace", "repeated"])
        return {row["name"]: row["object"] for row in rows}

    def test_charge(self) -> None:
        """Check individual split legs rather than aggregating by account ID."""
        credentials = self._examples("credentials")
        receipts = self._examples("receipts")
        primary = {"testnet": 500000, "marketplace": 1000000, "repeated": 1}
        amounts = {"testnet": [], "marketplace": ["50000"], "repeated": [str(2**63 - 4), "2"]}
        for name, challenge in self._examples("challenges").items():
            with self.subTest(name=name):
                self.assertEqual((challenge["method"], challenge["intent"]), ("hedera", "charge"))
                request = challenge["request"]
                self.assertNotIn("decimals", request)
                self.assertEqual(request["methodDetails"], {"chainId": 296 if name == "testnet" else 295})
                self.assertEqual(request["currency"], "0.0.5449" if name == "testnet" else "0.0.456858")
                self.assertEqual(request["recipient"], "0.0.12345")
                self.assertRegex(request["amount"], r"^[1-9][0-9]*\Z")
                total = int(request["amount"])
                self.assertLess(total, 2**63)
                legs = request.get("splits", [])
                self.assertEqual(legs, [{"recipient": "0.0.67890", "amount": value} for value in amounts[name]])
                self.assertEqual(total - sum(int(leg["amount"]) for leg in legs), primary[name])
                if name == "repeated":
                    self.assertEqual(total, 2**63 - 1)
                    self.assertEqual(len(request["description"]), 256)
                    self.assertEqual(len(request["externalId"].encode("utf-8")), 34)
                credential = credentials[name]
                self.assertEqual(credential["challenge"], challenge)
                payload = credential["payload"]
                self.assertEqual(payload["type"], "hash")
                self.assertRegex(payload["transactionId"], r"^[0-9]+\.[0-9]+\.[0-9]+@[0-9]+\.[0-9]{9}\Z")
                receipt = receipts[name]
                self.assertEqual(receipt["challengeId"], challenge["id"])
                self.assertEqual(receipt["reference"], payload["transactionId"])
                self.assertEqual((receipt["method"], receipt["status"]), ("hedera", "success"))
