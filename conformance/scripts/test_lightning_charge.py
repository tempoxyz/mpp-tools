"""Keep Lightning charge proofs bound to their offline BOLT11 invoices."""

import json
import unittest
from hashlib import sha256
from pathlib import Path

# (satoshis, invoice SHA-256, payment hash) from strict bolt11 decoding of
# expired regtest fixtures. No Lightning node or invoice library needed here.
INVOICES = {
    "with_hash": (
        "100",
        "d98a2184a2dbf766ab187bdcaacc84594f431e3be82c223e9f06b924dd57f9b5",
        "e3a92f22fffdba9369474db00100ba434ccc7022c67de43f37aacb0164c03098",
    ),
    "invoice_only_hash": (
        "200",
        "3841784a9ba6995897d4ab61d27f560d58586e1853ac948fcb14060c0fd8b612",
        "bd43163e56dcbb7913182f186e74a638b0120b8a78291449224291688eacec28",
    ),
}


class LightningChargeTest(unittest.TestCase):
    """Check the same charge across the three wire formats."""

    def _objects(self, kind: str) -> dict[str, dict]:
        path = Path(__file__).resolve().parents[1] / "vectors" / f"lightning-charge-{kind}.json"
        rows = json.loads(path.read_text())["scenarios"]
        self.assertCountEqual([r["name"] for r in rows], INVOICES.keys())
        return {r["name"]: r["object"] for r in rows}

    def test_invoice_proof_and_reference(self):
        """Match optional hash, required proof and receipt to the invoice."""
        challenges = self._objects("challenges")
        credentials = self._objects("credentials")
        receipts = self._objects("receipts")
        for name, (amount, digest, payment_hash) in INVOICES.items():
            with self.subTest(name=name):
                ch = challenges[name]
                self.assertEqual((ch["method"], ch["intent"]), ("lightning", "charge"))
                req = ch["request"]
                self.assertEqual((req["currency"], req["amount"]), ("sat", amount))
                details = req["methodDetails"]
                self.assertEqual(details["network"], "regtest")
                self.assertTrue(details["invoice"].startswith("lnbcrt"))
                self.assertEqual(sha256(details["invoice"].encode()).hexdigest(), digest)
                if name == "with_hash":
                    self.assertEqual(details["paymentHash"], payment_hash)
                else:
                    self.assertNotIn("paymentHash", details)
                credential = credentials[name]
                self.assertEqual(credential["challenge"], ch)
                payload = credential["payload"]
                self.assertEqual(set(payload), {"preimage"})
                self.assertRegex(payload["preimage"], r"^[0-9a-f]{64}$")
                self.assertEqual(sha256(bytes.fromhex(payload["preimage"])).hexdigest(), payment_hash)
                self.assertEqual(
                    receipts[name],
                    {
                        "challengeId": ch["id"],
                        "reference": payment_hash,
                        "method": "lightning",
                        "status": "success",
                        "timestamp": "2025-01-01T00:01:00Z",
                    },
                )
