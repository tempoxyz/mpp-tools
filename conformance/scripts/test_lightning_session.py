"""Check the links between offline Lightning Session codec fixtures."""

import json
import unittest
from hashlib import sha256
from pathlib import Path


def objects(kind: str) -> dict[str, dict]:
    """Index the decoded Lightning fixtures by scenario name."""
    path = Path(__file__).resolve().parents[1] / "vectors" / f"lightning-session-{kind}.json"
    return {s["name"]: s["object"] for s in json.loads(path.read_text())["scenarios"]}


class LightningSessionTest(unittest.TestCase):
    """Check deposit proofs, session identity and refund fields across fixtures."""

    def test_action_proofs(self):
        challenges = objects("challenges")
        credentials = objects("credentials")
        actions = {"open", "bearer", "topUp", "close"}
        self.assertEqual(set(challenges), actions)
        self.assertEqual(set(credentials), actions)
        self.assertEqual(len({c["id"] for c in challenges.values()}), 4)
        session = challenges["open"]["request"]["paymentHash"]
        self.assertNotEqual(session, challenges["topUp"]["request"]["paymentHash"])
        # Pin expired testnet invoices decoded with bolt11 in strict mode.
        deposits = {
            "open": ("1000", "lntb10u1", "6606fbb057b2640d785396e4ce10e74a2a9490915c24ce3c19e3bbf349c27672"),
            "topUp": ("500", "lntb5u1", "2f66694e8e1a170213b29ad6b65a97e44de1578a5f9fa7c3acfc8858f0dbb4f8"),
        }
        # Payment hashes recovered from the two pinned BOLT11 p tags.
        self.assertEqual(
            challenges["open"]["request"]["paymentHash"],
            "51660a3b64408bfa8cfe315795077c4f2eca5a3268afefe4e5fff8bd923c849c",
        )
        self.assertEqual(
            challenges["topUp"]["request"]["paymentHash"],
            "3b6f7dc9ba9a8a8127dbe9c7f9171f03951a8b3b804202323f9fa411fa719c9a",
        )
        for action, credential in credentials.items():
            with self.subTest(action=action):
                self.assertEqual(credential["challenge"], challenges[action])
                req = challenges[action]["request"]
                self.assertEqual((req["amount"], req["currency"]), ("2", "sat"))
                if action in deposits:
                    amount, prefix, digest = deposits[action]
                    self.assertEqual(req["depositAmount"], amount)
                    invoice = req["depositInvoice"]
                    self.assertTrue(invoice.startswith(prefix))
                    self.assertEqual(sha256(invoice.encode()).hexdigest(), digest)
                else:
                    self.assertNotIn("depositInvoice", req)
                    self.assertNotIn("depositAmount", req)
                payload = credential["payload"]
                self.assertEqual(payload["action"], action)
                if action == "open":
                    refund = payload["returnInvoice"]
                    self.assertTrue(refund.startswith("lntb1"))
                    self.assertEqual(
                        sha256(refund.encode()).hexdigest(),
                        "e6d8348c7a7bc592fd7a7b924ee4ab92756b6700583dba04d45409d56bc240a4",
                    )
                else:
                    self.assertEqual(payload["sessionId"], session)
                proof = payload["topUpPreimage" if action == "topUp" else "preimage"]
                self.assertRegex(proof, r"^[0-9a-f]{64}$")
                self.assertEqual(sha256(bytes.fromhex(proof)).hexdigest(), req["paymentHash"])
                if action in {"bearer", "close"}:
                    self.assertEqual(proof, credentials["open"]["payload"]["preimage"])

    def test_refunds_only_on_close(self):
        challenges = objects("challenges")
        receipts = objects("receipts")
        self.assertEqual(set(receipts), {"open", "topUp", "bearer", "close_succeeded", "close_failed", "close_skipped"})
        for name, receipt in receipts.items():
            action, _, status = name.partition("_")
            expected = {
                "challengeId": challenges[action]["id"],
                "reference": challenges["open"]["request"]["paymentHash"],
                "method": "lightning",
                "status": "success",
                "timestamp": "2025-01-01T00:01:00Z",
            }
            if action == "close":
                expected.update(refundStatus=status, refundSats=0 if status == "skipped" else 100)
                self.assertIs(type(receipt["refundSats"]), int)
            self.assertEqual(receipt, expected)
