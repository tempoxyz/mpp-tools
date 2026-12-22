"""Pin the paired, offline subscriber signatures and reusable access proofs."""

import base64
import hashlib
import json
import unittest
from io import BytesIO
from pathlib import Path

from solana_fixtures import decode58


class SolanaSubscription(unittest.TestCase):
    def test_activation_and_access(self) -> None:
        path = Path(__file__).resolve().parents[1] / "vectors/solana-subscription-credentials.json"
        cases = {c["name"]: c["object"] for c in json.loads(path.read_text())["scenarios"]}
        for mode, sponsor in (("sponsored", True), ("subscriber_paid", False)):
            activation = cases[mode + "_transaction"]
            access = cases[mode + "_proof"]
            challenge = activation["challenge"]
            self.assertEqual(challenge, access["challenge"])
            request = challenge["request"]
            details = request["methodDetails"]
            self.assertIs(details["feePayer"], sponsor)
            self.assertEqual(details["mint"], request["currency"])
            self.assertEqual(activation["payload"]["type"], "transaction")
            self.assertEqual(access["payload"]["type"], "proof")
            self.assertNotIn("transaction", access["payload"])
            proof = access["payload"]["authentication"]
            self.assertEqual(proof, activation["payload"]["authentication"])
            self.assertEqual(proof["type"], "proof")
            self.assertEqual(proof["challengeId"], challenge["id"])
            payer = decode58(proof["payer"], 32)
            puller = decode58(details["puller"], 32)
            self.assertNotEqual(payer, puller)
            if sponsor:
                self.assertEqual(details["feePayerKey"], details["puller"])
            else:
                self.assertNotIn("feePayerKey", details)
            program = decode58(details["subscriptionProgram"], 32)
            plan = decode58(details["planAddress"], 32)
            delegation = decode58(access["payload"]["subscriptionDelegation"], 32)
            # Synthetic program's seed order and canonical bump from solders.
            self.assertEqual(
                delegation,
                hashlib.sha256(b"delegation" + plan + payer + b"\xfe" + program + b"ProgramDerivedAddress").digest(),
            )
            message = json.dumps(
                {
                    "domain": "mpp-subscription-auth-v1",
                    "payer": proof["payer"],
                    "subscriptionChallengeId": challenge["id"],
                    "subscriptionDelegation": access["payload"]["subscriptionDelegation"],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            raw = base64.b64decode(activation["payload"]["transaction"], validate=True)
            # Known answers generated and signature-verified offline with solders.
            expected = {
                "sponsored": "25482a8fc27f7f71248675fa45290d759860c7f3c7da65cc65b2e791d5014653",
                "subscriber_paid": "e94927e8a093ab275a2e51b21adb6fb4af8b148c2c64c920e775bf62f4b91f34",
            }
            self.assertEqual(
                hashlib.sha256(raw + decode58(proof["signature"], 64) + message).hexdigest(), expected[mode]
            )
            stream = BytesIO(raw)
            self.assertEqual(stream.read(1), b"\x02")
            slots = [stream.read(64), stream.read(64)]
            self.assertEqual(slots[0 if sponsor else 1], bytes(64))
            self.assertNotEqual(slots[1 if sponsor else 0], bytes(64))
            self.assertEqual(stream.read(2), b"\x80\x02")
            stream.read(2)
            keys = [stream.read(32) for _ in range(stream.read(1)[0])]
            self.assertEqual(keys[:2], [puller, payer] if sponsor else [payer, puller])
            self.assertEqual(stream.read(32), decode58(details["recentBlockhash"], 32))
            self.assertEqual(stream.read(1), b"\x02")
            for op in ("subscribe", "transfer_subscription"):
                self.assertEqual(keys[stream.read(1)[0]], program)
                accounts = [keys[i] for i in stream.read(stream.read(1)[0])]
                self.assertEqual(stream.read(stream.read(1)[0]), hashlib.sha256(("global:" + op).encode()).digest()[:8])
                if op == "subscribe":
                    self.assertEqual(accounts[:2], [plan, delegation])
                    self.assertEqual(accounts[3], payer)
                else:
                    self.assertEqual(accounts[:2], [delegation, plan])
                    self.assertEqual(
                        accounts[5:], [decode58(request["currency"], 32), decode58(details["tokenProgram"], 32), puller]
                    )
            self.assertEqual(stream.read(), b"\x00")
