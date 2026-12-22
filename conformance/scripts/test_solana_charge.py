"""Check the v0 transfer instructions in our fixed Solana charge examples."""

import base64
import hashlib
import json
import struct
import unittest
from io import BytesIO
from pathlib import Path
from typing import Any

from solana_fixtures import decode58


def examples(group: str) -> dict[str, Any]:
    path = Path(__file__).resolve().parents[1] / "vectors" / f"solana-charge-{group}.json"
    return {c["name"]: c["object"] for c in json.loads(path.read_text())["scenarios"]}


def ata(owner: bytes, program: bytes, mint: bytes, bump: int) -> bytes:
    associated = decode58("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", 32)
    return hashlib.sha256(owner + program + mint + bytes([bump]) + associated + b"ProgramDerivedAddress").digest()


class SolanaChargeExamples(unittest.TestCase):
    def test_transfers(self) -> None:
        for case in ("native", "spl", "sponsored_2022"):
            with self.subTest(case=case):
                self.check_transfer(case)

    def check_transfer(self, case: str) -> None:
        offer = examples("challenges")[case]
        credentials = examples("credentials")
        pull = credentials[case + "_transaction"]
        self.assertEqual(pull["challenge"], offer)
        request = offer["request"]
        details = request["methodDetails"]
        sponsor = case == "sponsored_2022"
        self.assertIs(details["feePayer"], sponsor)
        payer = decode58(pull["source"], 32)
        raw = base64.b64decode(pull["payload"]["transaction"], validate=True)
        self.assertLessEqual(len(raw), 1232)
        stream = BytesIO(raw)

        def count() -> int:
            # Every compact length in these fixtures fits in a single byte.
            value = stream.read(1)[0]
            self.assertLess(value, 128)
            return value

        signatures = [stream.read(64) for _ in range(count())]
        self.assertEqual(len(signatures), 2 if sponsor else 1)
        self.assertNotEqual(signatures[-1], bytes(64))
        self.assertEqual(stream.read(2), bytes([0x80, len(signatures)]))
        stream.read(2)  # Read-only account counts
        accounts = [stream.read(32) for _ in range(count())]
        self.assertEqual(accounts[len(signatures) - 1], payer)
        if sponsor:
            self.assertEqual(signatures[0], bytes(64))
            self.assertEqual(accounts[0], decode58(details["feePayerKey"], 32))
            self.assertNotIn(case + "_signature", credentials)
        else:
            self.assertNotIn("feePayerKey", details)
            push = credentials[case + "_signature"]
            self.assertEqual(push["challenge"], offer)
            self.assertEqual(decode58(push["payload"]["signature"], 64), signatures[0])
            receipt = examples("receipts")[case]
            self.assertEqual(receipt["reference"], push["payload"]["signature"])
            self.assertEqual(receipt["challengeId"], offer["id"])
        self.assertEqual(stream.read(32), decode58(details["recentBlockhash"], 32))
        splits = details["splits"]
        self.assertEqual(len(splits), 2)
        self.assertEqual(splits[0]["recipient"], splits[1]["recipient"])
        amounts = [int(item["amount"]) for item in splits]
        remainder = int(request["amount"]) - sum(amounts)
        self.assertGreater(remainder, 0)
        self.assertEqual(count(), 3)
        owners = [request["recipient"], *(item["recipient"] for item in splits)]
        for i, (owner, amount) in enumerate(zip(owners, [remainder, *amounts], strict=True)):
            program = accounts[count()]
            keys = [accounts[count()] for _ in range(count())]
            data = stream.read(count())
            recipient = decode58(owner, 32)
            if case == "native":
                self.assertEqual(request["currency"], "sol")
                self.assertNotIn("decimals", details)
                self.assertNotIn("tokenProgram", details)
                self.assertEqual(program, bytes(32))
                self.assertEqual(keys, [payer, recipient])
                self.assertEqual(data, struct.pack("<IQ", 2, amount))
            else:
                self.assertEqual(program, decode58(details["tokenProgram"], 32))
                mint = decode58(request["currency"], 32)
                # Canonical ATA bumps from solders for payer, merchant and split recipient.
                bumps = (255, 255, 254) if sponsor else (255, 254, 253)
                source = ata(payer, program, mint, bumps[0])
                destination = ata(recipient, program, mint, bumps[1 if i == 0 else 2])
                self.assertEqual(keys, [source, mint, destination, payer])
                self.assertEqual(data, struct.pack("<BQB", 12, amount, details["decimals"]))
        self.assertEqual(stream.read(), b"\x00")  # No address lookup tables
