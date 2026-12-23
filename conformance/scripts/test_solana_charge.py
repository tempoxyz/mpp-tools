"""Check the v0 transfer instructions in our fixed Solana charge examples."""

import base64
import json
import struct
import unittest
from copy import deepcopy
from io import BytesIO
from pathlib import Path
from typing import Any

from solana_fixtures import ata, decode58


def examples(group: str, prefix: str = "solana-charge") -> dict[str, Any]:
    path = Path(__file__).resolve().parents[1] / "vectors" / f"{prefix}-{group}.json"
    return {c["name"]: c["object"] for c in json.loads(path.read_text())["scenarios"]}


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
        stream, accounts, payer, signatures = self.transaction(pull, details, sponsor)
        if sponsor:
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
        self.assertEqual(stream.read(1), b"\x03")
        owners = [request["recipient"], *(item["recipient"] for item in splits)]
        for i, (owner, amount) in enumerate(zip(owners, [remainder, *amounts], strict=True)):
            program = accounts[self.count(stream)]
            keys = [accounts[self.count(stream)] for _ in range(self.count(stream))]
            data = stream.read(self.count(stream))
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

    def count(self, stream: BytesIO) -> int:
        """Read a compact index or length known to fit in one byte in these examples."""
        value = stream.read(1)[0]
        self.assertLess(value, 128)
        return value

    def transaction(
        self, pull: dict[str, Any], details: dict[str, Any], sponsor: bool
    ) -> tuple[BytesIO, list[bytes], bytes, list[bytes]]:
        """Read the signature slots and static accounts of a fixed v0 example."""
        self.assertEqual(pull["payload"]["type"], "transaction")
        payer = decode58(pull["source"], 32)
        raw = base64.b64decode(pull["payload"]["transaction"], validate=True)
        self.assertLessEqual(len(raw), 1232)
        stream = BytesIO(raw)

        signatures = [stream.read(64) for _ in range(self.count(stream))]
        self.assertEqual(len(signatures), 2 if sponsor else 1)
        self.assertNotEqual(signatures[-1], bytes(64))
        self.assertEqual(stream.read(2), bytes([0x80, len(signatures)]))
        stream.read(2)  # Read-only account counts
        accounts = [stream.read(32) for _ in range(self.count(stream))]
        self.assertEqual(accounts[len(signatures) - 1], payer)
        if sponsor:
            self.assertEqual(signatures[0], bytes(64))
            self.assertEqual(accounts[0], decode58(details["feePayerKey"], 32))
        return stream, accounts, payer, signatures

    def instruction(self, stream: BytesIO, accounts: list[bytes]) -> tuple[bytes, list[bytes], bytes]:
        target = accounts[self.count(stream)]
        keys = [accounts[self.count(stream)] for _ in range(self.count(stream))]
        return target, keys, stream.read(self.count(stream))

    def test_native_memo(self) -> None:
        cases = examples("native")
        for name, sponsor in (("direct", False), ("sponsored", True)):
            with self.subTest(name=name):
                row = cases[name]
                request = row["challenge"]["request"]
                details = request["methodDetails"]
                self.assertEqual(request["currency"], "sol")
                self.assertNotIn("tokenProgram", details)
                self.assertNotIn("splits", details)
                self.assertIs(details["feePayer"], sponsor)
                self.assertEqual(len(request["description"]), 256)
                memo = request["externalId"].encode()
                self.assertEqual(len(memo), 566)
                stream, accounts, payer, _ = self.transaction(row, details, sponsor)
                self.assertEqual(stream.read(32), decode58(details["recentBlockhash"], 32))
                self.assertEqual(self.count(stream), 2)
                recipient = decode58(request["recipient"], 32)
                self.assertEqual(
                    self.instruction(stream, accounts),
                    (bytes(32), [payer, recipient], struct.pack("<IQ", 2, int(request["amount"]))),
                )
                # Memo length 566 uses two compact-u16 bytes, not a single short count.
                self.assertEqual(
                    accounts[self.count(stream)], decode58("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr", 32)
                )
                self.assertEqual(self.count(stream), 0)
                self.assertEqual(stream.read(2), b"\xb6\x04")
                self.assertEqual(stream.read(), memo + b"\x00")

    def test_split_ata_setup(self) -> None:
        associated = decode58("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", 32)
        cases = examples("ata")
        for name, sponsor, payer_bump in (("spl", False, 253), ("sponsored_2022", True, 255)):
            with self.subTest(name=name):
                credential = cases[name]
                challenge = credential["challenge"]
                self.assertEqual((challenge["method"], challenge["intent"]), ("solana", "charge"))
                request = challenge["request"]
                details = request["methodDetails"]
                self.assertIs(details["feePayer"], sponsor)
                (split,) = details["splits"]
                self.assertIs(split["ataCreationRequired"], True)
                owner = decode58(split["recipient"], 32)
                merchant = decode58(request["recipient"], 32)
                self.assertNotEqual(owner, merchant)
                mint = decode58(request["currency"], 32)
                program = decode58(details["tokenProgram"], 32)
                stream, accounts, payer, _ = self.transaction(credential, details, sponsor)
                self.assertEqual(stream.read(32), decode58(details["recentBlockhash"], 32))
                self.assertEqual(self.count(stream), 3)

                # Canonical bumps independently derived with solders for these fixed keys.
                source = ata(payer, program, mint, payer_bump)
                destination = ata(owner, program, mint, 254)
                self.assertEqual(
                    self.instruction(stream, accounts),
                    (associated, [accounts[0], destination, owner, mint, bytes(32), program], b"\x01"),
                )
                share = int(split["amount"])
                remainder = int(request["amount"]) - share
                for account, amount in ((ata(merchant, program, mint, 255), remainder), (destination, share)):
                    self.assertGreater(amount, 0)
                    self.assertEqual(
                        self.instruction(stream, accounts),
                        (program, [source, mint, account, payer], struct.pack("<BQB", 12, amount, details["decimals"])),
                    )
                self.assertEqual(stream.read(), b"\x00")

    def test_usdc_solana(self) -> None:
        offer = examples("challenges", "usdc")["usdc_solana"]
        credentials = examples("credentials", "usdc-solana")
        for sponsor in (False, True):
            name = "usdc_solana_sponsored" if sponsor else "usdc_solana"
            pull = credentials[name]
            challenge = pull["challenge"]
            details = challenge["request"]["methodDetails"]["solana"]
            if sponsor:
                self.assertIs(details["feePayer"], True)
                expected = deepcopy(offer)
                expected["id"] = name
                expected["request"]["methodDetails"]["solana"].update(feePayer=True, feePayerKey=details["feePayerKey"])
                self.assertEqual(challenge, expected)
            else:
                self.assertEqual(challenge, offer)
            stream, accounts, payer, _ = self.transaction(pull, details, sponsor)
            self.assertEqual(len(stream.read(32)), 32)  # synthetic blockhash
            self.assertEqual(stream.read(1), b"\x01")
            program = decode58("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", 32)
            self.assertEqual(accounts[self.count(stream)], program)
            self.assertEqual(stream.read(1), b"\x04")
            keys = [accounts[i] for i in stream.read(4)]
            request = offer["request"]
            mint = decode58(request["currency"], 32)
            recipient = decode58(request["recipient"], 32)
            # Fixed bumps from solders for the payer and recipient.
            self.assertEqual(keys, [ata(payer, program, mint, 254), mint, ata(recipient, program, mint, 255), payer])
            self.assertEqual(stream.read(), struct.pack("<BBQBB", 10, 12, int(request["amount"]), 6, 0))
