"""Check the offline session funding transactions against their Credential fields."""

import base64
import hashlib
import json
import struct
import unittest
from io import BytesIO
from pathlib import Path

from solana_fixtures import ata, decode58


class SessionFunding(unittest.TestCase):
    def test_funding(self) -> None:
        path = Path(__file__).resolve().parents[1] / "vectors/solana-session-funding.json"
        cases = {c["name"]: c["object"] for c in json.loads(path.read_text())["scenarios"]}
        self.assertEqual(set(cases), {"open_client", "open_operator", "topup_client"})
        first = cases["open_client"]["payload"]
        for name, case in cases.items():
            with self.subTest(name=name):
                request = case["challenge"]["request"]
                details = request["methodDetails"]
                payload = case["payload"]
                raw = base64.b64decode(payload["transaction"], validate=True)
                self.assertLessEqual(len(raw), 1232)
                stream = BytesIO(raw)
                opening = name.startswith("open_")
                self.assertEqual(payload["action"], "open" if opening else "topUp")
                signatures = 2 if opening else 1
                self.assertEqual(stream.read(1), bytes([signatures]))
                if opening:
                    self.assertEqual(stream.read(64), bytes(64))
                self.assertNotEqual(stream.read(64), bytes(64))
                self.assertEqual(stream.read(3), bytes([128, signatures, 0]))
                readonly = stream.read(1)[0]
                accounts = [stream.read(32) for _ in range(stream.read(1)[0])]
                blockhash = stream.read(32)
                self.assertEqual(stream.read(1), b"\x01")
                program = decode58(details["channelProgram"], 32)
                self.assertEqual(accounts[stream.read(1)[0]], program)
                indices = stream.read(stream.read(1)[0])
                keys = [accounts[i] for i in indices]
                data = stream.read(stream.read(1)[0])
                self.assertEqual(stream.read(), b"\x00")
                channel = decode58(payload["channelId"], 32)
                self.assertLess(indices[5 if opening else 1], len(accounts) - readonly)
                # The escrow belongs to the channel, not the payer. Fixed
                # associated-account bumps independently checked with solders.
                token = decode58(details["tokenProgram"], 32)
                funding = payload if opening else first
                payer = decode58(funding["payer"], 32)
                mint = decode58(funding["mint"], 32)
                escrow_bump = 254 if name == "open_operator" else 255
                transfers = [ata(payer, token, mint, 255), ata(channel, token, mint, escrow_bump), token]
                start = 6 if opening else 3
                self.assertEqual(keys[start : start + 3], transfers)
                for index in indices[start : start + 2]:
                    self.assertLess(index, len(accounts) - readonly)
                if not opening:
                    self.assertEqual(payload["channelId"], first["channelId"])
                    self.assertEqual(details["channelId"], first["channelId"])
                    self.assertEqual(keys, [payer, channel, mint, *transfers])
                    self.assertEqual(accounts[0], keys[0])
                    self.assertGreater(int(payload["additionalAmount"]), 0)
                    self.assertEqual(
                        data,
                        hashlib.sha256(b"global:top_up").digest()[:8]
                        + struct.pack("<Q", int(payload["additionalAmount"])),
                    )
                    continue

                self.assertNotIn("voucher", payload)
                self.assertEqual(blockhash, decode58(details["recentBlockhash"], 32))
                self.assertIs(details["feePayer"], True)
                self.assertNotIn("rentPayer", payload)
                self.assertNotIn("rentPayer", details)
                self.assertEqual(list(indices[:2]), [1, 0])
                self.assertEqual(
                    keys[9:],
                    [
                        bytes(32),
                        decode58("SysvarRent111111111111111111111111111111111", 32),
                        decode58("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", 32),
                    ],
                )
                payee = decode58(request["recipient"], 32)
                signer = decode58(payload["authorizedSigner"], 32)
                self.assertEqual(payload["mint"], request["currency"])
                self.assertEqual(payload["payee"], request["recipient"])
                self.assertEqual(keys[:6], [payer, decode58(details["feePayerKey"], 32), payee, mint, signer, channel])
                salt, slot, deposit = (int(payload[k]) for k in ("salt", "openSlot", "depositAmount"))
                self.assertEqual(slot, int(details["recentSlot"]))
                self.assertGreaterEqual(deposit, int(request["minimumDeposit"]))
                self.assertGreater(deposit, 0)
                grace = payload["gracePeriodSeconds"]
                self.assertIs(type(grace), int)
                self.assertEqual(grace, details["gracePeriodSeconds"])
                self.assertGreater(grace, 0)
                self.assertIn(payload["idleTimeoutSeconds"], details["idleTimeoutOptionsSeconds"])
                self.assertEqual(
                    data,
                    hashlib.sha256(b"global:open").digest()[:8] + struct.pack("<QQIQI", salt, deposit, grace, slot, 0),
                )
                # Canonical bumps for the two fixed examples from solders.
                bump = 253 if name == "open_client" else 255
                seeds = payer + payee + mint + struct.pack("<Q", salt) + signer + struct.pack("<QB", slot, bump)
                self.assertEqual(channel, hashlib.sha256(seeds + program + b"ProgramDerivedAddress").digest())
                if name == "open_client":
                    self.assertEqual(details["voucherSigner"], "client")
                    self.assertNotIn("authentication", payload)
                else:
                    self.assertEqual(details["voucherSigner"], "operator")
                    self.assertEqual(details["operator"], payload["authorizedSigner"])
                    proof = payload["authentication"]
                    self.assertEqual(proof["type"], "proof")
                    self.assertEqual(proof["payer"], payload["payer"])
                    self.assertEqual(proof["challengeId"], case["challenge"]["id"])
                    decode58(proof["signature"], 64)
