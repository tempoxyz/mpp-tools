"""Cross-check the fixed Stellar testnet examples, not a general XDR decoder."""

import base64
import binascii
import hashlib
import json
import struct
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any


def example(file: str, name: str) -> dict[str, Any]:
    path = Path(__file__).resolve().parents[1] / "vectors" / f"stellar-charge-{file}.json"
    (case,) = (item for item in json.loads(path.read_text())["scenarios"] if item["name"] == name)
    return case["object"]


def strkey(version: int, key: bytes) -> str:
    data = bytes([version]) + key
    checksum = binascii.crc_hqx(data, 0).to_bytes(2, "little")
    return base64.b32encode(data + checksum).decode()


class StellarChargeExamples(unittest.TestCase):
    def test_pull_and_push_identify_the_same_transfer(self) -> None:
        challenge = example("challenge", "offer")
        pull = example("credentials", "transaction")
        push = example("credentials", "hash")
        self.assertEqual(pull["challenge"], challenge)
        self.assertEqual(push["challenge"], challenge)
        request = challenge["request"]
        self.assertEqual(request["methodDetails"]["network"], "stellar:testnet")
        self.assertIs(request["methodDetails"]["feePayer"], False)
        self.assertEqual(pull["payload"]["type"], "transaction")
        xdr = base64.b64decode(pull["payload"]["transaction"], validate=True)
        # v1 envelope, Ed25519 source, time bounds, no memo, one invokeHostFunction.
        self.assertEqual(struct.unpack_from(">II", xdr), (2, 0))
        self.assertEqual(
            struct.unpack_from(">IQQ", xdr, 52), (1, 0, int(datetime.fromisoformat(challenge["expires"]).timestamp()))
        )
        self.assertEqual(struct.unpack_from(">6I", xdr, 72), (0, 1, 0, 24, 0, 1))
        self.assertEqual(strkey(2 << 3, xdr[96:128]), request["currency"])
        self.assertEqual(struct.unpack_from(">I8sI", xdr, 128), (8, b"transfer", 3))
        # Two SCV_ADDRESS account arguments, then a signed SCV_I128 amount.
        for offset in (144, 188):
            self.assertEqual(struct.unpack_from(">III", xdr, offset), (18, 0, 0))
        self.assertEqual(xdr[156:188], xdr[8:40])
        payer = strkey(6 << 3, xdr[8:40])
        self.assertEqual(pull["source"], "did:pkh:stellar:testnet:" + payer)
        self.assertEqual(push["source"], pull["source"])
        self.assertEqual(strkey(6 << 3, xdr[200:232]), request["recipient"])
        self.assertEqual(struct.unpack_from(">I", xdr, 232), (10,))
        self.assertEqual(str(int.from_bytes(xdr[236:252], "big", signed=True)), request["amount"])

        # Exclude the one decorated signature from the transaction signature payload.
        self.assertEqual(struct.unpack_from(">I4sI", xdr, len(xdr) - 76), (1, xdr[36:40], 64))
        network = hashlib.sha256(b"Test SDF Network ; September 2015").digest()
        reference = hashlib.sha256(network + xdr[:-76]).hexdigest()
        self.assertEqual(push["payload"], {"type": "hash", "hash": reference})
        self.assertEqual(example("receipt", "settled")["reference"], reference)
