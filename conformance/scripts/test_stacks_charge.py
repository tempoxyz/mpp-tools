"""Check the SIP-005 bytes in the offline USDCx Credential examples."""

import base64
import hashlib
import json
import unittest
from copy import deepcopy
from pathlib import Path
from typing import Any

VECTORS = Path(__file__).resolve().parents[1] / "vectors"


def examples(name: str) -> dict[str, Any]:
    data = json.loads((VECTORS / f"usdc-{name}.json").read_text())
    return {case["name"]: case["object"] for case in data["scenarios"]}


def principal(address: str) -> bytes:
    """Decode a testnet single-signature standard principal, including its checksum."""
    if not address.startswith("ST"):
        raise ValueError("expected a testnet standard principal")
    value = 0
    for char in address[2:]:
        value = value * 32 + "0123456789ABCDEFGHJKMNPQRSTVWXYZ".index(char)
    raw = value.to_bytes(24, "big")
    body = b"\x1a" + raw[:20]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != raw[20:]:
        raise ValueError("invalid principal checksum")
    return body


class StacksChargeExamples(unittest.TestCase):
    def test_transfers(self) -> None:
        offer = examples("challenges")["usdc_stacks"]
        credentials = examples("stacks-credentials")
        for sponsored in (False, True):
            challenge = deepcopy(offer)
            request = challenge["request"]
            profile = request["methodDetails"]["stacks"]
            if not sponsored:
                challenge["id"] += "_direct"
                profile["feePayer"] = False
                del profile["feePayerAddress"]
            obj = credentials[challenge["id"]]
            self.assertEqual(obj["challenge"], challenge)
            self.assertEqual(set(obj), {"challenge", "payload", "source"})
            namespace, chain, address = obj["source"].split(":")
            self.assertEqual((namespace, chain), ("stacks", profile["chainId"]))
            sender = principal(address)
            payload = obj["payload"].copy()
            raw = base64.b64decode(payload.pop("transaction"), validate=True)
            if sponsored:
                self.assertEqual(payload.pop("transactionFormat"), "stacks_transaction_v1")
            self.assertEqual(payload, {"type": "transaction"})
            # Testnet, chain id, standard or sponsored auth, P2PKH origin.
            self.assertEqual(raw[:27], b"\x80\x80\0\0\0" + bytes([5 if sponsored else 4, 0]) + sender[1:])
            self.assertEqual(raw[43], 0)  # compressed public key
            self.assertNotEqual(raw[44:109], bytes(65))
            offset = 109
            if sponsored:
                self.assertEqual(raw[offset + 38 : offset + 103], bytes(65))
                offset += 103

            self.assertEqual(request["currency"], profile["contractAddress"] + ".usdcx::usdcx-token")
            contract = principal(profile["contractAddress"]) + b"\x05usdcx"
            amount = int(request["amount"])
            # Any anchor, deny mode, one fungible SentEq post-condition.
            condition = (
                b"\x03\x02\0\0\0\x01\x01\x02" + sender + contract + b"\x0busdcx-token\x01" + amount.to_bytes(8, "big")
            )
            # Contract call: uint128, sender, recipient, no memo.
            call = b"\x02" + contract + b"\x08transfer\0\0\0\x04\x01" + amount.to_bytes(16, "big")
            self.assertEqual(
                raw[offset:], condition + call + b"\x05" + sender + b"\x05" + principal(request["recipient"]) + b"\x09"
            )
