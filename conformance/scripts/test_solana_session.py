"""Pin the signed bytes of offline Solana session examples, independent of JSON field order."""

import hashlib
import json
import struct
import unittest
from pathlib import Path


def decode58(value: str, size: int) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for char in value:
        number = number * 58 + alphabet.index(char)
    result = bytes(len(value) - len(value.lstrip("1"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")
    if len(result) != size:
        raise ValueError(f"expected {size} bytes")
    return result


class SolanaSessionExamples(unittest.TestCase):
    def setUp(self) -> None:
        path = Path(__file__).resolve().parents[1] / "vectors" / "solana-session-credentials.json"
        self.cases = {c["name"]: c["object"] for c in json.loads(path.read_text())["scenarios"]}

    def test_client_vouchers(self) -> None:
        digests = {
            "voucher": "339f181cb057e47aefcb99259d2f70e85fa3cf5ce409c0d36479f974aec5f907",
            "close": "b3de7679e17b79b97b5482d04eb42d88a72e9052848ee7623fda72368265b95d",
        }
        for action, digest in digests.items():
            case = self.cases["client_" + action]
            payload = case["payload"]
            self.assertEqual(set(payload), {"action", "channelId", "voucher"})
            self.assertEqual(payload["action"], action)
            details = case["challenge"]["request"]["methodDetails"]
            self.assertEqual(details["voucherSigner"], "client")
            self.assertEqual(details["channelId"], payload["channelId"])
            signed = payload["voucher"]
            self.assertEqual(signed["signatureType"], "ed25519")
            decode58(signed["signer"], 32)
            decode58(signed["signature"], 64)
            voucher = signed["voucher"]
            self.assertEqual(voucher["channelId"], payload["channelId"])
            self.assertRegex(voucher["cumulativeAmount"], r"^[1-9][0-9]*\Z")
            raw = struct.pack(
                "<2s32sQq",
                b"V\x01",
                decode58(payload["channelId"], 32),
                int(voucher["cumulativeAmount"]),
                voucher["expiresAt"],
            )
            self.assertEqual(len(raw), 50)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)

    def test_operator_proof_reuse(self) -> None:
        use, close = self.cases["operator_use"], self.cases["operator_close"]
        self.assertEqual(use["challenge"], close["challenge"])
        self.assertEqual(close["payload"], {**use["payload"], "action": "close"})
        payload = use["payload"]
        self.assertEqual(set(payload), {"action", "channelId", "authentication"})
        self.assertEqual(payload["action"], "use")
        proof = payload["authentication"]
        details = use["challenge"]["request"]["methodDetails"]
        self.assertEqual(details["voucherSigner"], "operator")
        self.assertNotEqual(proof["payer"], details["operator"])
        self.assertEqual(proof["type"], "proof")
        self.assertEqual(proof["challengeId"], use["challenge"]["id"])
        decode58(proof["payer"], 32)
        decode58(proof["signature"], 64)
        message = {
            "channelId": payload["channelId"],
            "domain": "mpp-session-auth-v1",
            "payer": proof["payer"],
            "sessionChallengeId": proof["challengeId"],
        }
        raw = json.dumps(message, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(), "2247a086b863fc632651afa092323a446a4e9ff3bc69f8591b4c97d750c81503"
        )
