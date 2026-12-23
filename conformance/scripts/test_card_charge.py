"""Check the relationships between offline card challenges, credentials and receipts."""

import base64
import json
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


def examples(kind: str) -> dict[str, Any]:
    """Index the paired card fixtures by key delivery mode."""
    path = Path(__file__).resolve().parents[1] / "vectors" / f"card-charge-{kind}.json"
    return {case["name"]: case["object"] for case in json.loads(path.read_text())["scenarios"]}


def decode(value: str) -> bytes:
    """Decode a compact JWE or JWK field."""
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


class CardCharge(unittest.TestCase):
    def test_linked_envelopes(self) -> None:
        for name in ("embedded", "hosted"):
            with self.subTest(name=name):
                challenge = examples("challenges")[name]
                credential = examples("credentials")[name]
                receipt = examples("receipts")[name]
                self.assertEqual(credential["challenge"], challenge)
                request = challenge["request"]
                self.assertEqual(request["amount"], "4999")
                self.assertEqual(request["currency"], "usd")
                details = request["methodDetails"]
                self.assertEqual(details["merchantName"], "Example Shop")
                self.assertEqual(details["acceptedNetworks"], ["visa", "mastercard"])
                if name == "embedded":
                    self.assertNotIn("jwksUri", details)
                    self.assertNotIn("kid", details)
                    key = details["encryptionJwk"]
                    self.assertEqual(set(key), {"n", "e", "kty", "alg", "use", "kid"})
                    self.assertEqual((key["kty"], key["alg"], key["use"]), ("RSA", "RSA-OAEP-256", "enc"))
                    self.assertEqual(int.from_bytes(decode(key["n"]), "big").bit_length(), 2048)
                    kid = key["kid"]
                else:
                    self.assertNotIn("encryptionJwk", details)
                    uri = urlsplit(details["jwksUri"])
                    self.assertEqual((uri.scheme, uri.netloc), ("https", challenge["realm"]))
                    kid = details["kid"]
                self.assertEqual(kid, "fixture-" + name)
                payload = credential["payload"]
                self.assertIn(payload["network"], details["acceptedNetworks"])
                self.assertEqual(payload["panLastFour"], "0000")
                self.assertEqual(payload["panExpirationMonth"], "06")
                self.assertEqual(payload["panExpirationYear"], "2028")
                self.assertEqual("paymentAccountReference" in payload, name == "embedded")
                # Only the protected header and envelope framing are public.
                parts = payload["encryptedPayload"].split(".")
                for part in parts:
                    self.assertRegex(part, r"^[A-Za-z0-9_-]+\Z")
                header, wrapped, iv, ciphertext, tag = map(decode, parts)
                self.assertEqual(json.loads(header), {"alg": "RSA-OAEP-256", "enc": "A256GCM", "kid": kid})
                self.assertEqual((len(wrapped), len(iv), len(tag)), (256, 12, 16))
                self.assertTrue(ciphertext)
                self.assertEqual(receipt["method"], "card")
                self.assertEqual(receipt["status"], "success")
                self.assertEqual(receipt["reference"], "test_auth_" + name)
                self.assertEqual(receipt["challengeId"], challenge["id"])
                self.assertEqual(receipt["externalId"], request["externalId"])
                self.assertLess(
                    datetime.fromisoformat(receipt["timestamp"]), datetime.fromisoformat(challenge["expires"])
                )
