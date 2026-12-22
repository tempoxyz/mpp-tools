"""Check the wire examples independently of any XRPL ledger connection."""

import hashlib
import json
import unittest
from pathlib import Path


def classic(value: str) -> bytes:
    """Decode an XRPL classic AccountID and verify its Base58Check checksum."""
    alphabet = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
    number = 0
    for char in value:
        number = 58 * number + alphabet.index(char)
    raw = bytes(len(value) - len(value.lstrip("r"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")
    if len(raw) != 25 or raw[0] != 0 or hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] != raw[-4:]:
        raise ValueError("Invalid classic address")
    return raw[1:-4]


class XrplCharge(unittest.TestCase):
    """Check the three XRPL challenge asset forms against independent expectations."""

    def test_asset_identity(self) -> None:
        """Keep exact amounts, classic addresses and destination tags distinct on the wire."""
        path = Path(__file__).resolve().parents[1] / "vectors/xrpl-charge-challenges.json"
        rows = json.loads(path.read_text())["scenarios"]
        cases = {row["name"]: row["object"] for row in rows}
        self.assertEqual(len(rows), 3)
        amounts = {"drops": "9007199254740993", "issued": "1234567890.123456", "mpt": "9007199254740995"}
        self.assertEqual(cases.keys(), amounts.keys())
        issuer = cases["issued"]["request"]["currency"]["issuer"]
        issuance = "00000001" + classic(issuer).hex().upper()
        assets = {"drops": "XRP", "issued": {"currency": "USD", "issuer": issuer}, "mpt": {"mpt_issuance_id": issuance}}
        for name, challenge in cases.items():
            with self.subTest(name=name):
                self.assertEqual((challenge["method"], challenge["intent"]), ("xrpl", "charge"))
                request = challenge["request"]
                self.assertEqual(request["amount"], amounts[name])
                self.assertEqual(request["currency"], assets[name])
                self.assertNotEqual(classic(request["recipient"]), classic(issuer))
                details = request["methodDetails"]
                self.assertEqual(details["destinationTag"], 2**32 - 1)
                self.assertIs(type(details["sourceTag"]), int)
                self.assertEqual(details["sourceTag"], 0)
                self.assertEqual(
                    details["invoiceId"], hashlib.sha512(challenge["id"].encode()).hexdigest()[:64].upper()
                )
