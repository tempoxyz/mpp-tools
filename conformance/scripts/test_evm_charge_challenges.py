"""Keep EVM offers aligned with their credentials and independently check wire bytes."""

import base64
import json
import re
import unittest
from pathlib import Path


class EvmChargeChallenges(unittest.TestCase):
    def test_charge_offers(self) -> None:
        vectors = Path(__file__).resolve().parents[1] / "vectors"

        def cases(name: str) -> list[dict]:
            return json.loads((vectors / f"{name}.json").read_text())["scenarios"]

        offers = {case["name"]: case for case in cases("evm-charge-challenges")}
        self.assertEqual(set(offers), {"direct_erc20", "permit_single", "permit_split"})
        for credential in cases("evm-direct-credentials") + cases("evm-charge-permit2"):
            challenge = credential["object"]["challenge"]
            with self.subTest(credential=credential["name"]):
                case = offers[challenge["id"]]
                self.assertEqual(case["object"], challenge)
                self.assertEqual(case["tests"]["format"], "exact")
                request = challenge["request"]
                for field in ("currency", "recipient"):
                    self.assertRegex(request[field], r"^0x[0-9a-fA-F]{40}\Z")
                # These fixtures use ASCII keys, strings and small integer JSON numbers.
                canonical = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
                self.assertNotEqual(canonical, json.dumps(request, separators=(",", ":")).encode())
                encoded = base64.urlsafe_b64encode(canonical).decode().rstrip("=")
                self.assertEqual(re.findall(r'\brequest="([^"]*)"', case["wire"]), [encoded])
