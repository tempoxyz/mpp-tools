"""Match the synthetic USDC settlement pointers to their original offers."""

import json
import unittest
from pathlib import Path

from solana_fixtures import decode58


class UsdcReceipts(unittest.TestCase):
    def test_profiles(self) -> None:
        root = Path(__file__).resolve().parents[1] / "vectors"
        offers = json.loads((root / "usdc-challenges.json").read_text())["scenarios"]
        receipts = json.loads((root / "usdc-receipts.json").read_text())["scenarios"]
        profiles = ["evm", "solana", "stacks", "gateway"]
        self.assertCountEqual([c["object"]["type"] for c in receipts], profiles)
        self.assertCountEqual([c["object"]["request"]["methodDetails"]["type"] for c in offers], profiles)
        by_id = {c["object"]["id"]: c["object"] for c in offers}
        self.assertEqual(len(by_id), len(offers))
        for case in receipts:
            with self.subTest(name=case["name"]):
                receipt = case["object"]
                challenge = by_id[receipt["challengeId"]]
                request = challenge["request"]
                details = request["methodDetails"]
                profile = details["type"]
                self.assertEqual(challenge["method"], "usdc")
                self.assertEqual(receipt["method"], "usdc")
                self.assertEqual(receipt["type"], profile)
                self.assertEqual(receipt["status"], "success")
                self.assertEqual(receipt["externalId"], request["externalId"])
                network = receipt["network"]
                if profile == "gateway":
                    gateway = details["gateway"]
                    handles = receipt["gateway"]
                    self.assertIn(handles["sourceNetwork"], gateway["acceptedSources"])
                    self.assertNotEqual(handles["sourceNetwork"], network)
                    self.assertEqual(network, gateway["destinationNetwork"])
                    self.assertEqual(handles["destinationNetwork"], network)
                    self.assertNotEqual(receipt["reference"], handles["transferId"])
                elif profile == "solana":
                    self.assertEqual(details["solana"]["network"], "devnet")
                    self.assertEqual(network, "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1")
                else:
                    namespace = "eip155" if profile == "evm" else "stacks"
                    self.assertEqual(network, f"{namespace}:{details[profile]['chainId']}")
                if network.startswith("solana:"):
                    self.assertEqual(len(decode58(receipt["reference"], 64)), 64)
                else:
                    self.assertRegex(receipt["reference"], r"^0x[0-9a-f]{64}$")
