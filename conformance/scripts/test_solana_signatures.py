"""Keep the offline Ed25519 checks tied to the exact examples in the runner."""

import hashlib
import json
import unittest
from pathlib import Path


class SolanaSignatures(unittest.TestCase):
    """Pin the signed inputs and signer identities without depending on Node in Python CI."""

    def test_known_examples(self) -> None:
        """Run node --test scripts/solana-signatures.test.mjs before updating these digests."""
        expected = {
            "solana-charge-native": "7ba7ef6494bf60bcbb24cf9b528d141e4b2a93233361653fea9d35f5dc6eedc5",
            "solana-charge-ata": "8dfc469b4e9051a4e3b0d097628288cfc7e8787e770539ae227834344dc0b4ba",
            "solana-charge-credentials": "27f5f200686b34ce62f6cef3ff807c82cb18cf8fdd3d073a74980fe2c73c2234",
            "usdc-solana-credentials": "f3321fbdb285240c817b93b0bfdac6eff102492c4f99c3d234c9bc8c34b4be63",
            "solana-session-funding": "7074998b359007bf01dd1059d140e2cb4218b11f947e16f8aa1037a555ed6788",
            "solana-session-credentials": "ed456a36b78c7055aad2e3fbb0a5feeb16aebc17c82c6f3ec7468dd62524403d",
            "solana-subscription-credentials": "1815881bf9c8cfb6e8878e3f8441db1d9cda02a214fbf634d5ccbc017d3bc8a0",
        }
        for name, digest in expected.items():
            with self.subTest(name=name):
                path = Path(__file__).resolve().parents[1] / "vectors" / f"{name}.json"
                rows = json.loads(path.read_bytes())["scenarios"]
                objects = {row["name"]: row["object"] for row in rows}
                self.assertEqual(len(objects), len(rows))
                encoded = json.dumps(objects, sort_keys=True, separators=(",", ":")).encode()
                self.assertEqual(hashlib.sha256(encoded).hexdigest(), digest)
