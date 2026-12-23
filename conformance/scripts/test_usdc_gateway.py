"""Pin the two offline Gateway authorizations checked by usdc-gateway.test.mjs."""

import hashlib
import json
import unittest
from pathlib import Path


class GatewayCredentials(unittest.TestCase):
    def test_known_authorizations(self) -> None:
        # Run node --test scripts/usdc-gateway.test.mjs before updating these.
        # Pin the entire Credential, including the challenge, salt and signature.
        expected = {
            "at_cap": ("500000", "01267d05d657868326b489a097f81e08f5f39a3238a724fe67ada5e95ed4e5e7"),
            "below_cap": ("400000", "b48661d34f7a30e298a5ad361b7bf9c1ad5c9cf3cea8775f38afd7f93f082295"),
        }
        path = Path(__file__).resolve().parents[1] / "vectors" / "usdc-gateway-credentials.json"
        cases = json.loads(path.read_text())["scenarios"]
        self.assertCountEqual([case["name"] for case in cases], list(expected))
        for case in cases:
            with self.subTest(name=case["name"]):
                fee, digest = expected[case["name"]]
                obj = case["object"]
                payload = obj["payload"]
                self.assertEqual(payload["maxFee"], fee)
                self.assertEqual(payload["authorization"]["burnIntent"]["maxFee"], fee)
                encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
                self.assertEqual(hashlib.sha256(encoded).hexdigest(), digest)
