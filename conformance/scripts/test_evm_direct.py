"""Guard the viem-verified direct transfer in the Python script suite."""

import hashlib
import json
import unittest
from pathlib import Path


class DirectCharge(unittest.TestCase):
    def test_known_transfer(self) -> None:
        path = Path(__file__).resolve().parents[1] / "vectors" / "evm-direct-credentials.json"
        direct, reference = (case["object"] for case in json.loads(path.read_text())["scenarios"])
        # Run node --test scripts/evm-direct.test.mjs before changing these known
        # answers. CI needs no Node install to detect drift in the verified bytes.
        tx = direct["payload"]["signature"]
        self.assertEqual(direct["payload"]["type"], "transaction")
        self.assertTrue(tx.startswith("0x02"))
        self.assertEqual(
            hashlib.sha256(bytes.fromhex(tx[2:])).hexdigest(),
            "69435d2e4824cd7fbf909660538100469ba22fd4128cdbcfb45d1dd74a037321",
        )
        self.assertEqual(
            reference["payload"],
            {
                "type": "hash",
                "hash": "0x1285a57c4b1e2ffd2e5c4f853e21cd9185bba1a6fdc0861e7933b9d3e3318ab2",
            },
        )
        self.assertEqual(reference["challenge"], direct["challenge"])
        self.assertEqual(reference["source"], direct["source"])
        request = direct["challenge"]["request"]
        self.assertEqual(request["methodDetails"]["chainId"], 31337)
        self.assertEqual(direct["source"], "did:pkh:eip155:31337:0x2ac534Fb76536838f869F5aa5138597b3425249C")
        self.assertEqual(request["amount"], "9007199254740993")
        self.assertEqual(request["currency"], "0x" + "22" * 20)
        self.assertEqual(request["recipient"], "0x" + "33" * 20)
