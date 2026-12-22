"""Guard the offline calls and vouchers checked by evm-session.test.mjs."""

import hashlib
import json
import unittest
from pathlib import Path


class DirectSession(unittest.TestCase):
    def test_direct_credentials(self) -> None:
        path = Path(__file__).resolve().parents[1] / "vectors/evm-session-credentials.json"
        cases = json.loads(path.read_text())["scenarios"]
        objects = [case["object"] for case in cases]
        first = objects[0]
        opening, topup, voucher, close = [obj["payload"] for obj in objects]
        self.assertEqual([obj["payload"]["action"] for obj in objects], ["open", "topUp", "voucher", "close"])
        self.assertEqual(opening["cumulativeAmount"], "0")
        self.assertNotEqual(opening["hash"], topup["hash"])
        self.assertLess(2**53, int(voucher["cumulativeAmount"]))
        self.assertLess(int(voucher["cumulativeAmount"]), int(close["cumulativeAmount"]))
        self.assertLess(int(close["cumulativeAmount"]), int(topup["additionalDeposit"]))
        for obj in objects:
            self.assertEqual(obj["source"], first["source"])
            self.assertEqual(obj["payload"]["channelId"], opening["channelId"])
            self.assertIs(obj["challenge"]["request"]["methodDetails"]["feePayer"], False)
        # Run node --test scripts/evm-session.test.mjs before updating this digest.
        encoded = json.dumps(objects, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(
            hashlib.sha256(encoded).hexdigest(), "d48d2095b0cae061510b48b6f247cb5ca8afcccafc3c3a4b0b66bad121ac3ffc"
        )
