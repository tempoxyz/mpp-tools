"""Settlement evidence must survive independently of the HTTP transcript."""

import os
import unittest
from unittest.mock import Mock, patch

import settlement as s
from charge_effects import b64
from harness import PaymentStep
from run import matching_suites

TX = "0x" + "12" * 32
RECIPIENT = "0x" + "34" * 20
LOG = {"transactionHash": TX, "data": f"0x{s.AMOUNT:064x}"}


class SettlementTests(unittest.TestCase):
    def test_no_external_rpc(self) -> None:
        with patch.dict(os.environ, TEMPO_RPC_URL="https://example.org"), patch("settlement.TempoNode") as node:
            with self.assertRaises(s.Mismatch):
                s.matrix()
            node.assert_not_called()

    def test_push_hash_comes_from_the_wire(self) -> None:
        for value, expected in [(TX, TX), ("invalid", ""), (None, "")]:
            header = "Payment " + b64({"payload": {"type": "hash", "hash": value}})
            self.assertEqual(s.push_hash(header), expected)

    def test_receipt_must_identify_a_tempo_transaction(self) -> None:
        receipt = {"status": "success", "method": "tempo", "reference": TX}
        self.assertEqual(s.reference(b64(receipt)), TX)
        for change in [{"status": "failed"}, {"reference": "abc"}, {"method": "other"}]:
            with self.subTest(change=change), self.assertRaises(s.Mismatch):
                s.reference(b64(receipt | change))

    def test_correct_balance_and_receipt_are_not_sufficient(self) -> None:
        node = Mock()
        node.receipt.return_value = {"status": "0x1"}
        node.rpc.return_value = [LOG]
        s.check_transfer(node, RECIPIENT, TX)
        query = node.rpc.call_args.args[1][0]
        self.assertEqual(query["address"], s.PATH_USD)
        self.assertEqual(query["topics"], [s.TRANSFER, "0x" + "0" * 24 + s.PAYER[2:], "0x" + "0" * 24 + RECIPIENT[2:]])
        for logs in [[], [LOG, LOG], [LOG | {"transactionHash": "0x" + "56" * 32}], [LOG | {"data": "0x0"}]]:
            node.rpc.return_value = logs
            with self.subTest(logs=logs), self.assertRaises(s.Mismatch):
                s.check_transfer(node, RECIPIENT, TX)
        node.rpc.return_value = [LOG]
        node.receipt.return_value = {"status": "0x0"}
        with self.assertRaises(s.Mismatch):
            s.check_transfer(node, RECIPIENT, TX)

    def test_real_provider_cannot_accept_synthetic_payload(self) -> None:
        client = Mock()
        with self.assertRaises(ValueError):
            PaymentStep("paid", mode="push", payload={"signature": "fake"}).send(
                client, "http://localhost", rpc_url="http://localhost", timeout=1
            )
        client.call.assert_not_called()

    def test_all_sdk_directions_both_modes(self) -> None:
        self.assertEqual(matching_suites("settle_pull", ["flow", "pairs", "settlement"]), ["settlement"])
        with (
            patch.dict(os.environ, TEMPO_RPC_URL=""),
            patch("settlement.TempoNode") as node,
            patch("settlement.build_adapter", return_value=None),
            patch("settlement.exchange") as exchange,
            patch("builtins.print"),
        ):
            node.return_value.rpc.return_value = "0x539"
            rows = s.matrix()
            self.assertEqual(exchange.call_count, 32)
            self.assertEqual(len({(r.sdk, r.case) for r in rows}), 32)
            node.return_value.stop.assert_called_once()
