"""Tests for the Tempo node view the runner compares in node vectors."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from harness import CONFORMANCE_DIR, load_json
from tempo_node import (
    RlpItem,
    TempoNode,
    decode_call,
    decode_transaction,
    normalize_credential,
    normalize_memo,
    rlp_decode,
)

TOKEN = bytes.fromhex("20c0000000000000000000000000000000000000")
RECIPIENT = bytes.fromhex("742d35cc6634c0532925a3b844bc9e7595f8fe00")
SENDER = bytes.fromhex("f39fd6e51aad88f6f4ce6ab8827279cfffb92266")
MEMO = bytes.fromhex("ef1ed712011ece072f76bd8b82350e3a180fb9d0177aa2f3711128fb265e760d")


def rlp(item: RlpItem) -> bytes:
    if isinstance(item, list):
        body = b"".join(rlp(i) for i in item)
        return (
            bytes([0xC0 + len(body)]) if len(body) < 56 else bytes([0xF7 + len(_be(len(body)))]) + _be(len(body))
        ) + body
    if len(item) == 1 and item[0] < 0x80:
        return item
    return (
        bytes([0x80 + len(item)]) if len(item) < 56 else bytes([0xB7 + len(_be(len(item)))]) + _be(len(item))
    ) + item


def _be(n: int) -> bytes:
    return n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")


def transfer_with_memo(amount: int) -> bytes:
    return bytes.fromhex("95777d59") + RECIPIENT.rjust(32, b"\0") + amount.to_bytes(32, "big") + MEMO


def tx(fee_token: bytes, fee_payer: RlpItem, prefix: int = 0x76, valid_before: int = 1_700_000_000) -> str:
    fields: list[RlpItem] = [
        _be(1337),
        b"",
        _be(100),
        _be(50000),
        [[TOKEN, b"", transfer_with_memo(1_000_000)]],
        [],
        b"",
        b"",
        _be(valid_before),
        b"",
        fee_token,
        fee_payer,
        [],
        b"\x01" * 65,
    ]
    return "0x" + (bytes([prefix]) + rlp(fields)).hex()


class NodeFixtureTest(unittest.TestCase):
    def test_sponsored_rounds_are_already_settled(self) -> None:
        node = TempoNode.__new__(TempoNode)
        with patch.object(node, "rpc") as rpc:
            result = normalize_credential(node, {"refused": True, "rounds": [{"transfers": 4, "sponsored": True}]})
            self.assertEqual(result, {"refused": True, "rounds": [{"transfers": 4, "sponsored": True}]})
            rpc.assert_not_called()

    def test_settlements_have_distinct_calls(self) -> None:
        # A shared payer can sign identical expiring-nonce transactions within
        # one second. Push versus pull changes who submits, not the signed calls.
        scenarios = load_json(CONFORMANCE_DIR / "vectors" / "tempo-charge-client.json")["scenarios"]
        settled = []
        for scenario in scenarios:
            value = scenario["expected"].get("value", {})
            if value.get("settled") is not True:
                continue
            calls = value["transaction"]["calls"]
            for name, previous in settled:
                self.assertNotEqual(calls, previous, f"{name} and {scenario['name']} can replay the same payment")
            settled.append((scenario["name"], calls))
        self.assertTrue(settled)


class DecodeTest(unittest.TestCase):
    def test_plain_transaction(self) -> None:
        view = decode_transaction(tx(TOKEN, b""))
        self.assertEqual(
            view,
            {
                "calls": [
                    {
                        "to": "0x" + TOKEN.hex(),
                        "function": "transferWithMemo",
                        "recipient": "0x" + RECIPIENT.hex(),
                        "amount": "1000000",
                        "memo": "0xef1ed712011ece072f76bd8b82350e000000000000000000001128fb265e760d",
                    }
                ],
                "chainId": 1337,
                "feePayer": "none",
                "feeToken": "0x" + TOKEN.hex(),
            },
        )

    def test_fee_payer_placeholder_and_formats(self) -> None:
        placeholder = decode_transaction(tx(b"", b"\x00"))
        self.assertEqual((placeholder["feePayer"], placeholder["feeToken"]), ("pending", None))
        hinted = decode_transaction(tx(b"", SENDER, prefix=0x78))
        self.assertEqual((hinted["feePayer"], hinted["feeToken"]), ("pending", None))
        trailer = decode_transaction(tx(b"", b"\x00") + SENDER.hex() + "feefeefeefee")
        self.assertEqual((trailer["feePayer"], trailer["feeToken"]), ("pending", None))
        self.assertEqual(decode_transaction(tx(TOKEN, [b"\x01", b"\x02", b"\x03"]))["feePayer"], "signed")

    def test_rejects_other_encodings(self) -> None:
        with self.assertRaises(ValueError):
            decode_transaction("0x02" + tx(TOKEN, b"")[4:])
        with self.assertRaises(ValueError):
            decode_transaction(tx(TOKEN, b"") + "00")
        with self.assertRaises(ValueError):
            decode_transaction(tx(TOKEN, SENDER))  # a sender hint only in the 0x78 format

    def test_valid_before_against_expires(self) -> None:
        expires = "2023-11-14T22:13:20Z"  # 1700000000
        self.assertTrue(
            decode_transaction(tx(TOKEN, b"", valid_before=1_700_000_001), expires)["validBeforeWithinExpires"]
        )
        self.assertFalse(
            decode_transaction(tx(TOKEN, b"", valid_before=1_700_000_002), expires)["validBeforeWithinExpires"]
        )
        self.assertFalse(decode_transaction(tx(TOKEN, b"", valid_before=0), expires)["validBeforeWithinExpires"])
        self.assertNotIn("validBeforeWithinExpires", decode_transaction(tx(TOKEN, b"")))

    def test_calls_and_memos(self) -> None:
        data = bytes.fromhex("a9059cbb") + RECIPIENT.rjust(32, b"\0") + (5).to_bytes(32, "big")
        self.assertEqual(decode_call(TOKEN, b"", data)["function"], "transfer")
        self.assertEqual(decode_call(TOKEN, b"", b"\x12\x34"), {"to": "0x" + TOKEN.hex(), "data": "0x1234"})
        other = "0x" + "11" * 32
        self.assertEqual(normalize_memo(other), other)
        self.assertEqual(rlp_decode(rlp([b"a", [b"bc"]])), [b"a", [b"bc"]])


def node_answering(answers: dict[str, object]) -> TempoNode:
    """A TempoNode that never started, whose RPC calls return canned answers by method."""
    node = TempoNode.__new__(TempoNode)
    node.url = "http://127.0.0.1:1"
    node.container = None
    patcher = patch.object(node, "rpc", side_effect=lambda method, params: answers[method])
    patcher.start()
    return node


class MalformedNodeTest(unittest.TestCase):
    def tearDown(self) -> None:
        patch.stopall()

    def test_malformed_credentials_fail_before_rpc(self) -> None:
        raw = tx(TOKEN, b"")
        node = node_answering({})
        for kind, field, cases in [
            ("hash", "hash", [None, 1, "ab" * 32, "0x01", "0x" + "ab" * 33, "0x" + "zz" * 32]),
            ("transaction", "signature", [None, 1, raw[2:], "0x", raw + "0", raw[:4] + " " + raw[4:]]),
        ]:
            for value in cases:
                with (
                    self.subTest(kind=kind, value_type=type(value).__name__),
                    self.assertRaisesRegex(ValueError, field),
                ):
                    normalize_credential(node, {"payload": {"type": kind, field: value}})

    def test_client_fee_token_must_be_explicit_even_if_node_settles(self) -> None:
        for token, currency, expected in [
            (TOKEN, b"USD", True),
            (TOKEN, b"EUR", False),
            (b"", b"USD", False),
            (RECIPIENT, b"USD", False),
        ]:
            with self.subTest(token=token, currency=currency):
                raw = tx(token, b"")
                node = node_answering(
                    {
                        "eth_call": "0x" + ((32).to_bytes(32) + (3).to_bytes(32) + currency.ljust(32, b"\0")).hex(),
                        "eth_sendRawTransaction": "0x01",
                        "eth_getRawTransactionByHash": raw,
                        "eth_getTransactionReceipt": {"status": "0x1"},
                    }
                )
                for payload in ({"type": "hash", "hash": "0x" + "01" * 32}, {"type": "transaction", "signature": raw}):
                    view = normalize_credential(node, {"payload": {**payload}})
                    self.assertTrue(view["settled"])
                    transaction = view["transaction"]
                    assert isinstance(transaction, dict)
                    self.assertIs(transaction["explicitUsdFeeToken"], expected)

    def test_block_that_is_not_an_object_fails_startup(self) -> None:
        node = node_answering({"eth_blockNumber": "0x1", "eth_getBlockByNumber": ["0x1"]})
        with self.assertRaisesRegex(TypeError, "list indices must be integers or slices, not str"):
            node._wait_ready()

    def test_receipt_that_is_not_an_object_fails_the_view(self) -> None:
        node = node_answering({"eth_getRawTransactionByHash": tx(b"", b""), "eth_getTransactionReceipt": ["0x1"]})
        with self.assertRaisesRegex(AttributeError, "'list' object has no attribute 'get'"):
            normalize_credential(node, {"payload": {"type": "hash", "hash": "0x" + "01" * 32}})


if __name__ == "__main__":
    unittest.main()
