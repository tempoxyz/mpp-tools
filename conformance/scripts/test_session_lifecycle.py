"""Check the session lifecycle runner's accounting without a node or adapters."""

import json
import unittest

import session_lifecycle as lifecycle
from models import JsonObject
from tempo_node import PAYER

PAID = lifecycle.PRICE * lifecycle.REQUESTS


def transfer(source: str, target: str, amount: int, token: str = lifecycle.TOKEN) -> JsonObject:
    """A TIP-20 Transfer log."""
    return {
        "address": token,
        "topics": [lifecycle.TRANSFER, "0x" + source[2:].rjust(64, "0"), "0x" + target[2:].rjust(64, "0")],
        "data": hex(amount),
    }


def passing() -> JsonObject:
    return {
        "accepted": lifecycle.REQUESTS,
        "topUps": 1,
        "voucherAmounts": [str(lifecycle.PRICE * n) for n in range(1, lifecycle.REQUESTS + 1)],
        "closed": True,
    }


class SessionLifecycleTest(unittest.TestCase):
    def test_inputs_need_exactly_one_top_up(self):
        self.assertEqual(
            lifecycle.top_ups_needed(lifecycle.DEPOSIT, lifecycle.PRICE, lifecycle.REQUESTS, lifecycle.TOP_UP), 1
        )
        self.assertEqual(lifecycle.top_ups_needed(1000, 300, 3, 1000), 0)
        self.assertEqual(lifecycle.top_ups_needed(300, 300, 3, 300), 2)

    def test_broadcast_hashes(self):
        cases = [
            ({"id": 1, "method": "eth_sendRawTransaction"}, {"id": 1, "result": "0xAB"}, ["0xab"]),
            (
                {"id": 1, "method": "eth_sendRawTransactionSync"},
                {"id": 1, "result": {"transactionHash": "0xcd"}},
                ["0xcd"],
            ),
            ({"id": 1, "method": "eth_call"}, {"id": 1, "result": "0xab"}, []),
            ({"id": 1, "method": "eth_sendRawTransaction"}, {"id": 1, "error": {"message": "nonce"}}, []),
            (
                [{"id": 1, "method": "eth_chainId"}, {"id": 2, "method": "eth_sendRawTransaction"}],
                [{"id": 2, "result": "0xef"}, {"id": 1, "result": "0x539"}],
                ["0xef"],
            ),
        ]
        for request, response, expected in cases:
            with self.subTest(request=request):
                self.assertEqual(
                    lifecycle.broadcast_hashes(json.dumps(request).encode(), json.dumps(response).encode()), expected
                )
        self.assertEqual(lifecycle.broadcast_hashes(b"{", b"{}"), [])

    def test_fees_count_only_the_accounts_pathusd_to_the_fee_manager(self):
        receipts: list[JsonObject] = [
            {"logs": [transfer(PAYER, lifecycle.FEE_MANAGER, 50), transfer(PAYER, "0x" + "4d505" + "0" * 35, 1000)]},
            {"logs": [transfer(PAYER, lifecycle.FEE_MANAGER, 30), transfer(lifecycle.FEE_MANAGER, PAYER, 1)]},
            {"logs": [transfer(PAYER, lifecycle.FEE_MANAGER, 7, token="0x20c0000000000000000000000000000000000001")]},
            {"logs": [transfer(lifecycle.PAYEE, lifecycle.FEE_MANAGER, 9)]},
        ]
        self.assertEqual(lifecycle.fees(receipts, PAYER), 79)
        self.assertEqual(lifecycle.fees(receipts, lifecycle.PAYEE), 9)

    def test_senders(self):
        receipts: list[JsonObject] = [
            {"from": PAYER.upper().replace("0X", "0x")},
            {"from": PAYER},
            {"from": lifecycle.PAYEE},
        ]
        self.assertEqual(lifecycle.senders(receipts), {PAYER: 2, lifecycle.PAYEE: 1})

    def test_check(self):
        exact = {
            "payer_spent": PAID + 79,
            "payee_received": PAID - 4,
            "payer_fees": 79,
            "payee_fees": 4,
            "client_sent": 2,
        }
        self.assertEqual(lifecycle.check(passing(), **exact), [])
        broken: list[tuple[JsonObject, dict[str, int], str]] = [
            ({"accepted": 4}, {}, "accepted"),
            ({"topUps": 0}, {}, "top-ups"),
            ({"topUps": 2}, {}, "top-ups"),
            ({"voucherAmounts": ["300", "600", "900", "1200", "1200"]}, {}, "voucher amounts"),
            ({"voucherAmounts": ["300", "600", "900", "1200"]}, {}, "voucher amounts"),
            ({"closed": False}, {}, "not closed"),
            ({}, {"payee_received": PAID}, "payee received"),
            ({}, {"payer_spent": PAID + 80}, "payer spent"),
            ({}, {"payer_spent": PAID + lifecycle.DEPOSIT + 79}, "payer spent"),
            ({}, {"client_sent": 1}, "client broadcasts"),
        ]
        for change, accounting, message in broken:
            with self.subTest(change=change, accounting=accounting):
                failures = lifecycle.check({**passing(), **change}, **{**exact, **accounting})
                self.assertEqual(len(failures), 1)
                self.assertIn(message, failures[0])


if __name__ == "__main__":
    unittest.main()
