"""Run with make session-lifecycle after building the adapters.

Each adapter runs its SDK's session client against its own session server on
one local Tempo dev node: it opens a channel, pays each request with a
voucher, tops up once the deposit runs out, then closes. The runner reads the
payer's and payee's pathUSD balances around the run and counts the
transactions broadcast through a JSON-RPC proxy in front of the node, whose
receipts give each account's fees.
"""

import argparse
import json
import sys
import threading
import urllib.request
from collections.abc import Callable, Iterable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, cast

from harness import AdapterClient, discover_adapters
from models import JsonObject
from pydantic import JsonValue
from tempo_node import PAYER, TempoNode

OPERATION = "tempo.session.lifecycle_node"
# One top-up: three requests fit the deposit, the fourth needs more.
DEPOSIT, PRICE, REQUESTS, TOP_UP = 1000, 300, 5, 1000
# The adapters' fixed payee, the dev chain's second funded account.
PAYEE = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
TOKEN = "0x20c0000000000000000000000000000000000000"  # pathUSD
FEE_MANAGER = "0xfeec000000000000000000000000000000000000"
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
BROADCASTS = ("eth_sendRawTransaction", "eth_sendRawTransactionSync")


def top_ups_needed(deposit: int, price: int, requests: int, top_up: int) -> int:
    """How many top-ups of top_up keep every request's cumulative voucher within the deposit."""
    count = 0
    for cumulative in range(price, price * requests + 1, price):
        while cumulative > deposit:
            deposit += top_up
            count += 1
    return count


def broadcast_hashes(request: bytes, response: bytes) -> list[str]:
    """Transaction hashes a JSON-RPC exchange broadcast, single or batched."""
    try:
        calls, answers = json.loads(request), json.loads(response)
    except ValueError:
        return []
    calls = calls if isinstance(calls, list) else [calls]
    answers = answers if isinstance(answers, list) else [answers]
    ids = {call.get("id") for call in calls if isinstance(call, dict) and call.get("method") in BROADCASTS}
    hashes = []
    for answer in answers:
        if not isinstance(answer, dict) or answer.get("id") not in ids:
            continue
        result = answer.get("result")
        # eth_sendRawTransactionSync answers with the receipt.
        if isinstance(result, dict):
            result = result.get("transactionHash")
        if isinstance(result, str):
            hashes.append(result.lower())
    return hashes


def _address(topic: str) -> str:
    return "0x" + topic[-40:].lower()


def fees(receipts: Iterable[JsonObject], account: str) -> int:
    """pathUSD the account paid the fee manager, net of refunds, in these receipts."""
    total = 0
    for receipt in receipts:
        for log in cast(list[dict[str, Any]], receipt.get("logs") or []):
            topics = log.get("topics") or []
            if log.get("address", "").lower() != TOKEN or len(topics) != 3 or topics[0] != TRANSFER:
                continue
            amount = int(log["data"], 16)
            source, target = _address(topics[1]), _address(topics[2])
            if (source, target) == (account, FEE_MANAGER):
                total += amount
            elif (source, target) == (FEE_MANAGER, account):
                total -= amount
    return total


def senders(receipts: Iterable[JsonObject]) -> dict[str, int]:
    """Broadcast transactions per sender."""
    counts: dict[str, int] = {}
    for receipt in receipts:
        sender = str(receipt.get("from", "")).lower()
        counts[sender] = counts.get(sender, 0) + 1
    return counts


def check(
    result: JsonObject, *, payer_spent: int, payee_received: int, payer_fees: int, payee_fees: int, client_sent: int
) -> list[str]:
    """Every way the run differs from one paid channel lifecycle."""
    failures = []
    if result.get("accepted") != REQUESTS:
        failures.append(f"accepted {result.get('accepted')} of {REQUESTS} requests")
    if result.get("topUps") != top_ups_needed(DEPOSIT, PRICE, REQUESTS, TOP_UP):
        failures.append(f"{result.get('topUps')} top-ups")
    amounts = result.get("voucherAmounts")
    if amounts != [str(PRICE * n) for n in range(1, REQUESTS + 1)]:
        failures.append(f"voucher amounts {amounts}")
    if result.get("closed") is not True:
        failures.append("channel not closed")
    # Fees come from the broadcasts' receipts, so both sides are exact.
    if payee_received + payee_fees != PRICE * REQUESTS:
        failures.append(f"payee received {payee_received} with {payee_fees} in fees")
    if payer_spent - payer_fees != PRICE * REQUESTS:
        failures.append(f"payer spent {payer_spent} with {payer_fees} in fees")
    if client_sent < 2:
        failures.append(f"{client_sent} client broadcasts, expected the open and top-up")
    return failures


class RpcProxy(ThreadingHTTPServer):
    """Forward JSON-RPC to the node and record the transaction hashes it broadcasts."""

    def __init__(self, upstream: str) -> None:
        self.hashes: list[str] = []
        lock = threading.Lock()
        hashes = self.hashes
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                forwarded = urllib.request.Request(upstream, data=body, headers={"content-type": "application/json"})
                with opener.open(forwarded, timeout=60) as upstream_response:
                    answer = upstream_response.read()
                with lock:
                    hashes.extend(broadcast_hashes(body, answer))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

        super().__init__(("127.0.0.1", 0), Handler)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


def balance(node: TempoNode, account: str) -> int:
    data = "0x70a08231" + account.removeprefix("0x").rjust(64, "0")  # balanceOf(address)
    return int(cast(str, node.rpc("eth_call", [{"to": TOKEN, "data": data}, "latest"])), 16)


def run(adapter: AdapterClient, node: TempoNode, proxy: RpcProxy, report: Callable[[str], None]) -> bool:
    """Run one adapter's lifecycle and report pass, fail or unsupported."""
    name = adapter.adapter.name
    if OPERATION not in adapter.adapter.capabilities:
        report(f"{name}: unsupported")
        return False
    proxy.hashes.clear()
    payer_before, payee_before = balance(node, PAYER), balance(node, PAYEE)
    inputs: JsonValue = {
        "rpcUrl": proxy.url,
        "deposit": str(DEPOSIT),
        "price": str(PRICE),
        "requests": REQUESTS,
        "topUp": str(TOP_UP),
    }
    response = adapter.call(OPERATION, inputs, timeout=300)
    if not response["ok"]:
        error = response["error"]
        status = "unsupported" if error["type"] == "unsupported_operation" else f"fail: {error['type']}"
        report(f"{name}: {status}")
        return False
    receipts = [r for r in (node.receipt(h) for h in list(proxy.hashes)) if r is not None]
    if len(receipts) != len(proxy.hashes):
        report(f"{name}: fail: {len(proxy.hashes) - len(receipts)} broadcasts never mined")
        return False
    counts = senders(receipts)
    result = response["value"]
    payer_fees, payee_fees = fees(receipts, PAYER), fees(receipts, PAYEE)
    failures = check(
        result,
        payer_spent=payer_before - balance(node, PAYER),
        payee_received=balance(node, PAYEE) - payee_before,
        payer_fees=payer_fees,
        payee_fees=payee_fees,
        client_sent=counts.get(PAYER, 0),
    )
    summary = (
        f"accepted={result.get('accepted')} topUps={result.get('topUps')} closed={result.get('closed')} "
        f"broadcasts={len(receipts)} (payer {counts.get(PAYER, 0)}, payee {counts.get(PAYEE, 0)}) "
        f"fees payer={payer_fees} payee={payee_fees}"
    )
    report(f"{name}: {'fail: ' + '; '.join(failures) if failures else 'pass'} ({summary})")
    return not failures


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapters", default="typescript,python,go,rust")
    args = parser.parse_args()
    configs = discover_adapters()
    names = args.adapters.split(",")
    for name in names:
        if name not in configs:
            parser.error(f"unknown adapter: {name}")
    node = TempoNode()
    proxy = RpcProxy(node.url)
    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    try:
        passed = [
            run(AdapterClient(configs[name]), node, proxy, lambda line: print(line, flush=True)) for name in names
        ]
    finally:
        proxy.shutdown()
        node.stop()
    if not all(passed):
        sys.exit(1)


if __name__ == "__main__":
    main()
