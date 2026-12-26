"""Observe a native client paying a different SDK's POST route on a fresh dev chain."""

import os
import re
import secrets
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
from itertools import product

from charge_effects import presentation, unb64
from charge_race import AMOUNT, MODES, PATH_USD, balance
from harness import AdapterSession, PaymentStep, build_adapter, discover_adapters
from models import JsonObject
from pydantic import JsonValue
from results import Result
from tempo_node import DEV_CHAIN_ID, PAYER, TempoNode

SDKS = ("typescript", "python", "go", "rust")
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


class Mismatch(Exception):
    """A fixed assertion label, never the adapter response or credential."""


def require(condition: object, label: str) -> None:
    if not condition:
        raise Mismatch(label)


def reference(header: str) -> str:
    """Extract the transaction hash from an independently decoded successful Receipt."""
    receipt = unb64(header)
    if not isinstance(receipt, dict) or receipt.get("status") != "success" or receipt.get("method") != "tempo":
        raise Mismatch("receipt")
    ref = receipt.get("reference")
    if not isinstance(ref, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", ref):
        raise Mismatch("reference")
    return ref.lower()


def push_hash(auth: str) -> str:
    """Read the hash the client presented without retaining the Credential."""
    credential = unb64(auth.partition(" ")[2].strip())
    payload = credential.get("payload") if isinstance(credential, dict) else None
    value = payload.get("hash") if isinstance(payload, dict) else None
    return value.lower() if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", value) else ""


def exchange(client: AdapterSession, server: AdapterSession, node: TempoNode, mode: str) -> None:
    """Measure one POST and replay against a fresh recipient."""
    recipient = "0x" + secrets.token_hex(20)
    before = balance(node, recipient)
    params = {"rpcUrl": node.url, "mode": mode, "recipient": recipient}
    issued = server.call("tempo.charge.server_node", params)
    if not issued["ok"] or issued["value"].get("status") != 402:
        raise Mismatch("challenge")
    challenge = issued["value"].get("challenge")
    if not isinstance(challenge, str) or not challenge.startswith("Payment ") or any(c in challenge for c in "\r\n"):
        raise Mismatch("challenge header")
    path = "/" + secrets.token_hex(24)
    seen: list[str] = []
    answers: list[JsonObject] = []
    hashes: list[str] = []

    class Route(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            if self.path != path:
                self.send_error(404)
                return
            auth = self.headers.get("Authorization")
            seen.append(presentation(auth))
            if not auth and len(seen) == 1:
                self.send_response(402)
                self.send_header("WWW-Authenticate", challenge)
            elif auth and len(seen) == 2:
                if mode == "push" and seen[-1] == "hash":
                    hashes.append(push_hash(auth))
                try:
                    result = server.call("tempo.charge.server_node", {**params, "authorization": auth}, timeout=90)
                except Exception:
                    # Never send an adapter traceback or the submitted Credential to stderr.
                    self.send_error(500)
                    return
                if not result["ok"]:
                    self.send_error(500)
                    return
                answers.append(result["value"])
                first = answers[0].get("first")
                status = first.get("status") if isinstance(first, dict) else None
                receipt = first.get("receipt") if isinstance(first, dict) else None
                if type(status) is not int or not 200 <= status <= 599:
                    self.send_error(500)
                    return
                self.send_response(status)
                if isinstance(receipt, str) and receipt and not any(c in receipt for c in "\r\n"):
                    self.send_header("Payment-Receipt", receipt)
            else:
                self.send_error(400)
                return
            self.send_header("Content-Length", "0")
            self.end_headers()

    with HTTPServer(("127.0.0.1", 0), Route) as http:
        thread = threading.Thread(target=http.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            response = PaymentStep("settle_" + mode, method="POST", mode=mode).send(
                client, f"http://127.0.0.1:{http.server_port}{path}", rpc_url=node.url, timeout=120
            )
        finally:
            http.shutdown()
            thread.join()
    # Observe two further blocks after replay, even on refusal. A client may
    # already have paid before its credential reaches the server.
    block = node.rpc("eth_blockNumber", [])
    until = time.monotonic() + 15
    while True:
        current = node.rpc("eth_blockNumber", [])
        if isinstance(current, str) and isinstance(block, str) and int(current, 16) >= int(block, 16) + 2:
            break
        require(time.monotonic() < until, "block timeout")
        time.sleep(0.2)
    delta = balance(node, recipient) - before
    first = answers[0].get("first") if len(answers) == 1 else None
    if not isinstance(first, dict) or first.get("status") != 200:
        status = first.get("status") if isinstance(first, dict) else "adapter error"
        if delta == AMOUNT and len(hashes) == 1 and hashes[0]:
            check_transfer(node, recipient, hashes[0])
            raise Mismatch(f"transfer confirmed but no acceptance ({status}); recipient delta {delta}")
        raise Mismatch(f"no acceptance ({status}); recipient delta {delta}")
    require(seen == ["none", "hash" if mode == "push" else "transaction"], "presentations")
    require(delta == AMOUNT, "balance")
    replay = answers[0].get("replay")
    require(isinstance(replay, dict) and replay.get("status") == 402 and not replay.get("receipt"), "replay")
    if not response["ok"] or response["value"].get("status") != 200:
        raise Mismatch("client")
    credentials = (response.get("effects") or {}).get("credentials")
    require(type(credentials) is int and credentials == 1, "credential count")
    headers = response["value"].get("headers")
    if not isinstance(headers, dict):
        raise Mismatch("headers")
    values = [v for k, v in headers.items() if k.lower() == "payment-receipt"]
    if len(values) != 1 or not isinstance(values[0], str) or values[0] != first.get("receipt"):
        raise Mismatch("receipt delivery")
    tx = reference(values[0])
    if mode == "push":
        require(hashes == [tx], "push hash differs from receipt")
    check_transfer(node, recipient, tx)


def check_transfer(node: TempoNode, recipient: str, tx: str) -> None:
    """Bind the wire receipt to one on-chain transfer from the configured payer."""
    mined = node.receipt(tx)
    require(mined and mined.get("status") == "0x1", "inclusion")
    topics: list[JsonValue] = [TRANSFER, "0x" + PAYER[2:].rjust(64, "0"), "0x" + recipient[2:].rjust(64, "0")]
    logs = node.rpc("eth_getLogs", [{"address": PATH_USD, "fromBlock": "0x0", "toBlock": "latest", "topics": topics}])
    if not isinstance(logs, list) or len(logs) != 1 or not isinstance(logs[0], dict):
        raise Mismatch("transfer count")
    require(logs[0].get("transactionHash") == tx and logs[0].get("data") == f"0x{AMOUNT:064x}", "transaction binding")


def matrix(
    clients: tuple[str, ...] = SDKS, servers: tuple[str, ...] = SDKS, modes: tuple[str, ...] = MODES
) -> list[Result]:
    """Run sequentially: clients share the dev payer, never the recipient."""
    if os.environ.get("TEMPO_RPC_URL"):
        raise Mismatch("settlement requires an isolated Docker node; unset TEMPO_RPC_URL")
    rows = []
    configs = discover_adapters()
    for sdk in sorted(set(clients + servers)):
        require(sdk in SDKS and not build_adapter(configs[sdk]), f"{sdk} adapter unavailable")
    with ExitStack() as stack:
        node = TempoNode()
        stack.callback(node.stop)
        require(node.container and node.rpc("eth_chainId", []) == hex(DEV_CHAIN_ID), "dev chain")

        def sessions(names: tuple[str, ...]) -> dict[str, AdapterSession]:
            return {n: stack.enter_context(AdapterSession(configs[n], quiet=True)) for n in names}

        payers, merchants = sessions(clients), sessions(servers)
        for c, s, m in product(clients, servers, modes):
            try:
                exchange(payers[c], merchants[s], node, m)
                row = Result("settlement", f"{c}->{s}", f"settle_{m}", "pass", "tempo-node")
            except Exception as exc:
                row = Result(
                    "settlement",
                    f"{c}->{s}",
                    f"settle_{m}",
                    "fail" if isinstance(exc, Mismatch) else "error",
                    "tempo-node",
                    str(exc) if isinstance(exc, Mismatch) else type(exc).__name__,
                )
            rows.append(row)
            print(row.sdk, row.case, row.status, row.reason, flush=True)
    return rows


def main(argv: list[str], *, report: list[Result]) -> int:
    """Report node evidence separately from synthetic pairs."""
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", choices=sorted(discover_adapters()))
    parser.add_argument("--scenario", choices=["settle_" + m for m in MODES])
    args = parser.parse_args(argv)
    modes = (args.scenario.removeprefix("settle_"),) if args.scenario else MODES
    if args.adapter and args.adapter not in SDKS:
        report.extend(
            Result("settlement", args.adapter, f"settle_{mode}", "unsupported", "tempo-node") for mode in modes
        )
        return 1
    rows = matrix(clients=(args.adapter,) if args.adapter else SDKS, modes=modes)
    report.extend(rows)
    return int(not rows or any(row.status != "pass" for row in rows))
