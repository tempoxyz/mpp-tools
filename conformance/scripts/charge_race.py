"""Run with make charge-race after installing adapters (needs docker or TEMPO_RPC_URL).

Two servers behind a load balancer share one store. Each case asks an adapter
for two instances of its SDK's server-side Tempo charge with one shared
in-memory store, pays one challenge from instance A with the SDK's client
Tempo charge on a local Tempo dev node, and presents that one credential to
both instances, at once or A then B (the core draft's Concurrent Request
Handling, req-core-077 and req-core-078). Exactly one must answer 200 with a
receipt and the other 402 without one, and the recipient, fresh for every
case, must receive exactly one payment. An adapter without the operation
shows as unsupported, which never passes.
"""

import argparse
import secrets
import subprocess
import sys
import time
from contextlib import ExitStack
from dataclasses import dataclass
from itertools import product
from typing import Literal

from harness import AdapterSession, discover_adapters
from pydantic import JsonValue
from tempo_node import NodeError, TempoNode

Mode = Literal["push", "pull"]
"""The one charge mode both servers support."""

Order = Literal["concurrent", "sequential"]
"""Whether the credential reaches both servers at once or A then B."""

MODES: tuple[Mode, ...] = ("push", "pull")
ORDERS: tuple[Order, ...] = ("concurrent", "sequential")
OPERATION = "tempo.charge.race_node"
PATH_USD = "0x20c0000000000000000000000000000000000000"
AMOUNT = 1000
BALANCE_OF = "0x70a08231"  # balanceOf(address)
EXPECTED: list[JsonValue] = [{"status": 200, "receipt": True}, {"status": 402, "receipt": False}]
"""One server settles and serves; the other refuses the spent credential."""


def balance_call(address: str) -> str:
    """The calldata of balanceOf(address)."""
    return BALANCE_OF + address.removeprefix("0x").lower().rjust(64, "0")


def balance(node: TempoNode, address: str) -> int:
    """The address's pathUSD balance in base units."""
    value = node.rpc("eth_call", [{"to": PATH_USD, "data": balance_call(address)}, "latest"])
    if not isinstance(value, str):
        raise NodeError("balanceOf returned no value")
    return int(value, 16)


@dataclass(frozen=True)
class Outcome:
    """What one case produced: the adapter's results or error type, and what the recipient received."""

    results: JsonValue
    error: str | None
    paid: int


def verdict(outcome: Outcome) -> str:
    """pass, fail or unsupported for one case."""
    if outcome.error == "unsupported_operation":
        return "unsupported"
    if outcome.error is None and outcome.results == EXPECTED and outcome.paid == AMOUNT:
        return "pass"
    return "fail"


def describe(outcome: Outcome) -> str:
    """One line per case, without credentials or adapter messages."""
    answers = f"error={outcome.error}" if outcome.error else f"results={outcome.results}"
    return f"{answers} paid={outcome.paid}"


def run(client: AdapterSession, node: TempoNode, mode: Mode, order: Order) -> Outcome:
    """Run one case against a fresh recipient and measure what it received."""
    recipient = "0x" + secrets.token_hex(20)
    before = balance(node, recipient)
    response = client.call(
        OPERATION,
        {"rpcUrl": node.url, "mode": mode, "order": order, "recipient": recipient},
        timeout=120,
    )
    # A second payment could land a block after the answers: wait two blocks before reading.
    time.sleep(2)
    paid = balance(node, recipient) - before
    if response["ok"]:
        return Outcome(results=response["value"].get("results"), error=None, paid=paid)
    return Outcome(results=None, error=response["error"]["type"], paid=paid)


def main() -> None:
    """Run every mode and order against each adapter; exit 1 unless every case passes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapters", default="typescript,python,go,rust")
    parser.add_argument("--mode", choices=MODES, action="append")
    parser.add_argument("--order", choices=ORDERS, action="append")
    args = parser.parse_args()
    configs = discover_adapters()
    cases = list(product(args.mode or MODES, args.order or ORDERS))
    failed = False
    try:
        node = TempoNode()
    except (OSError, NodeError, subprocess.SubprocessError) as exc:
        sys.exit(f"Tempo node unavailable: {exc}")
    try:
        with ExitStack() as stack:
            for name in args.adapters.split(","):
                config = configs.get(name)
                if config is None:
                    parser.error(f"unknown adapter: {name}")
                if OPERATION not in config.capabilities:
                    print(f"{name}: unsupported (no {OPERATION})")
                    failed = True
                    continue
                try:
                    client = stack.enter_context(AdapterSession(config))
                    for mode, order in cases:
                        outcome = run(client, node, mode, order)
                        result = verdict(outcome)
                        failed = failed or result != "pass"
                        print(f"{name} {mode} {order}: {result} {describe(outcome)}", flush=True)
                except Exception as exc:  # report each adapter, then fail
                    # Adapter errors, including startup stderr, may contain raw request data.
                    print(f"{name}: {type(exc).__name__}", flush=True)
                    failed = True
    finally:
        node.stop()
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
