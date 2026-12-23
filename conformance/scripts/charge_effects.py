"""Run with make charge-effects after installing adapters (needs docker or TEMPO_RPC_URL).

Each case sends one request through an adapter's payment-aware HTTP client
with its SDK's real client Tempo charge, against a local Tempo dev node, and
checks the side effects next to the HTTP exchange: how many credentials the
SDK created (the adapter reports it) and how many transactions it broadcast
(the runner counts eth_sendRawTransaction calls at a proxy in front of the
node). An adapter that cannot report a count shows it as unsupported, which
never passes.
"""

import argparse
import base64
import json
import secrets
import sys
import threading
import urllib.request
from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import product
from typing import Literal

from harness import AdapterSession, discover_adapters
from models import AdapterResponse
from tempo_node import DEV_CHAIN_ID, NodeError, TempoNode

Mode = Literal["push", "pull"]
"""The client's charge mode option."""

Scenario = Literal["success", "unavailable", "rechallenged", "over-limit"]
"""What the server does after the client presents a credential, or a client policy that refuses."""

MODES: tuple[Mode, ...] = ("push", "pull")
SCENARIOS: tuple[Scenario, ...] = ("success", "unavailable", "rechallenged", "over-limit")
BROADCAST_METHODS = frozenset({"eth_sendRawTransaction", "eth_sendRawTransactionSync"})
PATH_USD = "0x20c0000000000000000000000000000000000000"
RECIPIENT = "0x742d35cc6634c0532925a3b844bc9e7595f8fe00"
AMOUNT = 1000
# What the server answers a request that carries a credential.
ANSWERS: dict[Scenario, int] = {"success": 200, "unavailable": 503, "rechallenged": 402, "over-limit": 200}


# The most credentials a client may create for one request: mppx's default maxPaymentRetries.
MAX_ATTEMPTS = 3


@dataclass(frozen=True)
class Expected:
    """The exchange and side effects one case must produce.

    status None means the client reports an error instead of a response (a
    refusal, or a push payment whose outcome is unknown). retries means the
    client may pay each fresh challenge again, up to MAX_ATTEMPTS, sending every
    credential it creates.
    """

    status: frozenset[int | None]
    presentations: tuple[str, ...]
    credentials: int
    broadcasts: int
    retries: bool = False


def expected(mode: Mode, scenario: Scenario) -> Expected:
    """One credential per paid exchange, broadcast by the client only in push mode.

    A 503 after a credential is the server's answer to return, not a reason to
    pay again. A fresh 402 after a push payment must not be paid either: the
    funds moved, so the client returns the 402 or reports an unknown outcome.
    After a pull credential the client may pay the fresh challenge, as mppx
    does, since the server can reject a signed transaction without settling it.
    A policy that refuses the offer creates no credential and broadcasts nothing.
    """
    if scenario == "over-limit":
        return Expected(frozenset({None}), ("none",), 0, 0)
    if mode == "push":
        status = frozenset({402, None}) if scenario == "rechallenged" else frozenset({ANSWERS[scenario]})
        return Expected(status, ("none", "hash"), 1, 1)
    return Expected(frozenset({ANSWERS[scenario]}), ("none", "transaction"), 1, 0, retries=scenario == "rechallenged")


def b64(value: object) -> str:
    """Encode a JSON value as unpadded base64url."""
    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).decode().rstrip("=")


def unb64(text: str) -> object:
    """Decode unpadded base64url JSON."""
    return json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))


def challenge_header(realm: str, mode: Mode) -> str:
    """A real Tempo charge challenge for the dev chain, paying pathUSD to a fixed recipient."""
    request = {
        "amount": str(AMOUNT),
        "currency": PATH_USD,
        "methodDetails": {"chainId": DEV_CHAIN_ID, "supportedModes": [mode]},
        "recipient": RECIPIENT,
    }
    return (
        f'Payment id="{secrets.token_urlsafe(16)}", realm="{realm}", method="tempo", '
        f'intent="charge", request="{b64(request)}", expires="2030-01-01T00:00:00Z"'
    )


def presentation(header: str | None) -> str:
    """Classify a request's credential by its payload type, never echoing it."""
    if not header:
        return "none"
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "payment":
        return "other"
    try:
        credential = unb64(token.strip())
    except ValueError:
        return "malformed"
    payload = credential.get("payload") if isinstance(credential, dict) else None
    kind = payload.get("type") if isinstance(payload, dict) else None
    return kind if kind in ("hash", "transaction", "proof") else "other"


def count_broadcasts(body: bytes) -> int:
    """Count the transaction submissions in one JSON-RPC request or batch."""
    try:
        message = json.loads(body)
    except ValueError:
        return 0
    calls = message if isinstance(message, list) else [message]
    return sum(1 for call in calls if isinstance(call, dict) and call.get("method") in BROADCAST_METHODS)


@dataclass
class Counter:
    """Broadcasts the proxy forwarded since the last reset."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    broadcasts: int = 0

    def add(self, n: int) -> None:
        with self.lock:
            self.broadcasts += n

    def take(self) -> int:
        with self.lock:
            n, self.broadcasts = self.broadcasts, 0
            return n


@contextmanager
def counting_proxy(upstream: str, counter: Counter) -> Generator[str]:
    """Serve a JSON-RPC proxy to upstream that counts transaction submissions."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            counter.add(count_broadcasts(body))
            request = urllib.request.Request(upstream, data=body, headers={"content-type": "application/json"})
            with opener.open(request, timeout=60) as response:
                data = response.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Proxy) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def merchant(mode: Mode, scenario: Scenario, seen: list[str]) -> Generator[str]:
    """Serve one paid resource: a challenge first, then the scenario's answer to every credential."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            seen.append(presentation(self.headers.get("Authorization")))
            status = 402 if seen[-1] == "none" else ANSWERS[scenario]
            self.send_response(status)
            if status == 402:
                self.send_header("WWW-Authenticate", challenge_header(self.headers["Host"], mode))
                self.send_header("Cache-Control", "no-store")
            elif status == 200:
                receipt = {
                    "method": "tempo",
                    "reference": "0x" + "00" * 32,
                    "status": "success",
                    "timestamp": "2026-01-01T00:00:00Z",
                }
                self.send_header("Payment-Receipt", b64(receipt))
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_GET

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/charge"
        finally:
            server.shutdown()
            thread.join()


@dataclass(frozen=True)
class Outcome:
    """What one case produced; a count is None when the adapter cannot report it."""

    status: int | None
    error: str | None
    presentations: tuple[str, ...]
    credentials: int | None
    broadcasts: int

    @property
    def unsupported(self) -> bool:
        return self.credentials is None


def run(client: AdapterSession, rpc_url: str, counter: Counter, mode: Mode, scenario: Scenario) -> Outcome:
    """Run one case and collect the exchange and both counts."""
    seen: list[str] = []
    counter.take()
    with merchant(mode, scenario, seen) as url:
        # mppx takes a cap only with the currencies it applies to.
        policy = {"currencies": [PATH_USD], "maxAtomicAmount": str(AMOUNT - 1)} if scenario == "over-limit" else None
        response: AdapterResponse = client.call(
            "tempo.charge.http_node",
            {
                "url": url,
                "method": "GET",
                "body": None,
                "mode": mode,
                "rpcUrl": rpc_url,
                **({"policy": policy} if policy else {}),
            },
            timeout=90,
        )
    if response["ok"]:
        status, error = response["value"].get("status"), None
    else:
        status, error = None, response["error"]["type"]
    effects = response.get("effects") or {}
    credentials = effects.get("credentials")
    return Outcome(
        status=status if isinstance(status, int) else None,
        error=error,
        presentations=tuple(seen),
        credentials=credentials,
        broadcasts=counter.take(),
    )


def verdict(outcome: Outcome, want: Expected) -> str:
    """pass, fail or unsupported for one case."""
    if outcome.error == "unsupported_operation" or outcome.unsupported:
        return "unsupported"
    status = outcome.status if outcome.error is None else None
    if want.retries:
        # Every credential created was sent, each for a fresh challenge, within the bound.
        sent = len(outcome.presentations) - 1
        exchange = (
            status in want.status
            and 1 <= sent <= MAX_ATTEMPTS
            and outcome.presentations == (want.presentations[0],) + want.presentations[1:] * sent
        )
        counts = outcome.credentials == sent and outcome.broadcasts == want.broadcasts
    else:
        exchange = status in want.status and outcome.presentations == want.presentations
        counts = outcome.credentials == want.credentials and outcome.broadcasts == want.broadcasts
    return "pass" if exchange and counts else "fail"


def describe(outcome: Outcome) -> str:
    """One line per case, without credentials or adapter messages."""
    credentials = "unsupported" if outcome.credentials is None else outcome.credentials
    return (
        f"status={outcome.status} error={outcome.error} presentations={list(outcome.presentations)} "
        f"credentials={credentials} broadcasts={outcome.broadcasts}"
    )


def main() -> None:
    """Run every mode and scenario against each adapter and print a table; exit 1 unless every case passes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapters", default="typescript,python,go,rust")
    parser.add_argument("--mode", choices=MODES, action="append")
    parser.add_argument("--scenario", choices=SCENARIOS, action="append")
    args = parser.parse_args()
    configs = discover_adapters()
    cases = list(product(args.mode or MODES, args.scenario or SCENARIOS))
    failed = False
    try:
        node = TempoNode()
    except (OSError, NodeError) as exc:
        sys.exit(f"Tempo node unavailable: {exc}")
    counter = Counter()
    try:
        with ExitStack() as stack:
            rpc_url = stack.enter_context(counting_proxy(node.url, counter))
            for name in args.adapters.split(","):
                config = configs.get(name)
                if config is None:
                    parser.error(f"unknown adapter: {name}")
                if "tempo.charge.http_node" not in config.capabilities:
                    print(f"{name}: unsupported (no tempo.charge.http_node)")
                    failed = True
                    continue
                client = stack.enter_context(AdapterSession(config))
                for mode, scenario in cases:
                    outcome = run(client, rpc_url, counter, mode, scenario)
                    result = verdict(outcome, expected(mode, scenario))
                    # Unsupported never passes: a requested adapter must report both counts.
                    failed = failed or result != "pass"
                    print(f"{name} {mode} {scenario}: {result} {describe(outcome)}", flush=True)
    finally:
        node.stop()
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
