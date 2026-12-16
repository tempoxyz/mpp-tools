"""Run with make charge-lifecycle after installing adapters.

The payment method is synthetic. Observe credential presentations, not
transaction broadcasts or settlements. Replay the printed case with --case.
"""

import argparse
import base64
import hashlib
import json
import secrets
import threading
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import product
from typing import Literal

from harness import AdapterSession, discover_adapters
from hypothesis import given, seed, settings
from hypothesis import strategies as st
from models import AdapterResponse, CredentialHeader
from pydantic import JsonValue

Verb = Literal["GET", "HEAD", "POST"]
"""A request method the exchange uses."""

Kind = Literal["hash", "zone"]
"""The synthetic credential payload type."""

type Case = tuple[Verb, str, Kind, int]
"""One exchange: method, scenario, payload type and offered amount."""

VERBS: tuple[Verb, ...] = ("GET", "HEAD", "POST")
ATTACHED: dict[str, CredentialHeader] = {"attached": "Authorization", "alternate": "Payment-Authorization"}
RESPONSES = {"success": 200, "unavailable": 503, "terminal": 402}
REFUSALS = {
    "over-limit": "amount over the limit",
    "other-currency": "currency not allowed",
    "other-recipient": "recipient not allowed",
}
POLICIES = ("below-limit", "at-limit", "allowlisted", *REFUSALS)
FORWARDED = ("split-fields", "combined-first", "combined-last")
SCENARIOS = (*RESPONSES, *ATTACHED, *POLICIES, *FORWARDED)
KINDS: tuple[Kind, ...] = ("hash", "zone")


def spending_policy(scenario: str, amount: int) -> dict[str, str | list[str]]:
    """Move the cap around a fixed offer, or change one allowlist at a time."""
    if scenario == "below-limit":
        return {"maxAmount": str(amount + 1)}
    if scenario == "at-limit":
        return {"maxAmount": str(amount)}
    if scenario == "over-limit":
        return {"maxAmount": str(amount - 1)}
    return {
        "currencies": ["EUR"] if scenario == "other-currency" else ["EUR", "USD"],
        "recipients": ["other"] if scenario == "other-recipient" else ["other", "merchant"],
    }


def encode(value: object) -> str:
    """Encode synthetic wire values without base64 padding."""
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


def request(amount: int) -> str:
    """Keep all offer terms fixed except the generated amount."""
    return encode({"amount": str(amount), "currency": "USD", "recipient": "merchant"})


def presentation(auth: str | None, attached: str, amount: int, payload: dict[str, str]) -> str:
    """Classify a presentation without putting credentials into failure reports."""
    if not auth:
        return "none"
    if auth == attached:
        return "attached"
    scheme, _, token = auth.partition(" ")
    if scheme.lower() == "payment":
        try:
            value: JsonValue = json.loads(base64.urlsafe_b64decode(token + "==="))
            # Any other shape is not the offer's credential: it falls through to unexpected.
            if (
                isinstance(value, dict)
                and isinstance(echo := value.get("challenge"), dict)
                and isinstance(request_terms := echo.get("request"), str)
                and isinstance(sent := value.get("payload"), dict)
            ):
                terms: JsonValue = json.loads(base64.urlsafe_b64decode(request_terms + "==="))
                if (
                    echo.get("id") == "offer"
                    and terms == {"amount": str(amount), "currency": "USD", "recipient": "merchant"}
                    and sent.get("type") == payload["type"]
                    and sent.get("hash") == payload["hash"]
                ):
                    return "new"
        except (ValueError, TypeError, KeyError):
            pass
    return "unexpected"


def exercise(
    client: AdapterSession, verb: Verb, scenario: str, kind: Kind, amount: int
) -> tuple[list[str], AdapterResponse]:
    """Capture HTTP presentations independently of the adapter's provider count."""
    seen: list[str] = []
    body = '{"item":"coffee"}' if verb == "POST" else None
    payload = {
        "type": kind,
        "hash": "0x" + hashlib.sha256(str(amount).encode()).hexdigest(),
    }
    original = {
        "id": "original",
        "method": "tempo",
        "intent": "charge",
        "request": request(1),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            headers = self.headers.get_all("Authorization", []) + self.headers.get_all("Payment-Authorization", [])
            received = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.command != verb or received != (body or "").encode():
                seen.append("changed-request")
            elif len(headers) > 1:
                seen.append("multiple-credentials")
            else:
                seen.append(presentation(headers[0] if headers else None, attached, amount, payload))
            if len(seen) == 1:
                self.send_response(402)
                offer = (
                    f'Payment id="offer", realm="{self.headers["Host"]}", method="tempo", '
                    f'intent="charge", request="{request(amount)}"'
                )
                # Intermediaries can coalesce repeated fields. A quoted comma is not a scheme boundary.
                basic = 'Basic realm="catalog, public"'
                if scenario == "split-fields":
                    self.send_header("WWW-Authenticate", basic)
                elif scenario == "combined-first":
                    offer = f"{offer}, {basic}"
                elif scenario == "combined-last":
                    offer = f"{basic}, {offer}"
                self.send_header("WWW-Authenticate", offer)
            else:
                self.send_response(RESPONSES.get(scenario, 200))
            self.end_headers()

        do_HEAD = do_GET
        do_POST = do_GET

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        original["realm"] = f"127.0.0.1:{server.server_port}"
        attached = "Payment " + encode({"challenge": original, "payload": payload})
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            result = client.call(
                "http.payment_request",
                {
                    "url": f"http://{original['realm']}/charge",
                    "method": verb,
                    "headers": {ATTACHED[scenario]: attached} if scenario in ATTACHED else {},
                    "body": body,
                    "mode": "payment",
                    "observeCredentialCalls": True,
                    **({"policy": spending_policy(scenario, amount)} if scenario in POLICIES else {}),
                    "payment": {"payload": payload, "source": None},
                },
                timeout=15,
            )
        finally:
            server.shutdown()
            thread.join()
    return seen, result


def check(client: AdapterSession, case: Case) -> None:
    """Check both provider calls and transmitted credentials for one exchange."""
    verb, scenario, kind, amount = case
    seen, result = exercise(client, verb, scenario, kind, amount)
    if result["ok"]:
        status, error, message = result["value"].get("status"), None, ""
    else:
        status, error, message = None, result["error"]["type"], result["error"]["message"]
    if scenario in ATTACHED:
        # Some adapters return the terminal 402, others surface an unknown outcome.
        valid = seen == ["attached"] and (
            status == 402 or (error == "http_error" and "outcome unknown" in message.lower().replace(" is ", " "))
        )
    elif scenario in REFUSALS:
        valid = seen == ["none"] and error == "http_error" and REFUSALS[scenario] in message.lower()
    else:
        valid = seen == ["none", "new"] and status == RESPONSES.get(scenario, 200)
    calls = result.get("credentialCalls")
    if calls is None and error == "unknown_error":
        # The harness may include arbitrary adapter stderr. Only surface known diagnostics.
        reason = "adapter failed or returned an undeclared error"
        for prefix in (
            "Timeout",
            "Adapter process exited",
            "Adapter process failed",
            "Invalid JSON output",
            "Command failed",
        ):
            if message.startswith(prefix):
                reason = prefix
                break
        raise RuntimeError(f"{client.adapter.name}: {error}: {reason}; --case '{json.dumps(case)}'")
    if calls is None:
        raise RuntimeError(f"{client.adapter.name}: no credential count; check adapter build and support")
    expected_calls = 0 if scenario in ATTACHED or scenario in REFUSALS else 1
    if not valid or calls != expected_calls:
        raise AssertionError(
            f"{client.adapter.name}: --case '{json.dumps(case)}' "
            f"credentialCalls={calls} presentations={seen} status={status} error={error}"
        )


def main() -> None:
    """Replay a single case or run the fixed matrix before generated cases."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapters", default="typescript,python,go,rust")
    parser.add_argument("--seed", type=int, default=secrets.randbits(32))
    parser.add_argument("--max-examples", type=int, default=25)
    parser.add_argument("--fixed-only", action="store_true", help="Skip generated examples")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--case", type=json.loads)
    selection.add_argument("--policy-only", action="store_true", help="Run spending policy cases only")
    args = parser.parse_args()
    configs = discover_adapters()
    print(f"charge lifecycle seed={args.seed}", flush=True)
    with ExitStack() as stack:
        clients: list[AdapterSession] = []
        for name in args.adapters.split(","):
            if name not in configs or "http.payment_request" not in configs[name].capabilities:
                parser.error(f"unsupported HTTP adapter: {name}")
            clients.append(stack.enter_context(AdapterSession(configs[name])))

        def replay(case: Case) -> None:
            for client in clients:
                check(client, case)

        if args.case is not None:
            if not (
                isinstance(args.case, list)
                and len(args.case) == 4
                and args.case[0] in VERBS
                and args.case[1] in SCENARIOS
                and args.case[2] in KINDS
                and type(args.case[3]) is int
                and 1 <= args.case[3] <= 2**64 - 1
            ):
                parser.error("expected [verb, scenario, kind, amount]")
            replay(args.case)
            return

        # Keep the finite matrix exhaustive even with a small fuzz budget.
        scenarios = POLICIES if args.policy_only else SCENARIOS
        for verb, scenario, kind in product(VERBS, scenarios, KINDS):
            replay((verb, scenario, kind, 1))

        # Adjacent integers here collapse if a runner converts them to binary64.
        for scenario in ("below-limit", "at-limit", "over-limit"):
            replay(("GET", scenario, "hash", 2**53 + 1))

        @seed(args.seed)
        @settings(max_examples=args.max_examples, deadline=None, database=None)
        @given(
            st.tuples(
                st.sampled_from(VERBS),
                st.sampled_from(scenarios),
                st.sampled_from(KINDS),
                st.integers(1, 2**64 - 1),
            )
        )
        def generated(case: Case) -> None:
            replay(case)

        if not args.fixed_only:
            generated()
        print(f"Passed: {args.adapters}")


if __name__ == "__main__":
    main()
