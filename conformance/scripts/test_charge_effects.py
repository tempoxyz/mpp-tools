"""Check the charge effects runner's expectations, verdicts and counting proxy without a node."""

import base64
import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import charge_effects as effects


def credential(kind: str) -> str:
    token = base64.urlsafe_b64encode(json.dumps({"payload": {"type": kind}}).encode()).decode().rstrip("=")
    return f"Payment {token}"


def outcome(**changes: object) -> effects.Outcome:
    base: dict[str, object] = {
        "status": 200,
        "error": None,
        "presentations": ("none", "hash"),
        "credentials": 1,
        "broadcasts": 1,
    }
    base.update(changes)
    return effects.Outcome(**base)


class ChargeEffectsTest(unittest.TestCase):
    def test_push_pays_once_and_broadcasts_once(self) -> None:
        want = effects.expected("push", "success")
        self.assertEqual(effects.verdict(outcome(), want), "pass")
        self.assertEqual(effects.verdict(outcome(broadcasts=2), want), "fail")
        self.assertEqual(effects.verdict(outcome(credentials=2), want), "fail")

    def test_push_never_pays_a_fresh_challenge(self) -> None:
        want = effects.expected("push", "rechallenged")
        self.assertEqual(effects.verdict(outcome(status=None, error="http_error"), want), "pass")
        self.assertEqual(effects.verdict(outcome(status=402), want), "pass")
        paid_twice = outcome(status=402, presentations=("none", "hash", "hash"), credentials=2, broadcasts=2)
        self.assertEqual(effects.verdict(paid_twice, want), "fail")

    def test_pull_never_broadcasts(self) -> None:
        want = effects.expected("pull", "success")
        pulled = outcome(presentations=("none", "transaction"), broadcasts=0)
        self.assertEqual(effects.verdict(pulled, want), "pass")
        self.assertEqual(effects.verdict(outcome(presentations=("none", "transaction")), want), "fail")

    def test_pull_retries_send_every_credential_within_the_bound(self) -> None:
        want = effects.expected("pull", "rechallenged")
        for sent in range(1, effects.MAX_ATTEMPTS + 1):
            retried = outcome(
                status=402, presentations=("none",) + ("transaction",) * sent, credentials=sent, broadcasts=0
            )
            self.assertEqual(effects.verdict(retried, want), "pass")
        dropped = outcome(status=402, presentations=("none", "transaction"), credentials=2, broadcasts=0)
        self.assertEqual(effects.verdict(dropped, want), "fail")
        unbounded = effects.MAX_ATTEMPTS + 1
        looped = outcome(
            status=402, presentations=("none",) + ("transaction",) * unbounded, credentials=unbounded, broadcasts=0
        )
        self.assertEqual(effects.verdict(looped, want), "fail")

    def test_refusal_creates_and_broadcasts_nothing(self) -> None:
        want = effects.expected("push", "over-limit")
        refused = outcome(status=None, error="http_error", presentations=("none",), credentials=0, broadcasts=0)
        self.assertEqual(effects.verdict(refused, want), "pass")
        self.assertEqual(
            effects.verdict(outcome(status=200, presentations=("none",), credentials=0, broadcasts=0), want), "fail"
        )

    def test_missing_count_is_unsupported_not_a_pass(self) -> None:
        want = effects.expected("push", "success")
        self.assertEqual(effects.verdict(outcome(credentials=None), want), "unsupported")
        self.assertEqual(effects.verdict(outcome(error="unsupported_operation"), want), "unsupported")

    def test_presentation_reads_only_the_payload_type(self) -> None:
        self.assertEqual(effects.presentation(None), "none")
        self.assertEqual(effects.presentation(credential("hash")), "hash")
        self.assertEqual(effects.presentation(credential("transaction")), "transaction")
        self.assertEqual(effects.presentation(credential("zone")), "other")
        self.assertEqual(effects.presentation("Payment !!!"), "malformed")
        self.assertEqual(effects.presentation("Bearer x"), "other")

    def test_counts_submissions_in_calls_and_batches(self) -> None:
        call = {"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransactionSync", "params": ["0x"]}
        other = {"jsonrpc": "2.0", "id": 2, "method": "eth_chainId", "params": []}
        self.assertEqual(effects.count_broadcasts(json.dumps(call).encode()), 1)
        self.assertEqual(effects.count_broadcasts(json.dumps([call, other, call]).encode()), 2)
        self.assertEqual(effects.count_broadcasts(b"not json"), 0)

    def test_proxy_forwards_and_counts(self) -> None:
        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"]))
                data = json.dumps({"jsonrpc": "2.0", "id": json.loads(body)["id"], "result": "0x1"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        counter = effects.Counter()
        with ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as upstream:
            thread = threading.Thread(target=upstream.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            try:
                with effects.counting_proxy(f"http://127.0.0.1:{upstream.server_port}", counter) as url:
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    for method in ("eth_chainId", "eth_sendRawTransaction"):
                        body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": []}).encode()
                        with opener.open(urllib.request.Request(url, data=body), timeout=5) as response:
                            self.assertEqual(json.load(response)["result"], "0x1")
            finally:
                upstream.shutdown()
                thread.join()
        self.assertEqual(counter.take(), 1)
        self.assertEqual(counter.take(), 0)


if __name__ == "__main__":
    unittest.main()
