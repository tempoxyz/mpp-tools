#!/usr/bin/env python3
"""Tests for the client-server pair runner."""

from __future__ import annotations

import base64
import copy
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock
from pathlib import Path
from typing import Any

import pair_origins
import pair_runner
from harness import AdapterClient, AdapterConfig, discover_adapters, stop_adapter_process


def b64(value: object) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


def adapter(name: str, capabilities: list[str], command: list[str] | None = None) -> AdapterConfig:
    return AdapterConfig(name=name, command=command or ["true"], capabilities=capabilities)


class LoadScenariosTest(unittest.TestCase):
    def setUp(self) -> None:
        self.document = json.loads(pair_runner.SCENARIOS_PATH.read_text(encoding="utf-8"))

    def load(self, document: object) -> list[dict[str, object]]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scenarios.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            return pair_runner.load_scenarios(path)

    def test_checked_in_scenarios_have_snapshots(self) -> None:
        scenarios = pair_runner.load_scenarios()
        snapshots = pair_runner.load_snapshots()
        self.assertEqual({scenario["name"] for scenario in scenarios}, set(snapshots))
        for scenario in scenarios:
            with self.subTest(scenario=scenario["name"]):
                self.assertEqual(
                    [step["name"] for step in scenario["steps"]],
                    [step["name"] for step in snapshots[scenario["name"]]],
                )

    def test_duplicate_scenario_names_are_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        document["scenarios"].append(copy.deepcopy(document["scenarios"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate pair scenario name"):
            self.load(document)

    def test_reference_to_a_later_step_is_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        steps = document["scenarios"][0]["steps"]
        steps.insert(0, {"name": "early", "kind": "request", "path": "/paid", "credential": {"from": "unpaid"}})
        with self.assertRaisesRegex(ValueError, "not an earlier step"):
            self.load(document)

    def test_reference_to_a_pay_step_is_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        document["scenarios"][0]["steps"].append({"name": "again", "kind": "request", "path": "/paid", "replay": "pay"})
        with self.assertRaisesRegex(ValueError, "not a request step"):
            self.load(document)

    def test_expected_failure_of_an_unknown_step_is_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        document["scenarios"][0]["expectedFailures"] = [
            {"client": "*", "server": "python", "steps": ["missing"], "reason": "known"}
        ]
        with self.assertRaisesRegex(ValueError, "unknown steps: missing"):
            self.load(document)

    def test_expected_failure_sdk_versions_of_an_unknown_adapter_is_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        scenario = next(entry for entry in document["scenarios"] if entry.get("expectedFailures"))
        scenario["expectedFailures"][0]["sdkVersions"] = {"golang": "<1.0.0"}
        with self.assertRaisesRegex(ValueError, "unknown adapters: golang"):
            self.load(document)

    def test_requirement_claim_of_an_unknown_step_is_rejected(self) -> None:
        document = copy.deepcopy(self.document)
        document["scenarios"][0]["requirements"] = {"server": [{"ids": ["req-core-088"], "steps": ["missing"]}]}
        with self.assertRaisesRegex(ValueError, "server requirement claim names unknown steps: missing"):
            self.load(document)

    def test_client_claim_needs_a_step_the_client_takes_part_in(self) -> None:
        # The runner sends a plain request step itself; only pay steps and request
        # steps with a credential the client adapter builds involve the client.
        document = copy.deepcopy(self.document)
        scenario = next(entry for entry in document["scenarios"] if entry["name"] == "replay_rejected")
        scenario["requirements"] = {"client": [{"ids": ["req-core-018"], "steps": ["paid"]}]}
        self.load(document)
        scenario["requirements"] = {"client": [{"ids": ["req-core-018"], "steps": ["paid", "unpaid", "replayed"]}]}
        with self.assertRaisesRegex(ValueError, "takes no part in: unpaid, replayed"):
            self.load(document)

    def test_pay_step_cannot_carry_a_credential(self) -> None:
        document = copy.deepcopy(self.document)
        document["scenarios"][0]["steps"].append(
            {"name": "bad", "kind": "pay", "path": "/paid", "credential": {"from": "unpaid"}}
        )
        with self.assertRaisesRegex(ValueError, "failed schema validation"):
            self.load(document)


class WireNormalizationTest(unittest.TestCase):
    def test_splits_joined_challenges_and_skips_other_schemes(self) -> None:
        header = (
            'Payment id="a", realm="r", method="conformance", intent="charge", description="x, y=\\"z\\"", '
            'Bearer realm="api", Payment id="b", realm="r", method="tempo", intent="charge"'
        )
        challenges = pair_runner.split_challenges(header)
        self.assertEqual([challenge["id"] for challenge in challenges], ["a", "b"])
        self.assertEqual(challenges[0]["description"], 'x, y="z"')
        self.assertNotIn("realm", {key for key in challenges[1] if challenges[1][key] == "api"})

    def test_masks_ids_and_drops_reserved_extensions(self) -> None:
        challenge = pair_runner.normalize_challenge({
            "id": "abc",
            "request": b64({"amount": "1", "_mppx_scope": {"resource": "/paid"}}),
            "opaque": b64({"_mpp_nonce": "f00"}),
        })
        self.assertEqual(challenge, {"id": pair_runner.MASK, "request": {"amount": "1"}})

    def test_keeps_route_metadata(self) -> None:
        challenge = pair_runner.normalize_challenge({"opaque": b64({"account": "alice", "_mppx_nonce": "1"})})
        self.assertEqual(challenge["opaque"], {"account": "alice"})

    def test_problem_body_keeps_type_and_status(self) -> None:
        headers = [
            ("Content-Type", "application/problem+json; charset=utf-8"),
            ("Cache-Control", "no-store"),
            ("WWW-Authenticate", 'Payment id="a", realm="r", method="tempo", intent="charge", request="e30"'),
        ]
        body = json.dumps({"type": "t", "title": "T", "status": 402, "detail": "d", "challengeId": "a"})
        snapshot = pair_runner.normalize_response(402, headers, body.encode())
        self.assertEqual(snapshot["body"], {"type": "t", "status": 402})
        self.assertEqual(snapshot["contentType"], "application/problem+json")
        self.assertEqual(snapshot["challenges"][0]["request"], {})

    def test_receipt_is_decoded_with_challenge_id_masked(self) -> None:
        receipt = b64({"status": "success", "challengeId": "abc", "reference": "r"})
        snapshot = pair_runner.normalize_response(200, {"payment-receipt": receipt}, "")
        self.assertEqual(snapshot["receipt"], {"status": "success", "challengeId": pair_runner.MASK, "reference": "r"})


class ExposedSecretsTest(unittest.TestCase):
    CREDENTIAL = "eyJjaGFsbGVuZ2UiOnt9fQ"

    def test_sent_credential_reads_either_field(self) -> None:
        self.assertEqual(pair_runner.sent_credential({"Payment-Authorization": f"Payment {self.CREDENTIAL}"}), self.CREDENTIAL)
        self.assertEqual(pair_runner.sent_credential({"authorization": f"Payment {self.CREDENTIAL}"}), self.CREDENTIAL)
        self.assertIsNone(pair_runner.sent_credential({"Authorization": "Bearer app-token"}))
        self.assertIsNone(pair_runner.sent_credential({"Authorization": "Payment e30"}))

    def test_credential_counts_only_in_error_responses(self) -> None:
        body = json.dumps({"detail": f"bad credential {self.CREDENTIAL}"})
        self.assertEqual(pair_runner.exposed_secrets(402, [], body, self.CREDENTIAL), ["credential"])
        self.assertEqual(pair_runner.exposed_secrets(200, [], body, self.CREDENTIAL), [])
        self.assertEqual(pair_runner.exposed_secrets(402, [("X-Debug", self.CREDENTIAL)], "", self.CREDENTIAL), ["credential"])

    def test_secret_key_counts_in_any_response(self) -> None:
        self.assertEqual(pair_runner.exposed_secrets(200, {"X-Key": pair_runner.SECRET_KEY}, b"", None), ["secretKey"])
        self.assertEqual(pair_runner.exposed_secrets(402, [], b"{}", None), [])


class CompareTest(unittest.TestCase):
    scenario = {
        "name": "s",
        "expectedFailures": [
            {"client": "*", "server": "python", "steps": ["b"], "reason": "known"},
            {"client": "go", "server": "python", "steps": ["c"], "reason": "go"},
        ],
    }
    expected = [{"name": "a", "status": 200}, {"name": "b", "status": 402}, {"name": "c", "status": 402}]

    def run_with(self, **statuses: int) -> list[dict[str, object]]:
        return [{**step, "status": statuses.get(str(step["name"]), step["status"])} for step in self.expected]

    def test_statuses(self) -> None:
        same, other = self.run_with(), self.run_with(b=403, c=403)
        self.assertEqual(pair_runner.compare(self.scenario, self.expected, same, "go", "typescript").status, "pass")
        self.assertEqual(pair_runner.compare(self.scenario, self.expected, other, "go", "typescript").status, "fail")
        xfail = pair_runner.compare(self.scenario, self.expected, other, "go", "python")
        self.assertEqual((xfail.status, xfail.detail), ("xfail", "known go"))
        xpass = pair_runner.compare(self.scenario, self.expected, same, "ruby", "python")
        self.assertEqual(xpass.status, "xpass")
        self.assertTrue(xpass.failed)

    def test_expected_failure_applies_only_to_matching_sdk_versions(self) -> None:
        scenario = {
            "name": "s",
            "expectedFailures": [
                {"client": "go", "server": "*", "steps": ["b"], "sdkVersions": {"go": "<0.8.0"}, "reason": "old go"},
            ],
        }
        old = pair_runner.expected_failures(scenario, "go", "typescript", version=lambda _: "0.6.0")
        new = pair_runner.expected_failures(scenario, "go", "typescript", version=lambda _: "0.9.1")
        self.assertEqual([entry["reason"] for entry in old], ["old go"])
        self.assertEqual(new, [])

    def test_expected_failure_covers_only_its_steps(self) -> None:
        result = pair_runner.compare(self.scenario, self.expected, self.run_with(a=500, b=403), "ruby", "python")
        self.assertEqual(result.status, "fail")
        self.assertIn("step a:", str(result.detail))
        self.assertNotIn("step b:", str(result.detail))

    def test_entry_whose_steps_all_match_is_stale(self) -> None:
        # b still differs, but the go entry for c no longer does.
        result = pair_runner.compare(self.scenario, self.expected, self.run_with(b=403), "go", "python")
        self.assertEqual((result.status, result.detail), ("xpass", "expected failure no longer fails: go"))

    def test_step_errors_follow_expected_failures(self) -> None:
        error = pair_runner.StepFailed("b", self.expected[:1], RuntimeError("adapter crashed"))
        # The go entry's step c never ran, so it is not reported stale.
        self.assertEqual(pair_runner.compare(self.scenario, self.expected, error, "go", "python").status, "xfail")
        failed = pair_runner.compare(self.scenario, self.expected, error, "go", "typescript")
        self.assertEqual((failed.status, failed.detail), ("fail", "step b: RuntimeError: adapter crashed"))

    fields_scenario = {
        "name": "s",
        "expectedFailures": [
            {"client": "*", "server": "go", "steps": ["unpaid"], "fields": ["body", "contentType"], "reason": "bare"},
            {"client": "*", "server": "go", "steps": ["pay"], "fields": ["receipt.timestamp"], "reason": "ms"},
        ],
    }
    fields_expected = [
        {"name": "unpaid", "status": 402, "contentType": "application/problem+json", "body": {"type": "t", "status": 402}},
        {"name": "pay", "status": 200, "receipt": {"status": "success", "timestamp": "2026-01-01T00:00:00Z"}},
    ]

    def fields_run(self, unpaid: dict[str, object] | None = None, receipt: dict[str, object] | None = None) -> list[dict[str, object]]:
        bare = {"name": "unpaid", "status": 402, **(unpaid or {})}
        pay = {"name": "pay", "status": 200, "receipt": {"status": "success", "timestamp": "2026-01-01T00:00:00.000Z", **(receipt or {})}}
        return [bare, pay]

    def test_expected_failure_fields_excuse_only_those_fields(self) -> None:
        xfail = pair_runner.compare(self.fields_scenario, self.fields_expected, self.fields_run(), "go", "go")
        self.assertEqual((xfail.status, xfail.detail), ("xfail", "bare ms"))
        # A difference outside the excused fields of a covered step still fails.
        status = pair_runner.compare(self.fields_scenario, self.fields_expected, self.fields_run(unpaid={"status": 500}), "go", "go")
        self.assertEqual(status.status, "fail")
        self.assertIn("step unpaid:", str(status.detail))
        receipt = pair_runner.compare(self.fields_scenario, self.fields_expected, self.fields_run(receipt={"status": "failed"}), "go", "go")
        self.assertEqual(receipt.status, "fail")
        self.assertIn("step pay:", str(receipt.detail))

    def test_expected_failure_whose_fields_match_is_stale(self) -> None:
        run = self.fields_run(receipt={"timestamp": "2026-01-01T00:00:00Z"})
        result = pair_runner.compare(self.fields_scenario, self.fields_expected, run, "go", "go")
        self.assertEqual((result.status, result.detail), ("xpass", "expected failure no longer fails: ms"))

    def test_expected_failure_fields_do_not_excuse_step_errors(self) -> None:
        error = pair_runner.StepFailed("unpaid", [], RuntimeError("adapter crashed"))
        result = pair_runner.compare(self.fields_scenario, self.fields_expected, error, "go", "go")
        self.assertEqual((result.status, result.detail), ("fail", "step unpaid: RuntimeError: adapter crashed"))

    def test_errors_outside_a_step_fail(self) -> None:
        failed = pair_runner.compare(self.scenario, self.expected, RuntimeError("server crashed"), "go", "python")
        self.assertEqual((failed.status, failed.detail), ("fail", "RuntimeError: server crashed"))

    def test_missing_snapshot_fails(self) -> None:
        result = pair_runner.compare(self.scenario, None, [], "go", "python")
        self.assertEqual(result.status, "fail")


class KeepExpectedStepsTest(unittest.TestCase):
    scenario = {
        "name": "s",
        "expectedFailures": [
            {"client": "*", "server": "typescript", "steps": ["b"], "reason": "reference lags the spec"},
            {"client": "*", "server": "python", "steps": ["c"], "reason": "python only"},
        ],
    }
    stored = [{"name": "a", "status": 200}, {"name": "b", "status": 400}, {"name": "c", "status": 402}]

    def test_keeps_steps_a_reference_expected_failure_covers(self) -> None:
        recorded = [{"name": "a", "status": 201}, {"name": "b", "status": 200}, {"name": "c", "status": 403}]
        kept = pair_runner.keep_expected_steps(self.scenario, recorded, self.stored)
        self.assertEqual(kept, [{"name": "a", "status": 201}, {"name": "b", "status": 400}, {"name": "c", "status": 403}])

    def test_records_everything_without_a_stored_snapshot(self) -> None:
        recorded = [{"name": "a", "status": 201}, {"name": "b", "status": 200}]
        self.assertEqual(pair_runner.keep_expected_steps(self.scenario, recorded, None), recorded)

    def test_checked_in_reference_steps_survive_an_update(self) -> None:
        # Entries with sdkVersions read installed SDK versions; pretend every SDK is
        # older than any constraint names, so each such entry applies.
        versions = {name: "0.0.0" for name in discover_adapters()}
        with mock.patch.dict(pair_runner._sdk_versions, versions):
            self.check_reference_steps_survive_an_update()

    def check_reference_steps_survive_an_update(self) -> None:
        snapshots = pair_runner.load_snapshots()
        for scenario in pair_runner.load_scenarios():
            stored = snapshots[scenario["name"]]
            recorded = [{"name": step["name"]} for step in stored]
            kept = pair_runner.keep_expected_steps(scenario, recorded, stored)
            covered = {
                step
                for entry in pair_runner.expected_failures(scenario, "typescript", "typescript")
                for step in entry["steps"]
            }
            for before, after in zip(stored, kept):
                if before["name"] in covered:
                    self.assertEqual(before, after)


class SelectionTest(unittest.TestCase):
    adapters = {
        "typescript": adapter("typescript", [*pair_runner.CLIENT_CAPABILITIES, "http.server"]),
        "python": adapter("python", [*pair_runner.CLIENT_CAPABILITIES, "http.server"]),
        "go": adapter("go", list(pair_runner.CLIENT_CAPABILITIES)),
        "ruby": adapter("ruby", ["challenge.parse"]),
    }

    def test_all_pairs(self) -> None:
        self.assertEqual(
            pair_runner.select_pairs(self.adapters, "all", "all", "all"),
            [("go", "python"), ("go", "typescript"), ("python", "python"), ("python", "typescript"),
             ("typescript", "python"), ("typescript", "typescript")],
        )

    def test_adapter_pairs_with_itself_and_the_reference(self) -> None:
        self.assertEqual(
            pair_runner.select_pairs(self.adapters, "python", "all", "all"),
            [("python", "python"), ("python", "typescript"), ("typescript", "python")],
        )
        self.assertEqual(pair_runner.select_pairs(self.adapters, "go", "all", "all"), [("go", "typescript")])

    def test_matrix(self) -> None:
        results = [
            pair_runner.PairResult("go", "typescript", "a", "pass"),
            pair_runner.PairResult("go", "typescript", "b", "xfail", "known"),
            pair_runner.PairResult("go", "python", "a", "skip", "old sdk"),
        ]
        matrix = pair_runner.format_matrix(results)
        self.assertIn("2/2 (1 xfail)", matrix)
        self.assertIn("skip", matrix)

    def test_port_pool(self) -> None:
        self.assertEqual(pair_runner.PortPool(None).take(), 0)
        pool = pair_runner.PortPool(44100)
        self.assertEqual([pool.take() for _ in range(101)][-2:], [44199, 44100])


class StartAdapterProcessTest(unittest.TestCase):
    def client(self, script: str) -> AdapterClient:
        return AdapterClient(adapter("fake", ["http.server"], [sys.executable, "-c", script]))

    config = {"port": 0, "realm": "r", "secretKey": "s" * 32, "routes": [
        {"path": "/paid", "offers": [{"method": "tempo", "intent": "charge",
                                      "request": {"amount": "1", "currency": "USD", "recipient": "m"}}]},
    ]}

    def test_returns_running_process_until_stopped(self) -> None:
        script = (
            "import json, sys, time; json.load(sys.stdin); "
            "print(json.dumps({'ok': True, 'value': {'url': 'http://127.0.0.1:1'}}), flush=True); time.sleep(60)"
        )
        response, process = self.client(script).start("http.server", self.config)
        self.assertEqual(response["value"]["url"], "http://127.0.0.1:1")
        self.assertIsNotNone(process)
        assert process is not None
        self.assertIsNone(process.poll())
        stop_adapter_process(process)
        self.assertIsNotNone(process.poll())

    def test_silent_exit_is_an_error(self) -> None:
        response, process = self.client("import sys; sys.stderr.write('boom')").start("http.server", self.config)
        self.assertIsNone(process)
        self.assertEqual(response["error"], {"type": "unknown_error", "message": "boom"})

    def test_unsupported_operation_is_passed_through(self) -> None:
        script = (
            "import json, sys; json.load(sys.stdin); "
            "print(json.dumps({'ok': False, 'error': {'type': 'unsupported_operation', 'message': 'old'}}))"
        )
        response, process = self.client(script).start("http.server", self.config)
        self.assertIsNone(process)
        self.assertEqual(response["error"]["type"], "unsupported_operation")


class LoggedCredentialTest(unittest.TestCase):
    CREDENTIAL = b64({"challenge": {"id": "abc", "realm": "r"}, "payload": {"signature": "0xabc123"}})

    def test_finds_the_sent_token_and_any_credential(self) -> None:
        self.assertTrue(pair_runner.logged_credential(f"authorization=Payment {self.CREDENTIAL}", None))
        self.assertTrue(pair_runner.logged_credential("got not-a-credential-token-but-sent-one", "not-a-credential-token-but-sent-one"))
        self.assertFalse(pair_runner.logged_credential("GET /paid 402 " + b64({"challenge": {}, "other": 1}), None))
        self.assertFalse(pair_runner.logged_credential("", self.CREDENTIAL))
        self.assertFalse(pair_runner.logged_credential(b64({"challenge": None, "payload": None, "pad": "x" * 8}), None))

    def test_a_step_that_raises_still_reports_a_logged_credential(self) -> None:
        # Nothing listens on port 1, so the request step raises.
        run = pair_runner.ScenarioRun(
            AdapterClient(adapter("c", [])),
            "http://127.0.0.1:1",
            {"steps": [{"name": "s", "kind": "request", "path": "/paid"}]},
            server_log=lambda: f"auth: Payment {self.CREDENTIAL}\n",
        )
        with self.assertRaises(pair_runner.StepFailed) as caught:
            run.run()
        self.assertTrue(caught.exception.logged)
        self.assertIn("the server logged a Payment credential", str(caught.exception))

    def test_with_logged_adds_logged_to_exposed(self) -> None:
        run = pair_runner.ScenarioRun(AdapterClient(adapter("c", [])), "http://127.0.0.1:1", {"steps": []})
        snapshot = {"name": "s", "status": 402, "exposed": ["credential"]}
        self.assertEqual(run.with_logged(snapshot, "s", self.CREDENTIAL)["exposed"], ["credential", "logged"])
        self.assertEqual(run.with_logged({"name": "s", "status": 402}, "s", "quiet"), {"name": "s", "status": 402})

    def test_scenario_reports_a_server_that_logs_the_credential(self) -> None:
        # A fake http.server adapter that writes each Authorization header to stderr.
        script = (
            "import http.server, json, sys, threading\n"
            "json.load(sys.stdin)\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def do_GET(self):\n"
            "        sys.stderr.write('auth: %s\\n' % self.headers.get('Authorization')); sys.stderr.flush()\n"
            "        self.send_response(402); self.send_header('Content-Length', '0'); self.end_headers()\n"
            "s = http.server.HTTPServer(('127.0.0.1', 0), H)\n"
            "print(json.dumps({'ok': True, 'value': {'url': 'http://127.0.0.1:%d' % s.server_address[1]}}), flush=True)\n"
            "s.serve_forever()\n"
        )
        server = AdapterClient(adapter("fake", ["http.server"], [sys.executable, "-c", script]))
        scenario = {
            "name": "logs",
            "server": {"realm": "r", "routes": StartAdapterProcessTest.config["routes"]},
            "steps": [
                {"name": "quiet", "kind": "request", "path": "/paid"},
                {"name": "sent", "kind": "request", "path": "/paid", "authorization": f"Payment {self.CREDENTIAL}"},
            ],
        }
        snapshots = pair_runner.run_scenario(AdapterClient(adapter("c", [])), server, scenario, 0)
        self.assertNotIn("exposed", snapshots[0])
        self.assertEqual(snapshots[1]["exposed"], ["logged"])


class ServerLogTest(unittest.TestCase):
    CREDENTIAL = LoggedCredentialTest.CREDENTIAL

    def log(self) -> tuple[pair_runner.ServerLog, Any]:
        file = tempfile.TemporaryFile()
        self.addCleanup(file.close)
        return pair_runner.ServerLog(file.fileno()), file

    def write(self, file: Any, data: bytes) -> None:
        os.write(file.fileno(), data)

    def test_replaces_bytes_that_are_not_utf8(self) -> None:
        log, file = self.log()
        self.write(file, b"bad \xff\xfe byte\n")
        self.assertEqual(log.read(), "bad \ufffd\ufffd byte\n")
        # A character split across reads decodes whole.
        self.write(file, "caf\u00e9".encode()[:-1])
        self.assertEqual(log.read(), "")
        self.write(file, "caf\u00e9".encode()[-1:] + b"\n")
        self.assertEqual(log.read(), "caf\u00e9\n")

    def test_finds_a_credential_split_across_reads(self) -> None:
        log, file = self.log()
        self.write(file, f"auth: Payment {self.CREDENTIAL[:20]}".encode())
        first = log.read()
        self.assertFalse(pair_runner.logged_credential(first, None))
        self.write(file, f"{self.CREDENTIAL[20:]}\n".encode())
        self.assertTrue(pair_runner.logged_credential(log.read(), None))

    def test_final_read_returns_the_held_back_token(self) -> None:
        log, file = self.log()
        self.write(file, f"auth: Payment {self.CREDENTIAL}".encode())
        self.assertEqual(log.read(), "auth: Payment ")
        self.assertEqual(log.read(final=True), self.CREDENTIAL)

    def test_never_moves_the_offset_the_server_writes_at(self) -> None:
        log, file = self.log()
        self.write(file, b"one\n")
        self.assertEqual(log.read(), "one\n")
        self.write(file, b"two\n")
        self.assertEqual(os.lseek(file.fileno(), 0, os.SEEK_CUR), 8)
        self.assertEqual(log.read(), "two\n")


class NonUtf8ServerOutputTest(unittest.TestCase):
    def test_trailing_stdout_is_read_past_bytes_that_are_not_utf8(self) -> None:
        credential = LoggedCredentialTest.CREDENTIAL
        script = (
            "import json, sys, time; json.load(sys.stdin); "
            "print(json.dumps({'ok': True, 'value': {'url': 'http://127.0.0.1:1'}}), flush=True); "
            f"sys.stdout.buffer.write(b'\\xff\\xfe {credential}\\n'); sys.stdout.flush(); time.sleep(60)"
        )
        response, process = StartAdapterProcessTest().client(script).start("http.server", StartAdapterProcessTest.config)
        self.assertTrue(response["ok"])
        assert process is not None
        trailing = stop_adapter_process(process)
        self.assertTrue(pair_runner.logged_credential(trailing, None))

    def test_silent_exit_with_stderr_that_is_not_utf8_is_an_error(self) -> None:
        script = "import sys; sys.stderr.buffer.write(b'boom \\xff')"
        response, process = StartAdapterProcessTest().client(script).start("http.server", StartAdapterProcessTest.config)
        self.assertIsNone(process)
        self.assertEqual(response["error"], {"type": "unknown_error", "message": "boom \ufffd"})


class StreamsScannedApartTest(unittest.TestCase):
    def test_stderr_never_extends_a_token_on_stdout(self) -> None:
        # The server ends stdout with a credential and stderr with token characters,
        # neither with a newline; joined, they would form one token that decodes to nothing.
        credential = LoggedCredentialTest.CREDENTIAL
        script = (
            "import http.server, json, sys\n"
            "json.load(sys.stdin)\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def do_GET(self):\n"
            f"        sys.stdout.write('Payment {credential}'); sys.stdout.flush()\n"
            "        sys.stderr.write('noise'); sys.stderr.flush()\n"
            "        self.send_response(402); self.send_header('Content-Length', '0'); self.end_headers()\n"
            "s = http.server.HTTPServer(('127.0.0.1', 0), H)\n"
            "print(json.dumps({'ok': True, 'value': {'url': 'http://127.0.0.1:%d' % s.server_address[1]}}), flush=True)\n"
            "s.serve_forever()\n"
        )
        server = AdapterClient(adapter("fake", ["http.server"], [sys.executable, "-c", script]))
        scenario = {
            "name": "logs",
            "server": {"realm": "r", "routes": StartAdapterProcessTest.config["routes"]},
            "steps": [{"name": "quiet", "kind": "request", "path": "/paid"}],
        }
        snapshots = pair_runner.run_scenario(AdapterClient(adapter("c", [])), server, scenario, 0)
        self.assertEqual(snapshots[0]["exposed"], ["logged"])


class HttpsOnlyEnvTest(unittest.TestCase):
    def test_every_side_gets_the_switch(self) -> None:
        scenario = {"httpsOnly": {"client": True}}
        self.assertEqual(pair_runner.scenario_env(scenario, "client"), {"MPP_REQUIRE_HTTPS": "1"})
        self.assertEqual(pair_runner.scenario_env(scenario, "server"), {"MPP_REQUIRE_HTTPS": "0"})
        self.assertEqual(pair_runner.scenario_env({}, "client"), {"MPP_REQUIRE_HTTPS": "0"})


class ProxyOriginTest(unittest.TestCase):
    def setUp(self) -> None:
        try:
            self.address = pair_origins.non_loopback_address()
        except pair_origins.OriginUnavailable as exc:
            self.skipTest(str(exc))

        class Echo(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                return

            def do_GET(self) -> None:
                body = json.dumps({name.lower(): value for name, value in self.headers.items()}).encode()
                self.send_response(402)
                self.send_header("WWW-Authenticate", 'Payment id="a"')
                self.send_header("WWW-Authenticate", 'Payment id="b"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Echo)
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        self.addCleanup(self.upstream.server_close)
        self.addCleanup(self.upstream.shutdown)

    def fetch(self, origin: pair_origins.ProxyOrigin, context: object = None) -> tuple[int, object, dict[str, str]]:
        self.addCleanup(origin.close)
        status, headers, body = pair_runner.http_request(
            origin.url + "/paid", {"X-Forwarded-Proto": "https", "Forwarded": "proto=https"}, context=context  # type: ignore[arg-type]
        )
        return status, headers, json.loads(body)

    def test_plain_origin_forwards_without_forwarding_headers(self) -> None:
        origin = pair_origins.ProxyOrigin(self.upstream.server_address[1], self.address)
        self.assertTrue(origin.url.startswith(f"http://{self.address}:"))
        status, headers, seen = self.fetch(origin)
        self.assertEqual(status, 402)
        self.assertEqual(pair_runner.header_values(headers, "WWW-Authenticate"), ['Payment id="a"', 'Payment id="b"'])
        self.assertEqual(seen["host"], origin.url.removeprefix("http://"))
        self.assertNotIn("x-forwarded-proto", seen)
        self.assertNotIn("forwarded", seen)

    def test_tls_origin_sets_x_forwarded_proto(self) -> None:
        ca = pair_origins.test_ca(self.address)
        origin = pair_origins.ProxyOrigin(self.upstream.server_address[1], self.address, ca)
        self.assertTrue(origin.url.startswith(f"https://{self.address}:"))
        status, _, seen = self.fetch(origin, pair_origins.client_ssl_context(ca))
        self.assertEqual(status, 402)
        self.assertEqual(seen["x-forwarded-proto"], "https")
        self.assertNotIn("forwarded", seen)
        with self.assertRaises(Exception):
            pair_runner.http_request(origin.url + "/paid", {})


if __name__ == "__main__":
    unittest.main()

