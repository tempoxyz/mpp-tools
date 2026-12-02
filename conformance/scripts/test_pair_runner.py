#!/usr/bin/env python3
"""Tests for the client-server pair runner."""

from __future__ import annotations

import base64
import copy
import http.server
import json
import os
import signal
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path
from typing import Any

import pair_origins
import pair_runner
from harness import AdapterClient, AdapterConfig, discover_adapters, read_output, stop_adapter_process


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

    def test_client_claim_cannot_name_a_restart_step(self) -> None:
        document = copy.deepcopy(self.document)
        scenario = document["scenarios"][0]
        scenario["steps"].append({"name": "restart", "kind": "restart"})
        scenario["requirements"] = {"client": [{"ids": ["req-core-073"], "steps": ["restart"]}]}
        with self.assertRaisesRegex(ValueError, "takes no part in: restart"):
            self.load(document)

    def test_pay_step_cannot_carry_a_credential(self) -> None:
        document = copy.deepcopy(self.document)
        document["scenarios"][0]["steps"].append(
            {"name": "bad", "kind": "pay", "path": "/paid", "credential": {"from": "unpaid"}}
        )
        with self.assertRaisesRegex(ValueError, "failed schema validation"):
            self.load(document)

    def test_restart_step_takes_no_request_fields(self) -> None:
        document = copy.deepcopy(self.document)
        document["scenarios"][0]["steps"].append({"name": "bad", "kind": "restart", "path": "/paid"})
        with self.assertRaisesRegex(ValueError, "failed schema validation"):
            self.load(document)

    def test_request_step_cannot_carry_a_policy(self) -> None:
        document = copy.deepcopy(self.document)
        document["scenarios"][0]["steps"].append(
            {"name": "bad", "kind": "request", "path": "/paid", "policy": {"maxAmount": "1"}}
        )
        with self.assertRaisesRegex(ValueError, "failed schema validation"):
            self.load(document)


class CountersTest(unittest.TestCase):
    """A stub server that settles the first request with a credential and counts like an adapter."""

    def setUp(self) -> None:
        counters = {"handled": 0, "settled": 0}
        self.counters = counters
        lock = threading.Lock()

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                if self.path == "/.counters":
                    return self.reply(200, counters)
                if not self.headers.get("Authorization"):
                    return self.reply(402, {"status": 402})
                with lock:
                    first = counters["settled"] == 0
                    if first:
                        counters["settled"] += 1
                        counters["handled"] += 1
                self.reply(200 if first else 402, {"status": 200 if first else 402})

            def reply(self, status: int, body: object) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_records_counter_changes(self) -> None:
        scenario = {
            "name": "s",
            "server": {"realm": "r", "counters": True, "routes": []},
            "steps": [
                {"name": "unpaid", "kind": "request", "path": "/paid"},
                {"name": "paid", "kind": "request", "path": "/paid", "authorization": "Payment x"},
                {"name": "replayed", "kind": "request", "path": "/paid", "authorization": "Payment x"},
            ],
        }
        run = pair_runner.ScenarioRun(AdapterClient(adapter("fake", [])), self.url, scenario, counters_url=self.url + "/.counters")
        snapshots = run.run()
        self.assertEqual(
            [(step["name"], step["status"], step["handled"], step["settled"]) for step in snapshots],
            [("unpaid", 402, 0, 0), ("paid", 200, 1, 1), ("replayed", 402, 0, 0)],
        )

    def test_counters_must_be_integers(self) -> None:
        run = pair_runner.ScenarioRun(AdapterClient(adapter("fake", [])), self.url, {"steps": []}, counters_url=self.url + "/.counters")
        self.assertEqual(run.read_counters(), {"handled": 0, "settled": 0})
        for bad in (True, "1", 1.0, None):
            with self.subTest(bad=bad):
                self.counters["handled"] = bad
                with self.assertRaisesRegex(ValueError, "not integer handled and settled totals"):
                    run.read_counters()


class ScenarioRunTest(unittest.TestCase):
    class Client:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict[str, object]]] = []

        def call(self, op: str, input_value: dict[str, object], **_: object) -> dict[str, object]:
            self.calls.append((op, input_value))
            return {"ok": False, "error": {"type": "http_error"}}

    def test_pay_step_passes_its_policy(self) -> None:
        client = self.Client()
        policy = {"maxAmount": "1000", "currencies": ["USD"]}
        scenario = {"name": "s", "steps": [{"name": "pay", "kind": "pay", "path": "/paid", "policy": policy}]}
        self.assertEqual(pair_runner.ScenarioRun(client, "http://x", scenario).run(), [{"name": "pay", "error": "http_error"}])
        self.assertEqual(client.calls[0][1]["policy"], policy)

    def test_restart_step_moves_to_the_new_server_and_secret(self) -> None:
        restarts: list[int] = []

        def restart() -> str:
            restarts.append(1)
            return "http://restarted"

        run = pair_runner.ScenarioRun(self.Client(), "http://x", {"name": "s", "steps": [{"name": "restart", "kind": "restart"}]}, restart)
        self.assertEqual(run.run(), [{"name": "restart"}])
        self.assertEqual((restarts, run.base_url, run.secret), ([1], "http://restarted", pair_runner.ROTATED_SECRET_KEY))

    def test_restart_step_without_a_restart_fails(self) -> None:
        run = pair_runner.ScenarioRun(self.Client(), "http://x", {"name": "s", "steps": [{"name": "restart", "kind": "restart"}]})
        with self.assertRaises(pair_runner.StepFailed):
            run.run()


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

    def test_digest_is_checked_against_the_request_body(self) -> None:
        # SHA-256 of "hello".
        hello = "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ="
        for digest, matches in (
            (f"sha-256=:{hello}:", True),
            (f"sha-256=:{hello.rstrip('=')}:", True),
            (f"sha-512=:AA==:, sha-256=:{hello}:;p=1", True),
            (f"sha-256={hello}", False),
            ("sha-256=:AA==:", False),
            ("sha-256=:A!==:", False),
            (None, False),
        ):
            params = {} if digest is None else {"digest": digest}
            self.assertEqual(
                pair_runner.normalize_challenge(params, "hello"), {"digestMatchesBody": matches}, digest
            )

    def test_digest_is_kept_without_a_request_body(self) -> None:
        self.assertEqual(pair_runner.normalize_challenge({"digest": "sha-256=:AA==:"}), {"digest": "sha-256=:AA==:"})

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
        self.assertEqual(pair_runner.exposed_secrets(200, [], pair_runner.ROTATED_SECRET_KEY, None), ["secretKey"])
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

    def test_whole_step_expected_failure_never_excuses_a_logged_credential(self) -> None:
        logged = self.run_with(b=403)
        logged[1] = pair_runner.with_logged(logged[1])
        result = pair_runner.compare(self.scenario, self.expected, logged, "ruby", "python")
        self.assertEqual((result.status, result.detail), ("fail", "step b: the server logged a Payment credential"))
        error = pair_runner.StepFailed("b", self.expected[:1], RuntimeError("adapter crashed"), logged=True)
        result = pair_runner.compare(self.scenario, self.expected, error, "ruby", "python")
        self.assertEqual((result.status, result.detail), ("fail", "step b: the server logged a Payment credential"))

    def test_a_logged_credential_fails_even_against_a_snapshot_with_it(self) -> None:
        # Snapshots never record logged; a hand-edited one does not excuse it either.
        expected = [*self.expected[:1], pair_runner.with_logged(self.expected[1]), *self.expected[2:]]
        actual = [*self.expected[:1], pair_runner.with_logged(self.expected[1]), *self.expected[2:]]
        result = pair_runner.compare(self.scenario, expected, actual, "go", "typescript")
        self.assertEqual(result.status, "fail")
        self.assertIn("step b: the server logged a Payment credential", str(result.detail))

    def test_snapshots_cannot_record_a_logged_credential(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(Exception):
                pair_runner.write_snapshots({"s": [pair_runner.with_logged({"name": "a", "status": 200})]}, Path(directory) / "s.json")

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

    def test_fields_index_lists(self) -> None:
        snapshot = {"challenges": [{"status": 200, "receipt": {"timestamp": "a"}}, {"status": 402}]}
        self.assertEqual(pair_runner.field_value(snapshot, "challenges.0.receipt.timestamp"), "a")
        self.assertIs(pair_runner.field_value(snapshot, "challenges.2.status"), pair_runner.MISSING)
        # One spelling per index, so the gap report's literal match agrees; no other digits.
        for field in ("challenges.00.status", "challenges.+0.status", "challenges.\u00b2.status", "challenges.\u0661.status"):
            with self.subTest(field=field):
                self.assertIs(pair_runner.field_value(snapshot, field), pair_runner.MISSING)
        self.assertEqual(
            pair_runner.without_fields(snapshot, ["challenges.0.receipt.timestamp"]),
            {"challenges": [{"status": 200, "receipt": {}}, {"status": 402}]},
        )

    def test_expected_failure_whose_fields_match_is_stale(self) -> None:
        run = self.fields_run(receipt={"timestamp": "2026-01-01T00:00:00Z"})
        result = pair_runner.compare(self.fields_scenario, self.fields_expected, run, "go", "go")
        self.assertEqual((result.status, result.detail), ("xpass", "expected failure no longer fails: ms"))

    def test_expected_failure_fields_reach_into_lists(self) -> None:
        scenario = {
            "name": "s",
            "expectedFailures": [
                {"client": "*", "server": "go", "steps": ["unpaid"], "fields": ["challenges.digestMatchesBody"], "reason": "digest"},
            ],
        }
        expected = [{"name": "unpaid", "status": 402, "challenges": [{"method": "tempo", "digestMatchesBody": True}]}]

        def run(challenge: dict[str, object]) -> list[dict[str, object]]:
            return [{"name": "unpaid", "status": 402, "challenges": [challenge]}]

        xfail = pair_runner.compare(scenario, expected, run({"method": "tempo", "digestMatchesBody": False}), "go", "go")
        self.assertEqual((xfail.status, xfail.detail), ("xfail", "digest"))
        # Another field of the same challenge is still compared.
        other = pair_runner.compare(scenario, expected, run({"method": "stripe", "digestMatchesBody": False}), "go", "go")
        self.assertEqual(other.status, "fail")
        missing = pair_runner.compare(scenario, expected, [{"name": "unpaid", "status": 402}], "go", "go")
        self.assertEqual(missing.status, "fail")
        stale = pair_runner.compare(scenario, expected, run({"method": "tempo", "digestMatchesBody": True}), "go", "go")
        self.assertEqual(stale.status, "xpass")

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

    def test_update_keeps_stored_steps_from_a_covered_step_that_raised(self) -> None:
        failure = pair_runner.StepFailed("b", [{"name": "a", "status": 201}], RuntimeError("boom"))
        with mock.patch.dict(pair_runner._sdk_versions, {"typescript": "0.0.0", "python": "0.0.0"}):
            self.assertEqual(
                pair_runner.recorded_until_expected_failure(self.scenario, failure, self.stored),
                [{"name": "a", "status": 201}, {"name": "b", "status": 400}, {"name": "c", "status": 402}],
            )
            with self.assertRaises(pair_runner.StepFailed):
                pair_runner.recorded_until_expected_failure(self.scenario, failure, None)
            with self.assertRaises(pair_runner.StepFailed):
                pair_runner.recorded_until_expected_failure(
                    self.scenario, pair_runner.StepFailed("a", [], RuntimeError("boom")), self.stored
                )

    def test_records_everything_without_a_stored_snapshot(self) -> None:
        recorded = [{"name": "a", "status": 201}, {"name": "b", "status": 200}]
        self.assertEqual(pair_runner.keep_expected_steps(self.scenario, recorded, None), recorded)

    def test_checked_in_reference_steps_survive_an_update(self) -> None:
        # Entries gated by sdkVersions read installed SDK versions; take every SDK as
        # an old release so they apply, as on a pin that predates the fix.
        with mock.patch.object(pair_runner, "installed_version", lambda _: "0.0.0"), mock.patch.dict(
            pair_runner._sdk_versions, clear=True
        ):
            self.check_checked_in_reference_steps()

    def check_checked_in_reference_steps(self) -> None:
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


class UpdateTest(unittest.TestCase):
    def update(self, outcome: Any) -> tuple[int, mock.MagicMock]:
        scenario = {"name": "s", "steps": [{"name": "a"}]}

        def run(*_: object) -> list[dict[str, Any]]:
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        with tempfile.TemporaryDirectory() as directory, mock.patch.multiple(
            pair_runner,
            SNAPSHOTS_PATH=Path(directory) / "snapshots.json",
            discover_adapters=mock.Mock(return_value={pair_runner.REFERENCE: adapter(pair_runner.REFERENCE, [])}),
            load_scenarios=mock.Mock(return_value=[scenario]),
            run_scenario=mock.Mock(side_effect=run),
            write_snapshots=mock.DEFAULT,
        ) as patched, mock.patch.object(sys, "argv", ["pair_runner.py", "--update"]):
            return pair_runner.main(), patched["write_snapshots"]

    def test_update_refuses_a_logged_credential(self) -> None:
        code, write = self.update([pair_runner.with_logged({"name": "a", "status": 200})])
        self.assertEqual(code, 1)
        write.assert_not_called()
        code, write = self.update(pair_runner.StepFailed("a", [], RuntimeError("crashed"), logged=True))
        self.assertEqual(code, 1)
        write.assert_not_called()

    def test_update_writes_a_clean_run(self) -> None:
        code, write = self.update([{"name": "a", "status": 200}])
        self.assertEqual(code, 0)
        write.assert_called_once_with({"s": [{"name": "a", "status": 200}]})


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
            "print(json.dumps({'ok': True, 'value': {'url': 'http://127.0.0.1:1', 'countersUrl': 'http://127.0.0.1:1/c'}}), flush=True); time.sleep(60)"
        )
        response, process = self.client(script).start("http.server", self.config)
        self.assertEqual(response["value"]["url"], "http://127.0.0.1:1")
        self.assertIsNotNone(process)
        assert process is not None
        self.assertIsNone(process.poll())
        stop_adapter_process(process)
        self.assertIsNotNone(process.poll())

    def test_server_without_counters_url_is_an_error(self) -> None:
        # countersUrl is required, so no server skips a counters scenario.
        script = (
            "import json, sys, time; json.load(sys.stdin); "
            "print(json.dumps({'ok': True, 'value': {'url': 'http://127.0.0.1:1'}}), flush=True); time.sleep(60)"
        )
        response, process = self.client(script).start("http.server", self.config)
        if process is not None:
            stop_adapter_process(process)
        self.assertIsNone(process)
        self.assertIn("countersUrl", response["error"]["message"])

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

    def test_finds_a_sent_token_and_any_credential(self) -> None:
        self.assertTrue(pair_runner.logged_credential(f"authorization=Payment {self.CREDENTIAL}", []))
        self.assertTrue(pair_runner.logged_credential("got not-a-credential-token-but-sent-one", ["x", "not-a-credential-token-but-sent-one"]))
        self.assertFalse(pair_runner.logged_credential("GET /paid 402 " + b64({"challenge": {}, "other": 1}), []))
        self.assertFalse(pair_runner.logged_credential("", [self.CREDENTIAL]))
        self.assertFalse(pair_runner.logged_credential(b64({"challenge": None, "payload": None, "pad": "x" * 8}), []))

    def test_deeply_nested_token_is_skipped(self) -> None:
        nested = base64.urlsafe_b64encode(b"[" * 100000).decode().rstrip("=")
        self.assertFalse(pair_runner.logged_credential(nested, []))
        self.assertTrue(pair_runner.logged_credential(f"{nested} {self.CREDENTIAL}", []))

    def test_with_logged_adds_logged_to_exposed(self) -> None:
        self.assertEqual(pair_runner.with_logged({"name": "s", "exposed": ["credential"]})["exposed"], ["credential", "logged"])
        self.assertEqual(pair_runner.with_logged({"name": "s", "exposed": ["logged"]})["exposed"], ["logged"])


def logging_server(handler: str, setup: str = "") -> AdapterClient:
    """A fake http.server adapter whose do_GET body is handler."""
    script = (
        "import http.server, json, os, subprocess, sys\n"
        "json.load(sys.stdin)\n"
        f"{setup}"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def log_message(self, *a): pass\n"
        "    def do_GET(self):\n"
        f"{handler}"
        "s = http.server.HTTPServer(('127.0.0.1', 0), H)\n"
        "print(json.dumps({'ok': True, 'value': {'url': 'http://127.0.0.1:%d' % s.server_address[1]}}), flush=True)\n"
        "s.serve_forever()\n"
    )
    return AdapterClient(adapter("fake", ["http.server"], [sys.executable, "-c", script]))


RESPOND_402 = "        self.send_response(402); self.send_header('Content-Length', '0'); self.end_headers()\n"


def logging_scenario(*steps: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": "logs",
        "server": {"realm": "r", "routes": StartAdapterProcessTest.config["routes"]},
        "steps": list(steps) or [{"name": "quiet", "kind": "request", "path": "/paid"}],
    }


class ServerLogScanTest(unittest.TestCase):
    CREDENTIAL = LoggedCredentialTest.CREDENTIAL

    def test_logged_credential_counts_against_the_last_step(self) -> None:
        server = logging_server("        sys.stderr.write('auth: %s\\n' % self.headers.get('Authorization'))\n" + RESPOND_402)
        scenario = logging_scenario(
            {"name": "sent", "kind": "request", "path": "/paid", "authorization": f"Payment {self.CREDENTIAL}"},
            {"name": "quiet", "kind": "request", "path": "/paid"},
        )
        snapshots = pair_runner.run_scenario(AdapterClient(adapter("c", [])), server, scenario, 0)
        self.assertNotIn("exposed", snapshots[0])
        self.assertEqual(snapshots[1]["exposed"], ["logged"])

    def test_quiet_server_logs_nothing(self) -> None:
        server = logging_server("        sys.stderr.write('GET /paid\\n')\n" + RESPOND_402)
        snapshots = pair_runner.run_scenario(AdapterClient(adapter("c", [])), server, logging_scenario(), 0)
        self.assertNotIn("exposed", snapshots[0])

    def test_a_step_that_raises_still_reports_a_logged_credential(self) -> None:
        # The server logs the credential, then drops the connection without a response.
        server = logging_server(
            "        sys.stderr.write('auth: %s\\n' % self.headers.get('Authorization'))\n"
            "        self.close_connection = True; self.connection.shutdown(2)\n"
        )
        scenario = logging_scenario({"name": "sent", "kind": "request", "path": "/paid", "authorization": f"Payment {self.CREDENTIAL}"})
        with self.assertRaises(pair_runner.StepFailed) as caught:
            pair_runner.run_scenario(AdapterClient(adapter("c", [])), server, scenario, 0)
        self.assertTrue(caught.exception.logged)
        self.assertIn("the server logged a Payment credential", str(caught.exception))

    def test_unflushed_python_stdout_is_scanned(self) -> None:
        # print without flush: PYTHONUNBUFFERED keeps it from dying in a buffer on SIGTERM.
        server = logging_server(f"        print('auth: Payment {self.CREDENTIAL}')\n" + RESPOND_402)
        snapshots = pair_runner.run_scenario(AdapterClient(adapter("c", [])), server, logging_scenario(), 0)
        self.assertEqual(snapshots[0]["exposed"], ["logged"])

    def test_stdout_past_bytes_that_are_not_utf8_is_scanned(self) -> None:
        server = logging_server(f"        sys.stdout.buffer.write(b'\\xff\\xfe {self.CREDENTIAL}\\n')\n" + RESPOND_402)
        snapshots = pair_runner.run_scenario(AdapterClient(adapter("c", [])), server, logging_scenario(), 0)
        self.assertEqual(snapshots[0]["exposed"], ["logged"])

    def test_stderr_never_extends_a_token_on_stdout(self) -> None:
        # The server ends stdout with a credential and stderr with token characters,
        # neither with a newline; joined, they would form one token that decodes to nothing.
        server = logging_server(
            f"        sys.stdout.write('Payment {self.CREDENTIAL}'); sys.stdout.flush()\n"
            "        sys.stderr.write('noise'); sys.stderr.flush()\n" + RESPOND_402
        )
        snapshots = pair_runner.run_scenario(AdapterClient(adapter("c", [])), server, logging_scenario(), 0)
        self.assertEqual(snapshots[0]["exposed"], ["logged"])


class StopAdapterProcessTest(unittest.TestCase):
    def test_stop_never_waits_on_a_detached_helper_holding_stdout(self) -> None:
        # The adapter starts a helper in its own session, outside the adapter's
        # process group, that keeps stdout open; stopping must not wait for it.
        script = (
            "import json, subprocess, sys, time; json.load(sys.stdin)\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session=True)\n"
            "sys.stderr.write('helper %d\\n' % p.pid); sys.stderr.flush()\n"
            "print(json.dumps({'ok': True, 'value': {'url': 'http://127.0.0.1:1'}}), flush=True)\n"
            "print('after the response')\n"
            "time.sleep(60)\n"
        )
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            response, process = StartAdapterProcessTest().client(script).start(
                "http.server", StartAdapterProcessTest.config, stdout=stdout, stderr=stderr
            )
            self.assertTrue(response["ok"])
            assert process is not None
            helper = int(read_output(stderr).split()[1])
            self.addCleanup(lambda: os.kill(helper, signal.SIGKILL))
            started = time.monotonic()
            stop_adapter_process(process, timeout=1)
            self.assertLess(time.monotonic() - started, 5)
            self.assertEqual(read_output(stdout).partition("\n")[2], "after the response\n")

    def test_silent_exit_with_stderr_that_is_not_utf8_is_an_error(self) -> None:
        script = "import sys; sys.stderr.buffer.write(b'boom \\xff')"
        response, process = StartAdapterProcessTest().client(script).start("http.server", StartAdapterProcessTest.config)
        self.assertIsNone(process)
        self.assertEqual(response["error"], {"type": "unknown_error", "message": "boom \ufffd"})


class ObservedTest(unittest.TestCase):
    CREDENTIAL = LoggedCredentialTest.CREDENTIAL

    def test_counts_statuses_and_credentials(self) -> None:
        requests = [(402, {"Host": "h"}), (200, {"Authorization": f"Payment {self.CREDENTIAL}"})]
        self.assertEqual(pair_runner.observed(requests), {"statuses": [402, 200], "credentials": 1})
        self.assertEqual(pair_runner.observed([]), {"statuses": [], "credentials": 0})

    def test_pay_step_error_behind_a_proxy_records_what_reached_the_server(self) -> None:
        class Origin:
            def __init__(self) -> None:
                self.requests = [(500, {})]

            def begin(self) -> str:
                self.requests = [(402, {"Host": "h"})]
                return "http://h/step"

            def take(self) -> list[tuple[int, dict[str, str]]]:
                requests, self.requests = self.requests, []
                return requests

        script = "import json, sys; json.load(sys.stdin); print(json.dumps({'ok': False, 'error': {'type': 'http_error', 'message': 'refused'}}))"
        client = AdapterClient(adapter("c", ["http.payment_request"], [sys.executable, "-c", script]))
        scenario = {"name": "s", "steps": [{"name": "pay", "kind": "pay", "path": "/paid"}]}
        # Requests before the step (the 500) do not count.
        snapshots = pair_runner.ScenarioRun(client, "http://h", scenario, origin=Origin()).run()  # type: ignore[arg-type]
        self.assertEqual(snapshots, [{"name": "pay", "error": "http_error", "observed": {"statuses": [402], "credentials": 0}}])
        # Without a proxy, the error stands alone.
        self.assertEqual(pair_runner.ScenarioRun(client, "http://h", scenario).run(), [{"name": "pay", "error": "http_error"}])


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
            origin.begin() + "/paid", {"X-Forwarded-Proto": "https", "Forwarded": "proto=https"}, context=context  # type: ignore[arg-type]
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
            pair_runner.http_request(origin.begin() + "/paid", {})

    def test_records_only_requests_to_the_current_step(self) -> None:
        origin = pair_origins.ProxyOrigin(self.upstream.server_address[1], self.address)
        self.addCleanup(origin.close)
        earlier = origin.begin()
        current = origin.begin()
        # Another peer, or a request to an earlier step, is neither forwarded nor recorded.
        self.assertEqual(pair_runner.http_request(origin.url + "/paid", {})[0], 404)
        self.assertEqual(pair_runner.http_request(earlier + "/paid", {})[0], 404)
        status, _, _ = pair_runner.http_request(current + "/paid?x=1", {})
        self.assertEqual(status, 402)
        self.assertEqual([status for status, _ in origin.take()], [402])
        self.assertEqual(origin.take(), [])

    def test_records_a_request_whose_upstream_fails(self) -> None:
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            port = closed.getsockname()[1]
        origin = pair_origins.ProxyOrigin(port, self.address)
        self.addCleanup(origin.close)
        status, _, _ = pair_runner.http_request(origin.begin() + "/paid", {"Authorization": "Payment " + "a" * 32})
        self.assertEqual(status, 502)
        self.assertEqual(pair_runner.observed(origin.take()), {"statuses": [502], "credentials": 1})

    def test_idle_peer_neither_stalls_a_tls_origin_nor_its_close(self) -> None:
        ca = pair_origins.test_ca(self.address)
        origin = pair_origins.ProxyOrigin(self.upstream.server_address[1], self.address, ca)
        host, port = origin.url.removeprefix("https://").split(":")
        # A peer that connects and never starts a TLS handshake.
        idle = socket.create_connection((host, int(port)))
        self.addCleanup(idle.close)
        started = time.monotonic()
        status, _, _ = pair_runner.http_request(origin.begin() + "/paid", {}, context=pair_origins.client_ssl_context(ca))
        self.assertEqual(status, 402)
        origin.close()
        self.assertLess(time.monotonic() - started, pair_origins.CONNECTION_TIMEOUT / 2)
        # close() closed the idle peer's connection too.
        idle.settimeout(5)
        self.assertEqual(idle.recv(1), b"")


if __name__ == "__main__":
    unittest.main()

