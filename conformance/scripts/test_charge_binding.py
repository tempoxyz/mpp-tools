"""Controls for the shared charge binding oracle."""

import io
import threading
import unittest
from email.message import Message
from typing import TypedDict
from unittest.mock import patch

from charge_binding import check, main, scenario
from models import PairScenario
from pair_runner import RaceFailure, ScenarioSkipped, StepFailed, StepSnapshot, race_credential
from pydantic import JsonValue


class RowChange(TypedDict, total=False):
    """Observations a test changes in one row."""

    status: int
    handled: int
    settled: int
    receipt: JsonValue


def passing_rows(case: PairScenario) -> list[StepSnapshot]:
    """Rows of a server that refuses every changed term and settles both controls once."""
    rows: list[StepSnapshot] = [{"name": step.name, "status": 402, "handled": 0, "settled": 0} for step in case.steps]
    for row in (rows[-3], rows[-1]):
        row.update(status=200, handled=1, settled=1)
    return rows


class BindingTest(unittest.TestCase):
    def test_race_overlaps_identical_requests_and_preserves_winner(self) -> None:
        entered = threading.Barrier(2, timeout=3)
        headers = {"Authorization": "Payment synthetic-test-value"}

        def respond(url, sent, method, body, context):
            self.assertEqual(sent, headers)
            status = 402 if entered.wait() else 200
            return status, Message(), b""

        with patch("pair_runner.http_request", side_effect=respond) as send:
            self.assertEqual(race_credential("url", headers, "GET", None, None)[0], 200)
            self.assertEqual(send.call_count, 2)

    def test_duplicate_must_be_refused_without_receipt_or_credential(self) -> None:
        receipt = Message()
        receipt["Payment-Receipt"] = "unexpected"
        headers = {"Authorization": "Payment synthetic-test-value"}
        for duplicate in [
            (200, Message(), b""),
            (500, Message(), b""),
            (402, receipt, b""),
            (402, Message(), b"synthetic-test-value"),
        ]:
            with (
                self.subTest(status=duplicate[0]),
                patch("pair_runner.http_request", side_effect=[duplicate, (200, Message(), b"")]),
                self.assertRaises(RaceFailure),
            ):
                race_credential("url", headers, "GET", None, None)

    def test_single_field_changes_with_and_without_rebinding(self):
        case = scenario(10, 12)
        self.assertEqual(case, scenario(10, 12))
        # A plain JSON copy, to reach into the offers the routes pass through as they are.
        document = case.model_dump(mode="json", exclude_unset=True)
        terms = document["server"]["routes"][0]["offers"][0]["request"]
        changes = document["steps"][1:-4]
        self.assertEqual(len(changes), 32)
        for first, second in zip(changes[::2], changes[1::2], strict=True):
            a, b = first["credential"], second["credential"]
            self.assertEqual(a["rebind"], False)
            self.assertEqual(b, {**a, "rebind": True})
            [(key, value)] = a["mutate"]["request"].items()
            self.assertNotEqual(value, terms[key])
        self.assertEqual(
            [(step["name"], step.get("credential")) for step in document["steps"][-4:]],
            [
                ("offer_echo", None),
                ("control_original", {"from": "offer_echo", "race": True}),
                ("after_race", None),
                ("control", {"from": "offer", "rebind": True}),
            ],
        )

    def test_rejects_side_effects_and_a_server_that_always_refuses(self):
        case = scenario(0, 0)
        results = passing_rows(case)
        check("test", case, results)
        changes: list[tuple[int, RowChange]] = [
            (1, {"handled": 1}),
            (2, {"settled": 1}),
            (3, {"receipt": {}}),
            (-1, {"status": 402, "handled": 0, "settled": 0}),
            (-3, {"status": 402, "handled": 0, "settled": 0}),
            (-3, {"handled": 2}),
            (-3, {"settled": 2}),
            (-2, {"handled": 1}),
            (-2, {"settled": 1}),
            (-4, {"handled": 1}),
        ]
        for index, change in changes:
            rows = results.copy()
            rows[index] = {**rows[index], **change}
            with self.subTest(change=change), self.assertRaises(AssertionError):
                check("test", case, rows)

    def test_reports_each_server_before_failing(self):
        case = scenario(0, 0)
        rows = passing_rows(case)
        with self.assertRaisesRegex(AssertionError, "unexpected step other"):
            check("test", case, [{**rows[0], "name": "other"}, *rows[1:]])
        with (
            patch("sys.argv", ["charge_binding", "--seed", "0"]),
            patch("sys.stdout", new_callable=io.StringIO) as output,
            patch(
                "charge_binding.run_scenario",
                side_effect=[
                    [{**rows[0], "exposed": ["credential"]}, *rows[1:]],
                    StepFailed("0_amount_original", rows[:1], ValueError("raw data")),
                    ScenarioSkipped("raw data"),
                    rows,
                ],
            ),
            self.assertRaises(SystemExit) as exit_code,
        ):
            main()
        self.assertEqual(exit_code.exception.code, 1)
        self.assertEqual(
            output.getvalue().splitlines()[1:],
            [
                "typescript offer: exposed credential",
                "python: StepFailed at 0_amount_original",
                "  offer status=402 settled=0 handled=0",
                "go: ScenarioSkipped",
                f"rust: {len(rows)} steps passed",
            ],
        )

    def test_safe_race_diagnostic_does_not_print_other_errors(self):
        failure = StepFailed("control_original", [], ValueError("raw stderr"))
        failure.__cause__ = RaceFailure("refused duplicate received a receipt")
        with (
            patch("sys.argv", ["charge_binding", "--seed", "0", "--adapters", "go"]),
            patch("sys.stdout", new_callable=io.StringIO) as output,
            patch("charge_binding.run_scenario", side_effect=failure),
            self.assertRaises(SystemExit),
        ):
            main()
        self.assertEqual(
            output.getvalue().splitlines()[1:],
            ["go: StepFailed at control_original: refused duplicate received a receipt"],
        )

    def test_startup_errors_do_not_stop_later_servers_or_print_stderr(self):
        case = scenario(0, 0)
        rows = passing_rows(case)
        with (
            patch("sys.argv", ["charge_binding", "--seed", "0", "--adapters", "python,go"]),
            patch("sys.stdout", new_callable=io.StringIO) as output,
            patch("charge_binding.run_scenario", side_effect=[RuntimeError("raw stderr"), rows]),
            self.assertRaises(SystemExit) as exit_code,
        ):
            main()
        self.assertEqual(exit_code.exception.code, 1)
        self.assertEqual(
            output.getvalue().splitlines()[1:],
            [
                "python: RuntimeError",
                f"go: {len(rows)} steps passed",
            ],
        )
