"""Controls for the shared charge binding oracle."""

import io
import unittest
from typing import TypedDict
from unittest.mock import patch

from charge_binding import check, main, scenario
from models import PairScenario
from pair_runner import ScenarioSkipped, StepFailed, StepSnapshot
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
    for row in rows[-2:]:
        row.update(status=200, handled=1, settled=1)
    return rows


class BindingTest(unittest.TestCase):
    def test_single_field_changes_with_and_without_rebinding(self):
        case = scenario(10, 12)
        self.assertEqual(case, scenario(10, 12))
        # A plain JSON copy, to reach into the offers the routes pass through as they are.
        document = case.model_dump(mode="json", exclude_unset=True)
        terms = document["server"]["routes"][0]["offers"][0]["request"]
        changes = document["steps"][1:-3]
        self.assertEqual(len(changes), 32)
        for first, second in zip(changes[::2], changes[1::2], strict=True):
            a, b = first["credential"], second["credential"]
            self.assertEqual(a["rebind"], False)
            self.assertEqual(b, {**a, "rebind": True})
            [(key, value)] = a["mutate"]["request"].items()
            self.assertNotEqual(value, terms[key])
        self.assertEqual(
            [(step["name"], step.get("credential")) for step in document["steps"][-3:]],
            [
                ("offer_echo", None),
                ("control_original", {"from": "offer_echo"}),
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
            (-2, {"status": 402, "handled": 0, "settled": 0}),
            (-3, {"handled": 1}),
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
