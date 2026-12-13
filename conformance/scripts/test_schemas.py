"""Tests for the structural rules the schemas, not the runners, enforce."""

from __future__ import annotations

import copy
import unittest
from typing import Any

from harness import CONFORMANCE_DIR, SCHEMA_STORE, discover_adapters, load_json, validate_value

VECTOR: dict[str, Any] = {
    "version": "1.0.0",
    "description": "Adapter names",
    "spec_ref": "test",
    "commands": {"operation": "tempo.proof.verify"},
    "scenarios": [{"name": "s", "description": "d", "tags": [], "input": {}, "expected": {}}],
}


def pair_scenario() -> dict[str, Any]:
    """The first pair scenario with expected failures, as a document of its own."""
    scenarios = load_json(CONFORMANCE_DIR / "pairs" / "scenarios.json")["scenarios"]
    return {"scenarios": [next(scenario for scenario in scenarios if scenario.get("expectedFailures"))]}


class AdapterNameTest(unittest.TestCase):
    def test_enum_lists_every_adapter_with_a_manifest(self) -> None:
        names = SCHEMA_STORE["protocol.schema.json"]["$defs"]["AdapterName"]["enum"]
        self.assertEqual(sorted(names), sorted(discover_adapters()))

    def vector_with(self, **fields: object) -> dict[str, Any]:
        vector = copy.deepcopy(VECTOR)
        vector["scenarios"][0].update(fields)
        return vector

    def test_vector_scenarios_name_known_adapters(self) -> None:
        validate_value(
            self.vector_with(adapters=["go"], sdkVersions={"go": ">=1.0.0"}, maxDurationMsByAdapter={"go": 5}),
            "vector.schema.json",
            "vector",
        )
        for fields, message in [
            ({"adapters": ["pyhton"]}, "at scenarios.0.adapters.0: 'pyhton' is not one of"),
            ({"sdkVersions": {"pyhton": ">=0.9.0"}}, "at scenarios.0.sdkVersions: 'pyhton' is not one of"),
            ({"sdkVersions": ">=0.9.0"}, "at scenarios.0.sdkVersions: '>=0.9.0' is not of type 'object'"),
            ({"sdkVersions": {"rust": 0.12}}, "at scenarios.0.sdkVersions.rust: 0.12 is not of type 'string'"),
            (
                {"maxDurationMsByAdapter": {"golang": 5}},
                "at scenarios.0.maxDurationMsByAdapter: 'golang' is not one of",
            ),
        ]:
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, message):
                validate_value(self.vector_with(**fields), "vector.schema.json", "vector")

    def test_pair_expected_failures_name_known_adapters(self) -> None:
        validate_value(pair_scenario(), "pair-scenarios.schema.json", "pairs")
        for fields, message in [
            ({"sdkVersions": {"golang": "<1.0.0"}}, "sdkVersions: 'golang' is not one of"),
            ({"client": "golang"}, "client: 'golang' is not valid"),
            ({"server": "pyhton"}, "server: 'pyhton' is not valid"),
        ]:
            document = pair_scenario()
            document["scenarios"][0]["expectedFailures"][0].update(fields)
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, message):
                validate_value(document, "pair-scenarios.schema.json", "pairs")


if __name__ == "__main__":
    unittest.main()
