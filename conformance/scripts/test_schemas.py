"""Tests for the structural rules the schemas, not the runners, enforce."""

from __future__ import annotations

import unittest

from harness import CONFORMANCE_DIR, SCHEMA_STORE, discover_adapters, load_json, validate_value
from models import JsonObject, JsonValue


def vector_with(**fields: JsonValue) -> JsonObject:
    """A one-scenario operation vector whose scenario also has fields."""
    scenario: JsonObject = {"name": "s", "description": "d", "tags": [], "input": {}, "expected": {}, **fields}
    return {
        "version": "1.0.0",
        "description": "Adapter names",
        "spec_ref": "test",
        "commands": {"operation": "tempo.proof.verify"},
        "scenarios": [scenario],
    }


def pair_with(**fields: JsonValue) -> JsonObject:
    """The first pair scenario with expected failures, alone, with fields set on its first expected failure."""
    scenarios = load_json(CONFORMANCE_DIR / "pairs" / "scenarios.json")["scenarios"]
    scenario = next(scenario for scenario in scenarios if scenario.get("expectedFailures"))
    failure: JsonObject = {**scenario["expectedFailures"][0], **fields}
    return {"scenarios": [{**scenario, "expectedFailures": [failure]}]}


class McpCredentialTest(unittest.TestCase):
    def test_metadata_requires_native_request_and_namespaced_key(self) -> None:
        schema = {"$ref": "protocol.schema.json#/$defs/McpCredentialMeta"}
        meta = load_json(CONFORMANCE_DIR / "examples" / "mcp-credential-format.response.json")["value"]
        validate_value(meta, schema, "metadata")
        credential = meta["org.paymentauth/credential"]
        with self.assertRaises(ValueError):
            validate_value({"credential": credential}, schema, "metadata")
        credential["challenge"]["request"] = "e30"
        with self.assertRaises(ValueError):
            validate_value(meta, schema, "metadata")


class AdapterNameTest(unittest.TestCase):
    def test_enum_lists_every_adapter_with_a_manifest(self) -> None:
        names = SCHEMA_STORE["protocol.schema.json"]["$defs"]["AdapterName"]["enum"]
        self.assertEqual(sorted(names), sorted(discover_adapters()))

    def test_vector_scenarios_name_known_adapters(self) -> None:
        validate_value(
            vector_with(adapters=["go"], sdkVersions={"go": ">=1.0.0"}, maxDurationMsByAdapter={"go": 5}),
            "vector.schema.json",
            "vector",
        )
        cases: list[tuple[JsonObject, str]] = [
            ({"adapters": ["pyhton"]}, "at scenarios.0.adapters.0: 'pyhton' is not one of"),
            ({"sdkVersions": {"pyhton": ">=0.9.0"}}, "at scenarios.0.sdkVersions: 'pyhton' is not one of"),
            ({"sdkVersions": ">=0.9.0"}, "at scenarios.0.sdkVersions: '>=0.9.0' is not of type 'object'"),
            ({"sdkVersions": {"rust": 0.12}}, "at scenarios.0.sdkVersions.rust: 0.12 is not of type 'string'"),
            (
                {"maxDurationMsByAdapter": {"golang": 5}},
                "at scenarios.0.maxDurationMsByAdapter: 'golang' is not one of",
            ),
        ]
        for fields, message in cases:
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, message):
                validate_value(vector_with(**fields), "vector.schema.json", "vector")

    def test_pair_expected_failures_name_known_adapters(self) -> None:
        validate_value(pair_with(), "pair-scenarios.schema.json", "pairs")
        cases: list[tuple[JsonObject, str]] = [
            ({"sdkVersions": {"golang": "<1.0.0"}}, "sdkVersions: 'golang' is not one of"),
            ({"client": "golang"}, "client: 'golang' is not valid"),
            ({"server": "pyhton"}, "server: 'pyhton' is not valid"),
        ]
        for fields, message in cases:
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, message):
                validate_value(pair_with(**fields), "pair-scenarios.schema.json", "pairs")


if __name__ == "__main__":
    unittest.main()
