"""Tests for the typed models of the fixture files and the loaders that build them."""

import json
import tempfile
import unittest
from pathlib import Path

from harness import (
    CONFORMANCE_DIR,
    VECTORS_DIR,
    load_adapter_manifest,
    load_flow_case_file,
    load_flow_result_file,
    load_json,
    load_model,
    load_operation_registry,
    load_vector_file,
)
from models import (
    AdapterManifest,
    FlowCaseFile,
    FlowOutcome,
    FlowResultFile,
    OperationRegistry,
    PairScenarioFile,
    PairServer,
    PairSnapshotFile,
    PairSnapshotStep,
    RequirementsExclusions,
    ServerVerificationFile,
    VectorFile,
    VectorScenario,
    VectorTests,
)
from pydantic import BaseModel, ValidationError

# Every fixture file of the repository, by glob relative to conformance/, with its model.
FIXTURES: list[tuple[str, type[BaseModel]]] = [
    ("adapters/*/adapter.json", AdapterManifest),
    ("flows/flows.json", FlowCaseFile),
    ("flows/golden-results.json", FlowResultFile),
    ("operations.json", OperationRegistry),
    ("pairs/scenarios.json", PairScenarioFile),
    ("pairs/snapshots.json", PairSnapshotFile),
    ("requirements-exclusions.json", RequirementsExclusions),
    ("server-verification/*.json", ServerVerificationFile),
    ("vectors/*.json", VectorFile),
]


def fixture_paths(pattern: str) -> list[Path]:
    # vectors/package.json is the npm manifest of the vector tooling, not a vector.
    return [path for path in sorted(CONFORMANCE_DIR.glob(pattern)) if path.name != "package.json"]


class FixtureModelTests(unittest.TestCase):
    def test_every_fixture_round_trips_through_its_model(self) -> None:
        for pattern, model in FIXTURES:
            paths = fixture_paths(pattern)
            self.assertTrue(paths, f"no files match {pattern}")
            for path in paths:
                with self.subTest(path=str(path.relative_to(CONFORMANCE_DIR))):
                    document = load_json(path)
                    parsed = model.model_validate(document)
                    self.assertEqual(parsed.model_dump(mode="json", by_alias=True, exclude_unset=True), document)

    def test_harness_loaders_return_models(self) -> None:
        for path in fixture_paths("vectors/*.json"):
            with self.subTest(path=path.name):
                self.assertIsInstance(load_vector_file(path), VectorFile)
        for path in fixture_paths("adapters/*/adapter.json"):
            with self.subTest(path=str(path)):
                self.assertEqual(load_adapter_manifest(path).name, path.parent.name)
        self.assertTrue(load_flow_case_file().cases)
        self.assertTrue(load_flow_result_file().results)
        self.assertIn("challenge.parse", load_operation_registry().operations)


class LoaderErrorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, document: object) -> Path:
        path = self.directory / "document.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_schema_errors_come_before_the_model(self) -> None:
        path = self.write({"results": [{"name": "x", "outcome": {"ok": 1, "status": 200}}]})
        with self.assertRaisesRegex(ValueError, "failed schema validation at results.0.outcome.ok"):
            load_model(path, "flow-results.schema.json", FlowResultFile)

    def test_flow_case_file_rejects_duplicate_paths(self) -> None:
        path = self.write({"version": "1.0.0", "cases": [{"name": "a", "path": "/x"}, {"name": "b", "path": "/x"}]})
        with self.assertRaisesRegex(ValueError, "duplicate flow case path: /x"):
            load_flow_case_file(path)

    def test_vector_file_checks_scenario_rules(self) -> None:
        document = load_json(VECTORS_DIR / "receipt.json")
        document["scenarios"] = [{"name": "s", "description": "d", "tags": [], "tests": {"generate": True}}]
        with self.assertRaisesRegex(ValueError, "has unsupported tests: generate"):
            load_vector_file(self.write(document))


class StrictModelTests(unittest.TestCase):
    """Models reject what their schemas reject, instead of coercing it."""

    def assertRejects(self, model: type[BaseModel], document: object) -> None:
        with self.assertRaises(ValidationError):
            model.model_validate(document)

    def test_unknown_fields_are_rejected(self) -> None:
        self.assertRejects(VectorScenario, {"name": "s", "description": "d", "tags": [], "extra": 1})
        self.assertRejects(PairSnapshotStep, {"name": "s", "Status": 200})

    def test_numbers_and_booleans_are_not_coerced(self) -> None:
        self.assertRejects(FlowOutcome, {"ok": 1, "status": 200})
        self.assertRejects(FlowOutcome, {"ok": True, "status": "200"})
        self.assertRejects(FlowOutcome, {"ok": True, "status": True})
        self.assertRejects(FlowOutcome, {"ok": True, "status": 200.0})
        self.assertRejects(PairServer, {"realm": "r", "routes": [], "counters": 1})
        self.assertRejects(VectorScenario, {"name": 1, "description": "d", "tags": []})

    def test_consts_take_only_their_own_type(self) -> None:
        self.assertRejects(VectorTests, {"parse": 1})
        self.assertRejects(VectorTests, {"parse": {"success": 0, "error_type": "parse_error"}})
        self.assertRejects(OperationRegistry, {"schema": True, "operations": {}})
        self.assertEqual(VectorTests.model_validate({"format": "exact"}).format, "exact")

    def test_enums_are_closed(self) -> None:
        self.assertRejects(VectorTests, {"parse": {"success": False, "error_type": "other_error"}})
        manifest = load_json(CONFORMANCE_DIR / "adapters" / "python" / "adapter.json")
        self.assertRejects(AdapterManifest, {**manifest, "capabilities": ["challenge.unknown"]})
        self.assertRejects(VectorScenario, {"name": "s", "description": "d", "tags": [], "adapters": ["cobol"]})

    def test_absent_and_null_stay_distinguishable(self) -> None:
        absent = PairSnapshotStep.model_validate({"name": "s"})
        null = PairSnapshotStep.model_validate({"name": "s", "body": None})
        self.assertEqual((absent.body, null.body), (None, None))
        self.assertNotIn("body", absent.model_fields_set)
        self.assertIn("body", null.model_fields_set)

    def test_models_are_frozen(self) -> None:
        step = PairSnapshotStep.model_validate({"name": "s"})
        with self.assertRaises(ValidationError):
            step.name = "t"  # ty: ignore[invalid-assignment]  # the assignment must fail


if __name__ == "__main__":
    unittest.main()
