from __future__ import annotations

import unittest

from gap_report import Claim, Requirement, load_claims
from mandatory_coverage import DRAFTS, LEDGER, Ledger, audit, scoped_claims


class MandatoryCoverageTests(unittest.TestCase):
    def test_ledger_names_real_scenarios(self) -> None:
        ledger = Ledger.model_validate_json(LEDGER.read_bytes())
        claims = load_claims(vector_rules=ledger.vectors)
        self.assertEqual(set(ledger.vectors) - {claim.source for claim in claims}, set())

    def test_supplemental_mapping_must_attach_to_a_vector(self) -> None:
        source = "server-verification/cases.json#missing_credential_expires_rejected_with_route_expiry"
        with self.assertRaisesRegex(ValueError, source):
            load_claims(vector_rules={source: ["core#terms:abc"]})

    def test_six_drafts_keep_only_in_scope_ids_in_mixed_scenarios(self) -> None:
        self.assertEqual(
            DRAFTS, {"core", "intent-charge", "tempo-charge", "tempo-session", "stripe-charge", "transport-mcp"}
        )
        claims = [
            Claim("mixed", ["req-core-001", "req-other-001", "req-transport-mcp-002"]),
            Claim("other", ["req-other-002"]),
            Claim("unknown", ["req-tempo-session-999"]),
        ]
        scoped = scoped_claims(claims)
        self.assertEqual(
            [c.requirements for c in scoped], [["req-core-001", "req-transport-mcp-002"], ["req-tempo-session-999"]]
        )
        with self.assertRaisesRegex(ValueError, "unknown fixture references"):
            audit([], scoped, Ledger(vectors={}), {})

    def test_stable_ids_belong_in_the_fixture(self) -> None:
        key = "req-core-001"
        rule = Requirement("core", "draft.md", 1, "terms", "MUST pay", req_id=key, keywords=["MUST"])
        claim = Claim("case", [key], flow_mode="raw_http")
        with self.assertRaisesRegex(ValueError, "Cite stable IDs"):
            audit([rule], [claim], Ledger(vectors={"case": [key]}), {})
        self.assertEqual(audit([rule], [claim], Ledger(vectors={}), {})[0]["status"], "claimed")

    def test_fixture_references_validate_before_filtering(self) -> None:
        claim = Claim("case", ["optional"], flow_mode="raw_http")
        rule = Requirement(
            "example", "draft.md", 1, "terms", "SHOULD respond", fallback_key="optional", keywords=["SHOULD"]
        )
        self.assertEqual(audit([rule], [claim], Ledger(vectors={}), {}), [])
        with self.assertRaisesRegex(ValueError, "case: unknown fixture references.*optional"):
            audit([], [claim], Ledger(vectors={}), {})

    def test_ambiguous_scenario_name(self) -> None:
        rule = Requirement("example", "draft.md", 1, "terms", "MUST pay", fallback_key="k", keywords=["MUST"])
        claim = Claim("vectors/test.json#case", ["k"], operation="challenge.parse")
        with self.assertRaisesRegex(ValueError, "ambiguous scenario"):
            audit([rule], [claim, claim], Ledger(vectors={claim.source: ["k"]}), {"go": ["challenge.parse"]})

    def test_claim_requires_runnable_adapter(self) -> None:
        rule = Requirement("example", "draft.md", 1, "terms", "MUST respond", fallback_key="k", keywords=["MUST"])
        ledger = Ledger(vectors={"case": ["k"]})
        claim = Claim("case", ["k"], operation="challenge.parse")
        self.assertEqual(audit([rule], [claim], ledger, {"go": []})[0]["status"], "open")
        adapters = {"go": ["challenge.parse"]}
        self.assertEqual(audit([rule], [claim], ledger, adapters)[0]["sources"], {"case": ["go"]})
        claim = Claim("case", ["k"], operation="challenge.parse", runner_error="bad fixture")
        self.assertEqual(audit([rule], [claim], ledger, adapters)[0]["status"], "open")
        with self.assertRaisesRegex(ValueError, "Unknown scenarios"):
            audit([rule], [], ledger, adapters)

    def test_exceptions_are_individual_and_fail_closed(self) -> None:
        rule = Requirement("example", "draft.md", 1, "terms", "MUST respond", fallback_key="k", keywords=["MUST NOT"])
        for exemptions in [{"k": " "}, {"unknown": "outside protocol"}]:
            with self.assertRaises(ValueError):
                audit([rule], [], Ledger(vectors={}, exemptions=exemptions), {})
        ledger = Ledger(vectors={}, exemptions={"k": "Subjective advice without an observable pass condition"})
        self.assertEqual(audit([rule], [], ledger, {})[0]["status"], "exempt")
        with self.assertRaisesRegex(ValueError, "exemption"):
            audit([rule], [Claim("flow", ["k"], flow_mode="raw_http")], ledger, {})

    def test_shared_source_retains_all_runnable_adapters(self) -> None:
        rule = Requirement("core", "draft.md", 1, "terms", "MUST pay", req_id="req-core-001", keywords=["MUST"])
        claims = [Claim("shared", [rule.key], operation=op) for op in ("challenge.parse", "credential.parse")]
        adapters = {"go": ["challenge.parse"], "rust": ["credential.parse"]}
        for order in (claims, claims[::-1]):
            rows = audit([rule], order, Ledger(vectors={}), adapters)
            self.assertEqual(rows[0]["sources"], {"shared": ["go", "rust"]})
