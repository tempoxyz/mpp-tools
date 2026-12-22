from __future__ import annotations

import unittest

from gap_report import Claim, Requirement, requirements_from_xml
from mandatory import Ledger, audit


class MandatoryTests(unittest.TestCase):
    def test_tables_keep_field_names_and_ignore_literals(self) -> None:
        for table in [
            "<texttable><ttcol>Field</ttcol><ttcol>Rule</ttcol><c>amount</c><c>REQUIRED</c><c>note</c><c><tt>MUST</tt></c></texttable>",
            "<table><tbody><tr><td>amount</td><td>REQUIRED</td></tr><tr><td>note</td><td><tt>MUST</tt></td></tr></tbody></table>",
        ]:
            xml = f'<rfc><middle><section anchor="terms">{table}</section></middle></rfc>'
            rules, _, count = requirements_from_xml(xml, "", "draft.md", "example", include_tables=True)
            self.assertEqual(count, 1)
            self.assertEqual([r.text for r in rules], ["amount | REQUIRED"])
            self.assertTrue(rules[0].key.startswith("example#terms:table:"))
            self.assertFalse(requirements_from_xml(xml, "", "draft.md", "example")[0])

    def test_nested_rule_changes_key(self) -> None:
        keys = set()
        for verb in ("accept", "reject"):
            xml = f"<rfc><middle><section><table><tbody><tr><td>id</td><td><t>MUST {verb} <tt>empty</tt></t></td></tr></tbody></table></section></middle></rfc>"
            rules, _, _ = requirements_from_xml(xml, "", "draft.md", "example", include_tables=True)
            self.assertEqual([r.text for r in rules], [f"id | MUST {verb} `empty`"])
            keys.add(rules[0].key)
        self.assertEqual(len(keys), 2)

    def test_fixture_references_validate_before_filtering(self) -> None:
        claim = Claim("case", ["optional"], flow_mode="raw_http")
        rule = Requirement(
            "example", "draft.md", 1, "terms", "SHOULD respond", fallback_key="optional", keywords=["SHOULD"]
        )
        self.assertEqual(audit([rule], [claim], Ledger(vectors={}), {}), [])
        with self.assertRaisesRegex(ValueError, "case: unknown fixture references.*optional"):
            audit([], [claim], Ledger(vectors={}), {})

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
