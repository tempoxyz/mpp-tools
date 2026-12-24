from __future__ import annotations

import unittest

from gap_report import Claim, Requirement, load_claims, requirements_from_xml
from mandatory import DRAFTS, LEDGER, Ledger, audit, rule_context, scoped_claims


class MandatoryTests(unittest.TestCase):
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

    @staticmethod
    def extract_body(body: str, *, mandatory: bool = True) -> list[Requirement]:
        xml = f'<rfc><middle><section anchor="terms">{body}</section></middle></rfc>'
        return requirements_from_xml(
            xml, "", "draft.md", "example", context_factory=rule_context if mandatory else None
        )[0]

    def test_prose_depends_on_rendered_semantics(self) -> None:
        for template, left, right in [
            ("<t>MUST pay 2{}.</t>", "<sup>3</sup>", "3"),
            ("<t>MUST use x{}.</t>", "<sub>1</sub>", "1"),
            ("<dl><dt>{}</dt><dd><t>MUST be positive.</t></dd></dl>", "amount", "period"),
            ("<t>Servers MUST verify:</t><ul><li>{}</li></ul>", "payer", "recipient"),
            ("<t>{}:</t><ol><li>MUST sign.</li></ol>", "Clients", "Servers"),
        ]:
            with self.subTest(template=template):
                before = self.extract_body(template.format(left))[0]
                after = self.extract_body(template.format(right))[0]
                self.assertEqual(before.text, after.text)
                self.assertNotEqual(before.key, after.key)

    def test_fixture_references_validate_before_filtering(self) -> None:
        claim = Claim("case", ["optional"], flow_mode="raw_http")
        rule = Requirement(
            "example", "draft.md", 1, "terms", "SHOULD respond", fallback_key="optional", keywords=["SHOULD"]
        )
        self.assertEqual(audit([rule], [claim], Ledger(vectors={}), {}), [])
        with self.assertRaisesRegex(ValueError, "case: unknown fixture references.*optional"):
            audit([], [claim], Ledger(vectors={}), {})

    def test_repeated_prose_cannot_be_cited_by_position(self) -> None:
        document = '<rfc><middle><section anchor="terms"><t>MUST pay</t><t>MUST pay</t></section></middle></rfc>'
        rules, _, _ = requirements_from_xml(document, "", "draft.md", "example", context_factory=rule_context)
        self.assertEqual(len(rules), 2)
        self.assertEqual([row["status"] for row in audit(rules, [], Ledger(vectors={}), {})], ["open", "open"])
        for rule in rules:
            with self.assertRaisesRegex(ValueError, "stable IDs"):
                audit(rules, [], Ledger(vectors={}, exemptions={rule.key: "No external signal"}), {})
            with self.assertRaisesRegex(ValueError, "stable IDs"):
                audit(
                    rules, [Claim("case", [rule.key], flow_mode="raw_http")], Ledger(vectors={"case": [rule.key]}), {}
                )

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

    TABLE = (
        "<texttable><ttcol>Field</ttcol><ttcol>Type</ttcol><ttcol>Required</ttcol><ttcol>Description</ttcol>"
        "<c>proof</c><c>string</c><c>Yes</c><c>Payment proof</c></texttable>"
    )

    def test_field_table(self) -> None:
        for answer in ("Yes", "REQUIRED", "REQUIRED for v2", "No", "OPTIONAL"):
            with self.subTest(answer=answer):
                rules = self.extract_body(self.TABLE.replace("Yes", answer))
                rows = audit(rules, [], Ledger(vectors={}), {})
                self.assertEqual(len(rows), int(answer not in {"No", "OPTIONAL"}))
        link = '<eref target="https://example.com/status">402</eref>'
        self.assertEqual(self.extract_body(self.REFERENCE.replace("402", link)), [])

    REFERENCE = (
        "<texttable><ttcol>Code</ttcol><ttcol>HTTP</ttcol><ttcol>Description</ttcol>"
        "<c>402</c><c>402</c><c>Payment requested</c></texttable>"
    )

    def test_reference_caption(self) -> None:
        ref = self.REFERENCE.replace("<texttable>", '<texttable title="HTTP status codes">')
        self.assertEqual(self.extract_body(ref), [])
        with self.assertRaisesRegex(ValueError, "unsupported mandatory table"):
            self.extract_body(ref.replace("HTTP status codes", "Clients MUST pay"))

    def test_unknown_header_tuple_is_never_reference_data(self) -> None:
        for value in ("Required.", "Yes, always", "<tt>required</tt>", "anything"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "line 42: unsupported mandatory table"):
                self.extract_body(
                    "<?line 42?><texttable><ttcol>Field</ttcol><ttcol>Status</ttcol>"
                    f"<c>proof</c><c>{value}</c></texttable>"
                )

    def test_qualified_presence_is_not_reference_data(self) -> None:
        table = self.TABLE.replace("<ttcol>Type</ttcol>", "").replace("<c>string</c>", "")
        with self.assertRaisesRegex(ValueError, "unsupported mandatory table"):
            self.extract_body(table.replace("Required", "Presence").replace("Yes", "Yes (for v2)"))

    def test_unsupported_tables_stop_at_the_source(self) -> None:
        for old, new in (
            ("Field", "Role"),
            ("<texttable>", '<texttable title="Clients MUST sign">'),
            ("<ttcol>Field", "Clients MUST sign<ttcol>Field"),
            ("</c></texttable>", "</c>Clients MUST sign</texttable>"),
            ("Required", "Presence"),
            ("Required", "Required?"),
            ("Yes", "No except when signed"),
            ("Yes", "No<t>Clients MUST sign</t>"),
            ("<c>Yes</c>", ""),
            ("<c>Yes</c>", "<tr><td>Yes</td></tr>"),
            ("texttable", "table"),
        ):
            with self.subTest(new=new), self.assertRaisesRegex(ValueError, "line 42: unsupported mandatory table"):
                self.extract_body("<?line 42?>" + self.TABLE.replace(old, new))

    def test_reject_wrapped_field_table(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported mandatory table"):
            self.extract_body(
                "<ul><li>" + self.TABLE + "</li></ul>" + '<section title="Encoding"><t>Use hex.</t></section>'
            )

    def test_changed_presence_column_is_not_a_reference_table(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported mandatory table"):
            self.extract_body("<texttable><ttcol>Flag</ttcol><c>Mandatory</c></texttable>")
        for heading, answer in (
            ("Presence", "x"),
            ("Presence", "Y (v2)"),
            ("Presence", "Y"),
            ("Mandatory?", "True"),
            ("Mandatory", "Mandatory"),
        ):
            with self.subTest(heading=heading), self.assertRaisesRegex(ValueError, "unsupported mandatory table"):
                self.extract_body(
                    f"<texttable><ttcol>Field</ttcol><ttcol>{heading}</ttcol><c>id</c><c>{answer}</c></texttable>"
                )
        for heading, answer in (("Presence", "Y"), ("Mandatory", "Mandatory"), ("Flag", "Required for v2")):
            with self.subTest(heading=heading), self.assertRaisesRegex(ValueError, "unsupported mandatory table"):
                self.extract_body(self.TABLE.replace("Required", heading).replace("Yes", answer))

    def test_link_to_prose_depends_on_its_field_table(self) -> None:
        for target in (
            '<list anchor="fields"><t>Use the fields below.</t></list>',
            '<spanx anchor="fields">Below</spanx>',
        ):
            body = (
                '<t>Clients MUST use <xref target="fields"/>.</t></section><section anchor="details">'
                f"<t>{target}</t>" + self.TABLE
            )
            self.assertNotEqual(self.extract_body(body)[0].key, self.extract_body(body.replace("proof", "id"))[0].key)

    def test_field_key_depends_on_nested_section(self) -> None:
        body = (
            self.TABLE.replace("Payment proof", "See Encoding below")
            + '<section title="Encoding"><t>Use base64.</t></section>'
        )
        self.assertNotEqual(self.extract_body(body)[0].key, self.extract_body(body.replace("base64", "hex"))[0].key)

    def test_field_key_depends_on_following_reference_table(self) -> None:
        body = self.TABLE + self.REFERENCE.replace("Payment requested", "base64")
        self.assertNotEqual(self.extract_body(body)[0].key, self.extract_body(body.replace("base64", "hex"))[0].key)

    def test_table_change_rejects_old_ledger_key(self) -> None:
        body = self.TABLE
        key = self.extract_body(body)[0].key
        changed = self.extract_body(body.replace("proof", "payload"))
        with self.assertRaisesRegex(ValueError, "unknown fixture references"):
            audit(changed, [Claim("case", [key], operation="challenge.parse")], Ledger(vectors={"case": [key]}), {})
