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
            Claim("mixed", ["req-core-001", "req-evm-charge-001", "req-transport-mcp-002"]),
            Claim("other", ["req-tempo-subscription-001"]),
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

    def test_tables_keep_field_names_and_ignore_literals(self) -> None:
        for table in [
            "<texttable><ttcol>Field</ttcol><ttcol>Rule</ttcol><c>amount</c><c>REQUIRED</c><c>note</c><c><tt>MUST</tt></c></texttable>",
            "<table><tbody><tr><td>amount</td><td>REQUIRED</td></tr><tr><td>note</td><td><tt>MUST</tt></td></tr></tbody></table>",
        ]:
            xml = f'<rfc><middle><section anchor="terms">{table}</section></middle></rfc>'
            rules, _, count = requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)
            self.assertEqual(count, 1)
            self.assertEqual([r.text for r in rules], ["amount | REQUIRED"])
            self.assertTrue(rules[0].key.startswith("example#terms:table:"))
            self.assertFalse(requirements_from_xml(xml, "", "draft.md", "example")[0])

    def test_table_anchors_distinguish_repeated_fields(self) -> None:
        def extract(*names: str) -> list[Requirement]:
            tables = "".join(
                f'<texttable anchor="{name}"><ttcol>Field</ttcol><c>amount REQUIRED</c></texttable>' for name in names
            )
            xml = f'<rfc><middle><section anchor="terms">{tables}</section></middle></rfc>'
            return requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0]

        first, second = extract("offer", "credential")
        self.assertNotEqual(first.key, second.key)
        self.assertEqual(extract("credential")[0].key, second.key)
        ledger = Ledger(vectors={"case": [first.key]})
        claim = Claim("case", [first.key], flow_mode="raw_http")
        rows = audit([first, second], [claim], ledger, {})
        self.assertEqual([r["status"] for r in rows], ["claimed", "open"])
        with self.assertRaisesRegex(ValueError, "unknown fixture references"):
            audit([second], [claim], ledger, {})

    def test_identical_row_under_different_headers_loses_claim(self) -> None:
        for template in (
            '<texttable title="Offer"><ttcol>Field</ttcol><ttcol>Client</ttcol><c>amount</c><c>REQUIRED</c></texttable>',
            "<table><name>Offer</name><thead><tr><th>Field</th><th>Client</th></tr></thead>"
            "<tbody><tr><td>amount</td><td>REQUIRED</td></tr></tbody></table>",
        ):

            def extract(table: str) -> Requirement:
                xml = f'<rfc><middle><section anchor="terms">{table}</section></middle></rfc>'
                return requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0][0]

            original = extract(template)
            for changed in (template.replace("Client", "Server"), template.replace("Offer", "Receipt")):
                revised = extract(changed)
                self.assertEqual(original.text, revised.text)
                self.assertNotEqual(original.key, revised.key)
                claim = Claim("case", [original.key], flow_mode="raw_http")
                with self.assertRaisesRegex(ValueError, "unknown fixture references"):
                    audit([revised], [claim], Ledger(vectors={"case": [original.key]}), {})

    def test_changed_link_and_inherited_cell_invalidate_claim(self) -> None:
        for template in (
            '<t>Clients MUST use <xref target="spec" section="{}"/>.</t>',
            '<t>Clients MUST use <xref target="spec" section="{}">this procedure</xref>.</t>',
            '<t>Clients MUST use <xref target="{}">this procedure</xref>.</t>',
            '<t>Clients MUST use <eref target="https://example.com/{}">this procedure</eref>.</t>',
            '<table><tbody><tr><td rowspan="2">{}</td><td>optional</td></tr>'
            "<tr><td>amount REQUIRED</td></tr></tbody></table>",
        ):

            def extract(value: str, template: str = template) -> Requirement:
                xml = f'<rfc><middle><section anchor="terms">{template.format(value)}</section></middle></rfc>'
                return requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0][0]

            before, after = extract("one"), extract("two")
            if template.startswith("<table"):
                self.assertEqual((before.text, after.text), ("one | amount REQUIRED", "two | amount REQUIRED"))
            else:
                self.assertEqual(before.text, after.text)
            self.assertNotEqual(before.key, after.key)
            claim = Claim("case", [before.key], flow_mode="raw_http")
            with self.assertRaisesRegex(ValueError, "unknown fixture references"):
                audit([after], [claim], Ledger(vectors={"case": [before.key]}), {})

    def test_moving_link_or_row_between_groups_invalidates_mapping(self) -> None:
        def extract(body: str) -> Requirement:
            xml = f'<rfc><middle><section anchor="terms">{body}</section></middle></rfc>'
            return requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0][0]

        linked = '<xref target="spec">terms</xref>'
        groups = (
            '<table><tbody><tr><th rowspan="2">Client</th><td>id</td></tr><tr><td>{}</td></tr>'
            '<tr><th rowspan="2">Server</th><td>id</td></tr><tr><td>{}</td></tr></tbody></table>'
        )
        for before, after in (
            (f"<t>MUST use {linked} not terms.</t>", f"<t>MUST use terms not {linked}.</t>"),
            (groups.format("amount REQUIRED", "optional"), groups.format("optional", "amount REQUIRED")),
        ):
            original, changed = extract(before), extract(after)
            if before.startswith("<table"):
                self.assertEqual(
                    (original.text, changed.text), ("Client | amount REQUIRED", "Server | amount REQUIRED")
                )
            else:
                self.assertEqual(original.text, changed.text)
            self.assertNotEqual(original.key, changed.key)

    def test_table_context_invalidates_unchanged_row(self) -> None:
        def extract(body: str) -> Requirement:
            xml = f'<rfc><middle><section anchor="terms">{body}</section></middle></rfc>'
            return requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0][0]

        legacy = "<texttable><preamble>{}</preamble><ttcol>Field</ttcol><c>amount REQUIRED</c></texttable>"
        grouped = (
            '<table><tbody><tr><td colspan="2">Client</td></tr><tr><td>amount</td><td>{}</td></tr></tbody>'
            '<tbody><tr><td colspan="2">Server</td></tr><tr><td>amount</td><td>{}</td></tr></tbody></table>'
        )
        for old, new in (
            (legacy.format("Client"), legacy.format("Server")),
            (grouped.format("REQUIRED", "optional"), grouped.format("optional", "REQUIRED")),
        ):
            with self.subTest(original=old):
                before, after = extract(old), extract(new)
                self.assertEqual(before.text, after.text)
                self.assertNotEqual(before.key, after.key)
                claim = Claim("case", [before.key], flow_mode="raw_http")
                with self.assertRaisesRegex(ValueError, "unknown fixture references"):
                    audit([after], [claim], Ledger(vectors={"case": [before.key]}), {})

    def test_document_level_table_qualifiers(self) -> None:
        table = "<table><tbody><tr><td>id REQUIRED</td></tr></tbody></table>"
        for wrapper in ("<middle>{}</middle>", "<back>{}</back>", "{}"):
            for body in ("<t>For {} only.</t>" + table, table + "<t>For {} only.</t>"):
                with self.subTest(wrapper=wrapper, body=body):
                    keys = set()
                    for role in ("clients", "servers"):
                        xml = "<rfc>" + wrapper.format(body.format(role)) + "</rfc>"
                        rows, _, _ = requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)
                        self.assertEqual(len(rows), 1)
                        keys.add(rows[0].key)
                    self.assertEqual(len(keys), 2)

    def test_trailing_qualifier_invalidates_row_claim(self) -> None:
        table = "<table><tbody><tr><td>id REQUIRED</td></tr></tbody></table>"
        for template in (
            table + "<t>For {} only.</t>",
            "<t>" + table + "For {} only.</t>",
            "<section>" + table + "</section><t>For {} only.</t>",
        ):
            original = self.extract_body(template.format("clients"))[0]
            revised = self.extract_body(template.format("servers"))
            self.assertEqual(original.text, revised[0].text)
            with self.assertRaisesRegex(ValueError, "unknown fixture references"):
                audit(revised, [Claim("case", [original.key], flow_mode="raw_http")], Ledger(vectors={}), {})

    def test_table_keys_bind_enclosing_scope(self) -> None:
        def extract(heading: str, introduction: str, group: str) -> Requirement:
            xml = (
                f'<rfc><middle><section anchor="actors"><name>{group}</name>'
                f'<section anchor="terms" title="{heading}"><t>{introduction}</t>'
                "<table><tbody><tr><td>amount REQUIRED</td></tr></tbody></table>"
                "</section></section></middle></rfc>"
            )
            return requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0][0]

        before = extract("Request", "For clients", "Charge")
        for after in (
            extract("Response", "For clients", "Charge"),
            extract("Request", "For servers", "Charge"),
            extract("Request", "For clients", "Session"),
        ):
            with self.subTest(key=after.key):
                self.assertEqual(before.text, after.text)
                self.assertNotEqual(before.key, after.key)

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

    def test_inherited_cells_in_distinct_columns_do_not_share_a_claim(self) -> None:
        body = (
            '<table><tbody><tr><td rowspan="2">REQUIRED</td><td>first</td></tr>'
            '<tr><td>amount</td></tr><tr><td>second</td><td rowspan="2">REQUIRED</td></tr>'
            "<tr><td>amount</td></tr></tbody></table>"
        )
        rows = [r for r in self.extract_body(body) if "amount" in r.text]
        self.assertEqual(len(rows), 2)
        claim = Claim("case", [rows[0].key], flow_mode="raw_http")
        mapped = audit(rows, [claim], Ledger(vectors={"case": [rows[0].key]}), {})
        self.assertEqual([row["status"] for row in mapped], ["claimed", "open"])

    def test_figure_prose_not_artwork(self) -> None:
        body = (
            "<figure><preamble>Clients MUST sign.</preamble><artwork>MUST ignore</artwork>"
            "<postamble>Servers SHALL verify.</postamble></figure>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["Clients MUST sign.", "Servers SHALL verify."])
        self.assertFalse(self.extract_body(body, mandatory=False))

    def test_figure_prose_inside_table_cell(self) -> None:
        table = (
            "<table><tbody><tr><td>proof</td><td><figure><name>SHALL NOT count</name>"
            "<preamble>Clients MUST sign.</preamble><artwork>MUST NOT count</artwork>"
            "<postamble>Servers SHALL verify.</postamble></figure></td></tr></tbody></table>"
        )
        rows = self.extract_body(table)
        self.assertEqual([r.text for r in rows], ["proof | Clients MUST sign. Servers SHALL verify."])
        self.assertEqual(rows[0].keywords, ["MUST", "SHALL"])
        self.assertFalse(self.extract_body(table.replace("MUST sign", "sign").replace("SHALL verify", "verify")))
        self.assertFalse(self.extract_body(table, mandatory=False))

    def test_source_positions_do_not_change_claims(self) -> None:
        body = (
            '<t>Introduction</t><section anchor="nested"><?line {0}?><t>MUST sign.</t>'
            "<table><tbody><tr><td><?line {0}?>amount REQUIRED</td></tr></tbody></table></section>"
        )
        before, after = ([r.key for r in self.extract_body(body.format(n))] for n in (6, 90))
        self.assertEqual(len(before), 2)
        self.assertEqual(before, after)

    def test_line_markers_do_not_split_table_lead_in(self) -> None:
        table = "<table><tbody><tr><td>id REQUIRED</td></tr></tbody></table>"
        for prefix in ("", "<em>For</em>"):
            original = self.extract_body(f"<t>{prefix} clients:{table}</t>")[0]
            for lead in ("<?line 10?> clients:", " cli<?line 10?>ents:"):
                self.assertEqual(self.extract_body(f"<t>{prefix}{lead}{table}</t>")[0].key, original.key)

    def test_qualifier_after_inline_element_changes_table_key(self) -> None:
        table = "<table><tbody><tr><td>id REQUIRED</td></tr></tbody></table>"
        for prefix in ("<em>For</em>", "<?line 10?>"):
            first = self.extract_body(f"<t>{prefix} clients:{table}</t>")[0]
            second = self.extract_body(f"<t>{prefix} servers:{table}</t>")[0]
            self.assertNotEqual(first.key, second.key)

    def test_fragmented_runs_preserve_keys_and_link_targets(self) -> None:
        def key(marker: str, target: str) -> str:
            text = marker.join(["fragment"] * 2000)
            body = f'<t>Clients MUST {text}<xref target="{target}">follow</xref>{text}</t>'
            return self.extract_body(body)[0].key

        original = key("", "first")
        self.assertEqual(original, key("<?line 3?>", "first"))
        self.assertNotEqual(original, key("<?line 3?>", "second"))

    def test_nested_cell_lists_in_both_reports(self) -> None:
        nested = "<ul><li>" * 1100 + "<t>MUST sign</t>" + "</li></ul>" * 1100
        xml = f"<rfc><middle><table><tbody><tr><td>{nested}</td></tr></tbody></table></middle></rfc>"
        for mandatory in (False, True):
            rules, _, count = requirements_from_xml(
                xml, "", "draft.md", "example", context_factory=rule_context if mandatory else None
            )
            self.assertEqual(count, 1)
            self.assertEqual([r.text for r in rules], ["MUST sign"] if mandatory else [])

    def test_qualified_affirmative_in_presence_column(self) -> None:
        for tag in ("th", "td"):
            body = (
                "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                f"<tbody><tr><td>id</td><{tag}>yes if signed</{tag}></tr>"
                "<tr><td>memo</td><td>no</td></tr></tbody></table>"
            )
            self.assertEqual([r.text for r in self.extract_body(body)], ["id | yes if signed"])

    def test_condition_with_advice_still_requires_the_field(self) -> None:
        for label in ("MAY", "SHOULD"):
            body = (
                "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                f"<tbody><tr><td>proof</td><td>only when signed; clients {label} retain it</td></tr>"
                "<tr><td>memo</td><td>no</td></tr></tbody></table>"
            )
            with self.subTest(label=label):
                (rule,) = self.extract_body(body)
                self.assertCountEqual(rule.keywords, ["REQUIRED", label])

    def test_qualified_negative_does_not_promote_optional_rows(self) -> None:
        for negative in (
            "no if signed",
            "false when signed",
            "<tt>no</tt> for guests",
            "optional for clients",
            "N/A for guests",
            "N/A in this version",
            "<tt>not required</tt>",
            "<tt>NOT STRICTLY REQUIRED</tt>",
            "<tt>not mandatory</tt>",
            "<tt>-</tt>",
            "<tt>\u2013</tt>",
            "<tt>—</tt>",
            "No in this version",
            "optional under legacy rules",
            "not applicable (read-only)",
            "<tt>N/A</tt> when unsigned",
            "N/A: legacy only",
            "None for anonymous users",
        ):
            with self.subTest(negative=negative):
                for body in (
                    "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                    "<tbody><tr><td>id</td><td>yes</td></tr>"
                    f"<tr><td>memo</td><td>{negative}</td></tr>"
                    "<tr><td>hint</td><td>no</td></tr></tbody></table>",
                    "<texttable><ttcol>Field</ttcol><ttcol>REQUIRED</ttcol>"
                    f"<c>id</c><c>yes</c><c>memo</c><c>{negative}</c><c>hint</c><c>no</c></texttable>",
                ):
                    self.assertEqual([r.text for r in self.extract_body(body)], ["id | yes"])

    def test_permissive_exception_does_not_require_a_field(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
            "<tbody><tr><td>id</td><td>yes</td></tr>"
            "<tr><td>memo</td><td>No, except a client MAY send a hint</td></tr></tbody></table>"
        )
        self.assertEqual([r.keywords for r in self.extract_body(body)], [["REQUIRED"], ["MAY"]])

    def test_advice_after_an_exception_is_not_its_condition(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
            "<tbody><tr><td>id</td><td>yes</td></tr>"
            "<tr><td>memo</td><td>No, except clients SHOULD include a memo</td></tr>"
            "<tr><td>proof</td><td>No unless signed, in which case clients MAY cache it</td></tr>"
            "<tr><td>tag</td><td>No except clients MAY omit it unless signed</td></tr>"
            "<tr><td>hint</td><td>No unless signed except clients MAY omit it</td></tr>"
            "</tbody></table>"
        )
        rows = self.extract_body(body)
        self.assertEqual([r.text.split(" | ")[0] for r in rows if "REQUIRED" in r.keywords], ["id", "proof", "tag"])

    def test_unknown_presence_only_affects_its_own_row(self) -> None:
        for note, required in (
            ("no (this field is optional)", False),
            ("No. Required fields are listed separately.", False),
            ("No; mandatory fields appear below.", False),
            ("No. Required for signed requests.", True),
            ("false (for guests)", False),
            ("no (unless signed)", True),
            ("no (yes for members)", True),
            ("see conditions", True),
        ):
            for body in (
                "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                "<tbody><tr><td>id</td><td>yes</td></tr>"
                f"<tr><td>proof</td><td>{note}</td></tr>"
                "<tr><td>memo</td><td>no</td></tr></tbody></table>",
                "<texttable><ttcol>Field</ttcol><ttcol>REQUIRED</ttcol>"
                f"<c>id</c><c>yes</c><c>proof</c><c>{note}</c><c>memo</c><c>no</c></texttable>",
            ):
                with self.subTest(body=body):
                    expected = ["id | yes"] + ([f"proof | {note}"] if required else [])
                    self.assertEqual([r.text for r in self.extract_body(body)], expected)

    def test_unless_exception_is_a_conditional_requirement(self) -> None:
        for negative in ("no", "false", "optional", "not required"):
            value = f"<tt>{negative}</tt> unless signed"
            for body in (
                "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                f"<tbody><tr><td>proof</td><td>{value}</td></tr>"
                "<tr><td>memo</td><td>no</td></tr></tbody></table>",
                "<texttable><ttcol>Field</ttcol><ttcol>REQUIRED</ttcol>"
                f"<c>proof</c><c>{value}</c><c>memo</c><c>no</c></texttable>",
            ):
                with self.subTest(body=body):
                    rules = self.extract_body(body)
                    self.assertEqual([r.text for r in rules], [f"proof | `{negative}` unless signed"])
                    self.assertEqual(rules[0].keywords, ["REQUIRED"])

    def test_later_affirmative_branch_is_a_conditional_requirement(self) -> None:
        for clause in (
            "no for guests; yes for members",
            "no for guests; yes only for members",
            "no in v1; yes in v2",
            "no in v1; yes only in v2",
            "no for guests; yes (if signed)",
            "no, but yes(when renewed)",
            "no for guests; for members it is required",
            "optional when signed; if unsigned it is mandatory",
            "N/A for guests; yes for members",
            "not applicable unless signed",
            "optional when public, required when private",
            "false if anonymous but true if signed",
            "No, except for signed requests",
            "No, except for proxies that MAY cache responses",
            "optional (except when renewed)",
            "false for guests except administrators",
        ):
            value = clause
            for body in (
                "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                f"<tbody><tr><td>proof</td><td>{value}</td></tr>"
                "<tr><td>memo</td><td>no</td></tr></tbody></table>",
                "<texttable><ttcol>Field</ttcol><ttcol>REQUIRED</ttcol>"
                f"<c>proof</c><c>{value}</c><c>memo</c><c>no</c></texttable>",
            ):
                with self.subTest(body=body):
                    rules = self.extract_body(body)
                    self.assertEqual([r.text for r in rules], [f"proof | {clause}"])
                    self.assertEqual(rules[0].keywords, ["MAY", "REQUIRED"] if "MAY" in clause else ["REQUIRED"])

    def test_punctuated_presence_in_body_headers(self) -> None:
        for positive, negative in (
            ("yes, if signed", "no, if signed"),
            ("true: for members", "false: for members"),
            ("required — when signed", "optional — when signed"),
            ("no; yes for members", "no."),
            ("no, unless signed", "no (optional)"),
            ("no except for members", "no for guests"),
        ):
            with self.subTest(positive=positive):
                body = (
                    "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                    f"<tbody><tr><td>proof</td><th>{positive}</th></tr>"
                    f"<tr><td>note</td><td>{negative}</td></tr>"
                    "<tr><td>memo</td><td>no</td></tr></tbody></table>"
                )
                self.assertEqual([r.text for r in self.extract_body(body)], [f"proof | {positive}"])

    def test_formatted_qualified_presence(self) -> None:
        for tag in ("td", "th"):
            for word in ("yes", "true", "required"):
                body = (
                    "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                    f"<tbody><tr><td>id</td><{tag}><tt>{word}</tt> if <tt>signed</tt></{tag}></tr>"
                    "<tr><td>memo</td><td>no</td></tr></tbody></table>"
                )
                self.assertEqual([r.text for r in self.extract_body(body)], [f"id | `{word}` if `signed`"])

    def test_required_column_is_not_a_rule_for_optional_fields(self) -> None:
        for body in (
            "<texttable><ttcol>Field</ttcol><ttcol>REQUIRED</ttcol><c>id</c><c>yes</c><c>note</c><c>no</c></texttable>",
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead><tbody>"
            "<tr><td>id</td><td>yes</td></tr><tr><td>note</td><td>OPTIONAL</td></tr></tbody></table>",
        ):
            rules = self.extract_body(body)
            self.assertEqual([r.text for r in rules if "REQUIRED" in r.keywords], ["id | yes"])

    def test_presence_caption_prose(self) -> None:
        table = (
            "<table><thead><tr><th>Parameter</th><th>REQUIRED (servers MUST log requests)</th></tr></thead>"
            "<tbody><tr><td>memo</td><td>No</td></tr></tbody></table>"
        )
        self.assertIn(("memo | No", ["MUST"]), [(r.text, r.keywords) for r in self.extract_body(table)])

    def test_question_with_only_permissive_answers(self) -> None:
        table = (
            "<table><thead><tr><th>Field</th><th>REQUIRED?</th></tr></thead>"
            "<tbody><tr><td>memo</td><td>Clients MAY send it</td></tr></tbody></table>"
        )
        self.assertEqual([r.keywords for r in self.extract_body(table)], [["MAY"]])

    def test_unmarked_parameter_caption(self) -> None:
        table = (
            "<table><tbody><tr><td>Parameter</td><td>REQUIRED</td></tr>"
            "<tr><td>proof</td><td>Yes if signed</td></tr><tr><td>memo</td><td>No</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(table)], ["proof | Yes if signed"])

    def test_single_presence_heading(self) -> None:
        for body in (
            "<table><thead><tr><th>REQUIRED</th></tr></thead>"
            "<tbody><tr><td>yes</td></tr><tr><td>no</td></tr></tbody></table>",
            "<texttable><ttcol>REQUIRED</ttcol><c>yes</c><c>no</c></texttable>",
        ):
            with self.subTest(body=body):
                self.assertEqual([r.text for r in self.extract_body(body)], ["yes"])

    def test_footer_boolean_cannot_turn_a_field_into_a_caption(self) -> None:
        body = (
            "<table><tbody><tr><td>Field</td><td>REQUIRED</td></tr><tr><td>memo</td><td>optional</td></tr></tbody>"
            "<tfoot><tr><td>Complete</td><td>yes</td></tr></tfoot></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["Field | REQUIRED"])

    def test_unmarked_caption_with_qualified_booleans(self) -> None:
        for yes, no in (("yes.", "no."), ("true if signed", "false for guests"), ("Yes, if signed", "No (optional)")):
            body = (
                "<table><tbody><tr><td>Field</td><td>REQUIRED</td></tr>"
                f"<tr><td>proof</td><td>{yes}</td></tr>"
                f"<tr><td>memo</td><td>{no}</td></tr></tbody></table>"
            )
            with self.subTest(yes=yes):
                self.assertEqual([r.text for r in self.extract_body(body)], [f"proof | {yes}"])

    def test_unmarked_caption_with_code_booleans(self) -> None:
        body = (
            "<table><tbody><tr><td>Field</td><td>REQUIRED</td></tr>"
            "<tr><td>proof</td><td><tt>yes</tt></td></tr>"
            "<tr><td>memo</td><td><tt>no</tt></td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["proof | `yes`"])

    def test_body_caption_uses_logical_columns(self) -> None:
        for caption, field, expected in (
            ("<th>Header</th><th>REQUIRED</th>", "<td>proof</td>", "proof | yes"),
            ('<td colspan="2">Field</td><td>REQUIRED</td>', "<td>proof</td><td>string</td>", "proof | string | yes"),
            ('<td>Field</td><td colspan="2">REQUIRED</td>', '<td colspan="2">proof</td>', "proof | yes"),
        ):
            optional = field.replace("proof", "memo")
            body = (
                f"<table><tbody><tr>{caption}</tr><tr>{field}<td>yes</td></tr>"
                f"<tr>{optional}<td>no</td></tr></tbody></table>"
            )
            with self.subTest(caption=caption):
                self.assertEqual([r.text for r in self.extract_body(body)], [expected])

    def test_presence_header_in_body_without_thead(self) -> None:
        for tag in ("th", "td"):
            body = (
                f"<table><tbody><tr><{tag}>Field</{tag}><{tag}>REQUIRED</{tag}></tr>"
                "<tr><td>id</td><td>yes</td></tr><tr><td>note</td><td>no</td></tr></tbody></table>"
            )
            self.assertEqual([r.text for r in self.extract_body(body)], ["id | yes"])

    def test_first_required_data_cell_is_not_a_header(self) -> None:
        body = (
            "<table><tbody><tr><td>amount</td><td>REQUIRED</td></tr><tr><td>note</td><td>no</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["amount | REQUIRED"])

    def test_inline_presence_tokens_do_not_promote_optional_rows(self) -> None:
        for body in (
            "<texttable><ttcol>Field</ttcol><ttcol>REQUIRED</ttcol>"
            "<c>id</c><c><tt>yes</tt></c><c>note</c><c>no</c></texttable>",
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead><tbody>"
            "<tr><td>id</td><th><tt>yes</tt></th></tr>"
            "<tr><td>note</td><td><t><tt>false</tt></t></td></tr></tbody></table>",
        ):
            rules = self.extract_body(body)
            self.assertEqual([r.text for r in rules], ["id | `yes`"])
            self.assertEqual(rules[0].keywords, ["REQUIRED"])

    def test_required_column_uses_row_group_not_cell_tag(self) -> None:
        for heading in ("td", "th"):
            body = (
                f"<table><thead><tr><th>Field</th><{heading}>REQUIRED</{heading}></tr></thead>"
                "<tbody><tr><th>id</th><th>yes</th></tr>"
                "<tr><td>note</td><td>no</td></tr></tbody></table>"
            )
            self.assertEqual([r.text for r in self.extract_body(body)], ["id | yes"])

    def test_equal_labels_in_one_section_have_independent_targets(self) -> None:
        first, second = self.extract_body(
            '<t>Clients MUST follow <xref target="open">the procedure</xref>.</t>'
            '<t>Clients MUST follow <xref target="close">the procedure</xref>.</t>'
        )
        self.assertEqual(first.text, second.text)
        rows = audit([first, second], [Claim("case", [first.key], flow_mode="raw_http")], Ledger(vectors={}), {})
        self.assertEqual([row["status"] for row in rows], ["claimed", "open"])

    def test_trailing_parent_qualifier_invalidates_nested_prose(self) -> None:
        body = "<section><t>Clients MUST sign.</t></section><t>Only for {}.</t>"
        original = self.extract_body(body.format("charges"))[0]
        revised = self.extract_body(body.format("subscriptions"))
        with self.assertRaisesRegex(ValueError, "unknown fixture references"):
            audit(revised, [Claim("case", [original.key], flow_mode="raw_http")], Ledger(vectors={}), {})

    def test_fragment_link_tracks_local_content(self) -> None:
        for target in ("#validation", "#valid%61tion", "#validation%20rules"):
            anchor = "validation rules" if "%20" in target else "validation"
            body = (
                f'<section anchor="use"><t>Clients MUST follow <eref target="{target}">rules</eref>.</t></section>'
                f'<section anchor="{anchor}"><t>{{}}</t></section>'
            )
            with self.subTest(target=target):
                self.assertNotEqual(
                    self.extract_body(body.format("one"))[0].key, self.extract_body(body.format("two"))[0].key
                )

    def test_nested_legacy_prose_visits_inner_table_once(self) -> None:
        for tag in ("preamble", "postamble"):
            body = (
                f"<table><tbody><tr><td><texttable><{tag}>"
                "<table><tbody><tr><td>proof REQUIRED</td></tr></tbody></table>"
                f"</{tag}><ttcol>Field</ttcol><c>memo</c></texttable></td></tr></tbody></table>"
            )
            self.assertEqual([r.text for r in self.extract_body(body)], ["proof REQUIRED"])

    def test_intro_and_notes_are_not_presence_answers(self) -> None:
        for intro in ("", "<tr><td>Group</td><td>Parameters</td></tr>"):
            with self.subTest(intro=intro):
                body = (
                    f"<table><tbody>{intro}<tr><th>Field</th><th>REQUIRED</th></tr>"
                    "<tr><td>proof</td><td>yes</td></tr>"
                    "<tr><td>memo</td><td><t>No</t><t>This field is deprecated.</t></td></tr></tbody></table>"
                )
                self.assertEqual([r.text for r in self.extract_body(body)], ["proof | yes"])

    def test_divider_before_presence_heading(self) -> None:
        body = (
            '<table><tbody><tr><td colspan="2">Parameters</td></tr>'
            "<tr><th>Field</th><th>REQUIRED</th></tr>"
            "<tr><td>proof</td><td>yes</td></tr><tr><td>memo</td><td>no</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["proof | yes"])

    def test_footer_does_not_inherit_normative_heading(self) -> None:
        body = (
            "<table><thead><tr><th>Clients MUST send</th></tr></thead>"
            "<tbody><tr><td>proof</td></tr></tbody>"
            "<tfoot><tr><td>Total: one</td></tr><tr><td>Servers MUST check.</td></tr></tfoot></table>"
        )
        self.assertEqual(
            [r.text for r in self.extract_body(body)], ["Clients MUST send", "proof", "Servers MUST check."]
        )

    def test_qualifier_links_invalidate_downstream_claims(self) -> None:
        for qualifier in ('<xref target="terms2"/>', '<eref target="#terms2">terms</eref>'):
            body = (
                '<section anchor="use"><t>Clients MUST apply <xref target="limit"/>.</t></section>'
                f'<section anchor="scope"><t>Subject to {qualifier}.</t>'
                '<section anchor="limit"><t>One request.</t></section></section>'
                '<section anchor="terms2"><t>{}</t></section>'
            )
            with self.subTest(qualifier=qualifier):
                self.assertNotEqual(
                    self.extract_body(body.format("one"))[0].key, self.extract_body(body.format("two"))[0].key
                )

    def test_legacy_rows_do_not_absorb_nested_cells(self) -> None:
        body = (
            "<texttable><ttcol>Field</ttcol><ttcol>Rule</ttcol>"
            "<c>outer<texttable><ttcol>Nested</ttcol><c>proof REQUIRED</c></texttable></c>"
            "<c>REQUIRED</c><c>memo</c><c>optional</c></texttable>"
        )
        self.assertCountEqual([r.text for r in self.extract_body(body)], ["outer | REQUIRED", "proof REQUIRED"])

    def test_field_named_field_is_not_a_boolean_header(self) -> None:
        for tag in ("td", "th"):
            body = (
                f"<table><tbody><tr><{tag}>Field</{tag}><td>REQUIRED</td></tr>"
                "<tr><td>memo</td><td>optional</td></tr></tbody></table>"
            )
            with self.subTest(tag=tag):
                self.assertEqual([r.text for r in self.extract_body(body)], ["Field | REQUIRED"])

    def test_transitive_links_include_cycles_and_their_exits(self) -> None:
        body = (
            '<section anchor="use"><t>Clients MUST use <xref target="policy"/>.</t></section>'
            '<section anchor="policy"><t>See <eref target="#terms2">terms</eref>.</t></section>'
            '<section anchor="terms2"><t>See <xref target="policy"/> and <xref target="limit"/>.</t></section>'
            '<section anchor="limit"><t>{}</t></section>'
        )
        self.assertNotEqual(self.extract_body(body.format("one"))[0].key, self.extract_body(body.format("two"))[0].key)

    def test_linked_anchor_must_be_unique(self) -> None:
        body = (
            '<t>Clients MUST use <xref target="policy"/>.</t>'
            '<section anchor="policy"><t>New</t></section><section anchor="policy"><t>Old</t></section>'
        )
        with self.assertRaisesRegex(ValueError, "duplicate.*policy"):
            self.extract_body(body)

    def test_body_captions_keep_table_wide_instructions(self) -> None:
        body = (
            '<table><thead><tr><th colspan="2">Clients MUST validate</th></tr></thead>'
            "<tbody><tr><th>Field</th><th>REQUIRED</th></tr>"
            "<tr><td>id</td><td>yes</td></tr><tr><td>note</td><td>no</td></tr></tbody></table>"
        )
        self.assertEqual([r.keywords for r in self.extract_body(body)], [["MUST"], ["MUST", "REQUIRED"], ["MUST"]])

    def test_data_field_does_not_reset_explicit_layout(self) -> None:
        for separator in ("", "</tbody><tbody>"):
            for field in ("name", "field", "parameter", "property", "Field"):
                with self.subTest(field=field, separator=separator):
                    body = (
                        "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                        f"<tbody><tr><td>id</td><td>yes</td></tr>{separator}"
                        f"<tr><td>{field}</td><td>REQUIRED</td></tr>"
                        "<tr><td>proof</td><td>yes</td></tr><tr><td>memo</td><td>no</td></tr></tbody></table>"
                    )
                    self.assertEqual(
                        [r.text for r in self.extract_body(body)], ["id | yes", f"{field} | REQUIRED", "proof | yes"]
                    )

    def test_pre_caption_boolean_is_not_an_answer(self) -> None:
        body = "<table><tbody><tr><td>memo</td><td>No</td></tr><tr><td>Field</td><td>REQUIRED</td></tr><tr><td>extra</td><td>optional</td></tr></tbody></table>"
        self.assertEqual([r.text for r in self.extract_body(body)], ["Field | REQUIRED"])

    def test_divider_is_not_a_presence_answer(self) -> None:
        for tag in ("th", "td"):
            body = (
                "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead><tbody>"
                f'<tr><{tag} colspan="2">Required</{tag}></tr>'
                "<tr><td>id</td><td>yes</td></tr><tr><td>memo</td><td>no</td></tr></tbody></table>"
            )
            self.assertEqual([r.text for r in self.extract_body(body)], ["id | yes"])

    def test_report_explains_inherited_obligations(self) -> None:
        body = "<table><thead><tr><th>Clients MUST send</th></tr></thead><tbody><tr><td>proof</td></tr></tbody></table>"
        report = audit(self.extract_body(body), [], Ledger(vectors={}), {})
        self.assertEqual(report[1].get("heading"), "Clients MUST send")

    def test_rowspan_survives_a_new_caption_inside_a_body(self) -> None:
        body = (
            '<table><tbody><tr><td rowspan="3">Clients MUST send</td><td>id</td></tr>'
            "<tr><th>Field</th><th>REQUIRED</th></tr>"
            "<tr><td>proof</td><td>no</td></tr></tbody></table>"
        )
        self.assertEqual(
            [r.text for r in self.extract_body(body)],
            ["Clients MUST send | id", "Clients MUST send | Field | REQUIRED", "Clients MUST send | proof | no"],
        )

    def test_presence_rowspan_ends_at_a_replacement_caption(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
            '<tbody><tr><td>proof</td><td rowspan="4">yes</td></tr>'
            "<tr><td>second</td></tr>"
            "<tr><th>Field</th><th>REQUIRED</th></tr>"
            "<tr><td>memo</td><td>no</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["proof | yes", "yes | second"])

    def test_merged_answer_with_inherited_trailing_field(self) -> None:
        body = (
            '<table><thead><tr><th colspan="2">REQUIRED</th><th>Field</th></tr></thead>'
            '<tbody><tr><td>no</td><td>no</td><td rowspan="2">proof</td></tr>'
            '<tr><td colspan="2">yes</td></tr></tbody></table>'
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["proof | yes"])

    def test_marked_answer_does_not_replace_a_data_field(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
            "<tbody><tr><td>id</td><td>yes</td></tr><tr><td>name</td><th>REQUIRED</th></tr>"
            "<tr><th>proof</th><th>On renewal</th></tr><tr><td>memo</td><td>no</td></tr></tbody></table>"
        )
        self.assertEqual(
            [r.text for r in self.extract_body(body)], ["id | yes", "name | REQUIRED", "proof | On renewal"]
        )

    def test_header_styled_field_name_is_still_data(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
            "<tbody><tr><th>name</th><th>REQUIRED</th></tr>"
            "<tr><td>memo</td><td>no</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["name | REQUIRED"])

    def test_replacement_heading_can_use_a_draft_specific_name(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
            "<tbody><tr><td>id</td><td>yes</td></tr>"
            "<tr><th>REQUIRED</th><th>Extension</th></tr>"
            "<tr><td>yes</td><td>proof</td></tr><tr><td>no</td><td>memo</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["id | yes", "yes | proof"])

    def test_question_with_only_conditional_answers(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED?</th></tr></thead>"
            "<tbody><tr><td>proof</td><td>only when signed</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["proof | only when signed"])

    def test_local_anchor_takes_precedence_over_an_entity_alias(self) -> None:
        xml = (
            '<?xml version="1.0"?><!DOCTYPE rfc [<!ENTITY policy SYSTEM "external"><!ENTITY link "&policy;">]>'
            '<rfc><middle><section anchor="use"><t>Clients MUST use <xref target="link"/>.</t></section>'
            '<section anchor="link"><t>{}</t></section></middle><back><references>&link;</references></back></rfc>'
        )
        keys = {
            requirements_from_xml(xml.format(text), "", "draft.md", "example", context_factory=rule_context)[0][0].key
            for text in ("one", "two")
        }
        self.assertEqual(len(keys), 2)

    def test_caption_changes_apply_only_to_following_rows(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
            "<tbody><tr><td>id</td><td>yes</td></tr>"
            "<tr><th>REQUIRED</th><th>Field</th></tr>"
            "<tr><td>yes</td><td>proof</td></tr><tr><td>no</td><td>memo</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["id | yes", "yes | proof"])

    def test_data_before_an_explicit_body_heading(self) -> None:
        body = (
            "<table><tbody><tr><td>name</td><td>REQUIRED</td></tr>"
            "<tr><th>Field</th><th>REQUIRED</th></tr><tr><td>proof</td><td>yes</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["name | REQUIRED", "proof | yes"])

    def test_leading_stub_spanning_a_presence_label_is_not_an_answer(self) -> None:
        for label in ("Header", "Member", "Key", "Claim", "Field"):
            body = (
                f"<table><thead><tr><th>{label}</th><th>REQUIRED</th><th>Notes</th></tr></thead>"
                '<tbody><tr><td colspan="2">Authorization</td><td>see 5.1</td></tr>'
                '<tr><td colspan="2">yes</td><td>see 5.2</td></tr>'
                "<tr><td>proof</td><td>yes</td><td>send</td></tr></tbody></table>"
            )
            self.assertEqual([r.text for r in self.extract_body(body)], ["proof | yes | send"])

    def test_body_caption_inherits_field_from_spanning_header(self) -> None:
        for intro in ("", "<tr><td>Other</td><td>Details</td></tr>"):
            body = (
                f'<table><tbody>{intro}<tr><th rowspan="2">Field</th><th>Clients</th></tr>'
                "<tr><th>REQUIRED</th></tr>"
                "<tr><td>proof</td><td>yes</td></tr><tr><td>memo</td><td>no</td></tr></tbody></table>"
            )
            self.assertEqual([r.text for r in self.extract_body(body)], ["proof | yes"])

    def test_spanning_caption_stops_at_group_boundary(self) -> None:
        body = (
            '<table><tbody><tr><th rowspan="2">Field</th><th>Clients</th></tr></tbody>'
            "<tbody><tr><th>REQUIRED</th></tr><tr><td>proof</td><td>yes</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["REQUIRED"])

    def test_presence_captions_follow_row_groups(self) -> None:
        for title in ("", '<thead><tr><th colspan="3">Parameters</th></tr></thead>'):
            with self.subTest(title=title):
                body = (
                    f"<table>{title}<tbody><tr><th>Field</th><th>REQUIRED</th><th>Type</th></tr>"
                    "<tr><td>id</td><td>yes</td><td>string</td></tr></tbody>"
                    "<tbody><tr><th>Field</th><th>Type</th><th>REQUIRED</th></tr>"
                    "<tr><td>proof</td><td>string</td><td>yes</td></tr>"
                    "<tr><td>memo</td><td>string</td><td>no</td></tr></tbody></table>"
                )
                self.assertEqual(
                    [r.text for r in self.extract_body(body)], ["id | yes | string", "proof | string | yes"]
                )

    def test_external_citation_tracks_the_identifier_without_fetching_it(self) -> None:
        def key(target: str, extra: str) -> str:
            xml = (
                '<?xml version="1.0"?><!DOCTYPE rfc ['
                f'<!ENTITY A SYSTEM "{target}"><!ENTITY B SYSTEM "{extra}">]>'
                '<rfc><middle><section anchor="use"><t>Clients MUST use <xref target="A"/>.</t></section></middle>'
                "<back><references>&A;&B;</references></back></rfc>"
            )
            return requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0][0].key

        self.assertEqual(key("one", "two"), key("one", "three"))
        self.assertNotEqual(key("one", "two"), key("three", "two"))

    def test_aliased_external_reference_binds_each_citation(self) -> None:
        for name in ("policy", "link"):
            xml = (
                '<?xml version="1.0"?><!DOCTYPE rfc [<!ENTITY policy SYSTEM "{}"><!ENTITY link "&policy;">]>'
                f'<rfc><middle><section anchor="use"><t>Clients MUST use <xref target="{name}"/>.</t></section></middle>'
                "<back><references>&link;</references></back></rfc>"
            )
            with self.subTest(name=name):
                keys = {
                    requirements_from_xml(xml.format(url), "", "draft.md", "example", context_factory=rule_context)[0][
                        0
                    ].key
                    for url in ("one", "two")
                }
                self.assertEqual(len(keys), 2)

    def test_citation_binds_only_the_cited_entry(self) -> None:
        def key(cited: str, extra: str) -> str:
            xml = (
                '<rfc><middle><section anchor="use"><t>Clients MUST use <xref target="A"/>.</t></section></middle>'
                f'<back><references>{extra}<reference anchor="A" target="{cited}"/></references></back></rfc>'
            )
            return requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0][0].key

        self.assertEqual(key("one", ""), key("one", '<reference anchor="B"/>'))
        self.assertNotEqual(key("one", ""), key("two", ""))

    def test_local_target_depends_on_enclosing_qualifier(self) -> None:
        for link in ('<xref target="limit"/>', '<eref target="#limit">limit</eref>'):
            body = (
                f'<section anchor="use"><t>Clients MUST apply {link}.</t></section>'
                '<section anchor="scope"><t>For {} only.</t>'
                '<section anchor="limit"><t>One request.</t></section></section>'
            )
            with self.subTest(link=link):
                (before,) = self.extract_body(body.format("clients"))
                (after,) = self.extract_body(body.format("servers"))
                self.assertNotEqual(before.key, after.key)

    def test_xref_to_prose_delegating_to_a_table(self) -> None:
        for target in (
            '<t anchor="limit">Use the following limits.</t>',
            '<ul><li anchor="limit">Use the following limits.</li></ul>',
            '<ol><li anchor="limit"><t>Use the following limits.</t></li></ol>',
            '<dl><dt>Retries</dt><dd anchor="limit">Use the following limits.</dd></dl>',
            '<dl><dt anchor="limit">Retries</dt><dd>Use the following limits.</dd></dl>',
        ):
            with self.subTest(target=target):
                body = (
                    '<section anchor="use"><t>Clients MUST apply <xref target="limit"/>.</t></section>'
                    f'<section anchor="limits">{target}'
                    "<table><tbody><tr><td>retry</td><td>{}</td></tr></tbody></table></section>"
                )
                (before,) = self.extract_body(body.format("one"))
                (after,) = self.extract_body(body.format("two"))
                self.assertNotEqual(before.key, after.key)

    def test_local_xref_binds_target_content(self) -> None:
        for rule in (
            '<t>Clients MUST use <xref target="limit">the limit</xref>.</t>',
            '<table><tbody><tr><td>amount</td><td>REQUIRED <xref target="limit"/></td></tr></tbody></table>',
        ):

            def key(value: str, rule: str = rule) -> str:
                body = f'<section anchor="use">{rule}</section><section anchor="limit"><t>{value} <xref target="use"/></t></section>'
                return self.extract_body(body)[0].key

            self.assertNotEqual(key("one"), key("two"))

    def test_answer_can_start_in_column_zero_with_a_trailing_field(self) -> None:
        for headings in ("<th>Notes</th><th>REQUIRED</th>", "<th>REQUIRED</th><th>Notes</th>"):
            with self.subTest(headings=headings):
                body = (
                    f"<table><thead><tr>{headings}<th>Field</th></tr></thead><tbody>"
                    '<tr><td colspan="3">Options</td></tr>'
                    '<tr><td colspan="2">only if signed</td><td>proof</td></tr>'
                    '<tr><td colspan="2">no</td><td>memo</td></tr></tbody></table>'
                )
                self.assertEqual([r.text for r in self.extract_body(body)], ["only if signed | proof"])

    def test_presence_value_crossing_either_heading_edge(self) -> None:
        for headers in ("<th>REQUIRED</th><th>Notes</th>", "<th>Notes</th><th>REQUIRED</th>"):
            body = (
                f"<table><thead><tr><th>Field</th>{headers}</tr></thead><tbody>"
                '<tr><td>amount</td><td colspan="2">yes</td></tr>'
                '<tr><td>note</td><td colspan="2">no</td></tr>'
                '<tr><td>token</td><td colspan="2">Always</td></tr>'
                '<tr><td>signature</td><td colspan="2">In all requests</td></tr>'
                '<tr><td>proof</td><td colspan="2">only if signed</td></tr>'
                "<tr><td>extra</td><td>no</td><td>no</td></tr></tbody></table>"
            )
            self.assertEqual(
                [r.text for r in self.extract_body(body)],
                ["amount | yes", "token | Always", "signature | In all requests", "proof | only if signed"],
            )

    def test_rows_inherit_heading_and_span_keywords(self) -> None:
        body = (
            "<table><thead><tr><th>Clients MUST NOT</th></tr></thead><tbody>"
            '<tr><td rowspan="2">SHALL verify</td></tr><tr><td>signature</td></tr></tbody></table>'
        )
        self.assertEqual(
            [r.keywords for r in self.extract_body(body)], [["MUST NOT"], ["MUST NOT", "SHALL"], ["MUST NOT", "SHALL"]]
        )

    def test_spans_expire_and_do_not_cross_row_groups(self) -> None:
        body = (
            '<table><tbody><tr><td rowspan="2">MUST</td><td>one</td></tr>'
            "<tr><td>two</td></tr><tr><td>three</td></tr></tbody>"
            '<tbody><tr><td rowspan="9">SHALL</td></tr></tbody>'
            "<tbody><tr><td>four</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["MUST | one", "MUST | two", "SHALL"])

    def test_stacked_spans_release_columns_for_a_merged_field(self) -> None:
        width = 256
        body = (
            f'<table><thead><tr><th colspan="{width}">Field</th><th>REQUIRED</th></tr></thead>'
            "<tbody><tr>"
            + f'<td rowspan="{width}">key</td>' * width
            + "<td>no</td></tr>"
            + "<tr><td>no</td></tr>" * (width - 1)
            + f'<tr><td colspan="{width}">amount</td><td>yes</td></tr></tbody></table>'
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["amount | yes"])

    def test_required_column_after_partial_span_reuse(self) -> None:
        body = (
            '<table><thead><tr><th colspan="3">Field</th><th>REQUIRED</th></tr></thead>'
            '<tbody><tr><td colspan="2">base</td><td rowspan="2">kind</td><td>no</td></tr>'
            "<tr><td>a</td><td>b</td><td>yes</td></tr>"
            '<tr><td colspan="3">last</td><td>no</td></tr></tbody></table>'
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["kind | a | b | yes"])

    def test_colspan_cannot_consume_a_live_rowspan(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
            '<tbody><tr><td>one</td><td rowspan="2">no</td></tr>'
            '<tr><td colspan="2">two</td></tr></tbody></table>'
        )
        with self.assertRaisesRegex(ValueError, "overlaps an active rowspan"):
            self.extract_body(body)

    def test_required_column_survives_unrelated_spans(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>Type</th><th>REQUIRED</th></tr></thead>"
            '<tbody><tr><td colspan="3">Parameters</td></tr>'
            '<tr><td>hint</td><td rowspan="2">string</td><td>no</td></tr>'
            "<tr><td>amount</td><td>yes</td></tr>"
            '<tr><td colspan="2">note</td><td>false</td></tr>'
            '<tr><td colspan="2">nonce</td><td>true</td></tr>'
            '<tr><td>label</td><td>string</td><td rowspan="2">no</td></tr>'
            "<tr><td>extra</td><td>string</td></tr></tbody></table>"
        )
        rows = [r.text for r in self.extract_body(body) if "REQUIRED" in r.keywords]
        self.assertEqual(len(rows), 2)
        self.assertIn("amount", rows[0])
        self.assertIn("nonce", rows[1])

    def test_removed_anonymous_twin_cannot_transfer_its_claim(self) -> None:
        table = "<table><tbody><tr><td>account REQUIRED</td></tr></tbody></table>"
        both = self.extract_body(table + table)
        survivor = self.extract_body(table)
        for rule in both:
            self.assertNotEqual(rule.key, survivor[0].key)
            claim = Claim("case", [rule.key], flow_mode="raw_http")
            with self.assertRaisesRegex(ValueError, "unknown fixture references"):
                audit(survivor, [claim], Ledger(vectors={"case": [rule.key]}), {})

    def test_required_header_covers_every_column_in_its_span(self) -> None:
        table = (
            '<table><thead><tr><th>Field</th><th colspan="2">REQUIRED</th></tr></thead>'
            "<tbody><tr><td>client</td><td>yes</td><td>no</td></tr>"
            "<tr><td>server</td><td>no</td><td>yes</td></tr>"
            "<tr><td>hint</td><td>no</td><td>no</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(table)], ["client | yes | no", "server | no | yes"])

    def test_presence_values_merged_under_a_spanning_heading(self) -> None:
        table = (
            '<table><thead><tr><th>Field</th><th colspan="2">REQUIRED</th></tr></thead>'
            '<tbody><tr><td colspan="3">Options</td></tr>'
            '<tr><td>id</td><td colspan="2">yes</td></tr>'
            "<tr><td>hint</td><td>no</td><td>no</td></tr>"
            '<tr><td>note</td><td colspan="2">no</td></tr></tbody></table>'
        )
        self.assertEqual([r.text for r in self.extract_body(table)], ["id | yes"])

    def test_appendix_rules_ignore_reference_list_edits(self) -> None:
        def keys(citation: str, qualifier: str) -> list[str]:
            xml = (
                f"<rfc><back>{citation}{qualifier}<section anchor='appendix'>"
                "<t>Clients MUST sign.</t><table><tbody><tr><td>id REQUIRED</td></tr></tbody></table>"
                "</section></back></rfc>"
            )
            return [
                r.key for r in requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0]
            ]

        references = '<references><reference anchor="BCP14"/></references><displayreference target="BCP14" to="14"/>'
        for qualifier in ("", "<t>For clients only.</t>"):
            self.assertEqual(keys("", qualifier), keys(references, qualifier))
        self.assertNotEqual(keys(references, ""), keys(references, "<t>For clients only.</t>"))

    def test_mandatory_presence_token_in_header_cells(self) -> None:
        for token in ("mandatory", "mandatory for refunds", "mandatory when signed", "Always", "In all requests"):
            with self.subTest(token=token):
                body = (
                    "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead><tbody>"
                    f"<tr><th>proof</th><th>{token}</th></tr>"
                    "<tr><th>note</th><th>no</th></tr></tbody></table>"
                )
                self.assertEqual([r.text for r in self.extract_body(body)], [f"proof | {token}"])

    def test_direct_rows_use_presence_columns_and_spans(self) -> None:
        header = "<tr><th>Field</th><th>REQUIRED</th></tr>"
        for heading in (header, f"<thead>{header}</thead>"):
            with self.subTest(heading=heading):
                body = (
                    f"<table>{heading}"
                    '<tr><td>first</td><td rowspan="2">yes</td></tr>'
                    "<tr><td>second</td></tr><tr><td>memo</td><td>no</td></tr></table>"
                )
                self.assertEqual(
                    [sorted(r.text.split(" | ")) for r in self.extract_body(body)],
                    [["first", "yes"], ["second", "yes"]],
                )

    def test_code_answer_in_conditional_branch(self) -> None:
        for answer in ("yes", "true", "required", "mandatory"):
            with self.subTest(answer=answer):
                body = (
                    "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                    f"<tbody><tr><td>proof</td><td>No for guests; <tt>{answer}</tt> for members</td></tr>"
                    "<tr><td>memo</td><td>no</td></tr></tbody></table>"
                )
                self.assertEqual(
                    [r.text for r in self.extract_body(body)], [f"proof | No for guests; `{answer}` for members"]
                )

    def test_negative_presence_does_not_reintroduce_required(self) -> None:
        for value in (
            "NOT REQUIRED",
            "not strictly REQUIRED",
            "not currently required",
            "not explicitly mandatory",
            "no longer strictly required",
            "never actually REQUIRED",
            "no for <tt>except</tt>",
            "no (e.g., <tt>yes</tt>)",
            "<tt>false</tt> if the literal is <tt>unless</tt>",
            "no (formerly required for v1)",
            "no, never REQUIRED for clients",
            "no (no longer mandatory for v2)",
        ):
            with self.subTest(value=value):
                body = (
                    "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                    f"<tbody><tr><td>id</td><td>yes</td></tr><tr><td>memo</td><td>{value}</td></tr>"
                    "<tr><td>note</td><td>NOT REQUIRED; clients MUST ignore</td></tr></tbody></table>"
                )
                rows = self.extract_body(body)
                self.assertEqual([r.keywords for r in rows], [["REQUIRED"], ["MUST"]])

    def test_headerless_data_is_not_a_presence_caption(self) -> None:
        for field in ("name", "parameter", "property", "field", "Name"):
            with self.subTest(field=field):
                body = (
                    f"<table><tbody><tr><td>{field}</td><td>REQUIRED</td></tr>"
                    "<tr><td>memo</td><td>optional</td></tr></tbody></table>"
                )
                self.assertEqual([r.text for r in self.extract_body(body)], [f"{field} | REQUIRED"])

    def test_role_field_and_temporal_condition(self) -> None:
        for field, condition in (
            ("role", "signed requests only"),
            ("proof", "No for guests; once REQUIRED by the server, send it with every retry."),
        ):
            with self.subTest(field=field):
                body = (
                    "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead><tbody>"
                    f"<tr><td>{field}</td><th>{condition}</th></tr>"
                    "<tr><td>memo</td><td>no</td></tr></tbody></table>"
                )
                self.assertEqual([r.text for r in self.extract_body(body)], [f"{field} | {condition}"])

    def test_body_headers_and_conditional_name_field(self) -> None:
        for label in ("Parameter", "Name", "Property", "Attribute", "HTTP Header"):
            with self.subTest(label=label):
                body = (
                    f"<table><tbody><tr><th>{label}</th><th>REQUIRED</th></tr>"
                    "<tr><td>id</td><td>yes</td></tr><tr><td>name</td><th>signed requests only</th></tr>"
                    "<tr><td>memo</td><td>no</td></tr></tbody></table>"
                )
                self.assertEqual([r.text for r in self.extract_body(body)], ["id | yes", "name | signed requests only"])

    def test_nested_texttable_keeps_surrounding_requirements(self) -> None:
        body = (
            "<table><tbody><tr><td>outer<texttable><preamble>Clients MUST sign.</preamble>"
            "<ttcol>Info</ttcol><c>proof REQUIRED</c><postamble>Servers SHALL verify.</postamble>"
            "</texttable></td></tr></tbody></table>"
        )
        self.assertCountEqual(
            [r.text for r in self.extract_body(body)], ["Clients MUST sign.", "proof REQUIRED", "Servers SHALL verify."]
        )

    def test_punctuated_presence_labels(self) -> None:
        for label in ("REQUIRED?", "REQUIRED:", "REQUIRED ?", "REQUIRED (v2)", "REQUIRED for requests"):
            for body in (
                f"<texttable><ttcol>Field</ttcol><ttcol>{label}</ttcol>"
                "<c>id</c><c>yes</c><c>memo</c><c>No</c></texttable>",
                f"<table><thead><tr><th>Field</th><th>{label}</th></tr></thead>"
                "<tbody><tr><td>id</td><td>yes</td></tr><tr><td>memo</td><td>No</td></tr></tbody></table>",
                f"<table><tbody><tr><th>Field</th><th>{label}</th></tr>"
                "<tr><td>id</td><td>yes</td></tr><tr><td>memo</td><td>No</td></tr></tbody></table>",
            ):
                with self.subTest(body=body):
                    self.assertEqual([r.text for r in self.extract_body(body)], ["id | yes"])

    def test_footer_is_not_a_presence_value(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
            "<tbody><tr><td>proof</td><td>No for guests; mandatory for members</td></tr>"
            "<tr><td>memo</td><td>no</td></tr></tbody>"
            "<tfoot><tr><td>Total</td><td>One field</td></tr>"
            "<tr><td>Note</td><td>Clients MUST sign.</td></tr></tfoot></table>"
        )
        rows = self.extract_body(body)
        self.assertEqual(
            [r.text for r in rows], ["proof | No for guests; mandatory for members", "Note | Clients MUST sign."]
        )
        self.assertEqual(rows[1].keywords, ["MUST"])

    def test_fragment_prose_qualifies_table_rows(self) -> None:
        def extract(actor: str) -> Requirement:
            xml = (
                f'<rfc><t>For {actor} only.</t><section anchor="terms">'
                "<table><tbody><tr><td>proof REQUIRED</td></tr></tbody></table></section></rfc>"
            )
            return requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0][0]

        original = extract("clients")
        revised = extract("servers")
        self.assertEqual(original.text, revised.text)
        self.assertNotEqual(original.key, revised.key)

    def test_document_prose_qualifies_sections(self) -> None:
        def keys(actor: str) -> list[str]:
            xml = (
                f'<rfc><middle><t>For {actor} only.</t><section anchor="terms">'
                "<t>MUST sign</t><table><tbody><tr><td>id REQUIRED</td></tr></tbody></table>"
                "</section></middle></rfc>"
            )
            return [
                r.key for r in requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)[0]
            ]

        before, after = keys("clients"), keys("servers")
        self.assertEqual(len(before), 2)
        self.assertTrue(set(before).isdisjoint(after))

    def test_non_obligations_under_presence_labels(self) -> None:
        for value in ("", "not required", "N/A", "-", "—", "none", "never", "not applicable"):
            with self.subTest(value=value):
                body = (
                    "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead><tbody>"
                    "<tr><td>Role</td><th>Clients</th></tr>"
                    "<tr><td>id</td><td>yes</td></tr>"
                    f"<tr><td>memo</td><td>{value}</td></tr></tbody></table>"
                )
                self.assertEqual([r.text for r in self.extract_body(body)], ["id | yes"])

    def test_unseparated_presence_branches(self) -> None:
        for value in (
            "no for guests yes for members",
            "optional for guests required for admins",
            "false if public true if private",
        ):
            with self.subTest(value=value):
                body = (
                    "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead><tbody>"
                    f"<tr><th>proof</th><th>{value}</th></tr>"
                    "<tr><td>hint</td><td>no</td></tr></tbody></table>"
                )
                self.assertEqual([r.text for r in self.extract_body(body)], [f"proof | {value}"])

    def test_nested_table_does_not_consume_outer_rowspan(self) -> None:
        body = (
            '<table><tbody><tr><td rowspan="2">MUST</td><td>one'
            "<table><tbody><tr><td>inner SHALL sign</td></tr></tbody></table>"
            "</td></tr><tr><td>two</td></tr><tr><td>three</td></tr></tbody></table>"
        )
        self.assertCountEqual(
            [r.text for r in self.extract_body(body)], ["MUST | one", "MUST | two", "inner SHALL sign"]
        )

    def test_conditions_across_adjacent_required_columns(self) -> None:
        body = (
            "<table><thead><tr><th>Field</th><th>REQUIRED</th><th>REQUIRED</th></tr></thead>"
            '<tbody><tr><td colspan="3">Options</td></tr>'
            '<tr><td>proof</td><td colspan="2">only if signed</td></tr>'
            "<tr><td>memo</td><td>no</td><td>no</td></tr></tbody></table>"
        )
        self.assertEqual([r.text for r in self.extract_body(body)], ["proof | only if signed"])

    def test_body_header_conditions_and_separate_affirmative_branches(self) -> None:
        for value in (
            "if signed",
            "only when signed",
            "no for guests — yes for members",
            "<t>no for guests</t><t>yes for members</t>",
        ):
            with self.subTest(value=value):
                body = (
                    "<table><thead><tr><th>Field</th><th>REQUIRED</th></tr></thead>"
                    f"<tbody><tr><td>proof</td><th>{value}</th></tr>"
                    "<tr><td>memo</td><td>no</td></tr></tbody></table>"
                )
                self.assertEqual([r.text.split(" | ")[0] for r in self.extract_body(body)], ["proof"])

    def test_presence_column_ignores_body_subheadings(self) -> None:
        body = (
            '<table><thead><tr><th>Field</th><th colspan="2">REQUIRED</th></tr></thead>'
            '<tbody><tr><th>Role</th><th colspan="2">Clients</th></tr>'
            "<tr><td>id</td><td>yes</td><td>no</td></tr>"
            '<tr><td>hint</td><td colspan="2">no</td></tr>'
            '<tr><th>Other</th><th colspan="2">MUST verify</th></tr></tbody></table>'
        )
        rows = self.extract_body(body)
        self.assertEqual([r.text for r in rows], ["id | yes | no", "Other | MUST verify"])
        self.assertEqual(rows[1].keywords, ["MUST"])

    def test_labeled_target_change_invalidates_exemption(self) -> None:
        body = '<t>Clients MUST follow <xref target="{}">the verification procedure</xref>.</t>'
        original = self.extract_body(body.format("first"))[0]
        revised = self.extract_body(body.format("second"))
        self.assertEqual(original.text, revised[0].text)
        with self.assertRaisesRegex(ValueError, "Unknown mandatory rules"):
            audit(revised, [], Ledger(vectors={}, exemptions={original.key: "No external signal"}), {})

    def test_anonymous_table_position_distinguishes_roles(self) -> None:
        row = "<table><tbody><tr><td>amount REQUIRED</td></tr></tbody></table>"
        other = row.replace("REQUIRED", "optional")
        self.assertNotEqual(self.extract_body(row + other)[0].key, self.extract_body(other + row)[0].key)

    def test_mandatory_table_prose_and_inherited_keywords(self) -> None:
        legacy = (
            "<texttable><preamble>Clients MUST sign.</preamble><ttcol>Field</ttcol>"
            "<c>amount</c><postamble>Servers MUST verify.</postamble></texttable>"
        )
        self.assertEqual([r.text for r in self.extract_body(legacy)], ["Clients MUST sign.", "Servers MUST verify."])
        self.assertFalse(self.extract_body(legacy, mandatory=False))
        body = (
            '<table><tbody><tr><td rowspan="2">REQUIRED</td><td>amount</td></tr>'
            "<tr><td>currency</td></tr><tr><td>note</td></tr></tbody></table>"
        )
        rows = self.extract_body(body)
        self.assertEqual(len(rows), 2)
        self.assertIn("currency", rows[1].text)
        self.assertIn("REQUIRED", rows[1].keywords)
        self.assertFalse(self.extract_body(body, mandatory=False))
        header = "<table><thead><tr><th>REQUIRED</th></tr></thead><tbody><tr><td>id</td></tr></tbody></table>"
        self.assertTrue(any("id" in r.text and "REQUIRED" in r.keywords for r in self.extract_body(header)))

    def test_nested_rule_changes_key(self) -> None:
        keys = set()
        for verb in ("accept", "reject"):
            xml = f"<rfc><middle><section><table><tbody><tr><td>id</td><td><t>MUST {verb} <tt>empty</tt></t></td></tr></tbody></table></section></middle></rfc>"
            rules, _, _ = requirements_from_xml(xml, "", "draft.md", "example", context_factory=rule_context)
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
