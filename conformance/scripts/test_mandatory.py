from __future__ import annotations

import argparse
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gap_report import Claim, Requirement, requirements_from_xml
from mandatory import rule_context, run
from mandatory_coverage import Ledger, audit


class MandatoryTests(unittest.TestCase):
    def test_revision_or_dirty_draft_change_preserves_previous_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "report.json"
            output.write_text("previous")
            for commits, fingerprints in [(["a", "b"], ["1", "1"]), (["a-dirty"] * 2, ["1", "2"])]:
                with (
                    self.subTest(commits=commits),
                    patch("mandatory.gap.checked_renderer"),
                    patch("mandatory.gap.git_commit", side_effect=commits),
                    patch("mandatory.gap.specs_fingerprint", side_effect=fingerprints),
                    patch("mandatory.gap.extract_all", return_value=([], [], 0, {})),
                    self.assertRaisesRegex(ValueError, "changed while it was read"),
                ):
                    run(argparse.Namespace(specs=root, json=output, kramdown_rfc=None))
                self.assertEqual(output.read_text(), "previous")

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

    def test_nested_prose_depends_on_enclosing_field_table(self) -> None:
        section = '<section title="Encoding"><t>Clients MUST encode this field.</t></section>'

        def key(xml: str) -> str:
            return next(rule.key for rule in self.extract_body(xml) if "MUST encode" in rule.text)

        for body in (self.TABLE + section, section + self.TABLE):
            self.assertNotEqual(key(body), key(body.replace("proof", "id")))
        with self.subTest(change="table position"):
            self.assertNotEqual(key(self.TABLE + section), key(section + self.TABLE))
        with self.subTest(change="sibling qualifier"):
            body = self.TABLE + section + '<section title="Encoding profile"><t>Use base64.</t></section>'
            self.assertNotEqual(key(body), key(body.replace("base64", "hex")))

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
