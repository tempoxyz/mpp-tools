"""Check the mutation generator and the surviving-mutant issue bookkeeping without an SDK."""

import unittest

import mutation
import report_mutation as report


def ids(text: str, language: mutation.Language) -> list[str]:
    return [f"{m.line}:{m.operator}" for m in mutation.candidates("f", text, language)]


class MutationTest(unittest.TestCase):
    def test_operators_outside_strings_and_comments(self) -> None:
        text = 'if a == b and "x == y":  # c == d\n    return True\n'
        self.assertEqual(ids(text, "python"), ["1:eq-to-ne", "1:and-to-or", "2:true-to-false"])

    def test_skips_docstrings(self) -> None:
        text = 'def f():\n    """a == b\n    c != d\n    """\n    return x is None\n'
        self.assertEqual(ids(text, "python"), ["5:is-to-is-not"])

    def test_typescript_skips_comments_templates_and_arrows(self) -> None:
        text = "// a === b\nconst f = (x) => x !== y && `${a === b}`\n/*\n a < b\n*/\nif (!ok) return\n"
        self.assertEqual(ids(text, "typescript"), ["2:sne-to-seq", "2:and-to-or", "6:drop-not"])

    def test_rust_stops_at_the_top_level_test_module(self) -> None:
        text = "fn f() -> bool {\n    #[cfg(test)]\n    let _ = 1;\n    a.is_some() && b < c\n}\n#[cfg(test)]\nmod tests { fn g() { a == b; } }\n"
        self.assertEqual(ids(text, "rust"), ["4:lt-to-le", "4:and-to-or", "4:some-to-none"])

    def test_go_raw_strings_are_masked(self) -> None:
        self.assertEqual(ids("if err != nil || s == `a == b` {\n", "go"), ["1:eq-to-ne", "1:ne-to-eq", "1:or-to-and"])

    def test_apply_changes_one_occurrence(self) -> None:
        text = "if a == b:\n    c == d\n"
        mutant = mutation.candidates("f", text, "python")[1]
        self.assertEqual(mutation.apply(text, mutant), "if a == b:\n    c != d\n")
        with self.assertRaises(ValueError):
            mutation.apply("if a < b:\n    c\n", mutant)


def row(key: str, outcome: str, source: str = "a == b") -> report.JsonValue:
    return {
        "id": key,
        "outcome": outcome,
        "file": "src/x.py",
        "line": 3,
        "original": "==",
        "mutated": "!=",
        "source": source,
    }


def run(name: str, repository: str, version: str, *rows: report.JsonValue) -> dict[str, dict[str, report.JsonValue]]:
    return {name: {"repository": repository, "version": version, "mutants": list(rows)}}


class ReportMutationTest(unittest.TestCase):
    def test_survivors_accumulate_until_killed(self) -> None:
        sdks, new = report.merge({}, run("python", "tempoxyz/pympp", "0.1.0", row("a", "survived"), row("b", "killed")))
        self.assertEqual(new, ["python a"])
        self.assertEqual(set(sdks["python"].survivors), {"a"})
        body = report.issue_body(sdks, "https://run")
        decoded = report.decode(body)
        self.assertEqual(set(decoded["python"].survivors), {"a"})
        self.assertIn("https://github.com/tempoxyz/pympp/blob/v0.1.0/src/x.py#L3", body)
        sdks, new = report.merge(decoded, run("python", "tempoxyz/pympp", "0.1.0", row("c", "survived")))
        self.assertEqual((set(sdks["python"].survivors), new), ({"a", "c"}, ["python c"]))
        sdks, new = report.merge(
            sdks, run("python", "tempoxyz/pympp", "0.1.0", row("a", "killed"), row("c", "invalid"))
        )
        self.assertEqual((sdks["python"].survivors, new), ({}, []))

    def test_a_new_pin_drops_earlier_entries(self) -> None:
        sdks, _ = report.merge({}, run("go", "tempoxyz/mpp-go", "0.1.0", row("a", "survived")))
        sdks, _ = report.merge(sdks, run("go", "tempoxyz/mpp-go", "0.2.0"))
        self.assertEqual(sdks["go"].survivors, {})

    def test_mppx_links_use_its_tag(self) -> None:
        sdks, _ = report.merge({}, run("typescript", "wevm/mppx", "0.23.5", row("a", "survived")))
        self.assertIn("https://github.com/wevm/mppx/blob/mppx@0.23.5/src/x.py#L3", report.issue_body(sdks, "u"))

    def test_report_text_is_sanitized(self) -> None:
        hostile = row("x", "survived", source="a | <b>[](javascript:)")
        sdks, _ = report.merge({}, run("rust", "tempoxyz/mpp-rs", "1", hostile))
        body = report.issue_body(sdks, "https://run")
        self.assertNotIn("[](javascript:)", body)
        self.assertIn("\\|", body)


if __name__ == "__main__":
    unittest.main()
