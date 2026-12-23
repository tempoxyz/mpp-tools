"""Check the mutation generator and the job summary without an SDK."""

import sys
import time
import unittest

import mutation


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

    def test_star_lines_outside_block_comments_are_code(self) -> None:
        text = "const n = a\n  * b > c ? 1 : 2\nx = 1 /* a < b\n a > b */\nif (y === z) {}\n"
        self.assertEqual(ids(text, "typescript"), ["2:gt-to-ge", "5:seq-to-sne"])

    def test_line_numbers_match_apply_across_form_feeds(self) -> None:
        text = "a = 1\f\nif a == b:\n    pass\n"
        mutant = mutation.candidates("f", text, "python")[0]
        self.assertEqual(mutant.line, 2)
        self.assertEqual(mutation.apply(text, mutant), "a = 1\f\nif a != b:\n    pass\n")

    def test_apply_changes_one_occurrence(self) -> None:
        text = "if a == b:\n    c == d\n"
        mutant = mutation.candidates("f", text, "python")[1]
        self.assertEqual(mutation.apply(text, mutant), "if a == b:\n    c != d\n")
        with self.assertRaises(ValueError):
            mutation.apply("if a < b:\n    c\n", mutant)


class RunTest(unittest.TestCase):
    def test_timeout_stops_the_process_group(self) -> None:
        # The child starts a grandchild that would outlive a plain kill of the child.
        script = "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); time.sleep(30)"
        start = time.monotonic()
        self.assertFalse(mutation.passes([sys.executable, "-c", script], {}, 1))
        self.assertLess(time.monotonic() - start, 10)

    def test_failed_checks_reads_json(self) -> None:
        out = 'import json; print(json.dumps({"checks": [{"id": "a", "status": "FAILURE"}, {"id": "b", "status": "SUCCESS"}]}))'
        self.assertEqual(mutation.failed_checks([sys.executable, "-c", out], {}, 30), {"a"})
        self.assertIsNone(mutation.failed_checks([sys.executable, "-c", "print('x')"], {}, 30))


class SummaryTest(unittest.TestCase):
    def test_lists_survivors_with_links(self) -> None:
        def result(key: str, outcome: mutation.Outcome) -> mutation.Result:
            return mutation.Result(key, "src/x.py", 3, "eq-to-ne", "==", "!=", "a == b", outcome, None)

        text = mutation.summarize(
            "python", "tempoxyz/pympp", "0.1.0", 7, [result("a", "survived"), result("b", "killed")]
        )
        self.assertIn("Tested 2 mutants: 1 killed, 1 survived, 0 did not build.", text)
        self.assertIn("[a](https://github.com/tempoxyz/pympp/blob/v0.1.0/src/x.py#L3)", text)
        self.assertNotIn("[b]", text)
        self.assertIn(
            "update mutants/targets.json: `src/gone.py`",
            mutation.summarize("python", "tempoxyz/pympp", "0.1.0", 7, [], ["src/gone.py"]),
        )
        self.assertIn(
            "blob/mppx@0.23.5/", mutation.summarize("typescript", "wevm/mppx", "0.23.5", 0, [result("a", "survived")])
        )


if __name__ == "__main__":
    unittest.main()
