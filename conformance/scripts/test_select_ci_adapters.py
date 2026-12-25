from __future__ import annotations

import unittest

from select_ci_adapters import ADAPTER_ORDER, select_adapters


class SelectAdaptersTests(unittest.TestCase):
    def test_monitor_excludes_only_ruby(self) -> None:
        for event in ("schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                self.assertCountEqual(select_adapters(event, [])[0], ["typescript", "rust", "python", "go", "java"])

    def test_selects_expected_scope(self) -> None:
        cases = [
            (
                "conformance workflow",
                "pull_request",
                [".github/workflows/conformance.yml"],
                ADAPTER_ORDER,
                "shared conformance files changed",
            ),
            (
                "documentation only",
                "pull_request",
                ["README.md"],
                [],
                "no conformance-affecting files changed",
            ),
            (
                "adapter implementation",
                "pull_request",
                ["conformance/adapters/python/server.py"],
                ["python"],
                "adapter-specific conformance files changed",
            ),
            (
                "unrelated files",
                "pull_request",
                ["LICENSE"],
                [],
                "no conformance-affecting files changed",
            ),
            (
                "push event",
                "push",
                ["conformance/vectors/challenge.json"],
                ADAPTER_ORDER,
                "non-PR event runs the full suite",
            ),
        ]

        for name, event_name, changed_files, expected, reason in cases:
            with self.subTest(name=name):
                self.assertEqual(
                    select_adapters(event_name, changed_files),
                    (expected, reason),
                )


class PathMatchesTest(unittest.TestCase):
    def test_trailing_slash_pattern_matches_files_below(self) -> None:
        from select_ci_adapters import path_matches

        self.assertTrue(path_matches("conformance/adapters/python/foo.py", "conformance/adapters/"))
        self.assertTrue(path_matches("/conformance/adapters/python/foo.py", "/conformance/adapters/"))
        self.assertFalse(path_matches("conformance/adapters-old/foo.py", "conformance/adapters/"))
        self.assertFalse(path_matches("unrelated/foo.py", "conformance/adapters/"))

    def test_trailing_slash_glob_pattern_matches_files_below(self) -> None:
        from select_ci_adapters import path_matches

        self.assertTrue(path_matches("src/pkg/file.py", "src/*/"))
        self.assertTrue(path_matches("conformance/adapters/python/foo.py", "conformance/adapters/py*/"))
        self.assertFalse(path_matches("conformance/adapters/go/foo.go", "conformance/adapters/py*/"))
        self.assertFalse(path_matches("lib/pkg/file.py", "src/*/"))

    def test_double_star_trailing_slash_pattern_matches_whole_tree(self) -> None:
        from select_ci_adapters import path_matches

        self.assertTrue(path_matches("conformance/adapters/README.md", "conformance/adapters/**/"))
        self.assertTrue(path_matches("conformance/adapters/python/foo.py", "conformance/adapters/**/"))
        self.assertTrue(path_matches("/conformance/adapters/README.md", "/conformance/adapters/**/"))
        self.assertFalse(path_matches("conformance/adapters-old/foo.py", "conformance/adapters/**/"))

    def test_other_pattern_forms_unchanged(self) -> None:
        from select_ci_adapters import path_matches

        self.assertTrue(path_matches("conformance/adapters/python/foo.py", "conformance/adapters/**"))
        self.assertTrue(path_matches("conformance/adapters", "conformance/adapters/**"))
        self.assertTrue(path_matches("pkg/mpp/parse.go", "pkg/*/parse.go"))
        self.assertFalse(path_matches("pkg/mpp/parse.go", "pkg/server/*"))


if __name__ == "__main__":
    unittest.main()
