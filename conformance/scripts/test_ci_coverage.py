import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci_coverage import vector_counts, write_coverage


class CoverageTest(unittest.TestCase):
    def test_distinguishes_setup_skips_and_absent_results(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary"
            with patch.dict(os.environ, {"MPP_COVERAGE": "1", "GITHUB_STEP_SUMMARY": str(path)}):
                write_coverage("Vectors", {"go": vector_counts(20, 3, 1, 4, 5, 6), "java": None})
            summary = path.read_text()
            self.assertIn("| go | 20 | 2 | 1 | 4 | 5 | 6 |", summary)
            self.assertIn("No usable results: java", summary)
            self.assertNotIn("| java |", summary)

    def test_inconsistent_counts_are_unavailable(self):
        self.assertIsNone(vector_counts(1, 0, 1, 0, 0, 0))
