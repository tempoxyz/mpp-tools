import unittest
from unittest.mock import patch

import mandatory_summary as report


@patch.object(report, "LABELS", {"a": "Deployment", "b": "Documentation", "c": "Pending spec"})
class SummaryTest(unittest.TestCase):
    def test_labels_only_group_open_rules(self):
        rows = [{"key": key, "status": "open"} for key in "abcd"]
        data = {"rules": rows, "totals": {"open": 4}, "warnings": ["warning"]}
        result = report.summary(data)
        for name, key in zip(("Deployment", "Documentation", "Pending spec", "SDK"), "abcd", strict=True):
            self.assertIn(f"| {name} | 1 | `{key}` |", result)
        rows[0]["status"] = "claimed"
        rows[1]["status"] = "exempt"
        data["totals"] = {"claimed": 1, "exempt": 1, "open": 2}
        result = report.summary(data)
        self.assertIn("1 linked · 1 exempt · 2 open · Warnings: 1", result)
        self.assertNotIn("`a`", result)
        self.assertNotIn("`b`", result)

    def test_invalid_reports_do_not_publish_counts(self):
        for keys in ("ab", "abcc", "abc|"):
            rows = [{"key": key, "status": "open"} for key in keys]
            with self.assertRaises(ValueError):
                report.summary({"rules": rows, "totals": {"open": len(rows)}, "warnings": []})
