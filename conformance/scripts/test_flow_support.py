"""A deferred client is visible but cannot supply a passing result."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import flow_runner
import merge_flow_results
import write_flow_result


class FlowSupportTest(unittest.TestCase):
    def test_deferred_clients_report_unsupported_without_a_server(self) -> None:
        for sdk in ("java", "ruby"):
            with (
                self.subTest(sdk=sdk),
                patch("flow_runner.start_server", side_effect=AssertionError),
                contextlib.redirect_stdout(io.StringIO()) as out,
            ):
                self.assertEqual(flow_runner.main(["--adapter", sdk, "--output", "json"]), 0)
                data = json.loads(out.getvalue())
                self.assertEqual(data["status"], "unsupported")
                self.assertEqual(data["num_checks"], 0)
                self.assertEqual(data["checks"], [])
                self.assertTrue(data["unsupported"])

    def test_artifacts_preserve_deferred_clients_but_not_regressions(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            contextlib.redirect_stdout(io.StringIO()),
            patch.dict("os.environ", GITHUB_OUTPUT="", GITHUB_STEP_SUMMARY=""),
        ):
            root = Path(tmp)
            log = root / "log"
            with log.open("w") as out, contextlib.redirect_stdout(out):
                self.assertEqual(flow_runner.main(["--adapter", "ruby"]), 0)
            self.assertIn("UNSUPPORTED", log.read_text())
            self.assertNotIn("PASSED", log.read_text())
            artifact = root / "flow-ruby.json"
            merged = root / "merged.json"

            def merge(names: str) -> str:
                args = ["merge", "--adapters", names, "--result-dir", tmp, "--output", str(merged)]
                with patch("sys.argv", args):
                    merge_flow_results.main()
                return json.loads(merged.read_text())["status"]

            (root / "flow-go.json").write_text(json.dumps({"adapter": "go", "status": "pass"}))
            for code, expected in [(0, "unsupported"), (1, "fail")]:
                args = [
                    "write",
                    "--adapter",
                    "ruby",
                    "--status-code",
                    str(code),
                    "--log",
                    str(log),
                    "--output",
                    str(artifact),
                ]
                with patch("sys.argv", args):
                    write_flow_result.main()
                self.assertEqual(json.loads(artifact.read_text())["status"], expected)
                self.assertEqual(merge("ruby"), expected)
                self.assertEqual(merge("ruby,go"), "pass" if not code else "fail")
            for sdk in ["go", "typescript", "python", "rust", "unknown"]:
                (root / f"flow-{sdk}.json").write_text(json.dumps({"adapter": sdk, "status": "unsupported"}))
                self.assertEqual(merge(sdk), "fail")
