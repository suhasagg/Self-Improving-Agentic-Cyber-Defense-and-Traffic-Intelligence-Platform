from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sentinel.context import Inventory
from sentinel.contracts import Feedback, InputError, Window, json_rows
from sentinel.report import report, render_html, write_reports
from sentinel.workflow import load_windows, run

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


class FrameworkTests(unittest.TestCase):
    def setUp(self):
        self.inventory = Inventory.load(EXAMPLES / "inventory.jsonl")
        self.windows = load_windows(EXAMPLES / "windows.jsonl", self.inventory)
        self.state = {"inventory": self.inventory, "windows": self.windows, "feedback": []}

    def test_summary_total(self):
        result = report(run(self.state))
        self.assertEqual(sum(s["requests"] for s in result["summaries"]), 75)
        self.assertEqual(len(result["findings"]), 4)
        self.assertEqual(result["mode"], "read_only_analyst_review")

    def test_context(self):
        result = report(run(self.state))
        portal = next(x for x in result["findings"] if x["service"] == "demo_portal")
        self.assertEqual(portal["context"]["dependency_count"], 2)
        self.assertEqual(portal["context"]["runbook"], "RB-POLICY")

    def test_stable_report(self):
        self.assertEqual(report(run(self.state)), report(run({**self.state, "windows": list(reversed(self.windows))})))

    def test_empty(self):
        data = report(run({**self.state, "windows": []}))
        self.assertEqual(data["findings"], [])
        self.assertIsNone(data["evaluation"]["review_coverage"])

    def test_review_feedback(self):
        feedback = [Feedback.parse(x) for x in json_rows(EXAMPLES / "feedback.jsonl")]
        data = report(run({**self.state, "feedback": feedback}))
        self.assertEqual(data["evaluation"]["reviewed"], 3)
        self.assertEqual(data["evaluation"]["review_coverage"], .75)
        self.assertEqual(data["evaluation"]["actionable_review_fraction"], .5)
        self.assertEqual(len(data["review_queue"]), 2)
        self.assertTrue(all(x["execution"] == "not_supported" for x in data["review_queue"]))

    def test_invalid_feedback(self):
        with self.assertRaises(InputError):
            run({**self.state, "feedback": [Feedback("f-unknown", "benign")]})

    def test_duplicate_feedback(self):
        finding = report(run(self.state))["findings"][0]["finding_id"]
        with self.assertRaises(InputError):
            run({**self.state, "feedback": [Feedback(finding, "benign")] * 2})

    def test_extra_field_is_rejected(self):
        row = next(json_rows(EXAMPLES / "windows.jsonl"))
        with self.assertRaises(InputError):
            Window.parse({**row, "payload": "not accepted"})

    def test_negative_and_bool_rejected(self):
        row = next(json_rows(EXAMPLES / "windows.jsonl"))
        for bad in (-1, True):
            with self.subTest(bad=bad), self.assertRaises(InputError):
                Window.parse({**row, "requests": bad})

    def test_counter_invariant(self):
        row = next(json_rows(EXAMPLES / "windows.jsonl"))
        with self.assertRaises(InputError):
            Window.parse({**row, "denied": 31})

    def test_noncanonical_time(self):
        row = next(json_rows(EXAMPLES / "windows.jsonl"))
        with self.assertRaises(InputError):
            Window.parse({**row, "minute": "2026-01-01T00:00:10Z"})

    def test_invalid_service(self):
        row = next(json_rows(EXAMPLES / "windows.jsonl"))
        with self.assertRaises(InputError):
            Window.parse({**row, "service": "not a pseudonym!"})

    def test_duplicate_json_key(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "input.jsonl"
            path.write_text('{"a":1,"a":2}\n')
            with self.assertRaises(InputError):
                list(json_rows(path))

    def test_duplicate_window(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "input.jsonl"
            raw = (EXAMPLES / "windows.jsonl").read_text().splitlines()[0]
            path.write_text(raw + "\n" + raw + "\n")
            with self.assertRaises(InputError):
                load_windows(path, self.inventory)

    def test_unknown_service(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "input.jsonl"
            row = next(json_rows(EXAMPLES / "windows.jsonl"))
            path.write_text(json.dumps({**row, "service": "unknown"}) + "\n")
            with self.assertRaises(InputError):
                load_windows(path, self.inventory)

    def test_oversized_line(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "input.jsonl"
            path.write_text("x" * 8193)
            with self.assertRaises(InputError):
                list(json_rows(path))

    def test_unknown_dependency(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "input.jsonl"
            path.write_text('{"service":"demo","depends_on":["missing"]}\n')
            with self.assertRaises(InputError):
                Inventory.load(path)

    def test_html_escapes_report_fields(self):
        data = report(run(self.state))
        data["findings"][0]["service"] = "<example>"
        result = render_html(data)
        self.assertIn("&lt;example&gt;", result)
        self.assertNotIn("<example>", result)
        self.assertIn("default-src 'none'", result)

    def test_write_reports(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            data = report(run(self.state))
            write_reports(path, data)
            self.assertEqual(json.loads((path / "report.json").read_text()), data)
            self.assertIn("Sentinel defensive review", (path / "report.html").read_text())

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, "-m", "sentinel", "--inventory", str(EXAMPLES / "inventory.jsonl"), "--events", str(EXAMPLES / "windows.jsonl"), "--out", d], cwd=ROOT, capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue((Path(d) / "report.json").is_file())

    @unittest.skipUnless(importlib.util.find_spec("langgraph"), "optional integration not installed")
    def test_langgraph_equivalence(self):
        self.assertEqual(report(run(self.state)), report(run(self.state, engine="langgraph")))


if __name__ == "__main__":
    unittest.main()
