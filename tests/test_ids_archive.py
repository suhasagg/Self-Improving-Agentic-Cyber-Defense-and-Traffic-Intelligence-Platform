"""Synthetic defensive-review and local archival regression tests."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from sentinel.archive import Archive, ArchiveError
from sentinel.context import Inventory
from sentinel.contracts import InputError, json_rows
from sentinel.ids import AlertWindow, load_alerts
from sentinel.report import report, render_html
from sentinel.workflow import load_windows, run

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


class IDSArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.inventory = Inventory.load(EXAMPLES / "inventory.jsonl")
        self.windows = load_windows(EXAMPLES / "windows.jsonl", self.inventory)
        self.alerts = load_alerts(EXAMPLES / "ids-alerts.jsonl", self.inventory)
        self.state = {"inventory": self.inventory, "windows": self.windows, "alerts": self.alerts, "feedback": []}
        self.data = report(run(self.state))
        self.archive = Archive(self.path / "archive.sqlite3", "demo")

    def test_alert_summaries(self):
        self.assertEqual(self.data["data_quality"]["reported_ids_alerts"], 4)
        portal = next(s for s in self.data["ids_summaries"] if s["service"] == "demo_portal")
        self.assertEqual(portal["reported_alerts"], 3)
        self.assertEqual(portal["source_kinds"], ["application", "network"])
        self.assertEqual(portal["severity_counts"], {"low": 1, "medium": 2})

    def test_ids_review_categories(self):
        findings = [f for f in self.data["findings"] if f["category"] == "ids_review"]
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f["evidence_type"] == "upstream_aggregate_only" for f in findings))
        self.assertTrue(all(f["context"]["runbook"] == "RB-IDS" for f in findings))
        self.assertIn("not confirmed intrusions", render_html(self.data))

    def test_no_alerts_no_ids_findings(self):
        data = report(run({**self.state, "alerts": []}))
        self.assertEqual(data["ids_summaries"], [])
        self.assertFalse(any(f["category"] == "ids_review" for f in data["findings"]))
        self.assertNotEqual(data["batch_id"], self.data["batch_id"])

    def test_order_invariance(self):
        reversed_data = report(run({**self.state, "alerts": list(reversed(self.alerts))}))
        self.assertEqual(reversed_data, self.data)

    def test_alert_change_changes_batch(self):
        changed = report(run({**self.state, "alerts": [replace(self.alerts[0], alerts=3)] + self.alerts[1:]}))
        self.assertNotEqual(changed["batch_id"], self.data["batch_id"])

    def test_unknown_field(self):
        row = next(json_rows(EXAMPLES / "ids-alerts.jsonl"))
        with self.assertRaises(InputError):
            AlertWindow.parse({**row, "payload": "not accepted"})

    def test_invalid_classification(self):
        row = next(json_rows(EXAMPLES / "ids-alerts.jsonl"))
        for key, value in (("source_kind", "invalid"), ("severity", 1), ("category", []), ("alerts", 0)):
            with self.subTest(key=key), self.assertRaises(InputError):
                AlertWindow.parse({**row, key: value})

    def test_duplicate_alert(self):
        row = next(json_rows(EXAMPLES / "ids-alerts.jsonl"))
        path = self.path / "alerts.jsonl"
        path.write_text(json.dumps(row) + "\n" + json.dumps(row) + "\n")
        with self.assertRaises(InputError):
            load_alerts(path, self.inventory)

    def test_unknown_alert_service(self):
        row = next(json_rows(EXAMPLES / "ids-alerts.jsonl"))
        path = self.path / "alerts.jsonl"
        path.write_text(json.dumps({**row, "service": "unapproved"}) + "\n")
        with self.assertRaises(InputError):
            load_alerts(path, self.inventory)

    def test_provenance_and_quality(self):
        self.assertEqual(self.data["schema_version"], 2)
        self.assertEqual(self.data["data_quality"]["observed_service_fraction"], 1.0)
        self.assertEqual(len(self.data["provenance"]["inventory_sha256"]), 64)
        self.assertTrue(self.data["provenance"]["identity_not_authentication"])

    def test_archive_replay_and_round_trip(self):
        record_id = self.archive.put(self.data)
        self.assertEqual(self.archive.put(self.data), record_id)
        self.assertEqual(len(self.archive.list()), 1)
        self.assertEqual(json.loads(self.archive.get(record_id).report_json), self.data)

    def test_archive_concurrent_replay(self):
        # Each writer uses its own connection. The transaction serializes
        # interleaved initialization and duplicate insert attempts.
        with ThreadPoolExecutor(max_workers=4) as pool:
            ids = list(pool.map(lambda _: self.archive.put(self.data), range(8)))
        self.assertEqual(len(set(ids)), 1)
        self.assertEqual(len(self.archive.list()), 1)

    def test_archive_scope_mismatch(self):
        self.archive.put(self.data)
        other = Archive(self.archive.path, "different")
        with self.assertRaises(ArchiveError):
            other.list()
        with self.assertRaises(ArchiveError):
            other.put(self.data)

    def test_archive_unknown_record(self):
        self.archive.put(self.data)
        with self.assertRaises(ArchiveError):
            self.archive.get("0" * 64)

    def test_archive_corruption_detected(self):
        record_id = self.archive.put(self.data)
        with sqlite3.connect(self.archive.path) as conn:
            conn.execute("UPDATE reviews SET report_html=? WHERE record_id=?", (b"changed", record_id))
        with self.assertRaises(ArchiveError):
            self.archive.get(record_id)
        with self.assertRaises(ArchiveError):
            self.archive.put(self.data)

    def test_archive_refuses_unrelated_database(self):
        with sqlite3.connect(self.archive.path) as conn:
            conn.execute("CREATE TABLE unrelated (value TEXT)")
        with self.assertRaises(ArchiveError):
            self.archive.put(self.data)

    def test_archive_export(self):
        record_id = self.archive.put(self.data)
        out = self.path / "export"
        self.archive.export(record_id, out)
        stored = self.archive.get(record_id)
        self.assertEqual((out / "report.html").read_bytes(), stored.report_html)
        self.assertEqual((out / "report.json").read_bytes(), stored.report_json)
        self.assertEqual((out / "manifest.json").read_bytes(), stored.manifest)

    def test_archive_cli(self):
        cmd = [sys.executable, "-m", "sentinel", "--inventory", str(EXAMPLES / "inventory.jsonl"),
               "--events", str(EXAMPLES / "windows.jsonl"), "--ids-alerts", str(EXAMPLES / "ids-alerts.jsonl"),
               "--archive", str(self.archive.path), "--archive-scope", "demo", "--out", str(self.path / "out")]
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.archive.list()[0]["record_id"]
        result = subprocess.run([sys.executable, "-m", "sentinel.archive", "--database", str(self.archive.path),
                                 "--scope", "demo", "verify", record], cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_archive_read_does_not_create_database(self):
        with self.assertRaises(sqlite3.Error):
            self.archive.list()
        self.assertFalse(self.archive.path.exists())


if __name__ == "__main__":
    unittest.main()
