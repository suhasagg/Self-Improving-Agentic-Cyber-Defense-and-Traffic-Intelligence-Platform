"""Synthetic-only authentication and verified job regressions."""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest

from sentinel.archive import Archive
from sentinel.attestation import AttestationError, canonical, read_key, seal, stage_verified
from sentinel.contracts import InputError
from sentinel.job import execute

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
SUPPORTED = os.name == "posix" and hasattr(os, "O_NOFOLLOW")


@unittest.skipUnless(SUPPORTED, "verified jobs target supported POSIX platforms")
class VerifiedJobTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        for name in ("inventory.jsonl", "windows.jsonl", "ids-alerts.jsonl", "feedback.jsonl"):
            shutil.copyfile(EXAMPLES / name, self.bundle / name)
        self.key = secrets.token_bytes(32)
        self.key_file = self.root / "review.key"
        fd = os.open(self.key_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(self.key)
        self.database = self.root / "review.sqlite3"
        self.output = self.root / "output"

    def manifest(self, *, include_ids=True, include_feedback=False):
        value = seal(self.bundle, "demo", self.key, include_ids=include_ids, include_feedback=include_feedback)
        (self.bundle / "manifest.json").write_bytes(canonical(value))
        return value

    def invoke(self):
        return execute(self.bundle, "demo", self.key_file, self.database, self.output)

    def test_valid_key(self):
        self.assertEqual(read_key(self.key_file), self.key)

    def test_key_permissions(self):
        self.key_file.chmod(0o644)
        with self.assertRaises(AttestationError):
            read_key(self.key_file)

    def test_invalid_key_length(self):
        self.key_file.write_bytes(b"short")
        with self.assertRaises(AttestationError):
            read_key(self.key_file)

    def test_manifest_deterministic(self):
        self.assertEqual(self.manifest(), self.manifest())

    def test_stage_copies_authenticated_bytes(self):
        self.manifest()
        with stage_verified(self.bundle, "demo", self.key) as stage:
            copy = stage.path("windows.jsonl")
            expected = copy.read_bytes()
            (self.bundle / "windows.jsonl").write_bytes(b"changed")
            self.assertEqual(copy.read_bytes(), expected)
        self.assertFalse(copy.exists())

    def test_unsigned_extra_ignored(self):
        self.manifest()
        with stage_verified(self.bundle, "demo", self.key) as stage:
            self.assertNotIn("feedback.jsonl", stage.filenames)
            with self.assertRaises(AttestationError):
                stage.path("feedback.jsonl")

    def test_wrong_key(self):
        self.manifest()
        with self.assertRaises(AttestationError):
            with stage_verified(self.bundle, "demo", secrets.token_bytes(32)):
                self.fail("invalid tag must not stage")

    def test_wrong_scope(self):
        self.manifest()
        with self.assertRaises(AttestationError):
            with stage_verified(self.bundle, "another_scope", self.key):
                self.fail("scope mismatch must not stage")

    def test_tag_change_rejected(self):
        value = self.manifest()
        value["tag"] = ("0" if value["tag"][0] != "0" else "1") + value["tag"][1:]
        (self.bundle / "manifest.json").write_bytes(canonical(value))
        with self.assertRaises(AttestationError):
            self.invoke()
        self.assertFalse(self.database.exists())

    def test_artifact_change_rejected_before_publish(self):
        self.manifest()
        with (self.bundle / "windows.jsonl").open("ab") as stream:
            stream.write(b"\n")
        with self.assertRaises(AttestationError):
            self.invoke()
        self.assertFalse(self.database.exists())
        self.assertFalse(self.output.exists())

    def test_signed_malformed_telemetry_still_rejected(self):
        (self.bundle / "windows.jsonl").write_text("{}\n")
        self.manifest()
        with self.assertRaises(InputError):
            self.invoke()
        self.assertFalse(self.database.exists())

    def test_duplicate_manifest_key_rejected(self):
        self.manifest()
        (self.bundle / "manifest.json").write_text('{"body":{},"body":{},"tag":"x"}')
        with self.assertRaises(AttestationError):
            self.invoke()

    def test_unknown_artifact_rejected(self):
        value = self.manifest()
        value["body"]["files"]["unexpected.jsonl"] = {"bytes": 0, "sha256": "0" * 64}
        (self.bundle / "manifest.json").write_bytes(canonical(value))
        with self.assertRaises(AttestationError):
            self.invoke()
        self.assertFalse(self.database.exists())

    def test_symbolic_link_rejected(self):
        self.manifest()
        original = self.bundle / "windows.jsonl"
        original.rename(self.root / "original.jsonl")
        original.symlink_to(self.root / "original.jsonl")
        with self.assertRaises(OSError):
            self.invoke()
        self.assertFalse(self.database.exists())

    def test_verified_job_archive_replay(self):
        self.manifest()
        first = self.invoke()
        self.assertEqual(first, self.invoke())
        archive = Archive(self.database, "demo")
        self.assertEqual(len(archive.list()), 1)
        result = json.loads(archive.get(first).report_json)
        self.assertEqual(result["input_attestation"]["authentication"], "shared_key_manifest_verified")
        self.assertFalse(result["input_attestation"]["freshness_verified"])
        self.assertEqual(result["data_quality"]["reported_ids_alerts"], 4)
        self.assertEqual((self.output / first / "report.json").read_bytes(), archive.get(first).report_json)
        self.assertIn("Input attestation", (self.output / first / "report.html").read_text())

    def test_rejects_output_inside_input(self):
        self.manifest()
        with self.assertRaises(AttestationError):
            execute(self.bundle, "demo", self.key_file, self.database, self.bundle / "output")

    def test_sealed_feedback(self):
        self.manifest(include_ids=False, include_feedback=True)
        first = self.invoke()
        result = json.loads(Archive(self.database, "demo").get(first).report_json)
        self.assertEqual(result["evaluation"]["reviewed"], 3)
        self.assertEqual(result["evaluation"]["unreviewed"], 1)

    def test_attestation_and_job_clis(self):
        base = [sys.executable, "-m", "sentinel.attestation", "--bundle", str(self.bundle), "--scope", "demo",
                "--key-file", str(self.key_file)]
        for command in (["seal", "--include-ids"], ["verify"]):
            completed = subprocess.run(base + command, cwd=ROOT, capture_output=True)
            self.assertEqual(completed.returncode, 0, completed.stderr)
        completed = subprocess.run([sys.executable, "-m", "sentinel.job", "--bundle", str(self.bundle),
                                    "--scope", "demo", "--key-file", str(self.key_file), "--archive", str(self.database),
                                    "--out", str(self.output)], cwd=ROOT, capture_output=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)


if __name__ == "__main__":
    unittest.main()
