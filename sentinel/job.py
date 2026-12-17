"""Verified, offline analyst review job with transactional artifact persistence."""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

from .archive import Archive, ArchiveError
from .attestation import ALGORITHM, AttestationError, read_key, stage_verified
from .context import Inventory
from .contracts import Feedback, InputError, json_rows
from .ids import load_alerts
from .report import report
from .workflow import load_windows, run


def execute(bundle: Path, scope: str, key_file: Path, db: Path, output: Path) -> str:
    """Consume one authenticated local snapshot and publish through the archive."""
    # Keep operator-supplied source, storage and projection locations distinct.
    source = bundle.resolve()
    destination = output.resolve()
    database = db.resolve()
    if source == destination or source in destination.parents or destination in source.parents:
        raise AttestationError("use a distinct protected output directory")
    if database == source or source in database.parents or database == destination or destination in database.parents:
        raise AttestationError("keep the archive separate from input and projection directories")
    key = read_key(key_file)
    with stage_verified(bundle, scope, key) as staged:
        inventory = Inventory.load(staged.path("inventory.jsonl"))
        windows = load_windows(staged.path("windows.jsonl"), inventory)
        alerts = load_alerts(staged.path("ids-alerts.jsonl"), inventory) if "ids-alerts.jsonl" in staged.filenames else []
        feedback = [Feedback.parse(row) for row in json_rows(staged.path("feedback.jsonl"))] if "feedback.jsonl" in staged.filenames else []
        data = report(run({"inventory": inventory, "windows": windows, "alerts": alerts, "feedback": feedback}))
        data["input_attestation"] = {"manifest_sha256": staged.manifest_sha256, "scope": staged.scope,
                                     "algorithm": ALGORITHM, "authentication": "shared_key_manifest_verified",
                                     "freshness_verified": False}
    # No artifacts are published for an input that fails verification or parsing.
    archive = Archive(db, scope)
    record = archive.put(data)
    archive.export(record, output / record)
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        record = execute(args.bundle, args.scope, args.key_file, args.archive, args.out)
    except (AttestationError, ArchiveError, InputError, OSError, sqlite3.Error) as exc:
        detail = str(exc) if isinstance(exc, (AttestationError, ArchiveError, InputError)) else "local job operation failed"
        print(f"Verified review failed: {detail}", file=sys.stderr)
        return 2
    print(f"Verified review archived and exported: {record}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
