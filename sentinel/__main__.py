"""Command-line entry point for offline, authorized defensive review."""
from __future__ import annotations

import argparse
import sys
import sqlite3
from pathlib import Path
from .context import Inventory
from .ids import load_alerts
from .contracts import Feedback, InputError, json_rows
from .report import report, write_reports
from .workflow import load_windows, run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--feedback", type=Path)
    parser.add_argument("--ids-alerts", type=Path, help="approved aggregate alerts exported by existing security tools")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--engine", choices=("builtin", "langgraph"), default="builtin")
    parser.add_argument("--archive", type=Path, help="optional local SQLite review archive")
    parser.add_argument("--archive-scope", help="required pseudonymous scope when archiving")
    args = parser.parse_args(argv)
    if bool(args.archive) != bool(args.archive_scope):
        parser.error("--archive and --archive-scope are required together")
    # Local import avoids initializing archive tooling for ordinary reviews.
    from .archive import Archive, ArchiveError
    try:
        inventory = Inventory.load(args.inventory)
        windows = load_windows(args.events, inventory)
        alerts = load_alerts(args.ids_alerts, inventory) if args.ids_alerts else []
        feedback = [Feedback.parse(row) for row in json_rows(args.feedback)] if args.feedback else []
        state = run({"inventory": inventory, "windows": windows, "alerts": alerts, "feedback": feedback}, engine=args.engine)
        data = report(state)
        if args.archive:
            record_id = Archive(args.archive, args.archive_scope).put(data)
            print(f"Archived review: {record_id}")
        write_reports(args.out, data)
    except (OSError, InputError, ArchiveError, sqlite3.Error) as exc:
        print(f"Review failed: {exc if isinstance(exc, (InputError, ArchiveError)) else 'file operation failed'}", file=sys.stderr)
        return 2
    print("Review artifacts generated (read-only).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
