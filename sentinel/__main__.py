"""Command-line entry point for offline, authorized defensive review."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from .context import Inventory
from .contracts import Feedback, InputError, json_rows
from .report import report, write_reports
from .workflow import load_windows, run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--feedback", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--engine", choices=("builtin", "langgraph"), default="builtin")
    args = parser.parse_args(argv)
    try:
        inventory = Inventory.load(args.inventory)
        windows = load_windows(args.events, inventory)
        feedback = [Feedback.parse(row) for row in json_rows(args.feedback)] if args.feedback else []
        state = run({"inventory": inventory, "windows": windows, "feedback": feedback}, engine=args.engine)
        write_reports(args.out, report(state))
    except (OSError, InputError) as exc:
        print(f"Review failed: {exc if isinstance(exc, InputError) else 'file operation failed'}", file=sys.stderr)
        return 2
    print("Review artifacts generated (read-only).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
