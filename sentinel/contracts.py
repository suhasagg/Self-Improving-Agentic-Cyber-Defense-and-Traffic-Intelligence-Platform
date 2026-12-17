"""Strict contracts for redacted aggregates. No raw traffic or credentials."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

MAX_LINE = 8192
MAX_ROWS = 100_000
MAX_COUNT = 1_000_000_000
ID = re.compile(r"[a-z][a-z0-9_-]{0,63}")
CATEGORIES = frozenset({"policy_review", "availability_review", "telemetry_review"})
OUTCOMES = frozenset({"actionable", "benign", "uncertain"})


class InputError(ValueError):
    """An input violates the published contract."""


def identifier(value: Any) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise InputError("expected a bounded pseudonymous identifier")
    return value


def count(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= MAX_COUNT:
        raise InputError("expected a bounded nonnegative integer")
    return value


def exact(obj: Any, keys: set[str]) -> dict:
    if not isinstance(obj, dict) or set(obj) != keys:
        raise InputError("unexpected or missing fields")
    return obj


def timestamp(value: Any) -> str:
    if not isinstance(value, str) or len(value) != 20:
        raise InputError("expected UTC minute in YYYY-MM-DDTHH:MM:00Z form")
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise InputError("invalid UTC timestamp") from exc
    if dt.second or dt.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise InputError("expected canonical UTC minute")
    return value


def unique_pairs(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate JSON key")
        result[key] = value
    return result


def json_rows(path: Path) -> Iterator[dict]:
    """Read bounded JSONL from an operator-selected local file."""
    with path.open("rb") as stream:
        for index in range(1, MAX_ROWS + 2):
            line = stream.readline(MAX_LINE + 1)
            if not line:
                return
            if index > MAX_ROWS or len(line) > MAX_LINE:
                raise InputError(f"input limit exceeded at row {index}")
            try:
                row = json.loads(line.decode("utf-8"), object_pairs_hook=unique_pairs)
            except (ValueError, UnicodeError, RecursionError) as exc:
                raise InputError(f"invalid JSON at row {index}") from exc
            if not isinstance(row, dict):
                raise InputError(f"expected object at row {index}")
            yield row


@dataclass(frozen=True, slots=True)
class Window:
    window_id: str
    minute: str
    service: str
    requests: int
    denied: int
    errors: int
    dropped: int

    @classmethod
    def parse(cls, row: dict) -> Window:
        exact(row, {"window_id", "minute", "service", "requests", "denied", "errors", "dropped"})
        requests, denied, errors, dropped = (count(row[k]) for k in ("requests", "denied", "errors", "dropped"))
        if denied + errors > requests:
            raise InputError("denied and errors must be disjoint subsets of requests")
        return cls(identifier(row["window_id"]), timestamp(row["minute"]), identifier(row["service"]), requests, denied, errors, dropped)


@dataclass(frozen=True, slots=True)
class Feedback:
    finding_id: str
    outcome: str

    @classmethod
    def parse(cls, row: dict) -> Feedback:
        exact(row, {"finding_id", "outcome"})
        outcome = row["outcome"]
        if not isinstance(outcome, str) or outcome not in OUTCOMES:
            raise InputError("unknown analyst outcome")
        return cls(identifier(row["finding_id"]), outcome)
