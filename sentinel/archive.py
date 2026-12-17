"""Local, single-scope transactional archive for defensive review artifacts.

The archive authenticates nothing: unkeyed digests detect accidental corruption,
not a malicious administrator. Use approved protected storage and independent
provenance controls. All reads and writes are local; there are no action APIs.
"""
from __future__ import annotations

import argparse
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys

from .contracts import InputError, identifier
from .report import render_html, write_atomic

SCHEMA_VERSION = 1
MAX_ARTIFACT = 64 * 1024 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")


class ArchiveError(ValueError):
    """Archive operation could not be completed safely."""


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(data: dict) -> bytes:
    return (json.dumps(data, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")


@dataclass(frozen=True)
class Bundle:
    record_id: str
    manifest: bytes
    report_json: bytes
    report_html: bytes


def bundle_for(scope: str, data: dict) -> Bundle:
    scope = identifier(scope)
    json_bytes = canonical(data)
    html_bytes = render_html(data).encode("utf-8")
    if max(len(json_bytes), len(html_bytes)) > MAX_ARTIFACT:
        raise ArchiveError("report exceeds archive artifact budget")
    manifest = canonical({
        "archive_schema": SCHEMA_VERSION,
        "scope": scope,
        "batch_id": data["batch_id"],
        "report_schema": data["schema_version"],
        "json_sha256": sha(json_bytes),
        "html_sha256": sha(html_bytes),
        "json_bytes": len(json_bytes),
        "html_bytes": len(html_bytes),
    })
    return Bundle(sha(manifest), manifest, json_bytes, html_bytes)


class Archive:
    """SQLite transaction boundary for one operator-approved pseudonymous scope."""

    def __init__(self, path: Path, scope: str):
        self.path = path.absolute()
        self.scope = identifier(scope)

    def _connect(self, *, readonly: bool) -> sqlite3.Connection:
        if self.path.is_symlink():
            raise ArchiveError("archive path cannot be a symbolic link")
        if not readonly:
            # The parent directory must already be protected by the operator.
            # O_EXCL avoids truncating an existing archive.
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                if not self.path.is_file():
                    raise ArchiveError("archive path is not a regular file")
            else:
                os.close(fd)
        uri = self.path.as_uri() + ("?mode=ro" if readonly else "?mode=rw")
        connection = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * MAX_ARTIFACT + 1024 * 1024)
            connection.execute("PRAGMA trusted_schema=OFF")
            if not readonly:
                connection.execute("PRAGMA synchronous=FULL")
            return connection
        except BaseException:
            connection.close()
            raise

    def _check_scope(self, conn: sqlite3.Connection) -> None:
        if conn.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
            raise ArchiveError("unsupported or uninitialized archive schema")
        row = conn.execute("SELECT scope FROM archive_meta WHERE singleton=1").fetchone()
        if row != (self.scope,):
            raise ArchiveError("archive scope mismatch")

    def _initialize(self, conn: sqlite3.Connection) -> None:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            if conn.execute("SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").fetchone()[0]:
                raise ArchiveError("refusing to initialize an unrelated database")
            conn.execute("CREATE TABLE archive_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), scope TEXT NOT NULL)")
            conn.execute("""
                CREATE TABLE reviews (
                    record_id TEXT PRIMARY KEY,
                    manifest BLOB NOT NULL,
                    report_json BLOB NOT NULL,
                    report_html BLOB NOT NULL,
                    created_at TEXT NOT NULL
                ) WITHOUT ROWID
            """)
            conn.execute("INSERT INTO archive_meta VALUES (1, ?)", (self.scope,))
            conn.execute("PRAGMA user_version=1")
        self._check_scope(conn)

    def put(self, data: dict) -> str:
        bundle = bundle_for(self.scope, data)
        with closing(self._connect(readonly=False)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            self._initialize(conn)
            conn.execute(
                "INSERT INTO reviews VALUES (?, ?, ?, ?, ?) ON CONFLICT(record_id) DO NOTHING",
                (bundle.record_id, bundle.manifest, bundle.report_json, bundle.report_html,
                 datetime.now(timezone.utc).isoformat()),
            )
            # A duplicate is successful only if the stored bytes agree.
            if self._get(conn, bundle.record_id) != bundle:
                raise ArchiveError("archive content mismatch")
        return bundle.record_id

    def _get(self, conn: sqlite3.Connection, record_id: str) -> Bundle:
        if not isinstance(record_id, str) or not DIGEST.fullmatch(record_id):
            raise ArchiveError("invalid archive record identifier")
        sizes = conn.execute(
            "SELECT length(manifest), length(report_json), length(report_html) FROM reviews WHERE record_id=?",
            (record_id,),
        ).fetchone()
        if sizes is None:
            raise ArchiveError("archive record not found")
        if sizes[0] > 8192 or max(sizes[1:]) > MAX_ARTIFACT:
            raise ArchiveError("archive record exceeds size limit")
        row = conn.execute(
            "SELECT manifest, report_json, report_html FROM reviews WHERE record_id=?",
            (record_id,),
        ).fetchone()
        manifest, json_bytes, html_bytes = row
        if not all(isinstance(value, bytes) for value in row):
            raise ArchiveError("archive record type mismatch")
        if sha(manifest) != record_id:
            raise ArchiveError("manifest digest mismatch")
        try:
            m = json.loads(manifest)
            data = json.loads(json_bytes)
            expected = {
                "archive_schema": SCHEMA_VERSION, "scope": self.scope,
                "batch_id": data["batch_id"], "report_schema": data["schema_version"],
                "json_sha256": sha(json_bytes), "html_sha256": sha(html_bytes),
                "json_bytes": len(json_bytes), "html_bytes": len(html_bytes),
            }
        except (ValueError, TypeError, KeyError, RecursionError) as exc:
            raise ArchiveError("invalid archived report") from exc
        if m != expected or canonical(expected) != manifest:
            raise ArchiveError("artifact integrity mismatch")
        return Bundle(record_id, manifest, json_bytes, html_bytes)

    def get(self, record_id: str) -> Bundle:
        with closing(self._connect(readonly=True)) as conn, conn:
            conn.execute("BEGIN")
            self._check_scope(conn)
            return self._get(conn, record_id)

    def list(self, *, limit: int = 100) -> list[dict]:
        if type(limit) is not int or not 1 <= limit <= 1_000:
            raise ArchiveError("list limit must be between 1 and 1000")
        with closing(self._connect(readonly=True)) as conn, conn:
            conn.execute("BEGIN")
            self._check_scope(conn)
            rows = conn.execute(
                "SELECT record_id, created_at FROM reviews ORDER BY created_at DESC, record_id LIMIT ?", (limit,),
            ).fetchall()
            return [{"record_id": row[0], "created_at": row[1]} for row in rows]

    def export(self, record_id: str, directory: Path) -> None:
        # Verify first. Each output file is replaced atomically; SQLite is the
        # authoritative atomic bundle, not these three individual export files.
        bundle = self.get(record_id)
        write_atomic(directory / "report.json", bundle.report_json.decode("utf-8"))
        write_atomic(directory / "report.html", bundle.report_html.decode("utf-8"))
        write_atomic(directory / "manifest.json", bundle.manifest.decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--scope", required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    listing = sub.add_parser("list", help="list bounded archive metadata")
    listing.add_argument("--limit", type=int, default=100)
    verify = sub.add_parser("verify", help="verify one archived artifact bundle")
    verify.add_argument("record_id")
    export = sub.add_parser("export", help="export a verified archive bundle")
    export.add_argument("record_id")
    export.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        archive = Archive(args.database, args.scope)
        if args.command == "list":
            print(json.dumps(archive.list(limit=args.limit), indent=2))
        elif args.command == "verify":
            archive.get(args.record_id)
            print("Artifact integrity verified (not source authentication).")
        else:
            archive.export(args.record_id, args.out)
            print("Verified artifacts exported.")
    except (ArchiveError, InputError, OSError, sqlite3.Error, UnicodeError) as exc:
        detail = str(exc) if isinstance(exc, (ArchiveError, InputError)) else "local archive operation failed"
        print(f"Archive error: {detail}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
