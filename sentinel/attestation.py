"""Authenticated local bundles of approved, redacted defensive telemetry.

HMAC authenticates possession of a shared secret, not the truth of the data,
the identity of an individual, or independent non-repudiation. No network I/O.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import BinaryIO, Iterator

from .contracts import InputError, exact, identifier, unique_pairs
from .report import write_atomic

FORMAT = "sentinel-aggregate-export-v1"
ALGORITHM = "hmac-sha256"
REQUIRED = frozenset({"inventory.jsonl", "windows.jsonl"})
OPTIONAL = frozenset({"ids-alerts.jsonl", "feedback.jsonl"})
MAX_MANIFEST = 16 * 1024
MAX_FILE = 32 * 1024 * 1024
CHUNK = 64 * 1024
HEX = re.compile(r"[0-9a-f]{64}")


class AttestationError(ValueError):
    """The authenticated bundle could not be accepted."""


@contextmanager
def regular_reader(path: Path, *, private: bool = False) -> Iterator[BinaryIO]:
    """Open a regular local file without following its final symlink.

    A trusted, protected parent directory is required. This reference entrypoint
    targets POSIX deployments with no-follow support.
    """
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise AttestationError("verified jobs require a supported POSIX filesystem")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise AttestationError("expected a regular input file")
        if private and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise AttestationError("key must be owned by the runtime user and private")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            yield stream
    finally:
        os.close(fd)


def read_key(path: Path) -> bytes:
    with regular_reader(path, private=True) as source:
        value = source.read(33)
    if len(value) != 32:
        raise AttestationError("expected exactly 32 bytes of protected key material")
    return value


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def is_digest(value: object) -> bool:
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def validate_body(body: dict, expected_scope: str) -> None:
    exact(body, {"format", "algorithm", "scope", "files"})
    if body["format"] != FORMAT or body["algorithm"] != ALGORITHM:
        raise AttestationError("unsupported input attestation format")
    if identifier(body["scope"]) != identifier(expected_scope):
        raise AttestationError("input bundle scope mismatch")
    files = body["files"]
    if not isinstance(files, dict) or not REQUIRED <= files.keys() or not files.keys() <= (REQUIRED | OPTIONAL):
        raise AttestationError("unexpected bundle artifact set")
    for meta in files.values():
        exact(meta, {"bytes", "sha256"})
        if type(meta["bytes"]) is not int or not 0 <= meta["bytes"] <= MAX_FILE or not is_digest(meta["sha256"]):
            raise AttestationError("invalid bundle artifact metadata")


def stream_metadata(path: Path, *, target: BinaryIO | None = None) -> dict:
    digest = hashlib.sha256()
    size = 0
    with regular_reader(path) as source:
        while chunk := source.read(CHUNK):
            size += len(chunk)
            if size > MAX_FILE:
                raise AttestationError("bundle artifact exceeds byte budget")
            digest.update(chunk)
            if target is not None:
                target.write(chunk)
    return {"bytes": size, "sha256": digest.hexdigest()}


def seal(directory: Path, scope: str, key: bytes, *, include_ids: bool = False, include_feedback: bool = False) -> dict:
    """Create a local manifest for an authorized exporter; no key is stored."""
    if len(key) != 32:
        raise AttestationError("invalid key length")
    names = set(REQUIRED)
    if include_ids:
        names.add("ids-alerts.jsonl")
    if include_feedback:
        names.add("feedback.jsonl")
    body = {"format": FORMAT, "algorithm": ALGORITHM, "scope": identifier(scope),
            "files": {name: stream_metadata(directory / name) for name in sorted(names)}}
    validate_body(body, scope)
    return {"body": body, "tag": hmac.digest(key, canonical(body), "sha256").hex()}


@dataclass(frozen=True, slots=True)
class StagedBundle:
    directory: Path
    scope: str
    manifest_sha256: str
    filenames: frozenset[str]

    def path(self, name: str) -> Path:
        if name not in self.filenames:
            raise AttestationError("artifact absent from authenticated manifest")
        return self.directory / name


def _read_manifest(directory: Path, scope: str, key: bytes) -> dict:
    if len(key) != 32:
        raise AttestationError("invalid key length")
    with regular_reader(directory / "manifest.json") as stream:
        raw = stream.read(MAX_MANIFEST + 1)
    if len(raw) > MAX_MANIFEST:
        raise AttestationError("manifest exceeds byte budget")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise AttestationError("invalid input manifest") from exc
    exact(value, {"body", "tag"})
    validate_body(value["body"], scope)
    if not is_digest(value["tag"]):
        raise AttestationError("invalid manifest authentication tag")
    expected = hmac.digest(key, canonical(value["body"]), "sha256").hex()
    if not hmac.compare_digest(expected, value["tag"]):
        raise AttestationError("manifest authentication failed")
    return value


@contextmanager
def stage_verified(directory: Path, scope: str, key: bytes) -> Iterator[StagedBundle]:
    """Authenticate and snapshot each declared file before parsing any telemetry.

    The consumed files are the private copies whose exact bytes were checked.
    Unlisted files are not opened or copied. Temporary files are cleaned up.
    """
    value = _read_manifest(directory, scope, key)
    files = value["body"]["files"]
    with tempfile.TemporaryDirectory(prefix="sentinel-verified-") as tmp:
        stage = Path(tmp)
        for name in sorted(files):
            with (stage / name).open("xb") as target:
                actual = stream_metadata(directory / name, target=target)
            if actual != files[name]:
                raise AttestationError("bundle artifact integrity mismatch")
        yield StagedBundle(stage, scope, hashlib.sha256(canonical(value)).hexdigest(), frozenset(files))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("seal", help="seal an approved local aggregate export")
    create.add_argument("--include-ids", action="store_true")
    create.add_argument("--include-feedback", action="store_true")
    sub.add_parser("verify", help="authenticate and verify all declared artifact bytes")
    args = parser.parse_args(argv)
    try:
        key = read_key(args.key_file)
        if args.command == "seal":
            manifest = seal(args.bundle, args.scope, key, include_ids=args.include_ids, include_feedback=args.include_feedback)
            write_atomic(args.bundle / "manifest.json", canonical(manifest).decode("utf-8") + "\n")
            print("Authenticated manifest written.")
        else:
            with stage_verified(args.bundle, args.scope, key) as staged:
                print(f"Verified input bundle: {staged.manifest_sha256}")
    except (AttestationError, InputError, OSError) as exc:
        detail = str(exc) if isinstance(exc, (AttestationError, InputError)) else "local input or output operation failed"
        print(f"Attestation error: {detail}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
