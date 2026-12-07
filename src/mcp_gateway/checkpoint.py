"""Signed checkpoints of the audit log's hash chain.

The chain (``audit.py``) shows an entry changed, removed or inserted, but not
the newest entries cut off, nor the whole log rewritten: a rewritten log is a
valid chain of its own. A checkpoint closes that gap for everything up to the
moment it was taken. ``audit checkpoint`` signs the hash of the newest entry
with an Ed25519 key and writes the signature to a folder outside the log's
own; ``audit verify --checkpoints DIR`` checks every signature and then that
every checkpointed entry is still in the chain. A log cut short through a
checkpointed entry, or rewritten, no longer holds that entry: verification
fails.

Rotation (``audit.backup_count``) drops the oldest files, and with them old
checkpointed entries. A missing entry is accepted only when a checkpoint signed
*later* is still in the log and the log's history is incomplete: an intact chain
through the later entry means everything before it is the original, so the
older entry can only have been rotated away. The newest checkpoint must always
be found.

The key is never read from the log's folder, and checkpoints are never written
there: whoever can rewrite the log can usually write next to it. The signature
is what makes a checkpoint worth keeping where the log's writer *can* reach it
(a shared folder, a ticket, another machine): it cannot be forged without the
key. Keep the key away from the account the gateway runs as.

A checkpoint file (JSON, one per checkpoint, never overwritten)::

    {
        "format": "mcp-gateway-guard/audit-checkpoint/1",
        "hash": "<64 hex>",
        "entries": 1234,
        "created": "2026-12-06T10:42:07Z",
        "key_id": "<16 hex>",
        "signature": "<base64>",
    }

The signature covers the canonical JSON (sorted keys, no spaces) of every field
but ``signature``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from mcp_gateway.audit import ChainReport, is_entry_hash, verify_chain

FORMAT = "mcp-gateway-guard/audit-checkpoint/1"
KEY_ENV = "MCP_GATEWAY_AUDIT_KEY"
"""The signing key as PEM text, for schedulers that hand secrets over in the environment."""
MAX_CHECKPOINT_BYTES = 4096
MAX_CHECKPOINTS = 100_000


class CheckpointError(Exception):
    """A key or folder that cannot be used; the message says why."""


@dataclass(frozen=True)
class Checkpoint:
    file: Path
    hash: str
    entries: int
    created: str
    key_id: str


@dataclass
class CheckpointReport:
    checkpoints: list[Checkpoint] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def _inside(path: Path, folder: Path) -> bool:
    path, folder = path.resolve(), folder.resolve()
    return path == folder or folder in path.parents


def _refuse_log_folder(path: Path, audit_log: Path, what: str) -> None:
    if _inside(path, audit_log.parent):
        raise CheckpointError(
            f"{what} {path} is inside the audit log's folder {audit_log.parent}: whoever can "
            "rewrite the log can usually write there too. Use a folder elsewhere."
        )


def key_id(public: Ed25519PublicKey) -> str:
    """First 16 hex digits of the sha256 of the raw public key."""
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def _private_from_pem(data: bytes, where: str) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CheckpointError(f"{where} is not an unencrypted PEM private key ({exc})") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise CheckpointError(f"{where} is not an Ed25519 key")
    return key


def signing_key(key_file: Path | None, audit_log: Path) -> Ed25519PrivateKey:
    """The key from ``key_file``, else from ``$MCP_GATEWAY_AUDIT_KEY`` (PEM text)."""
    if key_file is not None:
        _refuse_log_folder(key_file, audit_log, "the key file")
        try:
            data = key_file.read_bytes()
        except OSError as exc:
            raise CheckpointError(f"cannot read the key file {key_file}: {exc}") from None
        return _private_from_pem(data, str(key_file))
    text = os.environ.get(KEY_ENV)
    if not text:
        raise CheckpointError(f"no signing key: pass --key FILE or set {KEY_ENV} (PEM text)")
    return _private_from_pem(text.encode(), f"${KEY_ENV}")


def verify_key(
    public_file: Path | None, key_file: Path | None, audit_log: Path
) -> Ed25519PublicKey:
    """The public key from ``public_file``, else derived from the signing key."""
    if public_file is None:
        return signing_key(key_file, audit_log).public_key()
    _refuse_log_folder(public_file, audit_log, "the public key file")
    try:
        key = serialization.load_pem_public_key(public_file.read_bytes())
    except (OSError, ValueError, UnsupportedAlgorithm) as exc:
        raise CheckpointError(f"cannot read the public key {public_file}: {exc}") from None
    if not isinstance(key, Ed25519PublicKey):
        raise CheckpointError(f"{public_file} is not an Ed25519 public key")
    return key


def generate_key(out: Path, audit_log: Path) -> Path:
    """Write a new private key to ``out`` and its public key to ``out``.pub; never overwrite.

    The private key file is created readable by its owner only on POSIX; on
    Windows it inherits the folder's permissions, so choose the folder with care.
    """
    _refuse_log_folder(out, audit_log, "the key file")
    public_out = out.with_name(out.name + ".pub")
    for existing in (out, public_out):
        if existing.exists():
            raise CheckpointError(f"{existing} exists already; not overwriting a key")
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise CheckpointError(f"{out} exists already; not overwriting a key") from None
    with os.fdopen(fd, "wb") as fh:
        fh.write(private_pem)
    try:
        with public_out.open("xb") as fh:
            fh.write(public_pem)
    except FileExistsError:
        raise CheckpointError(f"{public_out} exists already; not overwriting it") from None
    return public_out


def _payload(fields: dict[str, Any]) -> bytes:
    signed = {k: v for k, v in fields.items() if k != "signature"}
    return json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()


def write_checkpoint(
    report: ChainReport,
    key: Ed25519PrivateKey,
    out_dir: Path,
    audit_log: Path,
    now: datetime | None = None,
) -> Path:
    """Sign the chain head of a verified ``report`` and write it to ``out_dir``."""
    _refuse_log_folder(out_dir, audit_log, "the checkpoint folder")
    if not report.ok:
        raise CheckpointError("the chain is broken: not signing it (run audit verify)")
    if report.last_hash is None or report.entries == report.unchained:
        raise CheckpointError("the log has no chained entries yet: nothing to checkpoint")
    created = (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fields: dict[str, Any] = {
        "format": FORMAT,
        "hash": report.last_hash,
        "entries": report.entries,
        "created": created,
        "key_id": key_id(key.public_key()),
    }
    fields["signature"] = base64.b64encode(key.sign(_payload(fields))).decode()
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = created.replace("-", "").replace(":", "")
    path = out_dir / f"{stamp}-{report.last_hash[:16]}.json"
    with path.open("x", encoding="utf-8") as fh:  # never overwrite a checkpoint
        json.dump(fields, fh, indent=2)
        fh.write("\n")
    return path


def read_checkpoints(folder: Path, public: Ed25519PublicKey) -> CheckpointReport:
    """Every ``*.json`` in ``folder``, each with a signature that must verify."""
    report = CheckpointReport()
    if not folder.is_dir():
        report.problems.append(f"no checkpoint folder at {folder}")
        return report
    expected_id = key_id(public)
    files = sorted(folder.glob("*.json"))
    if len(files) > MAX_CHECKPOINTS:
        report.problems.append(
            f"{len(files)} files in {folder}: more than {MAX_CHECKPOINTS}, not read"
        )
        return report
    for file in files:
        problem = _read_one(file, public, expected_id, report)
        if problem is not None:
            report.problems.append(f"checkpoint {file.name}: {problem}")
    if not files:
        report.problems.append(
            f"no checkpoints in {folder}: nothing to check against (were they removed?)"
        )
    return report


def _read_one(  # noqa: PLR0911 - one return per reason a file is refused
    file: Path, public: Ed25519PublicKey, expected_id: str, report: CheckpointReport
) -> str | None:
    try:
        if file.stat().st_size > MAX_CHECKPOINT_BYTES:
            return "too large to be a checkpoint"
        fields = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return f"unreadable ({exc})"
    if not isinstance(fields, dict) or fields.get("format") != FORMAT:
        return f"not a checkpoint (format is not {FORMAT})"
    digest, entries, created = fields.get("hash"), fields.get("entries"), fields.get("created")
    signature = fields.get("signature")
    if not (
        isinstance(digest, str)
        and is_entry_hash(digest)
        and isinstance(entries, int)
        and isinstance(created, str)
        and isinstance(signature, str)
    ):
        return "malformed"
    if fields.get("key_id") != expected_id:
        return f"signed by another key ({fields.get('key_id')!r}, expected {expected_id})"
    try:
        public.verify(base64.b64decode(signature, validate=True), _payload(fields))
    except (InvalidSignature, binascii.Error, ValueError):
        return "the signature does not verify: the checkpoint was altered or forged"
    report.checkpoints.append(Checkpoint(file, digest, entries, created, expected_id))
    return None


def check_log(audit_log: Path, found: CheckpointReport, expect: Iterable[str] = ()) -> ChainReport:
    """The chain of ``audit_log``, checked against every signed checkpoint in ``found``.

    Problems reading the checkpoints are problems of the report. A checkpointed
    entry that is not in the log is a problem, unless rotation explains it (see
    the module docstring); then it is a warning.
    """
    wanted = [c.hash for c in found.checkpoints]
    report = verify_chain(audit_log, expect=wanted, missing_is_problem=False)
    noted = verify_chain(audit_log, expect=expect) if expect else None
    if noted is not None:  # --expect hashes keep their own, stricter rule
        for problem in noted.problems:
            if problem not in report.problems:
                report.problem(problem)
    for problem in found.problems:
        report.problem(problem)
    present = set(report.expected_found)
    newest_found = max((c.created for c in found.checkpoints if c.hash in present), default=None)
    for cp in sorted(found.checkpoints, key=lambda c: c.created):
        if cp.hash in present:
            continue
        if not report.complete_history and newest_found is not None and cp.created < newest_found:
            report.warnings.append(
                f"checkpoint {cp.file.name}: its entry was rotated away (a checkpoint signed "
                "later is still in the log, and the chain through it is intact)"
            )
            continue
        rotated = (
            ""
            if report.complete_history
            else " (or every file holding it was rotated away: checkpoint more often than "
            "the log rotates, or archive old checkpoints with the rotated files)"
        )
        report.problem(
            f"checkpoint {cp.file.name} (signed {cp.created}): entry {cp.hash[:16]}... is not "
            f"in the log: the newest entries were cut off or the log was rewritten{rotated}"
        )
    return report
