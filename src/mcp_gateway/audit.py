"""Structured audit log, redaction and metrics (Phase 9).

Every ``call_tool`` produces one ``call`` entry (JSON Lines) when it finishes,
whatever the outcome: allowed, denied, approved, rejected, failed. A call that
is about to be forwarded downstream first writes a ``forward`` entry, and if
that write fails the call is **denied**: nothing reaches a downstream server
without a line in the audit log first.

Entries never contain secrets: argument values are redacted (secret-looking
keys, known secret values, token-shaped strings) and long values are cut to
``max_value_chars`` with a sha256 so they can still be matched. The file
rotates at ``max_bytes``, keeping ``backup_count`` old files.

Hash chain
----------
Every entry starts with ``"prev"``: the sha256 of the previous line's bytes
(without its newline). The first entry ever has ``prev`` = 64 zeros
(:data:`GENESIS`). The chain runs on across rotation: a fresh file's first
entry points at the last line of ``audit.jsonl.1``. ``veto-mcp audit verify``
(:func:`verify_chain`) walks the oldest file to the newest and reports any link
that does not match, so an entry changed, removed or inserted in the middle of
the log is detected.

The previous line is always read back from the file, under a cross-process
lock (``audit.jsonl.lock``), because several gateways (one per stdio client)
may share one log. A last line cut short by a crash is ended with a newline and
chained like any other; ``prev`` comes first in each entry so even a cut-short
line keeps its own link.

What a plain chain cannot detect: the newest entries being cut off (the chain
up to the cut is still valid) or the whole log being rewritten with a fresh,
self-consistent chain. Ship the log somewhere the gateway cannot rewrite, or
record the last hash elsewhere, when that matters.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import statistics
import sys
import threading
import time
from collections import Counter, deque
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp_gateway import __version__

log = logging.getLogger(__name__)

GENESIS = "0" * 64
LOCK_TIMEOUT_SECONDS = 10.0
_TAIL_CHUNK = 8192
_PREV_PREFIX = re.compile(rb'^\{"prev":"([0-9a-f]{64})"')

REDACTED = "***"
MAX_DEPTH = 8
MAX_ITEMS = 50
_SECRET_KEY = re.compile(
    r"pass(word|wd|phrase)?|secret|token|api[_-]?key|auth|credential|private[_-]?key|"
    r"cookie|session[_-]?id|signature|bearer",
    re.IGNORECASE,
)
SECRET_VALUE = re.compile(
    r"(?:\bBearer\s+[A-Za-z0-9._~+/=-]{8,})"
    r"|(?:\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,})"
    r"|(?:\bgh[pousr]_[A-Za-z0-9]{20,})"
    r"|(?:\bxox[abprs]-[A-Za-z0-9-]{10,})"
    r"|(?:\bAKIA[0-9A-Z]{16}\b)"
    r"|(?:\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
    r"|(?:-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$))"
)


class AuditError(RuntimeError):
    """The audit log could not be written."""


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #
class Redactor:
    def __init__(self, max_value_chars: int = 256, secrets: Iterable[str] = ()) -> None:
        self.max_value_chars = max_value_chars
        self._secrets = tuple(sorted({s for s in secrets if len(s) >= 4}, key=len, reverse=True))  # noqa: PLR2004

    def mask(self, value: str) -> str:
        """Hide known secrets and token-shaped strings (no truncation)."""
        for secret in self._secrets:
            value = value.replace(secret, REDACTED)
        return SECRET_VALUE.sub(REDACTED, value)

    def text(self, value: str) -> str:
        """:meth:`mask`, then cut to ``max_value_chars`` (keeping a sha256 of the original)."""
        value = self.mask(value)
        if len(value) > self.max_value_chars:
            digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:16]
            extra = len(value) - self.max_value_chars
            value = f"{value[: self.max_value_chars]}...[+{extra} chars, sha256:{digest}]"
        return value

    def value(self, value: Any, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            return "[nested too deep]"
        if isinstance(value, str):
            return self.text(value)
        if value is None or isinstance(value, bool | int | float):
            return value
        if isinstance(value, Mapping):
            out: dict[str, Any] = {}
            for i, (k, v) in enumerate(value.items()):
                if i >= MAX_ITEMS:
                    out["..."] = f"[{len(value) - MAX_ITEMS} more keys]"
                    break
                key = self.text(str(k))
                out[key] = REDACTED if _SECRET_KEY.search(str(k)) else self.value(v, depth + 1)
            return out
        if isinstance(value, list | tuple):
            items = [self.value(v, depth + 1) for v in value[:MAX_ITEMS]]
            if len(value) > MAX_ITEMS:
                items.append(f"[{len(value) - MAX_ITEMS} more items]")
            return items
        return self.text(repr(value))


# --------------------------------------------------------------------------- #
# Rotating, hash-chained JSON Lines file
# --------------------------------------------------------------------------- #
def line_hash(line: bytes) -> str:
    """The chain hash of one line (its bytes without the newline)."""
    return hashlib.sha256(line).hexdigest()


def audit_files(path: Path) -> list[Path]:
    """The log and its rotated files, oldest first (``audit.jsonl.5`` ... ``audit.jsonl``)."""
    rotated = []
    for candidate in path.parent.glob(f"{path.name}.*"):
        suffix = candidate.name[len(path.name) + 1 :]
        if suffix.isdigit():
            rotated.append((int(suffix), candidate))
    files = [p for _, p in sorted(rotated, reverse=True)]
    if path.is_file():
        files.append(path)
    return files


def _last_line(path: Path) -> tuple[bytes, bool] | None:
    """The file's last line (without newline) and whether it was complete; None if empty."""
    try:
        fh = path.open("rb")
    except FileNotFoundError:
        return None
    with fh:
        end = fh.seek(0, 2)
        if end == 0:
            return None
        fh.seek(end - 1)
        complete = fh.read(1) == b"\n"
        stop = end - 1 if complete else end  # the line's last byte is before this
        buf = b""  # always the bytes [pos, stop)
        pos = stop
        while pos > 0:
            step = min(_TAIL_CHUNK, pos)
            pos -= step
            fh.seek(pos)
            buf = fh.read(step) + buf
            cut = buf.rfind(b"\n")
            if cut != -1:
                return buf[cut + 1 :], complete
        return buf, complete


@contextmanager
def _interprocess_lock(path: Path) -> Iterator[None]:
    """An exclusive lock on ``path`` shared with other processes (and released on exit)."""
    with path.open("a+b") as fh:
        if sys.platform == "win32":
            import msvcrt  # noqa: PLC0415

            deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
            while True:
                fh.seek(0)
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.002)
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl  # noqa: PLC0415

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class _RotatingWriter:
    """Append-only, hash-chained JSONL with size-based rotation.

    Errors propagate (unlike logging handlers). Safe across threads and processes.
    """

    def __init__(self, path: Path, max_bytes: int, backup_count: int) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self._lock = threading.Lock()
        self._lock_path = path.with_name(f"{path.name}.lock")
        path.parent.mkdir(parents=True, exist_ok=True)

    def write_entry(self, entry: Mapping[str, Any]) -> None:
        """Append ``entry`` with ``prev`` set to the hash of the line before it."""
        with self._lock, _interprocess_lock(self._lock_path):
            tail = _last_line(self.path)
            sep = b"" if tail is None or tail[1] else b"\n"  # end a line cut short by a crash
            if tail is None:
                tail = _last_line(self.path.with_name(f"{self.path.name}.1"))
            prev = GENESIS if tail is None else line_hash(tail[0])
            line = json.dumps(
                {"prev": prev, **entry}, ensure_ascii=False, default=str, separators=(",", ":")
            )
            data = sep + line.encode("utf-8", "surrogatepass") + b"\n"
            try:
                size = self.path.stat().st_size
            except FileNotFoundError:
                size = 0
            if size and size + len(data) > self.max_bytes:
                self._rotate()
                data = data[len(sep) :]
            with self.path.open("ab") as fh:
                fh.write(data)
                fh.flush()

    def _rotate(self) -> None:
        for i in range(self.backup_count - 1, 0, -1):
            src = self.path.with_name(f"{self.path.name}.{i}")
            if src.exists():
                src.replace(self.path.with_name(f"{self.path.name}.{i + 1}"))
        self.path.replace(self.path.with_name(f"{self.path.name}.1"))


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #
class Metrics:
    """In-memory counters, exposed on the gateway://status resource."""

    def __init__(self, window: int = 1000) -> None:
        self.calls = 0
        self.decisions: Counter[str] = Counter()
        self.statuses: Counter[str] = Counter()
        self.denied_by_rule: Counter[str] = Counter()
        self.searches = 0
        self._latency: deque[float] = deque(maxlen=window)
        self._lock = threading.Lock()

    def record_call(self, decision: str, status: str, rule: str | None, duration_ms: float) -> None:
        with self._lock:
            self.calls += 1
            self.decisions[decision] += 1
            self.statuses[status] += 1
            if decision == "deny" and rule:
                self.denied_by_rule[rule] += 1
            self._latency.append(duration_ms)

    def record_search(self) -> None:
        with self._lock:
            self.searches += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            lat = sorted(self._latency)
            latency: dict[str, float] = {}
            if lat:
                latency = {
                    "p50_ms": round(statistics.median(lat), 2),
                    "p95_ms": round(lat[min(len(lat) - 1, int(len(lat) * 0.95))], 2),
                    "max_ms": round(lat[-1], 2),
                }
            return {
                "calls": self.calls,
                "searches": self.searches,
                "decisions": dict(self.decisions),
                "statuses": dict(self.statuses),
                "denied_by_rule": dict(self.denied_by_rule),
                "latency": latency,
            }


# --------------------------------------------------------------------------- #
# The audit log
# --------------------------------------------------------------------------- #
class AuditLog:
    def __init__(
        self,
        path: Path,
        *,
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
        redactor: Redactor | None = None,
    ) -> None:
        self._writer = _RotatingWriter(path, max_bytes, backup_count)
        self.redactor = redactor or Redactor()
        self.path = path
        self.healthy = True

    def write(self, event: str, **fields: Any) -> None:
        """Write one entry. Raises :class:`AuditError` if it cannot be written."""
        entry: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "event": event,
            "gateway_version": __version__,
        }
        for key, value in fields.items():
            if value is None:
                continue
            if key == "arguments":
                entry[key] = self.redactor.value(value)
            elif isinstance(value, str):
                entry[key] = self.redactor.mask(value)
            else:
                entry[key] = value
        try:
            self._writer.write_entry(entry)
        except Exception as exc:
            self.healthy = False
            log.error("audit: cannot write to %s: %s", self.path, exc)
            raise AuditError(f"audit log write failed: {exc}") from exc
        self.healthy = True

    def try_write(self, event: str, **fields: Any) -> bool:
        """Like :meth:`write`, but returns False instead of raising (for best-effort events)."""
        try:
            self.write(event, **fields)
        except AuditError:
            return False
        return True


# --------------------------------------------------------------------------- #
# Verifying the chain
# --------------------------------------------------------------------------- #
MAX_PROBLEMS = 20


@dataclass
class ChainReport:
    files: list[Path] = field(default_factory=list)
    entries: int = 0
    unchained: int = 0
    """Entries from before chaining began (written by an older version): not verifiable."""
    complete_history: bool = False
    """The oldest entry is the genesis entry, so no older files were rotated away."""
    last_hash: str | None = None
    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    def problem(self, text: str) -> None:
        if len(self.problems) < MAX_PROBLEMS:
            self.problems.append(text)
        elif len(self.problems) == MAX_PROBLEMS:
            self.problems.append("... more problems not shown")


def _prev_of(line: bytes) -> tuple[str | None, bool]:
    """``(prev, parsed)``: the entry's link, and whether the line is a whole JSON object."""
    try:
        entry = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError):
        match = _PREV_PREFIX.match(line)
        return (match.group(1).decode() if match else None), False
    if not isinstance(entry, dict):
        return None, False
    prev = entry.get("prev")
    return (prev if isinstance(prev, str) else None), True


def verify_chain(path: Path) -> ChainReport:
    """Walk the log from the oldest rotated file to ``path`` and check every link."""
    report = ChainReport(files=audit_files(path))
    previous: str | None = None
    chained = False
    for file in report.files:
        with file.open("rb") as fh:
            for number, raw in enumerate(fh, 1):
                where = f"{file.name}:{number}"
                complete = raw.endswith(b"\n")
                line = raw[:-1] if complete else raw
                prev, parsed = _prev_of(line)
                if not complete:
                    report.warnings.append(f"{where}: incomplete last line (a write was cut short)")
                elif not parsed and prev is not None:
                    report.warnings.append(f"{where}: entry cut short by a crash (link intact)")
                if prev is None:
                    if chained or not parsed:
                        report.problem(f"{where}: entry has no chain link")
                    else:
                        report.unchained += 1
                else:
                    if previous is None:
                        report.complete_history = prev == GENESIS
                    elif prev != previous:
                        report.problem(
                            f"{where}: chain broken (an entry before it was changed, "
                            "removed or inserted)"
                        )
                    chained = True
                previous = line_hash(line)
                report.entries += 1
    report.last_hash = previous
    return report
