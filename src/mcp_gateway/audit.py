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
# A value written next to a secret's name (`password=...`, `DB_PASSWORD: '...'`,
# `"api_key": "..."`, `aws secret <key>`), whatever the value's shape. With `=` or
# `:` the value needs 6+ characters; after a plain space it must look like a key
# (16+ key characters, with letters and digits), so prose such as "the secret
# ingredient" or "password policy: ..." is left alone.
#
# Not one regular expression: the obvious one (a lazy name prefix, then the value)
# backtracks quadratically, 34 s on 20 KB of `a.a.a...`, and the audit log masks
# values the agent sends. Each piece below matches at a fixed position and the
# scan never goes back over a value it masked, so the cost is linear.
_IDENTIFIER = re.compile(r"[\w.-]+")
_SECRET_NAME = re.compile(
    r"pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential",
    re.IGNORECASE,
)
_ASSIGN = re.compile(r"[\"']?[ \t]*[=:][ \t]*[\"']?")
_SPACES = re.compile(r"[ \t]+")
_VALUE_END = re.compile(r"[\s\"',;&]")
_KEY_CHARS = re.compile(r"[A-Za-z0-9/+_.~=-]+")
_ALREADY_MASKED = ("[REDACTED", REDACTED)
MIN_ASSIGNED_CHARS = 6
MIN_KEY_CHARS = 16


def _assigned_value(text: str, end: int) -> tuple[int, int] | None:
    """The span of the secret value that follows a secret's name ending at ``end``."""
    assign = _ASSIGN.match(text, end)
    if assign is not None:
        start = assign.end()
        if text.startswith(_ALREADY_MASKED, start):
            return None
        stop = _VALUE_END.search(text, start)
        value_end = stop.start() if stop else len(text)
        return (start, value_end) if value_end - start >= MIN_ASSIGNED_CHARS else None
    spaces = _SPACES.match(text, end)
    if spaces is None:
        return None
    key = _KEY_CHARS.match(text, spaces.end())
    if key is None or key.end() - key.start() < MIN_KEY_CHARS:
        return None
    word = key.group(0)
    if not (any(c.isdigit() for c in word) and any(c.isalpha() for c in word)):
        return None
    return key.start(), key.end()


def mask_assignments(text: str, marker: str) -> tuple[str, int]:
    """Replace each value written next to a secret's name with ``marker``; keep the name."""
    parts: list[str] = []
    done = 0
    count = 0
    for name in _IDENTIFIER.finditer(text):
        if name.start() < done or not _SECRET_NAME.search(name.group(0)):
            continue
        span = _assigned_value(text, name.end())
        if span is None:
            continue
        parts += [text[done : span[0]], marker]
        done = span[1]
        count += 1
    if not count:
        return text, 0
    parts.append(text[done:])
    return "".join(parts), count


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
        return mask_assignments(SECRET_VALUE.sub(REDACTED, value), REDACTED)[0]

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
        self._dropped: str | None = None
        """Last hash of the history rotation threw away, until an entry records it."""
        self._rotation_failed = False
        path.parent.mkdir(parents=True, exist_ok=True)

    def write_entry(self, entry: Mapping[str, Any]) -> None:
        """Append ``entry`` with ``prev`` set to the hash of the line before it."""
        with self._lock, _interprocess_lock(self._lock_path):
            tail = _last_line(self.path)
            sep = b"" if tail is None or tail[1] else b"\n"  # end a line cut short by a crash
            if tail is None:
                tail = _last_line(self.path.with_name(f"{self.path.name}.1"))
            prev = GENESIS if tail is None else line_hash(tail[0])
            data = self._encode(prev, entry, sep)
            try:
                size = self.path.stat().st_size
            except FileNotFoundError:
                size = 0
            if size and size + len(data) > self.max_bytes:
                rotated = self._rotate()
                if self._dropped is not None:
                    # Name the end of the history rotation threw away, inside the
                    # chain, so `verify` can tell rotation from someone cutting the head.
                    entry = {**entry, "history_dropped_through": self._dropped}
                data = self._encode(prev, entry, b"" if rotated else sep)
            with self.path.open("ab") as fh:
                fh.write(data)
                fh.flush()
            self._dropped = None

    @staticmethod
    def _encode(prev: str, entry: Mapping[str, Any], sep: bytes) -> bytes:
        line = json.dumps(
            {"prev": prev, **entry}, ensure_ascii=False, default=str, separators=(",", ":")
        )
        return sep + line.encode("utf-8", "surrogatepass") + b"\n"

    def _rotate(self) -> bool:
        """Shift the files up by one. False if one of them cannot be moved just now.

        On Windows a file that any other program has open (a log shipper, an editor,
        ``audit verify``) cannot be renamed. Then the log simply grows past
        ``max_bytes`` until it can: an entry is never lost over it, and no call is
        denied. A shift that stops half way leaves a gap in the numbering, and the next
        one only moves files up to that gap, so a retry never throws away more history.
        """
        slots = [
            self.path.with_name(f"{self.path.name}.{i}") for i in range(1, self.backup_count + 1)
        ]
        files = [self.path, *slots]
        free = next((i for i, f in enumerate(files) if not f.exists()), len(files) - 1)
        try:
            for i in range(free, 0, -1):
                if i == len(files) - 1:
                    tail = _last_line(files[i])  # about to be overwritten, if it exists
                    files[i - 1].replace(files[i])
                    self._dropped = self._dropped if tail is None else line_hash(tail[0])
                else:
                    files[i - 1].replace(files[i])
        except OSError as exc:
            if not self._rotation_failed:
                log.warning(
                    "audit: cannot rotate %s now, so it grows past its limit; is another "
                    "program reading it? (%s)",
                    self.path,
                    exc,
                )
            self._rotation_failed = True
            return False
        self._rotation_failed = False
        return True


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #
LATENCY_BUCKETS_MS = (5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000)
"""Upper bounds of the call-duration histogram on /metrics (milliseconds)."""


class Metrics:
    """In-memory counters, exposed on the gateway://status resource and /metrics."""

    def __init__(self, window: int = 1000) -> None:
        self.calls = 0
        self.by_outcome: Counter[tuple[str, str, str]] = Counter()
        """(server, decision, status) -> calls."""
        self.bucket_counts = [0] * len(LATENCY_BUCKETS_MS)
        self.duration_sum_ms = 0.0
        self.decisions: Counter[str] = Counter()
        self.statuses: Counter[str] = Counter()
        self.denied_by_rule: Counter[str] = Counter()
        self.searches = 0
        self._latency: deque[float] = deque(maxlen=window)
        self._lock = threading.Lock()

    def record_call(
        self,
        decision: str,
        status: str,
        rule: str | None,
        duration_ms: float,
        server: str | None = None,
    ) -> None:
        with self._lock:
            self.calls += 1
            self.by_outcome[(server or "unknown", decision, status)] += 1
            self.duration_sum_ms += duration_ms
            for i, bound in enumerate(LATENCY_BUCKETS_MS):
                if duration_ms <= bound:
                    self.bucket_counts[i] += 1
                    break
            self.decisions[decision] += 1
            self.statuses[status] += 1
            if decision == "deny" and rule:
                self.denied_by_rule[rule] += 1
            self._latency.append(duration_ms)

    def record_search(self) -> None:
        with self._lock:
            self.searches += 1

    def histogram(self) -> tuple[list[tuple[float, int]], int, float]:
        """Cumulative (upper bound ms, count) pairs, the total count and the sum (ms)."""
        with self._lock:
            out, running = [], 0
            for bound, count in zip(LATENCY_BUCKETS_MS, self.bucket_counts, strict=True):
                running += count
                out.append((float(bound), running))
            return out, self.calls, self.duration_sum_ms

    def outcomes(self) -> dict[tuple[str, str, str], int]:
        with self._lock:
            return dict(self.by_outcome)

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
    expected_found: list[str] = field(default_factory=list)
    """Hashes noted earlier (``verify --expect``) that are still in the log."""
    expected_missing: list[str] = field(default_factory=list)
    """Hashes noted earlier that are gone: the log was cut through them, or rewritten."""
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


def _prev_of(line: bytes) -> tuple[str | None, bool, str | None]:
    """``(prev, parsed, dropped)``: the entry's link, whether the line is a whole JSON
    object, and the ``history_dropped_through`` hash a rotation recorded in it."""
    try:
        entry = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError):
        match = _PREV_PREFIX.match(line)
        return (match.group(1).decode() if match else None), False, None
    if not isinstance(entry, dict):
        return None, False, None
    prev = entry.get("prev")
    dropped = entry.get("history_dropped_through")
    return (
        (prev if isinstance(prev, str) else None),
        True,
        (dropped if isinstance(dropped, str) else None),
    )


def is_entry_hash(value: str) -> bool:
    """Whether ``value`` has the shape of an entry hash (64 lowercase hex digits)."""
    return len(value) == len(GENESIS) and all(c in "0123456789abcdef" for c in value)


def verify_chain(path: Path, expect: Iterable[str] = ()) -> ChainReport:
    """Walk the log from the oldest rotated file to ``path`` and check every link.

    ``expect`` holds entry hashes noted earlier (the ``last_hash`` an earlier
    run printed, kept somewhere the log's writer cannot change). Each must
    still be in the log: one that is gone means the newest entries were cut
    off through it, or the whole log was rewritten. A plain chain cannot show
    either on its own.
    """
    report = ChainReport(files=audit_files(path))
    wanted = dict.fromkeys(h.strip().lower() for h in expect)
    seen: set[str] = set()
    dropped_by_rotation: set[str] = set()
    first_link: str | None = None
    previous: str | None = None
    chained = False
    for file in report.files:
        with file.open("rb") as fh:
            for number, raw in enumerate(fh, 1):
                where = f"{file.name}:{number}"
                complete = raw.endswith(b"\n")
                line = raw[:-1] if complete else raw
                prev, parsed, dropped = _prev_of(line)
                if dropped is not None:
                    dropped_by_rotation.add(dropped)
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
                        first_link = prev
                    elif prev != previous:
                        report.problem(
                            f"{where}: chain broken (an entry before it was changed, "
                            "removed or inserted)"
                        )
                    chained = True
                previous = line_hash(line)
                if previous in wanted:
                    seen.add(previous)
                report.entries += 1
    report.last_hash = previous
    _check_head(report, first_link, dropped_by_rotation)
    _check_expected(report, wanted, seen)
    return report


def _check_head(report: ChainReport, first_link: str | None, dropped: set[str]) -> None:
    """A first entry that does not start the chain is fine only where rotation dropped files."""
    if first_link is not None and first_link != GENESIS and first_link not in dropped:
        report.problem(
            f"{report.files[0].name}:1: the oldest entries were removed (the first entry links "
            "to one that no rotation dropped)"
        )


def _check_expected(report: ChainReport, wanted: Iterable[str], seen: set[str]) -> None:
    for noted in wanted:
        if noted in seen:
            report.expected_found.append(noted)
            continue
        report.expected_missing.append(noted)
        rotated = "" if report.complete_history else " (or it was in a file rotated away)"
        report.problem(
            f"entry {noted[:16]}... noted earlier is not in the log: the newest entries "
            f"were cut off or the log was rewritten{rotated}"
        )
