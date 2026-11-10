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
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import statistics
import threading
from collections import Counter, deque
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp_gateway import __version__

log = logging.getLogger(__name__)

REDACTED = "***"
MAX_DEPTH = 8
MAX_ITEMS = 50
_SECRET_KEY = re.compile(
    r"pass(word|wd|phrase)?|secret|token|api[_-]?key|auth|credential|private[_-]?key|"
    r"cookie|session[_-]?id|signature|bearer",
    re.IGNORECASE,
)
_SECRET_VALUE = re.compile(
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
        return _SECRET_VALUE.sub(REDACTED, value)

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
# Rotating JSON Lines file
# --------------------------------------------------------------------------- #
class _RotatingWriter:
    """Append-only JSONL with size-based rotation. Errors propagate (unlike logging handlers)."""

    def __init__(self, path: Path, max_bytes: int, backup_count: int) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def write_line(self, line: str) -> None:
        data = (line + "\n").encode("utf-8")
        with self._lock:
            try:
                size = self.path.stat().st_size
            except FileNotFoundError:
                size = 0
            if size and size + len(data) > self.max_bytes:
                self._rotate()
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
            line = json.dumps(entry, ensure_ascii=False, default=str, separators=(",", ":"))
            self._writer.write_line(line)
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
