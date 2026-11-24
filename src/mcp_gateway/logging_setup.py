"""Logging configuration.

The gateway speaks MCP over stdio, so **stdout is reserved for protocol
messages**. Anything else written there corrupts the JSON-RPC stream. All
logging therefore goes to stderr; the audit trail is a separate JSON file
(:mod:`mcp_gateway.audit`).

Secrets from the config (downstream ``env`` and ``headers`` values) are kept
as ``SecretStr`` and never formatted into messages on purpose. As a second
guard, :func:`install_secret_redaction` masks any known secret value that
still ends up in a log line, including in exception tracebacks.

Two formats: ``text`` (the default, for a person) and ``json`` (one object per
line, for a log collector). Both carry the correlation id of the request being
handled, so a log line can be matched to its audit entry and its trace; JSON
lines also carry the process's run id and, when tracing is on, the trace id.
"""

from __future__ import annotations

import contextvars
import json
import logging
import sys
import uuid
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any, Literal, TextIO

LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
REDACTED = "***"
# Very short values would mask unrelated text everywhere ("a", "1"); they are
# too weak to be real secrets, and SecretStr already keeps them out of logs.
MIN_REDACT_LEN = 4

correlation_id: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "correlation_id", default=None
)
"""The current request's correlation ID; appended to every log line written while it is set."""

RUN_ID = uuid.uuid4().hex[:12]
"""Identifies this gateway process in logs, audit entries, status and traces."""

TraceIds = Callable[[], tuple[str, str] | None]
_trace_ids: TraceIds | None = None
"""Set by :mod:`mcp_gateway.telemetry` when tracing is on: (trace id, span id) now."""


def set_trace_id_source(source: TraceIds | None) -> None:
    global _trace_ids  # noqa: PLW0603 - one process-wide hook
    _trace_ids = source


class RedactingFormatter(logging.Formatter):
    """A formatter that replaces known secret values with ``***``."""

    def __init__(self, fmt: str = LOG_FORMAT) -> None:
        super().__init__(fmt)
        self._secrets: tuple[str, ...] = ()

    @property
    def secrets(self) -> tuple[str, ...]:
        return self._secrets

    def set_secrets(self, secrets: Iterable[str]) -> None:
        unique = {s for s in secrets if len(s) >= MIN_REDACT_LEN}
        # Longest first so a secret that contains another is masked whole.
        self._secrets = tuple(sorted(unique, key=len, reverse=True))

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        cid = correlation_id.get()
        if cid:
            text += f" [cid={cid}]"
        for secret in self._secrets:
            text = text.replace(secret, REDACTED)
        return text


class JsonFormatter(RedactingFormatter):
    """One JSON object per line. Secrets are masked in every field before encoding
    (masking the encoded line would miss a secret JSON had escaped)."""

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": self._mask(record.getMessage()),
            "run_id": RUN_ID,
        }
        cid = correlation_id.get()
        if cid:
            entry["correlation_id"] = cid
        ids = _trace_ids() if _trace_ids is not None else None
        if ids is not None:
            entry["trace_id"], entry["span_id"] = ids
        if record.exc_info:
            entry["exception"] = self._mask(self.formatException(record.exc_info))
        elif record.exc_text:
            entry["exception"] = self._mask(record.exc_text)
        return json.dumps(entry, ensure_ascii=False)

    def _mask(self, text: str) -> str:
        for secret in self.secrets:
            text = text.replace(secret, REDACTED)
        return text


_formatter = RedactingFormatter()
_json_formatter = JsonFormatter()


def configure_logging(
    level: int | str = logging.INFO,
    stream: TextIO | None = None,
    fmt: Literal["text", "json"] = "text",
) -> None:
    """Send all log records to stderr (or ``stream``), never to stdout.

    ``stream`` exists for tests; production code should leave it as ``None``.
    """
    target = stream if stream is not None else sys.stderr
    if target is sys.stdout:
        raise ValueError("stdout is reserved for MCP protocol messages; log to stderr")

    handler = logging.StreamHandler(target)
    handler.setFormatter(_json_formatter if fmt == "json" else _formatter)

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)


def install_secret_redaction(secrets: Iterable[str]) -> None:
    """Mask these values in every log line from now on (replaces the previous set)."""
    values = list(secrets)
    _formatter.set_secrets(values)
    _json_formatter.set_secrets(values)


def known_secrets() -> tuple[str, ...]:
    """The values currently masked in logs (the audit log masks them too)."""
    return _formatter.secrets
