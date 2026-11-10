"""Logging configuration.

The gateway speaks MCP over stdio, so **stdout is reserved for protocol
messages**. Anything else written there corrupts the JSON-RPC stream. All
logging therefore goes to stderr; the audit trail is a separate JSON file
(:mod:`mcp_gateway.audit`).

Secrets from the config (downstream ``env`` and ``headers`` values) are kept
as ``SecretStr`` and never formatted into messages on purpose. As a second
guard, :func:`install_secret_redaction` masks any known secret value that
still ends up in a log line, including in exception tracebacks.
"""

from __future__ import annotations

import contextvars
import logging
import sys
from collections.abc import Iterable
from typing import TextIO

LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
REDACTED = "***"
# Very short values would mask unrelated text everywhere ("a", "1"); they are
# too weak to be real secrets, and SecretStr already keeps them out of logs.
MIN_REDACT_LEN = 4

correlation_id: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "correlation_id", default=None
)
"""The current request's correlation ID; appended to every log line written while it is set."""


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


_formatter = RedactingFormatter()


def configure_logging(level: int | str = logging.INFO, stream: TextIO | None = None) -> None:
    """Send all log records to stderr (or ``stream``), never to stdout.

    ``stream`` exists for tests; production code should leave it as ``None``.
    """
    target = stream if stream is not None else sys.stderr
    if target is sys.stdout:
        raise ValueError("stdout is reserved for MCP protocol messages; log to stderr")

    handler = logging.StreamHandler(target)
    handler.setFormatter(_formatter)

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)


def install_secret_redaction(secrets: Iterable[str]) -> None:
    """Mask these values in every log line from now on (replaces the previous set)."""
    _formatter.set_secrets(secrets)


def known_secrets() -> tuple[str, ...]:
    """The values currently masked in logs (the audit log masks them too)."""
    return _formatter.secrets
