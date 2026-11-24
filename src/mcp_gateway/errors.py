"""Structured errors: one shape for the agent, the CLI and the logs.

Every failure the gateway reports has a stable machine-readable ``code`` next
to its human-readable ``message``:

* a refused or failed ``call_tool`` is an MCP tool error (``isError: true``)
  whose ``_meta`` carries ``mcp-gateway/error`` = ``{code, retryable,
  correlation_id}``; the correlation id is also in the text and in the audit
  entry, so a user can quote it and an operator can find the call;
* ``--check --json``, ``--list-tools --json`` and ``doctor --json`` print
  ``{"ok": false, "error": {code, message, ...}}`` instead of a text report.

The codes are part of the public interface (docs/versioning.md): new codes may
be added in a minor release, existing ones are not renamed or removed.
"""

from __future__ import annotations

from typing import Any

from mcp_gateway.logging_setup import RUN_ID

META_ERROR = "mcp-gateway/error"

RETRYABLE = frozenset({"unavailable", "shutting_down"})
"""Codes after which the same call may succeed unchanged a little later.

``timeout`` is not one: the call may or may not have run, so repeating it is
the user's decision, not the agent's."""

# CLI error codes (the tool-call codes are server.Status).
CONFIG_INVALID = "config_invalid"
STARTUP_FAILED = "startup_failed"
UNHEALTHY = "unhealthy"


def tool_error_meta(code: str, cid: str) -> dict[str, Any]:
    return {"code": code, "retryable": code in RETRYABLE, "correlation_id": cid}


def cli_error(code: str, message: str, **details: Any) -> dict[str, Any]:
    """The ``{"ok": false, "error": ...}`` document of a failed command."""
    error: dict[str, Any] = {"code": code, "message": message, "run_id": RUN_ID}
    error.update({k: v for k, v in details.items() if v is not None})
    return {"ok": False, "error": error}


def config_error(exc: Exception) -> dict[str, Any]:
    """A :class:`~mcp_gateway.config.ConfigError` as a CLI error document."""
    return cli_error(
        CONFIG_INVALID,
        str(exc),
        source=getattr(exc, "source", None),
        problems=list(getattr(exc, "problems", []) or []) or None,
    )
