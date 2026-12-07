"""Operator endpoints of the Streamable HTTP mode: health probes and Prometheus.

``GET /livez``
    200 while the process serves requests at all (a liveness probe).
``GET /readyz``
    200 when the gateway is ``healthy`` or ``degraded``; 503 while it is
    ``starting``, ``draining`` (shutting down) or ``unhealthy`` (a readiness
    probe: take it out of rotation). Both answer only ``{"status": ...}``: no
    server names, no reasons. They need no token, so probes stay simple.
``GET /metrics``
    The Prometheus text format (``telemetry.prometheus``), behind the bearer
    token unless ``require_auth: false``.

Everything else goes to the MCP app behind :class:`~mcp_gateway.server.Authenticate`.
On a loopback bind the ``Host`` header is checked here too, so a web page using
DNS rebinding cannot read these endpoints either.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable, Mapping
from typing import TYPE_CHECKING, Any

from starlette.types import ASGIApp, Receive, Scope, Send

from mcp_gateway import __version__
from mcp_gateway.audit import Metrics
from mcp_gateway.logging_setup import RUN_ID

if TYPE_CHECKING:
    from mcp_gateway.identity import Authenticator

log = logging.getLogger(__name__)

READY_STATES = frozenset({"healthy", "degraded"})
PREFIX = "mcp_gateway_guard"
CONTENT_TYPE = b"text/plain; version=0.0.4; charset=utf-8"


# --------------------------------------------------------------------------- #
# Prometheus text format
# --------------------------------------------------------------------------- #
def _escape(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(labels: Mapping[str, object]) -> str:
    if not labels:
        return ""
    return "{" + ",".join(f'{k}="{_escape(v)}"' for k, v in labels.items()) + "}"


class _Writer:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def family(
        self,
        name: str,
        kind: str,
        help_text: str,
        samples: Iterable[tuple[Mapping[str, object], float]],
    ) -> None:
        full = f"{PREFIX}_{name}"
        self.lines += [f"# HELP {full} {help_text}", f"# TYPE {full} {kind}"]
        for labels, value in samples:
            self.lines.append(f"{full}{_labels(labels)} {_number(value)}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def _number(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else repr(float(value))


def render_prometheus(status: Mapping[str, Any], metrics: Metrics) -> str:
    """The gateway's status and counters in the Prometheus exposition format."""
    w = _Writer()
    w.family(
        "info",
        "gauge",
        "Gateway version and process.",
        [({"version": __version__, "run_id": RUN_ID}, 1)],
    )
    health = status["health"]["state"]
    w.family(
        "health",
        "gauge",
        "1 for the current health state.",
        [
            ({"state": s}, int(s == health))
            for s in ("starting", "healthy", "degraded", "unhealthy", "draining")
        ],
    )
    w.family(
        "tool_calls_total",
        "counter",
        "call_tool requests by outcome.",
        [
            ({"server": srv, "decision": d, "status": st}, n)
            for (srv, d, st), n in sorted(metrics.outcomes().items())
        ],
    )
    snap = metrics.snapshot()
    w.family(
        "denials_by_rule_total",
        "counter",
        "Denied calls by deciding rule.",
        [({"rule": rule}, n) for rule, n in sorted(snap["denied_by_rule"].items())],
    )
    w.family("searches_total", "counter", "search_tools requests.", [({}, snap["searches"])])
    buckets, count, total_ms = metrics.histogram()
    hist = [({"le": _number(bound / 1000)}, n) for bound, n in buckets]
    hist.append(({"le": "+Inf"}, count))
    w.lines += [
        f"# HELP {PREFIX}_tool_call_duration_seconds call_tool time in the gateway.",
        f"# TYPE {PREFIX}_tool_call_duration_seconds histogram",
    ]
    for labels, n in hist:
        w.lines.append(f"{PREFIX}_tool_call_duration_seconds_bucket{_labels(labels)} {n}")
    w.lines.append(f"{PREFIX}_tool_call_duration_seconds_sum {_number(total_ms / 1000)}")
    w.lines.append(f"{PREFIX}_tool_call_duration_seconds_count {count}")

    servers = status["servers"]
    w.family(
        "downstream_up",
        "gauge",
        "1 if the downstream server is connected.",
        [({"server": s["name"]}, int(s["state"] == "ready")) for s in servers],
    )
    w.family(
        "downstream_state",
        "gauge",
        "1 for each server's current state.",
        [
            ({"server": s["name"], "state": st}, int(s["state"] == st))
            for s in servers
            for st in ("starting", "ready", "backoff", "failed", "stopped")
        ],
    )
    w.family(
        "downstream_tools",
        "gauge",
        "Tools the server lists.",
        [({"server": s["name"]}, s["tools"]) for s in servers],
    )
    w.family(
        "downstream_restarts_total",
        "counter",
        "Restarts since the gateway started.",
        [({"server": s["name"]}, s["restarts"]) for s in servers],
    )
    w.family(
        "downstream_failures",
        "gauge",
        "Connection attempts failed in a row.",
        [({"server": s["name"]}, s["failures"]) for s in servers],
    )
    w.family(
        "downstream_retry_in_seconds",
        "gauge",
        "In backoff: seconds to the next attempt.",
        [
            ({"server": s["name"]}, s["retry_in_seconds"])
            for s in servers
            if s.get("retry_in_seconds") is not None
        ],
    )
    w.family(
        "visible_tools", "gauge", "Tools offered to the agent.", [({}, status["visible_tools"])]
    )
    w.family(
        "blocked_changed_tools",
        "gauge",
        "Tools blocked for a changed definition.",
        [({}, len(status["blocked_changed_tools"]))],
    )
    w.family(
        "pending_approvals",
        "gauge",
        "Approvals waiting for a person.",
        [({}, status["pending_approvals"])],
    )
    w.family(
        "policy_version",
        "gauge",
        "Policy reload counter (1 at start).",
        [({"mode": status["policy_mode"]}, status["policy_version"])],
    )
    w.family(
        "search_semantic",
        "gauge",
        "1 if search is semantic, 0 if keyword.",
        [({}, int(status["search"]["mode"] == "semantic"))],
    )
    w.family(
        "audit_writable",
        "gauge",
        "1 if the audit log can be written.",
        [({}, int(status["audit_writable"]))],
    )
    return w.text()


# --------------------------------------------------------------------------- #
# ASGI
# --------------------------------------------------------------------------- #
async def _respond(send: Send, status: int, body: bytes, content_type: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", content_type),
                (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class OpsEndpoints:
    """Serves /livez, /readyz and /metrics; passes every other request to ``app``."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        status: Callable[[], Mapping[str, Any]],
        metrics: Metrics,
        authenticator: Authenticator,
        prometheus: bool,
        metrics_need_auth: bool,
        allowed_hosts: list[str] | None,
    ) -> None:
        self.app = app
        self._status = status
        self._metrics = metrics
        self._authenticator = authenticator
        self._prometheus = prometheus
        self._metrics_need_auth = metrics_need_auth
        self._hosts = {h.encode().lower() for h in allowed_hosts} if allowed_hosts else None

    async def _authorized(self, headers: Mapping[bytes, bytes]) -> bool:
        """Whether the scrape carries credentials the MCP endpoint would accept."""
        from mcp_gateway.identity import AuthError  # noqa: PLC0415

        try:
            await self._authenticator.verify(headers.get(b"authorization"))
        except AuthError:
            return False
        except Exception:  # fail closed
            log.exception("auth: the authenticator failed on a /metrics scrape")
            return False
        return True

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "") if scope["type"] == "http" else ""
        if path not in ("/livez", "/readyz", "/metrics") or scope.get("method") != "GET":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers") or [])
        if self._hosts is not None and headers.get(b"host", b"").lower() not in self._hosts:
            await _respond(send, 421, b'{"error":"misdirected request"}', b"application/json")
            return
        if path == "/metrics":
            if not self._prometheus:
                await self.app(scope, receive, send)
                return
            if self._metrics_need_auth and not await self._authorized(headers):
                await _respond(send, 401, b'{"error":"unauthorized"}', b"application/json")
                return
            text = render_prometheus(self._status(), self._metrics)
            await _respond(send, 200, text.encode("utf-8"), CONTENT_TYPE)
            return
        state = self._status()["health"]["state"]
        code = 200 if path == "/livez" or state in READY_STATES else 503
        await _respond(send, code, json.dumps({"status": state}).encode(), b"application/json")
