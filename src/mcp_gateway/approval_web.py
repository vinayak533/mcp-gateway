"""A localhost approval page (``approval.methods: [web]``).

The page lists pending approvals and has Approve / Deny buttons. Protection:

* it binds to a loopback address only (enforced by the config schema);
* the API needs a random per-run token, sent in an ``X-Approval-Token``
  header. The token travels in the URL *fragment* (``#token=...``), which
  browsers never send to servers or put in ``Referer``; a custom header also
  means another website cannot submit decisions cross-origin (CSRF);
* the ``Host`` header must be a loopback name (DNS-rebinding protection);
* uvicorn's own logging is off, because its access log writes to stdout,
  which is the MCP channel.
"""

from __future__ import annotations

import contextlib
import hmac
import logging
import secrets
import socket
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import anyio
import anyio.abc
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from mcp_gateway.approval import ApprovalOutcome, ApprovalRequest

if TYPE_CHECKING:
    import uvicorn

log = logging.getLogger(__name__)

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcp-gateway approvals</title>
<style>
 :root { color-scheme: light dark; font-family: system-ui, sans-serif; }
 body { max-width: 52rem; margin: 2rem auto; padding: 0 1rem; }
 .card { border: 1px solid #8886; border-radius: 8px; padding: 1rem; margin: 1rem 0; }
 pre { white-space: pre-wrap; word-break: break-word; background: #8881; padding: .75rem;
       border-radius: 6px; }
 button { font-size: 1rem; padding: .4rem 1.2rem; margin-right: .5rem; cursor: pointer; }
 .muted { opacity: .7; }
</style></head><body>
<h1>mcp-gateway approvals</h1>
<p class="muted" id="status">Loading...</p>
<div id="list"></div>
<script>
const token = new URLSearchParams(location.hash.slice(1)).get("token") || "";
const headers = {"X-Approval-Token": token, "Content-Type": "application/json"};
function el(tag, text, cls) { const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
async function decide(id, approve) {
  await fetch("/api/decide", {method: "POST", headers, body: JSON.stringify({id, approve})});
  refresh();
}
async function refresh() {
  const status = document.getElementById("status");
  let data;
  try {
    const r = await fetch("/api/pending", {headers});
    if (r.status === 403) {
      status.textContent = "Wrong or missing token: use the URL from the gateway log.";
      return;
    }
    data = await r.json();
  } catch (e) { status.textContent = "Gateway not reachable."; return; }
  const list = document.getElementById("list"); list.replaceChildren();
  status.textContent = data.pending.length ? "" : "No calls are waiting for approval.";
  for (const p of data.pending) {
    const card = el("div", undefined, "card");
    card.append(el("h3", p.tool));
    if (p.requester) card.append(el("p", p.requester + " wants to run this call"));
    card.append(el("p", "Rule: " + p.rule + " (" + p.reason + ")", "muted"));
    if (p.history) card.append(el("p", "Session history: " + p.history));
    card.append(el("p", "Expires in " + Math.max(0, Math.round(p.expires_in)) + "s", "muted"),
                el("pre", p.arguments));
    const yes = el("button", "Approve"); yes.onclick = () => decide(p.id, true);
    const no = el("button", "Deny"); no.onclick = () => decide(p.id, false);
    card.append(yes, no); list.append(card);
  }
}
refresh(); setInterval(refresh, 1000);
</script></body></html>
"""


@dataclass
class _Waiting:
    request: ApprovalRequest
    deadline: float
    done: anyio.Event
    approved: bool = False


def quiet_uvicorn(config: uvicorn.Config) -> uvicorn.Server:
    """uvicorn without its signal handlers: Ctrl+C belongs to the gateway (see
    :mod:`mcp_gateway.shutdown`), not to the page or the HTTP transport.

    uvicorn is imported on first use: a stdio gateway without the web page never
    needs it, and a stdio start's time to the MCP handshake is what clients wait on."""
    import uvicorn  # noqa: PLC0415

    class _QuietServer(uvicorn.Server):
        @contextlib.contextmanager
        def capture_signals(self) -> Iterator[None]:
            yield

    return _QuietServer(config)


class WebApprover:
    name = "web"

    def __init__(self, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.host = host
        self.port = port
        self.token = secrets.token_urlsafe(24)
        self._waiting: dict[str, _Waiting] = {}
        self._started = False

    # -- lifecycle ---------------------------------------------------------- #
    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/#token={self.token}"

    def available(self) -> bool:
        return self._started

    async def serve(
        self, *, task_status: anyio.abc.TaskStatus[None] = anyio.TASK_STATUS_IGNORED
    ) -> None:
        """Run the page until cancelled. Use ``await tg.start(approver.serve)``."""
        listener = self._listen()
        # Closed here, not only by uvicorn: a cancellation (the normal way to stop
        # this page) skips uvicorn's shutdown, which would leave the socket open.
        with listener:
            import uvicorn  # noqa: PLC0415 - see quiet_uvicorn

            config = uvicorn.Config(
                self.app(),
                host=self.host,
                port=self.port,
                log_config=None,
                access_log=False,
                lifespan="off",
            )
            server = quiet_uvicorn(config)
            try:
                async with anyio.create_task_group() as tg:
                    tg.start_soon(server.serve, [listener])
                    with anyio.fail_after(10):
                        while not server.started:  # noqa: ASYNC110 - uvicorn has no event for it
                            await anyio.sleep(0.02)
                    self._started = True
                    log.warning("approval page: %s", self.url)
                    task_status.started()
                    try:
                        await anyio.sleep_forever()
                    finally:
                        self._started = False
                        server.should_exit = True
            finally:
                for listening in getattr(server, "servers", ()):
                    listening.close()

    def _listen(self) -> socket.socket:
        """The listening socket, on the configured port or (if it is taken) on a free one.

        Every MCP client starts its own gateway, so the second one finds the port in
        use. uvicorn would answer that by exiting the process. The URL with its token
        is read from the log either way, so another port does no harm.
        """
        host = self.host.strip("[]")
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        for port in dict.fromkeys((self.port, 0)):
            sock = socket.socket(family)
            if sys.platform != "win32":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
                sock.listen()
            except OSError as exc:
                sock.close()
                if port == 0:
                    raise
                log.warning(
                    "approval page: port %d is taken (another gateway?); using a free one (%s)",
                    port,
                    exc.strerror or exc,
                )
                continue
            self.port = sock.getsockname()[1]
            return sock
        raise AssertionError  # pragma: no cover - port 0 returns or raises

    # -- approvals ---------------------------------------------------------- #
    async def request(self, req: ApprovalRequest, timeout_seconds: float) -> ApprovalOutcome:
        if not self._started:
            return ApprovalOutcome.deny(self.name, "unavailable")
        waiting = _Waiting(req, anyio.current_time() + timeout_seconds, anyio.Event())
        self._waiting[req.id] = waiting
        try:
            with anyio.move_on_after(timeout_seconds):
                await waiting.done.wait()
                return ApprovalOutcome(
                    waiting.approved, self.name, "approved" if waiting.approved else "rejected"
                )
            return ApprovalOutcome.deny(self.name, "timeout")
        finally:
            self._waiting.pop(req.id, None)

    def decide(self, request_id: str, *, approve: bool) -> bool:
        """Record a person's answer. Each request takes one answer, before its deadline."""
        waiting = self._waiting.get(request_id)
        if waiting is None or waiting.done.is_set():
            return False
        if anyio.current_time() > waiting.deadline:
            return False
        waiting.approved = approve
        waiting.done.set()
        return True

    # -- HTTP --------------------------------------------------------------- #
    def _authorised(self, request: Request) -> bool:
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].lower()
        if host not in _LOOPBACK_HOSTS:
            return False
        sent = request.headers.get("x-approval-token", "")
        return hmac.compare_digest(sent.encode(), self.token.encode())

    def app(self) -> Starlette:
        async def page(request: Request) -> Response:
            return HTMLResponse(
                PAGE,
                headers={
                    "Content-Security-Policy": (
                        "default-src 'none'; script-src 'unsafe-inline'; "
                        "style-src 'unsafe-inline'; connect-src 'self'"
                    ),
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer",
                },
            )

        async def pending(request: Request) -> Response:
            if not self._authorised(request):
                return JSONResponse({"error": "forbidden"}, status_code=403)
            now = anyio.current_time()
            items: list[dict[str, Any]] = [
                {
                    "id": w.request.id,
                    "tool": w.request.tool,
                    "rule": w.request.rule,
                    "reason": w.request.reason,
                    "history": w.request.history,
                    "requester": w.request.requester,
                    "arguments": w.request.arguments_text(),
                    "expires_in": w.deadline - now,
                }
                for w in self._waiting.values()
                if not w.done.is_set()
            ]
            return JSONResponse({"pending": items}, headers={"Cache-Control": "no-store"})

        async def decide(request: Request) -> Response:
            if not self._authorised(request):
                return JSONResponse({"error": "forbidden"}, status_code=403)
            try:
                body = await request.json()
                request_id, approve = str(body["id"]), body["approve"] is True
            except (ValueError, KeyError, TypeError):
                return JSONResponse({"error": "bad request"}, status_code=400)
            ok = self.decide(request_id, approve=approve)
            return JSONResponse({"ok": ok}, status_code=200 if ok else 404)

        return Starlette(
            routes=[
                Route("/", page, methods=["GET"]),
                Route("/api/pending", pending, methods=["GET"]),
                Route("/api/decide", decide, methods=["POST"]),
            ]
        )
