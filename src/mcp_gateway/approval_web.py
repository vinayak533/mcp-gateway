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

Team mode (``approval.web.team``, docs/design/team-mode.md) replaces the URL
token with the gateway's OIDC bearer tokens: named admins decide, the page shows
who asked, the audit log and the policy, and the call's audit entry names both
people. Decisions must name the call's fingerprint, come as JSON from the page's
own origin, and are taken once.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import hmac
import json
import logging
import secrets
import socket
import sys
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import anyio
import anyio.abc
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from mcp_gateway.approval import ApprovalOutcome, ApprovalRequest
from mcp_gateway.audit import verify_chain
from mcp_gateway.config import _is_loopback
from mcp_gateway.identity import AuthError

if TYPE_CHECKING:
    import uvicorn

    from mcp_gateway.config import TeamSettings
    from mcp_gateway.identity import Authenticator
    from mcp_gateway.principal import Principal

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


TEAM_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcp-gateway team approvals</title>
<style>
 :root { color-scheme: light dark; font-family: system-ui, sans-serif; }
 body { max-width: 60rem; margin: 2rem auto; padding: 0 1rem; }
 .card { border: 1px solid #8886; border-radius: 8px; padding: 1rem; margin: 1rem 0; }
 pre { white-space: pre-wrap; word-break: break-word; background: #8881; padding: .75rem;
       border-radius: 6px; margin: .25rem 0; }
 button { font-size: 1rem; padding: .4rem 1.2rem; margin-right: .5rem; cursor: pointer; }
 input { font-size: 1rem; padding: .3rem; margin: .2rem .4rem .2rem 0; }
 .muted { opacity: .7; }
 .warn { border-color: #c80; background: #c801; }
 .bad { color: #c00; }
</style></head><body>
<h1>mcp-gateway team approvals</h1>
<div id="remote" class="card warn" hidden>This page is reachable from the network. Bearer
tokens cross it: use it only behind TLS.</div>
<form id="login" class="card">
 <label>Bearer token for the gateway (from your identity provider)<br>
 <input id="token" type="password" autocomplete="off" size="60"></label>
 <button type="submit">Use token</button><button type="button" id="forget">Forget</button>
 <p class="muted">Kept in this tab only (sessionStorage) and sent as an Authorization header.</p>
</form>
<p id="status" class="muted"></p>
<h2>Waiting for approval</h2><div id="pending"></div>
<h2>Gateway</h2><div id="gateway" class="card"></div>
<h2>Audit log</h2>
<form id="filters">
 <input name="principal" placeholder="principal"><input name="tool" placeholder="tool">
 <input name="status" placeholder="status"><input name="event" placeholder="event">
 <button type="submit">Filter</button>
</form>
<div id="audit"></div>
<script>
let token = sessionStorage.getItem("gateway-token") || "";
const $ = (id) => document.getElementById(id);
function el(tag, text, cls) { const e = document.createElement(tag);
  if (text !== undefined) e.textContent = String(text); if (cls) e.className = cls; return e; }
function say(text, cls) {
  const s = $("status"); s.textContent = text; s.className = cls || "muted"; }
async function api(path, options) {
  const opts = options || {};
  const headers = Object.assign({"Authorization": "Bearer " + token}, opts.headers || {});
  const r = await fetch(path, Object.assign({}, opts, {headers}));
  if (r.status === 401) {
    say("Not signed in: paste a valid token.", "bad"); throw new Error("401"); }
  if (r.status === 403) {
    say("Signed in, but not an approval admin here.", "bad"); throw new Error("403"); }
  return r;
}
async function decide(p, approve) {
  const r = await api("/api/decide", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({id: p.id, fingerprint: p.fingerprint, approve})});
  if (!r.ok) say("Not decided: the call is no longer pending, or it changed.", "bad");
  refresh();
}
function showPending(items) {
  const list = $("pending"); list.replaceChildren();
  if (!items.length) list.append(el("p", "No calls are waiting.", "muted"));
  for (const p of items) {
    const card = el("div", undefined, "card");
    card.append(el("h3", p.tool), el("p", (p.requester || "someone") + " wants to run this call"),
      el("p", "Rule: " + p.rule + " (" + p.reason + ")", "muted"));
    if (p.history) card.append(el("p", "Session history: " + p.history));
    card.append(el("p", "Expires in " + Math.max(0, Math.round(p.expires_in)) + "s", "muted"),
      el("pre", p.arguments));
    const yes = el("button", "Approve"); yes.addEventListener("click", () => decide(p, true));
    const no = el("button", "Deny"); no.addEventListener("click", () => decide(p, false));
    card.append(yes, no); list.append(card);
  }
}
function showStatus(s) {
  $("remote").hidden = !s.remote;
  const box = $("gateway"); box.replaceChildren(el("p", "Signed in as " + s.you));
  const g = s.gateway || {};
  const reload = g.policy_reload || {};
  box.append(el("p", "Policy version " + g.policy_version + ", mode " + g.policy_mode +
    (reload.at ? ", last reload " + reload.at +
      (reload.ok ? " (ok)" : " (failed: " + reload.message + ")") : "")));
  const c = s.audit_chain;
  if (c) box.append(el("p", "Audit chain: " + (c.ok ? "verified, " : "PROBLEMS, ") + c.entries +
    " entries" + (c.problems && c.problems.length ? ": " + c.problems.join("; ") : ""),
    c.ok ? "" : "bad"));
}
function showAudit(entries) {
  const list = $("audit"); list.replaceChildren();
  if (!entries.length) list.append(el("p", "No matching entries.", "muted"));
  for (const e of entries) list.append(el("pre", JSON.stringify(e, null, 1)));
}
async function refresh() {
  if (!token) { say("Paste a token to sign in."); return; }
  try {
    showPending((await (await api("/api/pending")).json()).pending);
    showStatus(await (await api("/api/status")).json());
    const query = new URLSearchParams();
    for (const [k, v] of new FormData($("filters"))) if (v) query.set(k, v);
    showAudit((await (await api("/api/audit?" + query)).json()).entries);
    say("");
  } catch (e) { if (!/^40[13]$/.test(e.message)) say("Gateway not reachable.", "bad"); }
}
$("login").addEventListener("submit", (ev) => { ev.preventDefault();
  token = $("token").value.trim(); $("token").value = "";
  sessionStorage.setItem("gateway-token", token); refresh(); });
$("forget").addEventListener("click", () => {
  token = ""; sessionStorage.removeItem("gateway-token");
  for (const id of ["pending", "gateway", "audit"]) $(id).replaceChildren();
  say("Token forgotten."); });
$("filters").addEventListener("submit", (ev) => { ev.preventDefault(); refresh(); });
refresh(); setInterval(refresh, 3000);
</script></body></html>
"""

MAX_DECIDE_BYTES = 4096
MAX_AUDIT_READ_BYTES = 1024 * 1024
MAX_AUDIT_ENTRIES = 200
CHAIN_CACHE_SECONDS = 30.0
AUDIT_FILTERS = ("principal", "tool", "status", "event", "decision")


def page_headers(page: str) -> dict[str, str]:
    """Security headers for a page: its one inline script runs by hash, nothing else does."""
    script = page.split("<script>", 1)[1].split("</script>", 1)[0]
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode()
    return {
        "Content-Security-Policy": (
            f"default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        ),
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
    }


def _json(body: object, status: int = 200, headers: Mapping[str, str] | None = None) -> Response:
    return JSONResponse(
        body,
        status_code=status,
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            **(headers or {}),
        },
    )


def _host_name(request: Request) -> str:
    """The Host header without its port, lowercased; ``[::1]`` keeps its brackets."""
    host = (request.headers.get("host") or "").lower()
    if host.startswith("["):
        return host[: host.find("]") + 1]
    return host.rsplit(":", 1)[0]


def recent_entries(path: Path, limit: int, filters: Mapping[str, str]) -> list[dict[str, Any]]:
    """The newest ``limit`` entries of the audit file matching every filter exactly.

    Reads at most the last :data:`MAX_AUDIT_READ_BYTES` of the current file (not the
    rotated ones): a viewer, not an export. Lines that do not parse are skipped.
    """
    try:
        with path.open("rb") as fh:
            fh.seek(0, 2)
            start = max(0, fh.tell() - MAX_AUDIT_READ_BYTES)
            fh.seek(start)
            lines = fh.read().split(b"\n")
    except FileNotFoundError:
        return []
    if start:
        lines = lines[1:]  # cut through the middle of an entry
    found: list[dict[str, Any]] = []
    for line in reversed(lines):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and all(str(entry.get(k)) == v for k, v in filters.items()):
            found.append(entry)
            if len(found) >= limit:
                break
    return found


@dataclass
class _Waiting:
    request: ApprovalRequest
    deadline: float
    done: anyio.Event
    approved: bool = False
    decided_by: str | None = None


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

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        *,
        team: TeamSettings | None = None,
        authenticator: Authenticator | None = None,
        status: Callable[[], dict[str, Any]] | None = None,
        audit_path: Path | None = None,
    ) -> None:
        if team is not None and authenticator is None:
            raise ValueError("team mode needs an authenticator")
        self.host = host
        self.port = port
        self.token = secrets.token_urlsafe(24)
        self.team = team
        self.remote = not _is_loopback(host)
        self._authenticator = authenticator
        self._status = status
        self._audit_path = audit_path
        self._chain: tuple[float, dict[str, Any]] | None = None
        self._waiting: dict[str, _Waiting] = {}
        self._started = False

    # -- lifecycle ---------------------------------------------------------- #
    @property
    def url(self) -> str:
        if self.team is not None:  # team mode: OIDC tokens, no URL token
            return f"http://{self.host}:{self.port}/"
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
                    log.warning(
                        "approval page%s: %s", " (team mode)" if self.team else "", self.url
                    )
                    if self.remote:
                        log.warning(
                            "approval page: bound to %s, so it is reachable from the "
                            "network and bearer tokens cross it; put TLS in front of it",
                            self.host,
                        )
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
                    waiting.approved,
                    self.name,
                    "approved" if waiting.approved else "rejected",
                    waiting.decided_by,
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

    def _item(self, waiting: _Waiting, now: float) -> dict[str, Any]:
        req = waiting.request
        return {
            "id": req.id,
            "tool": req.tool,
            "rule": req.rule,
            "reason": req.reason,
            "history": req.history,
            "requester": req.requester,
            "arguments": req.arguments_text(),
            "fingerprint": req.fingerprint,
            "expires_in": waiting.deadline - now,
        }

    def _open(self) -> list[_Waiting]:
        return [w for w in self._waiting.values() if not w.done.is_set()]

    # -- team mode ---------------------------------------------------------- #
    async def _admin(self, request: Request) -> Principal | Response:
        """The admin making ``request``, or the response refusing it.

        In order: a Host the page answers to (DNS rebinding), a bearer token the
        gateway's authenticator verifies (401 otherwise), a principal in ``admins``.
        """
        assert self.team is not None  # noqa: S101 - team routes only
        assert self._authenticator is not None  # noqa: S101 - checked in __init__
        if _host_name(request) not in _LOOPBACK_HOSTS | set(self.team.allowed_hosts):
            return _json({"error": "forbidden", "detail": "unexpected Host"}, 403)
        sent = request.headers.get("authorization")
        try:
            principal = await self._authenticator.verify(sent)
        except AuthError as exc:
            challenge = 'Bearer error="invalid_token"' if sent else "Bearer"
            return _json(
                {"error": "unauthorized", "detail": str(exc)},
                401,
                {"WWW-Authenticate": challenge},
            )
        except Exception:  # fail closed
            log.exception("approval page: the authenticator failed; refusing the request")
            return _json({"error": "unauthorized"}, 401, {"WWW-Authenticate": "Bearer"})
        if not self.team.admins.matches(principal):
            return _json({"error": "forbidden", "detail": "not an approval admin"}, 403)
        return principal

    @staticmethod
    def _cross_site(request: Request) -> Response | None:
        """Refuse a decision a page on another origin could have sent (CSRF)."""
        kind = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if kind != "application/json":
            return _json({"error": "unsupported media type", "detail": "send JSON"}, 415)
        host = request.headers.get("host", "")
        origin = request.headers.get("origin")
        if origin is not None and origin not in (f"http://{host}", f"https://{host}"):
            return _json({"error": "forbidden", "detail": "cross-origin request"}, 403)
        site = request.headers.get("sec-fetch-site")
        if site is not None and site not in ("same-origin", "none"):
            return _json({"error": "forbidden", "detail": "cross-site request"}, 403)
        return None

    def decide_as(self, admin: Principal, body: object) -> Response:
        """An admin's decision on one pending call, bound to the call they were shown."""
        assert self.team is not None  # noqa: S101 - team routes only
        if not isinstance(body, dict):
            return _json({"error": "bad request"}, 400)
        request_id, fingerprint = body.get("id"), body.get("fingerprint")
        if not isinstance(request_id, str) or not isinstance(fingerprint, str):
            return _json({"error": "bad request", "detail": "id and fingerprint"}, 400)
        waiting = self._waiting.get(request_id)
        if waiting is None or waiting.done.is_set() or anyio.current_time() > waiting.deadline:
            return _json({"error": "not pending", "detail": "decided, expired or unknown"}, 404)
        if not hmac.compare_digest(fingerprint.encode(), waiting.request.fingerprint.encode()):
            return _json({"error": "conflict", "detail": "not the call that is pending"}, 409)
        requester = waiting.request.requester
        if self.team.separate_approver and requester in (None, admin.id):
            return _json({"error": "forbidden", "detail": "decide someone else's call"}, 403)
        waiting.approved = body.get("approve") is True
        waiting.decided_by = admin.id
        waiting.done.set()
        log.info(
            "approval page: %s %s %s's call to %s",
            admin.id,
            "approved" if waiting.approved else "denied",
            requester,
            waiting.request.tool,
        )
        return _json({"ok": True})

    async def _chain_status(self) -> dict[str, Any] | None:
        if self._audit_path is None:
            return None
        now = anyio.current_time()
        if self._chain is not None and now - self._chain[0] < CHAIN_CACHE_SECONDS:
            return self._chain[1]
        try:
            report = await anyio.to_thread.run_sync(verify_chain, self._audit_path)
            result: dict[str, Any] = {
                "ok": report.ok,
                "entries": report.entries,
                "unchained": report.unchained,
                "complete_history": report.complete_history,
                "last_hash": report.last_hash,
                "problems": report.problems[:10],
            }
        except Exception as exc:  # shown on the page, never fatal
            log.exception("approval page: the audit chain could not be verified")
            result = {"ok": False, "entries": 0, "problems": [type(exc).__name__]}
        self._chain = (now, result)
        return result

    def _team_app(self) -> Starlette:
        headers = page_headers(TEAM_PAGE)

        async def page(request: Request) -> Response:
            return HTMLResponse(TEAM_PAGE, headers=headers)

        async def pending(request: Request) -> Response:
            admin = await self._admin(request)
            if isinstance(admin, Response):
                return admin
            now = anyio.current_time()
            return _json({"pending": [self._item(w, now) for w in self._open()]})

        async def decide(request: Request) -> Response:
            admin = await self._admin(request)
            if isinstance(admin, Response):
                return admin
            refused = self._cross_site(request)
            if refused is not None:
                return refused
            raw = bytearray()
            async for chunk in request.stream():
                raw += chunk
                if len(raw) > MAX_DECIDE_BYTES:
                    return _json({"error": "too large"}, 413)
            try:
                body = json.loads(raw)
            except ValueError:
                return _json({"error": "bad request"}, 400)
            return self.decide_as(admin, body)

        async def audit(request: Request) -> Response:
            admin = await self._admin(request)
            if isinstance(admin, Response):
                return admin
            try:
                limit = int(request.query_params.get("limit", "50"))
            except ValueError:
                limit = 0
            if not 1 <= limit <= MAX_AUDIT_ENTRIES:
                return _json({"error": "bad request", "detail": "limit: 1 to 200"}, 400)
            filters = {k: v for k in AUDIT_FILTERS if (v := request.query_params.get(k))}
            entries: list[dict[str, Any]] = []
            if self._audit_path is not None:
                read = functools.partial(recent_entries, self._audit_path, limit, filters)
                entries = await anyio.to_thread.run_sync(read)
            return _json({"entries": entries})

        async def status(request: Request) -> Response:
            admin = await self._admin(request)
            if isinstance(admin, Response):
                return admin
            return _json(
                {
                    "you": admin.id,
                    "remote": self.remote,
                    "gateway": self._status() if self._status is not None else None,
                    "audit_chain": await self._chain_status(),
                }
            )

        return Starlette(
            routes=[
                Route("/", page, methods=["GET"]),
                Route("/api/pending", pending, methods=["GET"]),
                Route("/api/decide", decide, methods=["POST"]),
                Route("/api/audit", audit, methods=["GET"]),
                Route("/api/status", status, methods=["GET"]),
            ]
        )

    def app(self) -> Starlette:
        if self.team is not None:
            return self._team_app()
        headers = page_headers(PAGE)

        async def page(request: Request) -> Response:
            return HTMLResponse(PAGE, headers=headers)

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
