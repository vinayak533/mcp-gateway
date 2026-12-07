"""Human approval for ``require_approval`` calls.

A call that needs approval waits for a person. The method is swappable
(:class:`Approver`); ``approval.methods`` in gateway.yaml lists them in order
and the first one *available for this call* is used:

``elicitation``
    Asks through the agent's own client UI (MCP elicitation). On 2026-07-28
    connections this is a multi-round-trip: the gateway answers the call with
    an ``input_required`` result carrying the question, and the client retries
    the call with the person's answer (:class:`ElicitationApprovals`). Older
    connections use the ``elicitation/create`` back-channel. Available only if
    the client declared the elicitation capability.
``terminal``
    Prompts on the gateway's controlling terminal (``/dev/tty``, Windows
    ``CONIN$``), never on stdin/stdout, which carry MCP. For local development.
``web``
    A small page on localhost (:class:`WebApprover`); its URL, with a one-time
    token, is logged to stderr at startup.

Whatever the method: the person sees exactly what will run (tool, arguments,
rule), no answer within ``timeout_seconds`` is a **deny**, any error is a
**deny**, and waiting never blocks the event loop. If no method is available
the call is denied.

Limit: with ``elicitation`` the approval is only as trustworthy as the MCP
client that renders it. A client that auto-accepts elicitations approves
everything; use ``terminal`` or ``web`` when that is a concern.
"""

from __future__ import annotations

import hashlib
import json
import logging
import queue
import secrets
import sys
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import IO, Any, Literal, Protocol

import anyio
import anyio.to_thread
import mcp_types

from mcp_gateway.sanitize import BLANK_CODE_POINTS

log = logging.getLogger(__name__)

MAX_SHOWN_CHARS = 4000
APPROVAL_KEY = "mcp-gateway/approval"
OutcomeDetail = Literal[
    "approved", "rejected", "timeout", "unavailable", "error", "expired", "stale"
]
"""``stale``: approved, but the tool's definition or the policy changed while the
person was deciding, so the approval no longer covers what would run."""


# --------------------------------------------------------------------------- #
# Showing a call honestly
# --------------------------------------------------------------------------- #
def visible(text: str) -> str:
    """``text`` (JSON) with every character that hides or disguises text written as an escape.

    The agent chooses the arguments, and JSON only escapes the C0 controls. A
    right-to-left override makes ``txt.exe`` read as ``exe.txt``, a C1 control starts a
    terminal escape, and zero-width or tag characters are not seen at all, so the person
    would approve something other than what they read. Escapes keep the JSON valid.
    """
    return "".join(ch if ch in " \n" or _shown_as_is(ch) else _escaped(ch) for ch in text)


def _shown_as_is(ch: str) -> bool:
    return (ch.isascii() and ch.isprintable()) or (
        unicodedata.category(ch) not in _DISGUISES and ch not in _BLANK
    )


# Controls, format characters, surrogates, private use, unassigned, separators.
_DISGUISES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zs", "Zl", "Zp"})
_BLANK = frozenset(map(chr, BLANK_CODE_POINTS))


def _escaped(ch: str) -> str:
    return json.dumps(ch)[1:-1] if not ch.isascii() else f"\\u{ord(ch):04x}"


# --------------------------------------------------------------------------- #
# Data
# --------------------------------------------------------------------------- #
def fingerprint(tool: str, arguments: Mapping[str, Any]) -> str:
    """Stable hash of a call, so an approval cannot be reused for different arguments."""
    canonical = json.dumps(
        {"tool": tool, "arguments": arguments}, sort_keys=True, ensure_ascii=False, default=str
    )
    return hashlib.sha256(canonical.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class ApprovalRequest:
    tool: str
    arguments: Mapping[str, Any]
    rule: str
    reason: str
    correlation_id: str
    id: str = field(default_factory=lambda: secrets.token_hex(4))
    definition: str | None = None
    """Fingerprint of the tool's definition when the person was asked. An approval
    only covers that definition: if the tool changes while they decide, it is void."""
    labels: frozenset[str] = frozenset()
    """The labels the rule acts on that the session held when the person was asked.
    An approval only covers that state: a label gained while they decide voids it."""
    history: str | None = None
    """What the session has read (its labels), shown to the person deciding."""
    requester: str | None = None
    """Who asked: the user an identity provider vouched for (``serve.auth.oidc``).
    ``None`` over stdio and with the static token, which name nobody in particular."""

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.tool, self.arguments)

    def arguments_text(self, max_chars: int = MAX_SHOWN_CHARS) -> str:
        text = visible(
            json.dumps(self.arguments, indent=2, ensure_ascii=False, sort_keys=True, default=str)
        )
        if len(text) <= max_chars:
            return text
        return (
            f"{text[:max_chars]}\n... [{len(text) - max_chars} more characters not shown; "
            f"sha256 of the full call: {self.fingerprint[:16]}]"
        )

    def message(self) -> str:
        """Plain-text description of exactly what will run."""
        history = f"Session history: {self.history}\n" if self.history else ""
        who = f"{visible(self.requester)} wants to run {self.tool}\n" if self.requester else ""
        return (
            f"mcp-gateway: approval needed (request {self.id})\n"
            f"{who}"
            f"Tool: {self.tool}\n"
            f"Policy rule: {self.rule} ({self.reason})\n"
            f"{history}"
            f"Arguments (exactly what will be sent):\n{self.arguments_text()}\n"
        )


@dataclass(frozen=True)
class ApprovalOutcome:
    approved: bool
    approver: str
    """Which method decided: ``elicitation``, ``terminal``, ``web``, ``none``."""
    detail: OutcomeDetail
    decided_by: str | None = None
    """Who decided, when the method knows a person: the admin in team mode."""

    @classmethod
    def deny(cls, approver: str, detail: OutcomeDetail) -> ApprovalOutcome:
        return cls(False, approver, detail)


class Approver(Protocol):
    """A way to ask a person. ``request`` must never raise and never block the event loop."""

    name: str

    def available(self) -> bool: ...

    async def request(self, req: ApprovalRequest, timeout_seconds: float) -> ApprovalOutcome: ...


# --------------------------------------------------------------------------- #
# Terminal
# --------------------------------------------------------------------------- #
OpenTerminal = Callable[[], tuple[IO[str], IO[str]] | None]


def open_controlling_terminal() -> tuple[IO[str], IO[str]] | None:
    """(input, output) for the controlling terminal, or None if there is none."""
    names = ("CONIN$", "CONOUT$") if sys.platform == "win32" else ("/dev/tty", "/dev/tty")
    try:
        reader = open(names[0], encoding="utf-8", errors="replace")  # noqa: PTH123, SIM115
    except OSError:
        return None
    try:
        writer = open(names[1], "w", encoding="utf-8", errors="replace")  # noqa: PTH123, SIM115
    except OSError:
        reader.close()
        return None
    return reader, writer


def _write(stream: IO[str], text: str) -> None:
    stream.write(text)
    stream.flush()


class TerminalApprover:
    """Prompts on the controlling terminal. One question at a time.

    A single daemon thread reads lines into a queue; each prompt drains old
    input first, so a stray keypress typed earlier cannot approve a later call.
    """

    name = "terminal"

    def __init__(self, opener: OpenTerminal = open_controlling_terminal) -> None:
        self._opener = opener
        self._streams: tuple[IO[str], IO[str]] | None = None
        self._tried = False
        self._lines: queue.Queue[str] = queue.Queue()
        self._lock = anyio.Lock()

    def available(self) -> bool:
        if not self._tried:
            self._tried = True
            self._streams = self._opener()
            if self._streams is not None:
                threading.Thread(
                    target=self._read_forever, name="approval-tty", daemon=True
                ).start()
        return self._streams is not None

    def _read_forever(self) -> None:
        assert self._streams is not None  # noqa: S101 - only started when open
        reader = self._streams[0]
        while True:
            try:
                line = reader.readline()
            except (OSError, ValueError):
                return
            if not line:
                return
            self._lines.put(line)

    async def request(self, req: ApprovalRequest, timeout_seconds: float) -> ApprovalOutcome:
        if not self.available() or self._streams is None:
            return ApprovalOutcome.deny(self.name, "unavailable")
        async with self._lock:
            try:
                return await self._ask(req, timeout_seconds)
            except Exception:
                log.exception("terminal approval failed; denying")
                return ApprovalOutcome.deny(self.name, "error")

    async def _ask(self, req: ApprovalRequest, timeout_seconds: float) -> ApprovalOutcome:
        assert self._streams is not None  # noqa: S101
        writer = self._streams[1]
        while not self._lines.empty():
            self._lines.get_nowait()
        prompt = f"\n{req.message()}Approve? Type 'yes' within {timeout_seconds:g}s [no]: "
        await anyio.to_thread.run_sync(_write, writer, prompt)
        deadline = time.monotonic() + timeout_seconds
        while (remaining := deadline - time.monotonic()) > 0:
            try:
                line = await anyio.to_thread.run_sync(self._next_line, min(remaining, 0.25))
            except queue.Empty:
                continue
            approved = line.strip().lower() in ("y", "yes")
            answer = "approved\n" if approved else "rejected\n"
            await anyio.to_thread.run_sync(_write, writer, answer)
            return ApprovalOutcome(approved, self.name, "approved" if approved else "rejected")
        await anyio.to_thread.run_sync(_write, writer, "\ntimed out: denied\n")
        return ApprovalOutcome.deny(self.name, "timeout")

    def _next_line(self, wait_seconds: float) -> str:
        return self._lines.get(timeout=wait_seconds)


# --------------------------------------------------------------------------- #
# Callback (tests, embedding)
# --------------------------------------------------------------------------- #
class CallbackApprover:
    """Delegates to an async function; used by tests and by programs embedding the gateway."""

    def __init__(
        self,
        decide: Callable[[ApprovalRequest], Any],
        name: str = "callback",
    ) -> None:
        self._decide = decide
        self.name = name
        self.requests: list[ApprovalRequest] = []

    def available(self) -> bool:
        return True

    async def request(self, req: ApprovalRequest, timeout_seconds: float) -> ApprovalOutcome:
        self.requests.append(req)
        try:
            with anyio.fail_after(timeout_seconds):
                answer = self._decide(req)
                if hasattr(answer, "__await__"):
                    answer = await answer
        except TimeoutError:
            return ApprovalOutcome.deny(self.name, "timeout")
        except Exception:
            log.exception("approval callback failed; denying")
            return ApprovalOutcome.deny(self.name, "error")
        approved = answer is True
        return ApprovalOutcome(approved, self.name, "approved" if approved else "rejected")


# --------------------------------------------------------------------------- #
# Elicitation (through the agent's MCP client)
# --------------------------------------------------------------------------- #
ELICIT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "approve": {
            "type": "boolean",
            "title": "Approve this tool call?",
            "description": "Leave unchecked to deny.",
            "default": False,
        }
    },
    "required": ["approve"],
}


def elicitation_approved(result: object) -> bool:
    """True only for an explicit accept with ``approve: true``."""
    return (
        isinstance(result, mcp_types.ElicitResult)
        and result.action == "accept"
        and isinstance(result.content, dict)
        and result.content.get("approve") is True
    )


@dataclass
class _Pending:
    request: ApprovalRequest
    session: str
    deadline: float


class ElicitationApprovals:
    """Bookkeeping for multi-round-trip approvals (2026-07-28).

    The first round stores the request under a random id (192 bits) and returns
    it as the ``request_state``. The retry must carry that id, and

    * **expiry**: arrive before the deadline (``approval.timeout_seconds``);
    * **session binding**: come from the same session;
    * **call binding**: have the *same* tool and arguments (by fingerprint) and
      the same tool definition the person was shown;
    * **single use**: :meth:`resume` consumes the id whatever the outcome, so it
      can never be redeemed twice, not even after a mismatch.

    The policy is re-evaluated on the retry by the gateway (the person's answer
    only matters if the policy still asks for one).
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._pending: dict[str, _Pending] = {}

    def __len__(self) -> int:
        return len(self._pending)

    def start(
        self, req: ApprovalRequest, *, session: str, timeout_seconds: float
    ) -> mcp_types.InputRequiredResult:
        state = secrets.token_urlsafe(24)
        self._pending[state] = _Pending(req, session, self._clock() + timeout_seconds)
        params = mcp_types.ElicitRequestFormParams(
            message=req.message() + "\nApprove this call?", requested_schema=ELICIT_SCHEMA
        )
        return mcp_types.InputRequiredResult(
            input_requests={APPROVAL_KEY: mcp_types.ElicitRequest(params=params)},
            request_state=state,
        )

    def is_pending(
        self, state: str, *, tool: str, arguments: Mapping[str, Any], session: str
    ) -> bool:
        """Whether ``state`` is an approval this gateway issued for exactly this call.

        Does not consume the state. A client can put anything in ``request_state``,
        so nothing may be granted for its mere presence.
        """
        pending = self._pending.get(state)
        return (
            pending is not None
            and pending.session == session
            and pending.request.fingerprint == fingerprint(tool, arguments)
        )

    def resume(
        self,
        state: str,
        responses: Mapping[str, Any] | None,
        *,
        tool: str,
        arguments: Mapping[str, Any],
        session: str,
        definition: str | None = None,
    ) -> tuple[ApprovalOutcome, ApprovalRequest | None]:
        """Consume ``state`` and decide. ``definition`` is the tool's fingerprint now."""
        pending = self._pending.pop(state, None)
        if pending is None:
            return ApprovalOutcome.deny("elicitation", "expired"), None
        req = pending.request
        if pending.session != session or req.fingerprint != fingerprint(tool, arguments):
            log.warning("approval %s: retry does not match the approved call; denying", req.id)
            return ApprovalOutcome.deny("elicitation", "rejected"), req
        if self._clock() > pending.deadline:
            return ApprovalOutcome.deny("elicitation", "timeout"), req
        if req.definition != definition:
            log.warning("approval %s: the tool changed while waiting; denying", req.id)
            return ApprovalOutcome.deny("elicitation", "stale"), req
        answer = (responses or {}).get(APPROVAL_KEY)
        approved = elicitation_approved(answer)
        return ApprovalOutcome(approved, "elicitation", "approved" if approved else "rejected"), req

    def expire(self) -> list[ApprovalRequest]:
        """Drop and return pending approvals past their deadline (never retried)."""
        now = self._clock()
        gone = [k for k, p in self._pending.items() if now > p.deadline]
        return [self._pending.pop(k).request for k in gone]
