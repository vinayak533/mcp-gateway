"""Phase 8: approval methods (fake, terminal, web, elicitation bookkeeping)."""

from __future__ import annotations

import dataclasses
import io
import threading
import time
from typing import IO

import anyio
import httpx2 as httpx
import mcp_types
import pytest

from mcp_gateway.approval import (
    APPROVAL_KEY,
    ApprovalRequest,
    CallbackApprover,
    ElicitationApprovals,
    TerminalApprover,
    elicitation_approved,
)
from mcp_gateway.approval_web import WebApprover, _Waiting

REQ = ApprovalRequest(
    tool="sqlite.add_note",
    arguments={"title": "hi", "body": "there"},
    rule="sqlite.add_note",
    reason="Writes to the database.",
    correlation_id="cid1",
)


def test_message_shows_exactly_what_will_run() -> None:
    text = REQ.message()
    assert "sqlite.add_note" in text
    assert '"title": "hi"' in text
    assert "Writes to the database." in text
    huge = ApprovalRequest("t.x", {"data": "x" * 10_000}, "t.x", "r", "c")
    shown = huge.message()
    assert "more characters not shown" in shown
    assert huge.fingerprint[:16] in shown


def test_fingerprint_depends_on_tool_and_arguments() -> None:
    a = ApprovalRequest("t.x", {"a": 1, "b": 2}, "r", "r", "c")
    b = ApprovalRequest("t.x", {"b": 2, "a": 1}, "r", "r", "c")  # key order does not matter
    c = ApprovalRequest("t.x", {"a": 1, "b": 3}, "r", "r", "c")
    assert a.fingerprint == b.fingerprint != c.fingerprint


# --------------------------------------------------------------------------- #
# Fake approver: approve, reject, timeout, error
# --------------------------------------------------------------------------- #
async def test_fake_approver_approve_reject_timeout_error() -> None:
    assert (await CallbackApprover(lambda r: True).request(REQ, 1)).approved
    rejected = await CallbackApprover(lambda r: False).request(REQ, 1)
    assert (rejected.approved, rejected.detail) == (False, "rejected")
    # Anything other than exactly True is a rejection.
    assert not (await CallbackApprover(lambda r: "yes").request(REQ, 1)).approved

    async def never(_: ApprovalRequest) -> bool:
        await anyio.sleep_forever()
        return True

    started = time.monotonic()
    timed_out = await CallbackApprover(never).request(REQ, 0.2)
    assert (timed_out.approved, timed_out.detail) == (False, "timeout")
    assert time.monotonic() - started < 2

    def boom(_: ApprovalRequest) -> bool:
        raise RuntimeError("bug")

    errored = await CallbackApprover(boom).request(REQ, 1)
    assert (errored.approved, errored.detail) == (False, "error")


# --------------------------------------------------------------------------- #
# Terminal approver (with fake terminal streams)
# --------------------------------------------------------------------------- #
class FakeTty:
    """A readline() that blocks until a line is fed, like a real terminal."""

    def __init__(self) -> None:
        self._lines: list[str] = []
        self._cond = threading.Condition()

    def feed(self, line: str) -> None:
        with self._cond:
            self._lines.append(line)
            self._cond.notify_all()

    def readline(self) -> str:
        with self._cond:
            while not self._lines:
                self._cond.wait()
            return self._lines.pop(0)


def terminal() -> tuple[TerminalApprover, FakeTty, io.StringIO]:
    tty, out = FakeTty(), io.StringIO()

    def opener() -> tuple[IO[str], IO[str]]:
        return tty, out  # type: ignore[return-value]

    return TerminalApprover(opener), tty, out


async def test_terminal_approves_on_yes_and_shows_the_call() -> None:
    approver, tty, out = terminal()
    assert approver.available()

    async def answer() -> None:
        await anyio.sleep(0.2)
        tty.feed("yes\n")

    async with anyio.create_task_group() as tg:
        tg.start_soon(answer)
        outcome = await approver.request(REQ, 5)
    assert (outcome.approved, outcome.approver) == (True, "terminal")
    shown = out.getvalue()
    assert "sqlite.add_note" in shown
    assert '"body": "there"' in shown


@pytest.mark.parametrize("line", ["no\n", "\n", "yess\n", "approve\n"])
async def test_terminal_rejects_anything_but_yes(line: str) -> None:
    approver, tty, _ = terminal()
    approver.available()

    async def answer() -> None:
        await anyio.sleep(0.2)
        tty.feed(line)

    async with anyio.create_task_group() as tg:
        tg.start_soon(answer)
        outcome = await approver.request(REQ, 5)
    assert (outcome.approved, outcome.detail) == (False, "rejected")


async def test_terminal_timeout_denies_and_old_input_is_ignored() -> None:
    approver, tty, _ = terminal()
    approver.available()
    tty.feed("yes\n")  # typed before the question: must not count
    await anyio.sleep(0.3)
    outcome = await approver.request(REQ, 0.5)
    assert (outcome.approved, outcome.detail) == (False, "timeout")


async def test_terminal_does_not_block_the_event_loop() -> None:
    approver, _, _ = terminal()
    approver.available()
    ticks = 0

    async def ticker() -> None:
        nonlocal ticks
        while True:
            await anyio.sleep(0.05)
            ticks += 1

    async with anyio.create_task_group() as tg:
        tg.start_soon(ticker)
        await approver.request(REQ, 0.6)
        tg.cancel_scope.cancel()
    assert ticks >= 5


async def test_no_terminal_means_unavailable() -> None:
    approver = TerminalApprover(lambda: None)
    assert not approver.available()
    outcome = await approver.request(REQ, 1)
    assert (outcome.approved, outcome.detail) == (False, "unavailable")


# --------------------------------------------------------------------------- #
# Elicitation bookkeeping (2026-07-28 multi-round-trip)
# --------------------------------------------------------------------------- #
def accept(approve: bool) -> dict[str, mcp_types.ElicitResult]:
    return {APPROVAL_KEY: mcp_types.ElicitResult(action="accept", content={"approve": approve})}


def test_elicitation_result_must_be_an_explicit_yes() -> None:
    assert elicitation_approved(mcp_types.ElicitResult(action="accept", content={"approve": True}))
    for result in (
        mcp_types.ElicitResult(action="accept", content={"approve": False}),
        mcp_types.ElicitResult(action="accept", content={"approve": "true"}),
        mcp_types.ElicitResult(action="accept", content={}),
        mcp_types.ElicitResult(action="decline"),
        mcp_types.ElicitResult(action="cancel"),
        None,
        {"approve": True},
    ):
        assert not elicitation_approved(result)


class Clock:
    now = 0.0

    def __call__(self) -> float:
        return self.now


def test_elicitation_round_trip_approve_and_single_use() -> None:
    approvals = ElicitationApprovals()
    first = approvals.start(REQ, session="s", timeout_seconds=60)
    assert first.request_state
    assert first.input_requests is not None
    assert APPROVAL_KEY in first.input_requests
    state = first.request_state
    outcome, req = approvals.resume(
        state, accept(True), tool=REQ.tool, arguments=REQ.arguments, session="s"
    )
    assert outcome.approved
    assert req is REQ
    again, _ = approvals.resume(
        state, accept(True), tool=REQ.tool, arguments=REQ.arguments, session="s"
    )
    assert (again.approved, again.detail) == (False, "expired")  # single use


@pytest.mark.parametrize(
    ("tool", "arguments", "session"),
    [
        ("sqlite.add_note", {"title": "hi", "body": "CHANGED"}, "s"),  # arguments swapped
        ("sqlite.delete_note", {"title": "hi", "body": "there"}, "s"),  # tool swapped
        ("sqlite.add_note", {"title": "hi", "body": "there"}, "other"),  # other session
    ],
)
def test_elicitation_retry_must_match_the_approved_call(
    tool: str, arguments: dict[str, str], session: str
) -> None:
    approvals = ElicitationApprovals()
    state = approvals.start(REQ, session="s", timeout_seconds=60).request_state
    assert state is not None
    outcome, _ = approvals.resume(
        state, accept(True), tool=tool, arguments=arguments, session=session
    )
    assert not outcome.approved


def test_elicitation_rejection_timeout_and_forged_state() -> None:
    clock = Clock()
    approvals = ElicitationApprovals(clock)
    kwargs = {"tool": REQ.tool, "arguments": REQ.arguments, "session": "s"}
    state = approvals.start(REQ, session="s", timeout_seconds=10).request_state
    assert state is not None
    assert not approvals.resume(state, accept(False), **kwargs)[0].approved  # type: ignore[arg-type]

    state = approvals.start(REQ, session="s", timeout_seconds=10).request_state
    assert state is not None
    clock.now = 11
    late, _ = approvals.resume(state, accept(True), **kwargs)  # type: ignore[arg-type]
    assert (late.approved, late.detail) == (False, "timeout")

    forged, _ = approvals.resume("made-up", accept(True), **kwargs)  # type: ignore[arg-type]
    assert not forged.approved

    approvals.start(REQ, session="s", timeout_seconds=10)
    clock.now = 100
    assert approvals.expire() == [REQ]
    assert len(approvals) == 0


# --------------------------------------------------------------------------- #
# Web approver
# --------------------------------------------------------------------------- #
async def test_web_approver_page_and_api() -> None:
    web = WebApprover(port=0)
    async with anyio.create_task_group() as tg:
        await tg.start(web.serve)
        assert web.available()
        base = f"http://127.0.0.1:{web.port}"
        good = {"X-Approval-Token": web.token}
        async with httpx.AsyncClient(base_url=base) as http:
            page = await http.get("/")
            assert page.status_code == 200
            assert web.token not in page.text  # the token is never in the page itself
            # The page cannot be framed, loads nothing from elsewhere, and leaks no referrer.
            assert "default-src 'none'" in page.headers["content-security-policy"]
            assert "connect-src 'self'" in page.headers["content-security-policy"]
            assert page.headers["x-frame-options"] == "DENY"
            assert page.headers["referrer-policy"] == "no-referrer"
            assert (await http.get("/api/pending")).status_code == 403
            bad = {"X-Approval-Token": "wrong"}
            assert (await http.get("/api/pending", headers=bad)).status_code == 403
            rebinding = {**good, "Host": "evil.example"}
            assert (await http.get("/api/pending", headers=rebinding)).status_code == 403

            results = []

            async def ask() -> None:
                results.append(await web.request(REQ, 10))

            tg.start_soon(ask)
            for _ in range(100):
                pending = (await http.get("/api/pending", headers=good)).json()["pending"]
                if pending:
                    break
                await anyio.sleep(0.05)
            assert pending[0]["tool"] == "sqlite.add_note"
            assert '"title": "hi"' in pending[0]["arguments"]
            forbidden = await http.post("/api/decide", json={"id": REQ.id, "approve": True})
            assert forbidden.status_code == 403
            ok = await http.post("/api/decide", json={"id": REQ.id, "approve": True}, headers=good)
            assert ok.json() == {"ok": True}
            for _ in range(100):
                if results:
                    break
                await anyio.sleep(0.05)
            again = await http.post(
                "/api/decide", json={"id": REQ.id, "approve": False}, headers=good
            )
            assert again.status_code == 404
        assert results[0].approved
        assert results[0].approver == "web"
        tg.cancel_scope.cancel()


async def test_web_approver_timeout_and_unavailable() -> None:
    web = WebApprover(port=0)
    assert not (await web.request(REQ, 1)).approved  # not started: unavailable
    async with anyio.create_task_group() as tg:
        await tg.start(web.serve)
        outcome = await web.request(REQ, 0.3)
        assert (outcome.approved, outcome.detail) == (False, "timeout")
        tg.cancel_scope.cancel()


async def test_web_answer_after_the_deadline_is_refused() -> None:
    """An answer racing the timeout loses: the waiter has not yet been woken to
    deny, but the deadline has passed, so the click must not count."""
    web = WebApprover(port=0)
    late = _Waiting(REQ, anyio.current_time() - 0.01, anyio.Event())
    web._waiting[REQ.id] = late
    assert not web.decide(REQ.id, approve=True)
    assert not late.done.is_set()
    assert not late.approved
    on_time = _Waiting(REQ, anyio.current_time() + 60, anyio.Event())
    web._waiting[REQ.id] = on_time
    assert web.decide(REQ.id, approve=True)
    assert not web.decide(REQ.id, approve=False)  # one answer per request
    assert on_time.approved


def test_a_resume_for_a_changed_definition_is_stale() -> None:
    approvals = ElicitationApprovals()
    shown = dataclasses.replace(REQ, definition="v1")
    state = approvals.start(shown, session="s", timeout_seconds=60).request_state
    assert state is not None
    kwargs = {"tool": REQ.tool, "arguments": REQ.arguments, "session": "s"}
    outcome, req = approvals.resume(state, accept(True), definition="v2", **kwargs)  # type: ignore[arg-type]
    assert (outcome.approved, outcome.detail) == (False, "stale")
    assert req is shown
    assert len(approvals) == 0  # consumed: a second try cannot succeed either
    again, _ = approvals.resume(state, accept(True), definition="v1", **kwargs)  # type: ignore[arg-type]
    assert (again.approved, again.detail) == (False, "expired")
