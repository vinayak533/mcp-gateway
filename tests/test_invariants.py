"""Invariants of the call pipeline.

Three promises the gateway makes, checked over many mixed calls and not just
the examples a person thought of:

1. **No forward without an audit entry.** Whenever the downstream server is
   called, the audit log already holds a ``forward`` entry for that very call.
   If that entry cannot be written, nothing is forwarded.
2. **An error never forwards.** A call the gateway refuses (policy denial, bad
   arguments, too large, approval not given, audit down, unknown tool) never
   reaches the downstream server.
3. **A policy reload keeps the rate counters.** Editing policies.yaml, even
   to a broken file, never resets anyone's budget.
"""

from __future__ import annotations

import json
import random
import tempfile
import textwrap
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import mcp_types
import pytest
from hypothesis import given
from hypothesis import strategies as st

from conftest import FakeEmbedder, example_policies, example_server_entries, write_config
from mcp_gateway.approval import CallbackApprover
from mcp_gateway.audit import AuditError
from mcp_gateway.config import LoadedConfig, load_policy_config
from mcp_gateway.logging_setup import correlation_id
from mcp_gateway.policy import RateLimiter
from mcp_gateway.policy.store import PolicyStore
from mcp_gateway.server import CallContext, Gateway

# What a call's audit status says about the downstream server.
FORWARDED = {"ok", "tool_error", "result_blocked", "timeout", "downstream_error", "unavailable"}
NOT_FORWARDED = {
    "denied",
    "not_found",
    "invalid_arguments",
    "too_large",
    "blocked_changed_definition",
    "approval_pending",
    "approval_rejected",
    "approval_timeout",
    "approval_unavailable",
    "approval_stale",
    "audit_unavailable",
    "dry_run",
}


def audit_rows(loaded: LoadedConfig) -> list[dict[str, Any]]:
    path = loaded.gateway.audit.path
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class DownstreamSpy:
    """Wraps the downstream manager's ``call_tool``: records every call that gets
    through, and checks the audit log at that moment.

    It records first and raises nothing: a violation goes into ``violations``,
    which the test reads, so gateway code that swallows exceptions cannot hide it.
    """

    def __init__(self, gw: Gateway, loaded: LoadedConfig) -> None:
        self._real = gw.manager.call_tool
        self._loaded = loaded
        self.calls: list[str] = []
        self.violations: list[str] = []
        gw.manager.call_tool = self  # type: ignore[method-assign,assignment]

    async def __call__(
        self,
        tool: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        timeout_seconds: float | None = None,
        progress: Any = None,
    ) -> mcp_types.CallToolResult:
        self.calls.append(tool)
        cid = correlation_id.get()
        forwards = [
            r
            for r in audit_rows(self._loaded)
            if r["event"] == "forward" and r.get("correlation_id") == cid
        ]
        # Invariant 1, checked at the moment the call leaves the gateway.
        if len(forwards) != 1 or forwards[0]["tool"] != tool:
            self.violations.append(f"downstream call {tool} ({cid}) without its forward entry")
        return await self._real(tool, arguments, timeout_seconds=timeout_seconds, progress=progress)


class BreakableAudit:
    """Makes the audit log fail on demand, the way a full disk would."""

    def __init__(self, gw: Gateway) -> None:
        self._real = gw.audit.write
        self.broken = False
        gw.audit.write = self  # type: ignore[method-assign]

    def __call__(self, event: str, **fields: Any) -> None:
        if self.broken:
            raise AuditError("audit log write failed: disk full (test)")
        self._real(event, **fields)


Call = tuple[object, Any]
CALLS: dict[str, Callable[[random.Random], Call]] = {
    "weather ok": lambda r: ("weather.get_weather", {"city": r.choice(["Tokyo", "Oslo"])}),
    "weather as JSON text": lambda r: ("weather.get_weather", '{"city": "Rome"}'),
    "weather bad JSON text": lambda r: ("weather.get_weather", '{"city": '),
    "weather wrong type": lambda r: ("weather.get_weather", {"city": 5}),
    "weather policy limit": lambda r: ("weather.get_weather", {"city": "x" * 100}),
    "forecast": lambda r: ("weather.get_forecast", {"city": "Lima", "days": r.choice([1, 3, 5])}),
    "list tables": lambda r: ("sqlite.list_tables", {}),
    "select": lambda r: ("sqlite.run_query", {"sql": "SELECT name FROM customers"}),
    "drop": lambda r: ("sqlite.run_query", {"sql": "SELECT 1; DROP TABLE notes"}),
    "too many rows": lambda r: ("sqlite.run_query", {"sql": "SELECT 1", "max_rows": 1000}),
    "bad table": lambda r: ("sqlite.run_query", {"sql": "SELECT * FROM nope"}),
    "add note": lambda r: ("sqlite.add_note", {"title": "t", "body": "b"}),
    "delete note": lambda r: ("sqlite.delete_note", {"note_id": 1}),
    "read file": lambda r: ("files.read_file", {"path": "hello.txt"}),
    "read missing": lambda r: ("files.read_file", {"path": "missing.txt"}),
    "read outside": lambda r: ("files.read_file", {"path": "../secret.txt"}),
    "write file": lambda r: (
        "files.write_file",
        {"path": "out.txt", "content": "x", "overwrite": True},
    ),
    "unknown tool": lambda r: ("nope.tool", {}),
    "malformed name": lambda r: (r.choice(["", " ", "x" * 300]), {}),
    "not a name": lambda r: (r.choice([123, None, ["weather.get_weather"]]), {}),
    "arguments list": lambda r: ("weather.get_weather", ["Tokyo"]),
    "too large": lambda r: ("weather.get_weather", {"city": "Tokyo", "pad": "a" * 300_000}),
}


@pytest.fixture
def approving(tmp_path: Path, example_data: dict[str, Path]) -> LoadedConfig:
    return write_config(
        tmp_path,
        example_server_entries(example_data),
        example_policies(example_data["FILE_SERVER_ROOT"]),
        approval={"methods": ["terminal"], "timeout_seconds": 5},
    )


@pytest.mark.parametrize("seed", [1, 2])
async def test_no_forward_without_audit_and_no_error_ever_forwards(
    approving: LoadedConfig, seed: int
) -> None:
    rng = random.Random(seed)  # noqa: S311 - a reproducible walk, not a secret
    approver = CallbackApprover(lambda req: rng.random() < 0.5, name="terminal")
    statuses: Counter[str] = Counter()
    async with Gateway(approving, embedder=FakeEmbedder(), approvers={"terminal": approver}) as gw:
        spy = DownstreamSpy(gw, approving)
        audit = BreakableAudit(gw)
        for step in range(160):
            name = rng.choice(list(CALLS))
            tool, arguments = CALLS[name](rng)
            audit.broken = rng.random() < 0.1
            before = len(spy.calls)
            entries_before = len(audit_rows(approving))
            result = await gw.call_tool(tool, arguments, CallContext())  # type: ignore[arg-type]
            forwarded = len(spy.calls) - before
            assert spy.violations == [], f"step {step}: {name}"
            assert forwarded in (0, 1)
            assert isinstance(result, mcp_types.CallToolResult)
            where = f"step {step}: {name}"

            if audit.broken:
                # Invariant 1, the hard way: no audit, no forward, and nothing logged.
                statuses["(audit down)"] += 1
                assert forwarded == 0, where
                assert result.is_error, where
                assert len(audit_rows(approving)) == entries_before, where
                continue

            record = next(r for r in reversed(audit_rows(approving)) if r["event"] == "call")
            status = record["status"]
            statuses[status] += 1
            assert status != "internal_error", f"{where}: {record}"
            # Invariant 2: a refused call never reached the server; a forwarded one did.
            if status in NOT_FORWARDED:
                assert forwarded == 0, f"{where}: {status} but forwarded"
                assert result.is_error, where
            else:
                assert status in FORWARDED, f"{where}: unexpected status {status}"
                assert forwarded == 1, f"{where}: {status} but not forwarded"
            if record["decision"] == "deny":
                assert forwarded == 0, where

    # The walk covered the interesting paths, not just the happy one.
    for wanted in (
        "ok",
        "tool_error",
        "denied",
        "not_found",
        "invalid_arguments",
        "too_large",
        "approval_rejected",
        "(audit down)",
    ):
        assert statuses[wanted] > 0, f"the walk never produced {wanted}: {statuses}"


async def test_an_unwritable_forward_entry_stops_the_call(approving: LoadedConfig) -> None:
    """The forward entry is written right before the call; if only that write fails,
    the call is refused, and the refusal itself is still logged."""
    async with Gateway(approving, embedder=FakeEmbedder(), approvers={}) as gw:
        spy = DownstreamSpy(gw, approving)
        real = gw.audit.write

        def fail_forward(event: str, **fields: Any) -> None:
            if event == "forward":
                raise AuditError("audit log write failed (test)")
            real(event, **fields)

        gw.audit.write = fail_forward  # type: ignore[method-assign]
        result = await gw.call_tool("weather.get_weather", {"city": "Tokyo"}, CallContext())
    assert isinstance(result, mcp_types.CallToolResult)
    assert result.is_error
    assert spy.calls == []
    assert spy.violations == []
    call = next(r for r in reversed(audit_rows(approving)) if r["event"] == "call")
    assert call["status"] == "audit_unavailable"


# --------------------------------------------------------------------------- #
# Invariant 3: policy reloads keep the rate counters
# --------------------------------------------------------------------------- #
async def test_policy_reload_keeps_rate_counters(approving: LoadedConfig) -> None:
    """sqlite.run_query allows 30 calls a minute. Use them up, then reload the policy
    three ways; the budget survives each, and a raised limit grants only the difference."""
    policy_path = approving.settings.policies
    assert policy_path is not None
    original = policy_path.read_text(encoding="utf-8")
    query = {"sql": "SELECT 1"}

    async def run() -> dict[str, Any]:
        await gw.call_tool("sqlite.run_query", query, CallContext())
        return next(r for r in reversed(audit_rows(approving)) if r["event"] == "call")

    async with Gateway(approving, embedder=FakeEmbedder(), approvers={}) as gw:
        for _ in range(30):
            assert (await run())["status"] == "ok"
        assert (await run())["check"] == "rate_limit"

        # 1. An edit that does not touch the rule's limit.
        policy_path.write_text(original.replace("Read-only queries only.", "Edited."), "utf-8")
        assert gw.policy.reload()
        assert (await run())["check"] == "rate_limit"

        # 2. A broken edit: rejected, the old policy and its counters stay.
        policy_path.write_text("rules: [this is not valid", encoding="utf-8")
        assert not gw.policy.reload()
        assert (await run())["check"] == "rate_limit"

        # 3. A higher limit: only the extra call is granted, not a fresh 31.
        policy_path.write_text(original.replace("max_calls: 30", "max_calls: 31"), "utf-8")
        assert gw.policy.reload()
        assert (await run())["status"] == "ok"
        assert (await run())["check"] == "rate_limit"


POLICY = """\
version: 1
rules:
  - tool: s.t
    decision: allow
    reason: {reason}
    rate_limit: {{max_calls: 3, per_seconds: 10, scope: {scope}}}
"""


class Clock:
    def __init__(self) -> None:
        self.now = 500.0

    def __call__(self) -> float:
        return self.now


@given(
    scope=st.sampled_from(["tool", "session"]),
    ops=st.lists(
        st.one_of(
            st.tuples(st.just("call"), st.sampled_from(["a", "b"])),
            st.tuples(st.just("reload"), st.sampled_from(["x", "y", "z"])),
            st.tuples(st.just("reload_broken"), st.just("")),
            st.tuples(st.just("wait"), st.sampled_from(["1", "4", "9", "11"])),
        ),
        max_size=50,
    ),
)
def test_reloads_never_change_what_the_rate_limit_allows(
    scope: str, ops: list[tuple[str, str]]
) -> None:
    """Calls interleaved with reloads (good and broken) get exactly the verdicts the
    same calls would get with no reloads at all."""
    clock = Clock()
    reference = RateLimiter(clock)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "policies.yaml"
        path.write_text(POLICY.format(reason="first", scope=scope), encoding="utf-8")
        store = PolicyStore(path, load_policy_config(path), ["s"], limiter=RateLimiter(clock))
        for op, arg in ops:
            if op == "call":
                got = store.engine.evaluate("s.t", {}, session=arg).allowed
                key = "s.t" if scope == "tool" else f"s.t\x00{arg}"
                assert got == reference.try_acquire(key, 3, 10)
            elif op == "reload":
                path.write_text(POLICY.format(reason=arg, scope=scope), encoding="utf-8")
                assert store.reload()
            elif op == "reload_broken":
                path.write_text(textwrap.dedent("rules: [nope"), encoding="utf-8")
                assert not store.reload()
            else:
                clock.now += float(arg)
