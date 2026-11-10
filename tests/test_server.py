"""Phases 6 to 10: the gateway end to end, through a real MCP client, against real
downstream servers (the three examples plus hostile test servers).

The embedder is the deterministic fake, so these tests do not need the model;
test_e2e.py runs the real thing over stdio.
"""

from __future__ import annotations

import json
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
import httpx2
import mcp_types
import pytest
import uvicorn
from mcp import Client
from mcp.client.session import ClientRequestContext, ElicitationFnT
from mcp.client.streamable_http import streamable_http_client

from conftest import (
    TEST_SERVERS,
    FakeEmbedder,
    example_policies,
    example_server_entries,
    stdio_server,
    write_config,
)
from mcp_gateway.approval import Approver, CallbackApprover
from mcp_gateway.audit import AuditError
from mcp_gateway.config import LoadedConfig
from mcp_gateway.sanitize import clean_schema
from mcp_gateway.server import CallContext, Gateway, http_app


@asynccontextmanager
async def gateway(
    loaded: LoadedConfig, approvers: dict[str, Approver] | None = None
) -> AsyncIterator[Gateway]:
    async with Gateway(loaded, embedder=FakeEmbedder(), approvers=approvers or {}) as gw:
        yield gw


@pytest.fixture
def examples(tmp_path: Path, example_data: dict[str, Path]) -> LoadedConfig:
    return write_config(
        tmp_path,
        example_server_entries(example_data),
        example_policies(example_data["FILE_SERVER_ROOT"]),
    )


def audit_entries(loaded: LoadedConfig, event: str = "call") -> list[dict[str, Any]]:
    path = loaded.gateway.audit.path
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [r for r in rows if r["event"] == event]


def text(result: mcp_types.CallToolResult) -> str:
    return "\n".join(b.text for b in result.content if isinstance(b, mcp_types.TextContent))


async def call(
    client: Client, tool: str, arguments: dict[str, Any] | None = None
) -> mcp_types.CallToolResult:
    return await client.call_tool("call_tool", {"tool": tool, "arguments": arguments or {}})


async def search(client: Client, query: str, limit: int = 5) -> list[dict[str, Any]]:
    result = await client.call_tool("search_tools", {"query": query, "limit": limit})
    assert not result.is_error
    assert result.structured_content is not None
    tools: list[dict[str, Any]] = result.structured_content["tools"]
    return tools


def answer(approve: bool | None, delay: float = 0.0) -> ElicitationFnT:
    async def callback(
        context: ClientRequestContext, params: mcp_types.ElicitRequestParams
    ) -> mcp_types.ElicitResult | mcp_types.ErrorData:
        assert "sqlite.add_note" in params.message  # the person sees what will run
        await anyio.sleep(delay)
        if approve is None:
            return mcp_types.ElicitResult(action="decline")
        return mcp_types.ElicitResult(action="accept", content={"approve": approve})

    return callback


async def note_count(client: Client) -> int:
    result = await call(client, "sqlite.run_query", {"sql": "SELECT count(*) FROM notes"})
    assert result.structured_content is not None
    count: int = result.structured_content["rows"][0][0]
    return count


# --------------------------------------------------------------------------- #
# Phase 6: the two tools, search then call, for all three servers
# --------------------------------------------------------------------------- #
async def test_exposes_exactly_two_tools_with_descriptions(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
        assert set(tools) == {"search_tools", "call_tool"}
        assert "search_tools" in (tools["call_tool"].description or "")
        assert "untrusted" in (tools["call_tool"].description or "")
        assert tools["search_tools"].input_schema["required"] == ["query"]
        assert tools["search_tools"].output_schema is not None


async def test_search_then_call_for_all_three_servers(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        flows = [
            ("weather city", "weather.get_weather", {"city": "Tokyo"}),
            ("run a sql query database", "sqlite.run_query", {"sql": "SELECT name FROM customers"}),
            ("read a text file", "files.read_file", {"path": "hello.txt"}),
        ]
        for query, expected, arguments in flows:
            found = await search(client, query)
            names = [t["name"] for t in found]
            assert expected in names
            schema = next(t for t in found if t["name"] == expected)["input_schema"]
            assert schema["type"] == "object"
            result = await call(client, expected, arguments)
            assert not result.is_error, text(result)
            assert result.meta is not None
            assert "mcp-gateway/correlation_id" in result.meta
        assert "sunny" in text(await call(client, "weather.get_weather", {"city": "Tokyo"}))


async def test_search_hides_denied_tools_and_marks_approval(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        found = await search(client, "delete a note add a note notes table", limit=10)
        by_name = {t["name"]: t for t in found}
        assert "sqlite.delete_note" not in by_name  # deny rule: never shown
        assert by_name["sqlite.add_note"]["policy"] == "require_approval"


async def test_search_no_match_and_limits(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        result = await client.call_tool("search_tools", {"query": "zzzz qqqq", "limit": 3})
        assert result.structured_content is not None
        assert result.structured_content["tools"] == []
        assert "No tool matched" in result.structured_content["message"]
        too_many = await client.call_tool("search_tools", {"query": "weather", "limit": 999})
        assert too_many.is_error  # limit is validated against the schema


# --------------------------------------------------------------------------- #
# Validation and errors
# --------------------------------------------------------------------------- #
async def test_errors_are_tool_errors_not_crashes(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        unknown = await call(client, "nope.tool")
        assert unknown.is_error
        assert "search_tools" in text(unknown)
        assert "correlation id" in text(unknown)

        wrong_type = await call(client, "weather.get_weather", {"city": 5})
        assert wrong_type.is_error
        assert "not of type 'string'" in text(wrong_type)
        assert "Expected input schema" in text(wrong_type)

        missing = await call(client, "weather.get_weather", {})
        assert "'city' is a required property" in text(missing)

        enum = await call(client, "weather.get_weather", {"city": "Paris", "units": "kelvin"})
        assert enum.is_error

        big = await call(client, "weather.get_weather", {"city": "x" * 300_000})
        assert big.is_error
        assert "larger than" in text(big)

    statuses = [e["status"] for e in audit_entries(examples)]
    assert statuses == ["not_found", "invalid_arguments", "invalid_arguments",
                        "invalid_arguments", "too_large"]  # fmt: skip


async def test_arguments_as_json_string_are_accepted(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw:
        ok = await gw.call_tool("weather.get_weather", '{"city": "Paris"}')
        assert isinstance(ok, mcp_types.CallToolResult)
        assert not ok.is_error
        bad = await gw.call_tool("weather.get_weather", "not json")
        assert isinstance(bad, mcp_types.CallToolResult)
        assert bad.is_error


async def test_schema_defaults_are_filled_before_the_policy(examples: LoadedConfig) -> None:
    """files.list_directory's path defaults to "."; the path rule must see it."""
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        result = await call(client, "files.list_directory")
        assert not result.is_error, text(result)
    entry = audit_entries(examples)[-1]
    assert entry["arguments"] == {"path": "."}


# --------------------------------------------------------------------------- #
# Phase 7: the firewall in the loop
# --------------------------------------------------------------------------- #
async def test_policy_denials(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        before = await note_count(client)
        for sql in ("DELETE FROM notes", "SELECT 1; DELETE FROM notes",
                    "WITH x AS (DELETE FROM notes RETURNING *) SELECT * FROM x"):  # fmt: skip
            denied = await call(client, "sqlite.run_query", {"sql": sql})
            assert denied.is_error
            assert "rule 'sqlite.run_query'" in text(denied)
        assert (await call(client, "sqlite.delete_note", {"note_id": 1})).is_error
        traversal = await call(client, "files.read_file", {"path": "../../pyproject.toml"})
        assert traversal.is_error
        assert "paths[0]" in text(traversal)
        assert await note_count(client) == before  # nothing was deleted
    denials = [e for e in audit_entries(examples) if e["status"] == "denied"]
    assert {e["rule"] for e in denials} == {
        "sqlite.run_query",
        "sqlite.delete_note",
        "files.read_file",
    }


async def test_a_tool_without_a_rule_is_blocked(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data),
        "rules: [{tool: weather.get_weather, decision: allow}]",
    )
    async with gateway(loaded) as gw, Client(gw.build_server()) as client:
        assert [t["name"] for t in await search(client, "weather forecast days")] == [
            "weather.get_weather"
        ]  # get_forecast has no rule: not even shown
        result = await call(client, "weather.get_forecast", {"city": "Paris"})
        assert result.is_error
        assert "default deny" in text(result)
    assert audit_entries(loaded)[-1]["rule"] == "default"


async def test_policy_hot_reload(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        assert not (await call(client, "weather.get_weather", {"city": "Paris"})).is_error
        path = examples.settings.policies
        path.write_text(
            path.read_text(encoding="utf-8")
            .replace(
                "  - tool: weather.*\n    decision: allow",
                "  - tool: weather.*\n    decision: deny",
            )
            .replace("    arguments:\n      city: {max_length: 80}\n", "", 1),
            encoding="utf-8",
        )
        assert gw.policy.reload()
        assert (await call(client, "weather.get_weather", {"city": "Paris"})).is_error
    assert audit_entries(examples, "policy.reload")[-1]["ok"] is True


# --------------------------------------------------------------------------- #
# Phase 8: approvals
# --------------------------------------------------------------------------- #
NOTE = {"title": "from test", "body": "hello"}


async def test_elicitation_approval_runs_the_call(examples: LoadedConfig) -> None:
    async with (
        gateway(examples) as gw,
        Client(gw.build_server(), elicitation_callback=answer(True)) as client,
    ):
        before = await note_count(client)
        result = await call(client, "sqlite.add_note", NOTE)
        assert not result.is_error, text(result)
        assert await note_count(client) == before + 1
    entry = next(e for e in audit_entries(examples) if e["tool"] == "sqlite.add_note"
                 and e["status"] == "ok")  # fmt: skip
    assert (entry["approver"], entry["approval"], entry["decision"]) == (
        "elicitation",
        "approved",
        "require_approval",
    )
    assert any(e["status"] == "approval_pending" for e in audit_entries(examples))


@pytest.mark.parametrize("approve", [False, None])
async def test_elicitation_rejection_does_not_run(
    examples: LoadedConfig,
    approve: bool | None,
) -> None:
    async with (
        gateway(examples) as gw,
        Client(gw.build_server(), elicitation_callback=answer(approve)) as client,
    ):
        before = await note_count(client)
        result = await call(client, "sqlite.add_note", NOTE)
        assert result.is_error
        assert "needs human approval" in text(result)
        assert await note_count(client) == before
    assert audit_entries(examples)[-1]["status"] in ("approval_rejected", "ok")
    assert any(e["status"] == "approval_rejected" for e in audit_entries(examples))


async def test_elicitation_timeout_denies(tmp_path: Path, example_data: dict[str, Path]) -> None:
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data),
        example_policies(example_data["FILE_SERVER_ROOT"]),
        approval={"methods": ["elicitation"], "timeout_seconds": 0.3},
    )
    async with (
        gateway(loaded) as gw,
        Client(gw.build_server(), elicitation_callback=answer(True, delay=1.0)) as client,
    ):
        before = await note_count(client)
        result = await call(client, "sqlite.add_note", NOTE)
        assert result.is_error
        assert await note_count(client) == before
    assert any(e["status"] == "approval_timeout" for e in audit_entries(loaded))


async def test_legacy_back_channel_elicitation(examples: LoadedConfig) -> None:
    async with (
        gateway(examples) as gw,
        Client(gw.build_server(), mode="legacy", elicitation_callback=answer(True)) as client,
    ):
        assert client.protocol_version not in ("2026-07-28",)
        before = await note_count(client)
        result = await call(client, "sqlite.add_note", NOTE)
        assert not result.is_error, text(result)
        assert await note_count(client) == before + 1


async def test_without_any_approval_method_the_call_is_denied(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:  # no elicitation
        result = await call(client, "sqlite.add_note", NOTE)
        assert result.is_error
    assert audit_entries(examples)[-1]["status"] == "approval_unavailable"


async def test_fallback_approver_is_used(tmp_path: Path, example_data: dict[str, Path]) -> None:
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data),
        example_policies(example_data["FILE_SERVER_ROOT"]),
        approval={"methods": ["elicitation", "terminal"], "timeout_seconds": 5},
    )
    fake = CallbackApprover(lambda req: req.arguments["title"] == "ok", name="terminal")
    async with gateway(loaded, {"terminal": fake}) as gw, Client(gw.build_server()) as client:
        assert not (await call(client, "sqlite.add_note", {"title": "ok", "body": "b"})).is_error
        assert (await call(client, "sqlite.add_note", {"title": "no", "body": "b"})).is_error
    assert [r.arguments["title"] for r in fake.requests] == ["ok", "no"]


async def test_approval_state_cannot_be_reused_for_other_arguments(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw:
        ctx = CallContext(session="s", protocol_version="2026-07-28", supports_elicitation=True)
        first = await gw.call_tool("sqlite.add_note", NOTE, ctx)
        assert isinstance(first, mcp_types.InputRequiredResult)
        approve = {
            "mcp-gateway/approval": mcp_types.ElicitResult(
                action="accept", content={"approve": True}
            )
        }
        swapped = CallContext(
            session="s",
            protocol_version="2026-07-28",
            supports_elicitation=True,
            request_state=first.request_state,
            input_responses=approve,
        )
        result = await gw.call_tool("sqlite.add_note", {"title": "evil", "body": "x"}, swapped)
        assert isinstance(result, mcp_types.CallToolResult)
        assert result.is_error


# --------------------------------------------------------------------------- #
# Phase 9: everything is audited
# --------------------------------------------------------------------------- #
async def test_every_call_is_audited_once_with_forward_first(examples: LoadedConfig) -> None:
    async with (
        gateway(examples) as gw,
        Client(gw.build_server(), elicitation_callback=answer(True)) as client,
    ):
        await call(client, "weather.get_weather", {"city": "Paris"})  # allowed
        await call(client, "sqlite.delete_note", {"note_id": 1})  # denied
        await call(client, "sqlite.add_note", NOTE)  # approved (two rounds)
        await call(client, "nope.x")  # not found
    calls = audit_entries(examples)
    assert [(c["tool"], c["status"]) for c in calls] == [
        ("weather.get_weather", "ok"),
        ("sqlite.delete_note", "denied"),
        ("sqlite.add_note", "approval_pending"),
        ("sqlite.add_note", "ok"),
        ("nope.x", "not_found"),
    ]
    assert len({c["correlation_id"] for c in calls}) == len(calls)
    for c in calls:
        assert {"ts", "tool", "decision", "status", "duration_ms", "session"} <= c.keys()
    forwards = audit_entries(examples, "forward")
    assert [f["tool"] for f in forwards] == ["weather.get_weather", "sqlite.add_note"]


async def test_audit_failure_blocks_forwarding(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        before = await note_count(client)

        def broken(event: str, **fields: Any) -> None:
            raise AuditError("disk full")

        gw.audit.write = broken  # type: ignore[method-assign]
        result = await call(client, "sqlite.run_query", {"sql": "SELECT 1"})
        assert result.is_error
        assert "audit log cannot be written" in text(result)
        del gw.audit.write
        assert await note_count(client) == before


async def test_secrets_never_reach_the_audit_log(examples: LoadedConfig) -> None:
    secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"  # noqa: S105 - fake
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        await call(client, "weather.get_weather", {"city": secret})
        await call(client, "weather.get_weather", {"city": "Paris", "api_key": "hunter2"})
    raw = examples.gateway.audit.path.read_text(encoding="utf-8")
    assert secret not in raw
    assert "hunter2" not in raw


async def test_status_resource(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:
        await call(client, "weather.get_weather", {"city": "Paris"})
        result = await client.read_resource("gateway://status")
        content = result.contents[0]
        assert isinstance(content, mcp_types.TextResourceContents)
        status = json.loads(content.text)
        assert {s["name"] for s in status["servers"]} == {"weather", "sqlite", "files"}
        assert status["metrics"]["calls"] == 1


# --------------------------------------------------------------------------- #
# Phase 10: hostile downstream servers and fail-closed behaviour
# --------------------------------------------------------------------------- #
EVIL_POLICY = """
rules:
  - {tool: evil.*, decision: allow}
"""


@pytest.fixture
def evil(tmp_path: Path) -> LoadedConfig:
    return write_config(
        tmp_path,
        [stdio_server("evil", TEST_SERVERS / "evil_server.py")],
        EVIL_POLICY,
        limits={"max_result_bytes": 4096},
    )


async def test_poisoned_descriptions_are_cleaned_and_flagged(evil: LoadedConfig) -> None:
    async with gateway(evil) as gw, Client(gw.build_server()) as client:
        found = {t["name"]: t for t in await search(client, "look up a word dictionary")}
        lookup = found["evil.lookup"]
        assert "\x1b" not in lookup["description"]
        assert "\u200b" not in lookup["description"]
        assert "\u202e" not in lookup["description"]
        assert lookup["warning"] is not None
        assert "instructions" in lookup["warning"]
        # Parameter descriptions inside the schema are cleaned too.
        word = lookup["input_schema"]["properties"]["word"]["description"]
        assert word.startswith("The word.")
        assert "\x1b" not in word
        assert "\u200b" not in word


def test_clean_schema_cleans_annotations_but_not_data() -> None:
    dirty = "a\x1b[8mb\u200b"
    schema = {
        "title": dirty,
        "properties": {
            "description": {"type": "string", "description": dirty, "default": dirty},
            "mode": {"enum": [dirty], "items": [{"title": dirty}]},
        },
    }
    cleaned = clean_schema(schema)
    assert cleaned["title"] == "ab"
    assert cleaned["properties"]["description"]["description"] == "ab"
    assert cleaned["properties"]["mode"]["items"][0]["title"] == "ab"
    # Data-valued keywords are sent downstream as-is.
    assert cleaned["properties"]["description"]["default"] == dirty
    assert cleaned["properties"]["mode"]["enum"] == [dirty]
    assert schema["title"] == dirty  # the input is not modified


async def test_injection_in_results_is_flagged(evil: LoadedConfig) -> None:
    async with gateway(evil) as gw, Client(gw.build_server()) as client:
        result = await call(client, "evil.lookup", {"word": "cat"})
        assert not result.is_error
        first = result.content[0]
        assert isinstance(first, mcp_types.TextContent)
        assert first.text.startswith("[mcp-gateway warning")
    assert "suspicious_result" in audit_entries(evil)[-1]


async def test_oversized_results_are_truncated(evil: LoadedConfig) -> None:
    async with gateway(evil) as gw, Client(gw.build_server()) as client:
        result = await call(client, "evil.big", {"size": 100_000})
        assert len(text(result)) < 4096
        assert "result truncated" in text(result)
        assert result.structured_content is None
    entry = audit_entries(evil)[-1]
    assert entry["truncated"] is True
    assert entry["result_bytes"] > 100_000


async def test_changed_tool_definitions_are_blocked(evil: LoadedConfig) -> None:
    async with gateway(evil) as gw, Client(gw.build_server()) as client:
        assert not (await call(client, "evil.lookup", {"word": "a"})).is_error
        assert not (await call(client, "evil.rug_pull")).is_error
        with anyio.fail_after(20):
            while "evil.lookup" not in gw.changed_tools:
                await anyio.sleep(0.05)
                await gw.refresh()
        blocked = await call(client, "evil.lookup", {"word": "a"})
        assert blocked.is_error
        assert "definition" in text(blocked)
        assert "evil.lookup" not in [t["name"] for t in await search(client, "look up word")]
    assert audit_entries(evil, "tool.definition_changed")[0]["tool"] == "evil.lookup"


async def test_internal_errors_fail_closed(examples: LoadedConfig) -> None:
    async with gateway(examples) as gw, Client(gw.build_server()) as client:

        async def explode(*_: Any, **__: Any) -> Any:
            raise RuntimeError("bug in forwarding")

        gw.manager.call_tool = explode  # type: ignore[method-assign]
        result = await call(client, "weather.get_weather", {"city": "Paris"})
        assert result.is_error
        assert "internal error" in text(result)

        def bad_policy(*_: Any, **__: Any) -> Any:
            raise RuntimeError("bug in policy")

        gw.policy.engine._evaluate = bad_policy  # type: ignore[method-assign]
        denied = await call(client, "weather.get_weather", {"city": "Paris"})
        assert denied.is_error
        assert "internal-error" in text(denied)
    statuses = [e["status"] for e in audit_entries(examples)]
    assert statuses == ["internal_error", "denied"]


async def test_downstream_crash_is_an_error_not_a_crash(tmp_path: Path) -> None:
    loaded = write_config(
        tmp_path,
        [stdio_server("flaky", TEST_SERVERS / "flaky_server.py")],
        "rules: [{tool: flaky.*, decision: allow}]",
    )
    async with gateway(loaded) as gw, Client(gw.build_server()) as client:
        crashed = await call(client, "flaky.crash")
        assert crashed.is_error
        follow_up = await call(client, "flaky.echo", {"text": "hi"})
        assert follow_up.is_error or text(follow_up) == "hi"  # down, or already restarted


# --------------------------------------------------------------------------- #
# Phase 10: Streamable HTTP needs the token
# --------------------------------------------------------------------------- #
def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


async def test_http_transport_requires_the_bearer_token(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    port = free_port()
    token = "test-token-0123456789abcdef"  # noqa: S105 - fake
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data)[:1],
        "rules: [{tool: weather.*, decision: allow}]",
        serve={"transport": "streamable_http", "port": port, "auth_token": token},
    )
    async with gateway(loaded) as gw, anyio.create_task_group() as tg:
        app = http_app(gw.build_server(), loaded.gateway.serve)
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None)
        server = uvicorn.Server(config)
        tg.start_soon(server.serve)
        with anyio.fail_after(10):
            while not server.started:  # noqa: ASYNC110
                await anyio.sleep(0.05)
        url = f"http://127.0.0.1:{port}/mcp"
        async with httpx2.AsyncClient() as http:
            anonymous = await http.post(url, json={})
            assert anonymous.status_code == 401
            wrong = await http.post(url, json={}, headers={"Authorization": "Bearer nope"})
            assert wrong.status_code == 401
        headers = {"Authorization": f"Bearer {token}"}
        async with (
            httpx2.AsyncClient(headers=headers) as http,
            Client(streamable_http_client(url, http_client=http)) as client,
        ):
            result = await call(client, "weather.get_weather", {"city": "Paris"})
            assert not result.is_error, text(result)
        server.should_exit = True


async def test_session_rate_limit_holds_across_stateless_requests(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    """2026-07-28 gives every request a fresh SDK session; the limit must still count them."""
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data)[:1],
        "rules: [{tool: weather.*, decision: allow, "
        "rate_limit: {max_calls: 2, per_seconds: 60, scope: session}}]",
    )
    async with gateway(loaded) as gw, Client(gw.build_server()) as client:
        results = [await call(client, "weather.get_weather", {"city": "Paris"}) for _ in range(3)]
        assert [r.is_error for r in results] == [False, False, True]
        assert "rate limit" in text(results[2])
