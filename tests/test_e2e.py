"""Phase 11/12: the real gateway process over stdio, driven by an MCP client the
way an agent would: search first, then call; a blocked request; an approval.

Uses `python -m mcp_gateway` exactly as Claude Desktop / Claude Code launch it,
with the real BGE model, so it is marked `model`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import mcp_types
import pytest
from mcp import Client, StdioServerParameters
from mcp.client.session import ClientRequestContext

from conftest import ROOT, example_policies, example_server_entries, write_config

pytestmark = pytest.mark.model


async def approve(
    context: ClientRequestContext, params: mcp_types.ElicitRequestParams
) -> mcp_types.ElicitResult | mcp_types.ErrorData:
    assert "Arguments (exactly what will be sent)" in params.message
    return mcp_types.ElicitResult(action="accept", content={"approve": True})


def text(result: mcp_types.CallToolResult) -> str:
    return "\n".join(b.text for b in result.content if isinstance(b, mcp_types.TextContent))


async def test_agent_flow_over_stdio(
    tmp_path: Path, example_data: dict[str, Path], real_embedder: object
) -> None:
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data),
        example_policies(example_data["FILE_SERVER_ROOT"]),
        search={},  # the real defaults: bge-base, BGE prefix, min_score 0.45
    )
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "mcp_gateway",
            "--config",
            str(loaded.settings.config),
            "--policies",
            str(loaded.settings.policies),
        ],
        cwd=str(ROOT),
    )
    async with Client(params, elicitation_callback=approve) as client:
        assert {t.name for t in (await client.list_tools()).tools} == {"search_tools", "call_tool"}

        # 1. The two-step flow: search, then call what search returned.
        found = await client.call_tool("search_tools", {"query": "what's the weather in Paris"})
        assert found.structured_content is not None
        best = found.structured_content["tools"][0]
        assert best["name"] == "weather.get_weather"
        weather = await client.call_tool(
            "call_tool", {"tool": best["name"], "arguments": {"city": "Paris"}}
        )
        assert not weather.is_error
        assert "cloudy" in text(weather)

        # 2. A risky request is blocked, with the reason.
        blocked = await client.call_tool(
            "call_tool", {"tool": "sqlite.run_query", "arguments": {"sql": "DROP TABLE notes"}}
        )
        assert blocked.is_error
        assert "Denied by the gateway policy" in text(blocked)

        # 3. A write needs approval; the person approves it.
        note = await client.call_tool(
            "call_tool",
            {"tool": "sqlite.add_note", "arguments": {"title": "e2e", "body": "approved"}},
        )
        assert not note.is_error, text(note)

    calls = [
        json.loads(line)
        for line in loaded.gateway.audit.path.read_text(encoding="utf-8").splitlines()
        if '"event":"call"' in line
    ]
    assert [c["status"] for c in calls] == ["ok", "denied", "approval_pending", "ok"]
