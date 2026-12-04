"""Startup: the gateway answers its MCP client before its downstream servers are up.

Found in the real-agent trial: the gateway used to answer ``initialize`` only once
every server had connected and the index was built (10 to 22 s with two ``npx``
servers), and Claude Code waits 5 s, then starts the session without the
gateway's tools. Claude Code also lists resources and prompts on connect and
counts the server ready only once those return.
"""

from __future__ import annotations

import time
from pathlib import Path

import anyio
from mcp import Client

from conftest import TEST_SERVERS, FakeEmbedder, stdio_server, write_config
from mcp_gateway.server import Gateway

SLOW_SECONDS = 4.0
"""How long the downstream server takes to start."""
PROMPT = 1.5
"""What "at once" means here: well inside the slow server's start."""

POLICY = """
version: 1
default: deny
servers:
  notes: {resources: allow, prompts: allow}
rules:
  - tool: "notes.*"
    decision: allow
"""


def _slow_notes(tmp_path: Path) -> list[dict[str, object]]:
    return [
        stdio_server(
            "notes",
            TEST_SERVERS / "slow_start.py",
            str(SLOW_SECONDS),
            str(TEST_SERVERS / "resource_server.py"),
            timeouts={"connect_seconds": 30},
        )
    ]


async def test_client_requests_on_connect_do_not_wait_for_slow_servers(tmp_path: Path) -> None:
    loaded = write_config(tmp_path, _slow_notes(tmp_path), POLICY)
    started = time.monotonic()
    gateway = Gateway(loaded, embedder=FakeEmbedder(), approvers={}, background_start=True)
    async with gateway as gw, Client(gw.build_server()) as client:
        # What a client does as it connects: all of it at once.
        tools = await client.list_tools()
        await client.list_resources()
        await client.list_resource_templates()
        await client.list_prompts()
        assert time.monotonic() - started < PROMPT
        assert {t.name for t in tools.tools} == {"search_tools", "call_tool"}
        assert not gw.warm
        assert gw.health() == ("starting", ["connecting to notes"])

        # Once the slow server is up, its resources are listed too.
        with anyio.fail_after(30):
            assert await gw.wait_warm()
        assert gw.health()[0] == "healthy"
        uris = {str(r.uri) for r in (await client.list_resources()).resources}
        assert "mcp-gateway-guard://notes/notes://plain" in uris


async def test_reading_a_resource_waits_for_its_server(tmp_path: Path) -> None:
    loaded = write_config(tmp_path, _slow_notes(tmp_path), POLICY)
    gateway = Gateway(loaded, embedder=FakeEmbedder(), approvers={}, background_start=True)
    async with gateway as gw, Client(gw.build_server()) as client:
        assert not gw.warm
        with anyio.fail_after(30):
            result = await client.read_resource("mcp-gateway-guard://notes/notes://plain")
        assert "Buy milk." in str(result.contents[0])


async def test_without_background_start_entering_waits_for_everything(tmp_path: Path) -> None:
    loaded = write_config(tmp_path, _slow_notes(tmp_path), POLICY)
    started = time.monotonic()
    async with Gateway(loaded, embedder=FakeEmbedder(), approvers={}) as gw:
        assert time.monotonic() - started >= SLOW_SECONDS
        assert gw.warm
        assert gw.health()[0] == "healthy"
