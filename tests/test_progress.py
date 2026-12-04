"""Progress notifications from a downstream tool reach the gateway's client.

Found by driving ``@modelcontextprotocol/server-everything`` through the gateway
with the MCP SDK client: its long-running tool reported progress, and none of it
came through, so a client showing a progress bar (or extending its timeout on
progress) saw nothing until the call ended.
"""

from __future__ import annotations

from pathlib import Path

from mcp import Client

from conftest import TEST_SERVERS, FakeEmbedder, stdio_server, write_config
from mcp_gateway.server import Gateway

POLICY = """
version: 1
default: deny
rules:
  - tool: "jobs.work"
    decision: allow
"""


def _gateway(tmp_path: Path) -> Gateway:
    loaded = write_config(
        tmp_path, [stdio_server("jobs", TEST_SERVERS / "progress_server.py")], POLICY
    )
    return Gateway(loaded, embedder=FakeEmbedder(), approvers={})


async def test_downstream_progress_reaches_the_client(tmp_path: Path) -> None:
    seen: list[tuple[float, float | None, str | None]] = []

    async def on_progress(progress: float, total: float | None, message: str | None) -> None:
        seen.append((progress, total, message))

    async with _gateway(tmp_path) as gw, Client(gw.build_server()) as client:
        result = await client.call_tool(
            "call_tool",
            {"tool": "jobs.work", "arguments": {"steps": 3}},
            progress_callback=on_progress,
        )
    assert not result.is_error
    assert "done after 3 steps" in str(result.content[0])
    assert seen == [(1, 3, "step 1 of 3"), (2, 3, "step 2 of 3"), (3, 3, "step 3 of 3")]


async def test_a_client_that_asks_for_no_progress_still_gets_the_result(tmp_path: Path) -> None:
    async with _gateway(tmp_path) as gw, Client(gw.build_server()) as client:
        result = await client.call_tool(
            "call_tool", {"tool": "jobs.work", "arguments": {"steps": 2}}
        )
    assert not result.is_error
    assert "done after 2 steps" in str(result.content[0])
