"""Call ``search_tools`` on a running gateway over Streamable HTTP and check the answer.

The Helm chart's CI job runs it against the gateway it installed in a kind
cluster (through ``kubectl port-forward``)::

    MCP_GATEWAY_TOKEN=... python scripts/search_smoke.py http://127.0.0.1:8080/mcp

The token comes from the environment, not the command line, so it does not show
in process listings. It passes when the search finds a tool whose name starts
with ``--expect`` (default ``weather.``: the image's example config runs the
weather server).

Exit status: 0 found, 1 not found or the call failed, 2 usage error.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping
from typing import Any

TOKEN_ENV = "MCP_GATEWAY_TOKEN"  # noqa: S105 - the variable's name, not a token


def problem(structured: Mapping[str, Any] | None, expect: str) -> str | None:
    """``None`` if the search result names a tool starting with ``expect``, else why not."""
    if not isinstance(structured, Mapping):
        return "search_tools returned no structured result"
    tools = structured.get("tools")
    if not isinstance(tools, list) or not tools:
        return f"search_tools found no tools ({structured.get('message', '')!s})"
    names = [t.get("name") for t in tools if isinstance(t, Mapping)]
    if not any(isinstance(n, str) and n.startswith(expect) for n in names):
        return f"no tool named {expect}*: {names}"
    return None


async def _search(url: str, token: str, query: str) -> Any:
    import httpx2  # noqa: PLC0415 - only when run
    from mcp import Client  # noqa: PLC0415
    from mcp.client.streamable_http import streamable_http_client  # noqa: PLC0415

    headers = {"Authorization": f"Bearer {token}"}
    async with (
        httpx2.AsyncClient(headers=headers, timeout=60) as http,
        Client(streamable_http_client(url, http_client=http)) as client,
    ):
        result = await client.call_tool("search_tools", {"query": query})
    if result.is_error:
        return None
    return result.structured_content


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("url", help="the gateway's MCP endpoint, e.g. http://127.0.0.1:8080/mcp")
    parser.add_argument("--query", default="weather forecast for a city")
    parser.add_argument("--expect", default="weather.", help="a tool name prefix to find")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    token = (env if env is not None else os.environ).get(TOKEN_ENV, "")
    if not token:
        sys.stderr.write(f"search_smoke: set {TOKEN_ENV} to the gateway's bearer token\n")
        return 2

    import anyio  # noqa: PLC0415

    try:
        structured = anyio.run(_search, args.url, token, args.query)
    except Exception as exc:  # any failure is a failed check, reported in one line
        sys.stderr.write(f"search_smoke: the call failed: {exc!r}\n")
        return 1
    why = problem(structured, args.expect)
    if why:
        sys.stderr.write(f"search_smoke: {why}\n")
        return 1
    names = [t["name"] for t in structured["tools"]]
    sys.stdout.write(f"search_smoke: ok, found {', '.join(names)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
