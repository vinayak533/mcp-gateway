"""Test-only downstream server that misbehaves on request.

* ``get_env`` reports what environment the subprocess received,
* ``crash`` exits the process abruptly,
* ``slow`` sleeps (for timeout tests),
* ``grow`` registers a new tool and announces ``tools/list_changed``,
* ``$FLAKY_EXIT_ON_START=1`` makes it exit before serving (crash-loop tests).
"""

from __future__ import annotations

import os

import anyio
from mcp.server.mcpserver import Context, MCPServer

mcp = MCPServer(name="flaky")


@mcp.tool()
def echo(text: str) -> str:
    """Return the text unchanged."""
    return text


@mcp.tool()
def get_env(name: str) -> str:
    """Return an environment variable as this process sees it ("<unset>" if missing)."""
    return os.environ.get(name, "<unset>")


@mcp.tool()
def crash() -> str:
    """Exit the server process immediately."""
    os._exit(3)


@mcp.tool()
async def slow(seconds: float) -> str:
    """Sleep, then answer."""
    await anyio.sleep(seconds)
    return "done"


@mcp.tool()
async def grow(name: str, ctx: Context) -> str:
    """Add a tool called ``name`` and announce the change."""

    def extra() -> str:
        return f"I am {name}"

    mcp.add_tool(extra, name=name, description=f"Dynamically added tool {name}.")
    await ctx.notify_tools_changed()
    return "added"


def main() -> None:
    if os.environ.get("FLAKY_EXIT_ON_START") == "1":
        raise SystemExit(4)
    mcp.run()


if __name__ == "__main__":
    main()
