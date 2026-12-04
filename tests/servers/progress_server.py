"""A downstream server with a long-running tool that reports its progress.

``work(steps)`` sends one progress notification per step, then answers.
"""

from __future__ import annotations

import anyio
from mcp.server.mcpserver import Context, MCPServer

mcp = MCPServer(name="jobs")


@mcp.tool(description="Do some work in steps, reporting progress after each.")
async def work(ctx: Context, steps: int = 3) -> str:
    for step in range(1, steps + 1):
        await anyio.sleep(0.05)
        await ctx.report_progress(step, steps, f"step {step} of {steps}")
    return f"done after {steps} steps"


if __name__ == "__main__":
    mcp.run()
