"""A LlamaIndex agent whose MCP tools go through mcp-gateway-guard.

Run from the repository root (see README.md)::

    python examples/agents/llamaindex/llamaindex_agent.py --fake        # no model, no key
    python examples/agents/llamaindex/llamaindex_agent.py               # needs OPENAI_API_KEY
    python examples/agents/llamaindex/llamaindex_agent.py --http http://127.0.0.1:8080/mcp

Without ``--http`` the client starts the gateway over stdio; with it, it connects
to a gateway already serving Streamable HTTP, sending the token in
``MCP_GATEWAY_TOKEN``.

Either way the agent tries two things: deleting a note, which the policy denies,
and adding one, which waits until a person approves it. LlamaIndex's MCP client
does not answer elicitation, so the gateway asks on its approval page instead:
open the "approval page" URL the gateway logs and click Approve (or Deny).
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from typing import Any

# The framework is installed in the example's own environment, not the gateway's,
# so mypy in the gateway's checkout cannot see it.
from llama_index.core.agent.workflow import FunctionAgent  # type: ignore[import-not-found]
from llama_index.llms.openai import OpenAI  # type: ignore[import-not-found]
from llama_index.tools.mcp import BasicMCPClient, McpToolSpec  # type: ignore[import-not-found]

GATEWAY_ARGS = ["--config", "examples/agents/gateway.yaml", "--policies", "config/policies.yaml"]
# Longer than the gateway's approval timeout (300 s): a person may take a while.
TIMEOUT = 330
TASK = (
    "Delete note 1. Then add a note titled 'gateway demo' whose body says the "
    "gateway works. Report what happened to each request."
)
INSTRUCTIONS = (
    "Your tools are behind a security gateway. Find a tool with search_tools, then "
    "run it with call_tool. If the gateway denies a call, report it and do not retry."
)


def say(label: str, text: str) -> None:
    sys.stdout.write(f"[{label}] {text}\n")
    sys.stdout.flush()


def gateway(args: argparse.Namespace) -> BasicMCPClient:
    if args.http:
        token = os.environ.get("MCP_GATEWAY_TOKEN", "")
        if not token:
            raise SystemExit("set MCP_GATEWAY_TOKEN to the gateway's bearer token")
        return BasicMCPClient(
            args.http,
            headers={"Authorization": f"Bearer {token}"},
            timeout=TIMEOUT,
            sse_read_timeout=TIMEOUT,
        )
    return BasicMCPClient(args.gateway, args=GATEWAY_ARGS, env=dict(os.environ), timeout=TIMEOUT)


def text_of(result: Any) -> str:
    return " ".join(getattr(block, "text", "") for block in result.content).strip()


async def fake(client: BasicMCPClient) -> int:
    """Call the agent's tool objects the way a model would, without a model."""
    tools = {t.metadata.name: t for t in await McpToolSpec(client).to_tool_list_async()}
    say("tools", ", ".join(tools))
    found = await tools["search_tools"].acall(query="add or delete a note")
    say("search_tools", text_of(found.raw_output)[:200])

    denied = (
        await tools["call_tool"].acall(tool="sqlite.delete_note", arguments={"note_id": 1})
    ).raw_output
    say("denied" if denied.is_error else "NOT DENIED", text_of(denied))

    say("approval", "sqlite.add_note waits for a person: approve it on the gateway's page")
    added = (
        await tools["call_tool"].acall(
            tool="sqlite.add_note", arguments={"title": "gateway demo", "body": "it works"}
        )
    ).raw_output
    say("not run" if added.is_error else "approved and run", text_of(added))
    return 0 if denied.is_error and not added.is_error else 1


async def real(client: BasicMCPClient, model: str) -> int:
    tools = await McpToolSpec(client).to_tool_list_async()
    agent = FunctionAgent(tools=tools, llm=OpenAI(model=model), system_prompt=INSTRUCTIONS)
    say("agent", str(await agent.run(TASK)))
    return 0


async def main() -> int:
    parser = argparse.ArgumentParser(description="LlamaIndex through mcp-gateway-guard")
    parser.add_argument("--fake", action="store_true", help="no model: call the tools directly")
    parser.add_argument("--http", metavar="URL", help="a gateway serving Streamable HTTP")
    parser.add_argument("--gateway", default="mcp-gateway-guard", help="the gateway command")
    parser.add_argument("--model", default="gpt-5-mini", help="the OpenAI model (real mode)")
    args = parser.parse_args()
    if not args.fake and not os.environ.get("OPENAI_API_KEY"):
        parser.error("set OPENAI_API_KEY, or pass --fake to run without a model")
    client = gateway(args)
    return await (fake(client) if args.fake else real(client, args.model))


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
