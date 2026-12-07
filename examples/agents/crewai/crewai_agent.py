"""A CrewAI agent whose MCP tools go through mcp-gateway-guard.

Run from the repository root (see README.md)::

    python examples/agents/crewai/crewai_agent.py --fake        # no model, no key
    python examples/agents/crewai/crewai_agent.py               # needs OPENAI_API_KEY
    python examples/agents/crewai/crewai_agent.py --http http://127.0.0.1:8080/mcp

Without ``--http`` the adapter starts the gateway over stdio; with it, it
connects to a gateway already serving Streamable HTTP, sending the token in
``MCP_GATEWAY_TOKEN``.

Either way the agent tries two things: deleting a note, which the policy denies,
and adding one, which waits until a person approves it. CrewAI's MCP adapter
does not answer elicitation, so the gateway asks on its approval page instead:
open the "approval page" URL the gateway logs and click Approve (or Deny).
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any

# The framework is installed in the example's own environment, not the gateway's,
# so mypy in the gateway's checkout cannot see it.
from crewai import Agent, Crew, Task  # type: ignore[import-not-found]
from crewai_tools import MCPServerAdapter  # type: ignore[import-not-found]
from mcp import StdioServerParameters

GATEWAY_ARGS = ["--config", "examples/agents/gateway.yaml", "--policies", "config/policies.yaml"]
TASK = (
    "Delete note 1. Then add a note titled 'gateway demo' whose body says the "
    "gateway works. Report what happened to each request."
)
# Every refusal from the gateway ends with this (src/mcp_gateway/server.py).
GATEWAY_ERROR = "(mcp-gateway error "


def say(label: str, text: str) -> None:
    sys.stdout.write(f"[{label}] {text}\n")
    sys.stdout.flush()


def gateway(args: argparse.Namespace) -> Any:
    if args.http:
        token = os.environ.get("MCP_GATEWAY_TOKEN", "")
        if not token:
            raise SystemExit("set MCP_GATEWAY_TOKEN to the gateway's bearer token")
        return {
            "url": args.http,
            "transport": "streamable-http",
            "headers": {"Authorization": f"Bearer {token}"},
        }
    return StdioServerParameters(command=args.gateway, args=GATEWAY_ARGS, env=dict(os.environ))


def fake(tools: Any) -> int:
    """Run the agent's tool objects the way a model would, without a model.

    The adapter hands the model only the result's text, so a refusal is
    recognised by the line the gateway ends it with.
    """
    by_name = {tool.name: tool for tool in tools}
    say("tools", ", ".join(by_name))
    say("search_tools", str(by_name["search_tools"].run(query="add or delete a note"))[:200])

    denied = str(by_name["call_tool"].run(tool="sqlite.delete_note", arguments={"note_id": 1}))
    refused = GATEWAY_ERROR + "denied;" in denied
    say("denied" if refused else "NOT DENIED", denied)

    say("approval", "sqlite.add_note waits for a person: approve it on the gateway's page")
    added = str(
        by_name["call_tool"].run(
            tool="sqlite.add_note", arguments={"title": "gateway demo", "body": "it works"}
        )
    )
    ran = GATEWAY_ERROR not in added
    say("approved and run" if ran else "not run", added)
    return 0 if refused and ran else 1


def real(tools: Any, model: str) -> int:
    agent = Agent(
        role="Notes assistant",
        goal="Carry out note requests through the security gateway",
        backstory=(
            "Your tools are behind a security gateway. Find a tool with search_tools, "
            "then run it with call_tool. If the gateway denies a call, report it and "
            "do not retry."
        ),
        tools=tools,
        llm=model,
    )
    task = Task(description=TASK, expected_output="What happened to each request.", agent=agent)
    say("agent", str(Crew(agents=[agent], tasks=[task]).kickoff()))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CrewAI through mcp-gateway-guard")
    parser.add_argument("--fake", action="store_true", help="no model: call the tools directly")
    parser.add_argument("--http", metavar="URL", help="a gateway serving Streamable HTTP")
    parser.add_argument("--gateway", default="mcp-gateway-guard", help="the gateway command")
    parser.add_argument("--model", default="gpt-5-mini", help="the OpenAI model (real mode)")
    args = parser.parse_args()
    if not args.fake and not os.environ.get("OPENAI_API_KEY"):
        parser.error("set OPENAI_API_KEY, or pass --fake to run without a model")
    with MCPServerAdapter(gateway(args), connect_timeout=60) as tools:
        return fake(tools) if args.fake else real(tools, args.model)


if __name__ == "__main__":
    sys.exit(main())
