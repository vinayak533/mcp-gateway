# CrewAI

A [CrewAI](https://github.com/crewAIInc/crewAI) agent whose MCP tools go
through mcp-gateway-guard. MCP client API:
[MCP Servers as Tools in CrewAI](https://docs.crewai.com/en/mcp/overview)
(`MCPServerAdapter`, with `StdioServerParameters` or a `streamable-http`
dict). Checked with `crewai` and `crewai-tools[mcp]` 1.15.50.

```bash
python -m venv .venv-crewai && . .venv-crewai/bin/activate
pip install -r examples/agents/crewai/requirements.txt

# From the project root:
python examples/agents/crewai/crewai_agent.py --fake                        # no model, no key
OPENAI_API_KEY=... python examples/agents/crewai/crewai_agent.py            # a real model
python examples/agents/crewai/crewai_agent.py --fake --http http://127.0.0.1:8080/mcp
```

For `--http`, start the gateway first and set `MCP_GATEWAY_TOKEN` (see
[../README.md](../README.md)).

What you see with `--fake`:

```text
[tools] search_tools, call_tool
[search_tools] {"tools": [...sqlite.add_note...
[denied] Denied by the gateway policy (rule 'sqlite.delete_note', check decision): Destructive; ...
(mcp-gateway error denied; correlation id: ...)
[approval] sqlite.add_note waits for a person: approve it on the gateway's page
[approved and run] {"id": ..., "title": "gateway demo", ...}
```

The adapter passes the model only the text of a tool result, not MCP's
`isError` flag. Every refusal from the gateway ends with
`(mcp-gateway error <code>; correlation id: ...)`, so that line is how the
example (and the model) can tell a refusal from a result.

CrewAI's MCP adapter does not answer elicitation, so approvals happen on the
gateway's approval page. Deny, or no answer within 300 seconds, and the last
line reads `[not run]`.
