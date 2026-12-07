# OpenAI Agents SDK

An [OpenAI Agents SDK](https://github.com/openai/openai-agents-python) agent
whose MCP tools go through mcp-gateway-guard. MCP client API:
[docs/mcp.md](https://github.com/openai/openai-agents-python/blob/main/docs/mcp.md)
(`MCPServerStdio`, `MCPServerStreamableHttp`). Checked with `openai-agents`
0.26.2.

```bash
python -m venv .venv-openai-agents && . .venv-openai-agents/bin/activate
pip install -r examples/agents/openai-agents/requirements.txt

# From the project root:
python examples/agents/openai-agents/openai_agent.py --fake                 # no model, no key
OPENAI_API_KEY=... python examples/agents/openai-agents/openai_agent.py     # a real model
python examples/agents/openai-agents/openai_agent.py --fake --http http://127.0.0.1:8080/mcp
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

The SDK's MCP client does not answer elicitation, so approvals happen on the
gateway's approval page: open the `approval page:` URL from the gateway's
stderr (printed in this terminal over stdio) and click Approve. Deny, or no
answer within 300 seconds, and the last line reads `[not run]` instead. The
client waits up to 330 seconds (`client_session_timeout_seconds`), longer
than the gateway's approval timeout, so a slow person is not cut off by the
client first.
