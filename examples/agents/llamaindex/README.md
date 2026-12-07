# LlamaIndex

A [LlamaIndex](https://github.com/run-llama/llama_index) `FunctionAgent` whose
MCP tools go through mcp-gateway-guard. MCP client API: the
[`llama-index-tools-mcp` README](https://github.com/run-llama/llama_index/tree/main/llama-index-integrations/tools/llama-index-tools-mcp)
(`BasicMCPClient`, `McpToolSpec`). Checked with `llama-index-core` 0.14.26,
`llama-index-tools-mcp` 0.7.0 and `llama-index-llms-openai` 0.9.1.

```bash
python -m venv .venv-llamaindex && . .venv-llamaindex/bin/activate
pip install -r examples/agents/llamaindex/requirements.txt

# From the project root:
python examples/agents/llamaindex/llamaindex_agent.py --fake                    # no model, no key
OPENAI_API_KEY=... python examples/agents/llamaindex/llamaindex_agent.py        # a real model
python examples/agents/llamaindex/llamaindex_agent.py --fake --http http://127.0.0.1:8080/mcp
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

`BasicMCPClient` opens a new MCP session for every call. Over stdio that means
a new gateway process per call, each with its own approval page URL and token:
open the URL the gateway logs just before the approval wait. Over HTTP the
gateway, its page and its rate limits stay put, so prefer `--http` for
anything longer than this demo.

LlamaIndex's MCP client does not answer elicitation, so approvals happen on
the gateway's approval page. Deny, or no answer within 300 seconds, and the
last line reads `[not run]`. The client's timeout is 330 seconds, longer than
the gateway's approval timeout.
