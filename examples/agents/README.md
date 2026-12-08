# Agent framework examples

One small agent per framework, each reaching its tools only through
mcp-gateway-guard. Each one connects over stdio (it starts the gateway) or over
Streamable HTTP (to a gateway you started), then:

1. finds tools with `search_tools`;
2. tries `sqlite.delete_note`, which [`config/policies.yaml`](../../config/policies.yaml)
   denies, and reports the denial;
3. tries `sqlite.add_note`, which needs a person's approval, and waits for it.

| Framework | Folder | Approval asked |
|---|---|---|
| OpenAI Agents SDK (Python) | [`openai-agents/`](openai-agents/) | on the gateway's approval page |
| LlamaIndex (Python) | [`llamaindex/`](llamaindex/) | on the gateway's approval page |
| CrewAI (Python) | [`crewai/`](crewai/) | on the gateway's approval page |
| Vercel AI SDK (TypeScript) | [`vercel-ai-sdk/`](vercel-ai-sdk/) | in the agent's terminal (MCP elicitation) |

The three Python clients do not answer MCP elicitation, so the gateway falls
back to its `web` method: at startup it logs `approval page: http://127.0.0.1:8765/#token=...`
to stderr; open that URL and click Approve or Deny. No answer within 300
seconds is a deny.

## Before you start

From the project root, with the gateway installed (`make deps`, or
`pip install mcp-gateway-guard`) and `mcp-gateway-guard` on your `PATH`. Pass
`--gateway /path/to/mcp-gateway-guard` if it is not.

Install each example's own dependencies in its own environment, never in the
gateway's: the gateway's `pyproject.toml` does not list them.

## With or without a model

`--fake` needs no model and no key: the example calls the framework's own MCP
tool objects in the order a model would. Without `--fake` a real model drives
the agent, and that needs `OPENAI_API_KEY` in the environment. No example
contains a key, and none reads one from anywhere else.

## stdio and HTTP

stdio is the default: the example starts
`mcp-gateway-guard --config examples/agents/gateway.yaml --policies config/policies.yaml`.

For HTTP, start a gateway first, in another terminal, from the project root:

```bash
export MCP_GATEWAY_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
mcp-gateway-guard --config examples/configs/gateway.http.yaml --policies config/policies.yaml
```

Then run any example with `--http http://127.0.0.1:8080/mcp` in a shell that has
the same `MCP_GATEWAY_TOKEN`. The approval page URL is in that gateway's log.

Every call, denial and approval lands in `logs/audit.jsonl`; for an approved
call the entry names the approver (`web` or `elicitation`).
