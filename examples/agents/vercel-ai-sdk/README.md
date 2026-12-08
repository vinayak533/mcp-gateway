# Vercel AI SDK (TypeScript)

An [AI SDK](https://ai-sdk.dev) agent whose MCP tools go through
mcp-gateway-guard. MCP client API:
[Model Context Protocol (MCP)](https://ai-sdk.dev/docs/ai-sdk-core/mcp-tools)
(`createMCPClient`, `StdioMCPTransport`, `onElicitationRequest`). Checked with
`ai` 7.1.1, `@ai-sdk/mcp` 2.0.110 and `@ai-sdk/openai` 4.0.130 on Node 24.

```bash
npm ci --prefix examples/agents/vercel-ai-sdk
npm run typecheck --prefix examples/agents/vercel-ai-sdk   # tsc --strict, no output

# From the project root:
npx --prefix examples/agents/vercel-ai-sdk tsx examples/agents/vercel-ai-sdk/agent.ts --fake
OPENAI_API_KEY=... npx --prefix examples/agents/vercel-ai-sdk tsx examples/agents/vercel-ai-sdk/agent.ts
npx --prefix examples/agents/vercel-ai-sdk tsx examples/agents/vercel-ai-sdk/agent.ts --fake --http http://127.0.0.1:8080/mcp
```

For `--http`, start the gateway first and set `MCP_GATEWAY_TOKEN` (see
[../README.md](../README.md)).

This client supports MCP elicitation, so the gateway asks for approval right
here: the question shows the tool, the arguments and the rule, and only `y`
approves. Anything else declines, and so does no answer within the gateway's
300 seconds.

What you see with `--fake`:

```text
[tools] search_tools, call_tool
[search_tools] {"tools": [...sqlite.add_note...
[denied] Denied by the gateway policy (rule 'sqlite.delete_note', check decision): Destructive; ...
(mcp-gateway error denied; correlation id: ...)
[approval] sqlite.add_note waits for a person: answer the question below

Approve this call to sqlite.add_note? ...
Approve? [y/N] y
[approved and run] {"id": ..., "title": "gateway demo", ...}
```

Over stdio the example starts with MCP `initialize` rather than the SDK's
`server/discover` probe (`protocolVersionDiscovery: false`): the SDK waits only
one second for that probe over stdio, less than the gateway needs to start its
servers. Over HTTP it probes as usual.

The approval is only as trustworthy as the client that shows it: a client
that answers "accept" by itself approves everything. If that is a concern, put
`web` first in `approval.methods`, as the Python examples effectively do.
