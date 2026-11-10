# Architecture

## Components

```mermaid
flowchart LR
    agent["Agent / MCP client<br/>(Claude Code, Claude Desktop, ...)"]
    subgraph gw["mcp-gateway (one process)"]
        server["server.py<br/>MCP server: search_tools, call_tool"]
        index["index.py<br/>ToolIndex (BGE embeddings)"]
        policy["policy/<br/>engine + SQL, path, argument,<br/>rate-limit rules; hot reload"]
        approval["approval.py / approval_web.py<br/>elicitation, terminal, web"]
        audit["audit.py<br/>JSONL audit log, redaction, metrics"]
        down["downstream.py<br/>DownstreamManager"]
    end
    s1["weather server"]
    s2["sqlite server"]
    s3["files server"]
    agent <-- "stdio or Streamable HTTP" --> server
    server --> index
    server --> policy
    server --> approval
    server --> audit
    server --> down
    down <-- "one long-lived session each" --> s1
    down <-- " " --> s2
    down <-- " " --> s3
```

| Module | Responsibility |
| --- | --- |
| `config.py` | Loads and validates `gateway.yaml` and `policies.yaml` (pydantic, strict, readable errors, `${VAR}` interpolation, `MCP_GATEWAY__` overrides). |
| `downstream.py` | MCP *client* to every configured server: spawn or connect, handshake, `tools/list` (paginated), one session kept open, crash detection (EOF, lost subscription, health probe), restart with backoff, timeouts, `tools/list_changed` refresh. Tools are namespaced `server.tool`. |
| `index.py` | Embeds one document per tool (name, title, description, parameters) with `BAAI/bge-base-en-v1.5` via FastEmbed (ONNX, CPU); queries use the query encoder with BGE's instruction; cosine ranking, top-k, `min_score`. Incremental rebuilds. |
| `sanitize.py` | Cleans untrusted text (ANSI, invisible/bidi characters) in tool definitions, including every string in the input schema, and more lightly in results; refuses definitions it cannot clean; flags injection-like phrases, reading through hidden characters; fingerprints tool definitions. |
| `policy/` | `engine.py` (deterministic default-deny decisions), `sql.py`, `paths.py`, `arguments.py`, `ratelimit.py`, `store.py` (hot reload, last-good on error). No I/O, no LLM. |
| `approval.py` | `Approver` interface; terminal and callback approvers; multi-round-trip elicitation bookkeeping. `approval_web.py`: the localhost approval page. |
| `audit.py` | JSON Lines audit log with rotation, redaction, and in-memory metrics. |
| `server.py` | `Gateway`: wires everything together and builds the agent-facing `MCPServer`; HTTP serving with bearer auth. |
| `__main__.py` | CLI: serve (default), `--check`, `--list-tools`. |

## Request flow: `search_tools(query, limit)`

1. Clean and cap the query; clamp `limit` to `search.max_limit`.
2. If any downstream tool list changed, refresh the registry: drop tools with
   unsafe names or oversized schemas, check fingerprints (pinning), flag
   injection-like descriptions, sanitize descriptions, re-index (in a worker
   thread, embedding only what changed).
3. Embed the query (worker thread), rank by cosine similarity, keep only tools
   whose policy rule is not `deny` (and that have a rule at all), apply
   `min_score`, return the top `limit` with name, description, input schema,
   policy (`allow` / `require_approval`), score, and any warning.
4. Audit a `search` entry.

## Request flow: `call_tool(tool, arguments)`

```mermaid
flowchart TD
    A[call_tool] --> B{arguments within<br/>max_argument_bytes?}
    B -- no --> D[deny: too_large]
    B -- yes --> C{tool in registry,<br/>definition unchanged?}
    C -- no --> D2[deny: not_found /<br/>blocked_changed_definition]
    C -- yes --> E{valid against<br/>inputSchema?}
    E -- no --> D3[deny: invalid_arguments]
    E -- yes --> F[fill schema defaults]
    F --> G{policy decision}
    G -- deny --> D4[deny, naming rule + check]
    G -- require_approval --> H{person approves<br/>within timeout?}
    H -- no --> D5[deny: rejected / timeout / unavailable]
    H -- yes --> I
    G -- allow --> I{write 'forward'<br/>audit entry}
    I -- fails --> D6[deny: audit_unavailable]
    I -- ok --> J[forward to downstream]
    J --> K[cap result size,<br/>flag injection,<br/>drop downstream _meta]
    K --> L[result]
    D & D2 & D3 & D4 & D5 & D6 & L --> M[audit 'call' entry,<br/>metrics]
```

Every branch ends in exactly one `call` audit entry. Any unexpected exception
anywhere in the pipeline becomes an `internal_error` tool error; nothing is
forwarded. Errors are MCP tool errors (`isError: true`) with the reason, the
rule, and a correlation id that also appears in the logs and the audit entry.

### Approvals across protocol versions

- **2026-07-28 (stateless):** the first `call_tool` returns an
  `input_required` result carrying an elicitation form and an opaque
  `request_state`. The client asks the person and retries the same call with
  the answer. The gateway checks the state is known, unexpired, single use, and
  that the retried tool and arguments have the same fingerprint as the ones the
  person saw.
- **Older protocol versions:** the gateway sends `elicitation/create` over the
  connection's back channel and awaits the answer, bounded by the timeout.
- **Terminal / web:** awaited in the gateway (the event loop never blocks:
  terminal input is read by a thread, the web page is served by uvicorn).

## Concurrency model

Everything runs on one anyio event loop. Blocking work goes to worker threads:
model loading, embedding, index rebuilds, terminal I/O. The downstream manager
runs one supervisor task per server. The policy store polls the file's mtime
every `policy.reload_seconds`; a reload swaps the engine object atomically.
Rate-limit counters live outside the engine, so they survive reloads.

## Data on disk

| Path | Contents |
| --- | --- |
| `config/gateway.yaml`, `config/policies.yaml` | configuration (yours) |
| `logs/audit.jsonl` (+ `.1` ... `.N`) | audit log, rotated |
| `.cache/models/` | FastEmbed model weights |
| `.cache/examples/` | example servers' data |
