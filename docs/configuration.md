# Configuration

Two YAML files, both validated strictly at startup (unknown keys, wrong types
and duplicate keys are errors, reported all at once with "did you mean"
hints). A bad file stops the gateway with a readable message, never a stack
trace mid-run. Check them any time with `mcp-gateway --check`.

| File | What | Env variable | Default |
| --- | --- | --- | --- |
| `gateway.yaml` | servers and every gateway setting | `MCP_GATEWAY_CONFIG` | `<project>/config/gateway.yaml` |
| `policies.yaml` | firewall rules ([policies.md](policies.md)) | `MCP_GATEWAY_POLICIES` | `<project>/config/policies.yaml` |

`<project>` is the source checkout when running from one, otherwise the current
directory (an installed wheel, the Docker image's `/app`). The CLI flags
`--config` and `--policies` win over the environment.

## Process settings

| Variable | Effect |
| --- | --- |
| `MCP_GATEWAY_LOG_LEVEL` (or `--log-level`) | `DEBUG`, `INFO` (default), `WARNING`, `ERROR`, `CRITICAL`. Logs go to stderr. |
| `FASTEMBED_CACHE_PATH` | model cache (default `<project>/.cache/models`; relative paths resolve against `<project>`) |
| `MCP_GATEWAY__<KEY>__<KEY>` | override any `gateway.yaml` value, servers by name: `MCP_GATEWAY__SERVERS__WEATHER__ENABLED=false`, `MCP_GATEWAY__SEARCH__MIN_SCORE=0.5` |

`policies.yaml` has **no** environment overrides on purpose, so an environment
variable can never loosen the firewall.

Strings in `gateway.yaml` may use `${VAR}` or `${VAR:-default}` (use this for
secrets instead of writing them in the file); `$$` is a literal `$`.
`${GATEWAY_PYTHON}` defaults to the interpreter running the gateway.

## `gateway.yaml` reference

### `defaults` and `servers`

```yaml
defaults:                      # applied to every server unless it sets its own
  timeouts:
    connect_seconds: 30        # spawn/connect + initialize + first tools/list
    call_seconds: 60           # one tools/call
    list_tools_seconds: 15     # one tools/list refresh
  restart:
    max_attempts: 5            # consecutive restarts before giving up (0: never restart)
    initial_backoff_seconds: 0.5
    max_backoff_seconds: 30
    reset_after_seconds: 60    # staying up this long resets the attempt counter
  health_check_seconds: 10     # idle probe interval

servers:
  - name: files                # lowercase, no dots; tools appear as files.<tool>
    enabled: true
    description: optional text
    transport: stdio           # default
    command: ${GATEWAY_PYTHON}
    args: [examples/file_server.py]
    cwd: ..                    # relative to gateway.yaml's folder
    env:                       # the ONLY environment the process gets, besides PATH & co.
      FILE_SERVER_ROOT: ${FILE_SERVER_ROOT:-.cache/examples/files}

  - name: remote
    transport: streamable_http
    url: https://mcp.example.com/mcp   # plain http:// only to localhost...
    allow_insecure_http: false         # ...unless this is true
    headers:
      Authorization: Bearer ${REMOTE_TOKEN}
```

`env` and `headers` values are secrets: never logged, never in error messages,
and masked if they appear in a log line or the audit log.

### `search`

| Key | Default | Meaning |
| --- | --- | --- |
| `model` | `BAAI/bge-base-en-v1.5` | FastEmbed text model |
| `query_prefix` | BGE's retrieval instruction | prepended to queries (not documents) |
| `min_score` | `0.45` | cosine similarity floor; below it, "no good match" |
| `default_limit` / `max_limit` | `5` / `10` | results per `search_tools` call |
| `allow_download` | `false` | download a missing model at startup instead of failing |
| `threads` | ONNX default | CPU threads for embedding |

The defaults were chosen from measurements; see [search-eval.md](search-eval.md)
and rerun `make eval-search` after changing models or tools.

### `policy`

| Key | Default | Meaning |
| --- | --- | --- |
| `reload_seconds` | `2` | how often `policies.yaml` is checked for edits; `0` disables hot reload |

### `approval`

| Key | Default | Meaning |
| --- | --- | --- |
| `methods` | `[elicitation, terminal]` | tried in order; first available wins; none = deny |
| `timeout_seconds` | `120` | no answer in time = deny |
| `web.host` / `web.port` | `127.0.0.1` / `8765` | the approval page (loopback addresses only; port 0 picks a free one) |

Which method to use:

| Client | Recommended |
| --- | --- |
| Claude Code (supports elicitation) | `[elicitation, web]` |
| Claude Desktop | `[web]` (no terminal; check your version's elicitation support) |
| Your own agent | `elicitation` if you implement the callback, else `web` |
| Running the gateway yourself in a terminal | `[terminal]` |

### `audit`

| Key | Default | Meaning |
| --- | --- | --- |
| `path` | `../logs/audit.jsonl` | relative to `gateway.yaml` |
| `max_bytes` | `10485760` | rotate at this size |
| `backup_count` | `5` | rotated files kept (`audit.jsonl.1` is the newest) |
| `max_value_chars` | `256` | longer argument values are cut, with their sha256 |

Audit entries (`event` field): `gateway.start`, `gateway.stop`, `search`,
`forward`, `call`, `approval.requested`, `approval.expired`, `policy.reload`,
`tool.definition_changed`, `tool.rejected` (a downstream tool that is not
offered at all: unsafe name, oversized or over-deep schema, hidden characters
in a property name; once per tool and reason). A `call` entry has `correlation_id`, `session`,
`tool`, `arguments` (redacted), `decision`, `rule`, `check`, `reason`,
`approver`, `approval`, `status`, `duration_ms`, `result_bytes`, `truncated`,
`suspicious_result`, `policy_version`.

`status` is one of: `ok`, `tool_error` (the tool ran and reported an error),
`denied`, `not_found`, `invalid_arguments`, `too_large`,
`blocked_changed_definition`, `approval_pending`, `approval_rejected`,
`approval_timeout`, `approval_unavailable`, `unavailable`, `timeout`,
`downstream_error`, `audit_unavailable`, `internal_error`.

### `limits`

| Key | Default | Meaning |
| --- | --- | --- |
| `max_argument_bytes` | `262144` | larger `arguments` are denied |
| `max_result_bytes` | `1048576` | larger results are truncated (text kept up to half, binary removed) |
| `max_description_chars` | `2000` | downstream descriptions are cut to this |
| `max_query_chars` | `1000` | search queries are cut to this |

### `security`

| Key | Default | Meaning |
| --- | --- | --- |
| `pin_tool_definitions` | `true` | a tool whose description, schema or annotations change after first sight is blocked until restart |

### `serve`

| Key | Default | Meaning |
| --- | --- | --- |
| `transport` | `stdio` | or `streamable_http` |
| `host` / `port` | `127.0.0.1` / `8080` | HTTP bind address (endpoint `/mcp`) |
| `auth_token` | none | **required** for HTTP, 16+ characters; clients send `Authorization: Bearer <token>` |
| `allow_remote` | `false` | required to bind a non-loopback address |

## Example configs

[`examples/configs/`](../examples/configs/) has ready-to-use files: an HTTP
gateway, a strict read-only policy, and client configs for Claude Desktop and
Claude Code.
