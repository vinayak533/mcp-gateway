# Configuration

Two YAML documents, both validated strictly at startup (unknown keys, wrong
types and duplicate keys are errors, reported all at once with "did you mean"
hints). A bad file stops the gateway with a readable message, never a stack
trace mid-run. Check them any time with `mcp-gateway-guard --check`, or everything,
servers included, with `mcp-gateway-guard doctor`. `mcp-gateway-guard init` writes both for you
([setup.md](setup.md)).

| Document | What | Env variable / flag |
| --- | --- | --- |
| `gateway.yaml` | servers and every gateway setting; only `servers` is needed | `MCP_GATEWAY_CONFIG` / `--config` |
| `policies.yaml` | firewall rules ([policies.md](policies.md)) | `MCP_GATEWAY_POLICIES` / `--policies` |

### Where they are found

`gateway.yaml`: the path given (flag, then environment); else
`config/gateway.yaml` when running from a source checkout; else your config
folder (`%APPDATA%\mcp-gateway`, `~/Library/Application Support/mcp-gateway`,
`$XDG_CONFIG_HOME/mcp-gateway`, or `$MCP_GATEWAY_HOME`); else none, and the
gateway runs with built-in defaults and **no servers**.

The policy: the path given; else a `policies:` section inside `gateway.yaml`
(the single-file form); else `policies.yaml` next to `gateway.yaml`; else none.
**With no policy, every call needs a person's approval**: the gateway uses one
`<server>.*: require_approval` rule per server. Approvals fail closed (no way
to ask, or no answer in time, is a denial), so this is still default-deny, just
usable from the first minute. A policy both in a section and in a file is an
error, never a merge.

The current directory is never searched: MCP clients start servers inside
your project, and a cloned repository must not be able to supply the commands
the gateway runs or the policy it enforces.

### Smallest config

```yaml
version: 1
servers:
  - name: notes
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/home/me/notes"]
```

### Single file

```yaml
version: 1
servers:
  - name: notes
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/home/me/notes"]
policies:
  rules:
    - tool: notes.read_text_file
      decision: allow
    - tool: notes.*
      decision: require_approval
```

The `policies:` section follows exactly the rules of `policies.yaml`: no
`${VAR}` interpolation, no environment overrides, hot reload when the file
changes (only the policy is re-read; server changes need a restart).

### Versions

Both documents carry `version: 1` (a missing `version` is read as 1). A file
with another number is refused with what to do: `mcp-gateway-guard migrate` for an
older one, "upgrade mcp-gateway-guard" for a newer one. `migrate` keeps comments and
writes a `.bak-<time>` copy first ([setup.md](setup.md#migrate)).

## Process settings

| Variable | Effect |
| --- | --- |
| `MCP_GATEWAY_LOG_LEVEL` (or `--log-level`) | `DEBUG`, `INFO` (default), `WARNING`, `ERROR`, `CRITICAL`. Logs go to stderr. |
| `MCP_GATEWAY_HOME` | one folder for config, state (`state/`: audit log, client backups) and cache (`cache/`) |
| `FASTEMBED_CACHE_PATH` | model cache (default: `.cache/models` in a checkout, else the user cache folder; see [setup.md](setup.md#where-files-live)) |
| `MCP_GATEWAY__<KEY>__<KEY>` | override any `gateway.yaml` value, servers by name: `MCP_GATEWAY__SERVERS__WEATHER__ENABLED=false`, `MCP_GATEWAY__SEARCH__MIN_SCORE=0.5` |

The policy has **no** environment overrides on purpose (in its own file or as
a section of `gateway.yaml`), so an environment variable can never loosen the
firewall.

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

Relative paths (`cwd`, `audit.path`, and in `policies.yaml` `allowed_dirs` and
`relative_to`) start from the folder the file is listed in, even when the file
itself is a symlink. A Kubernetes ConfigMap mounted at `/app/config` is
`gateway.yaml -> ..data/gateway.yaml`, so `../logs` is `/app/logs`, not a folder
inside the read-only mount. Symlinked folders on the way are followed.

### `search`

| Key | Default | Meaning |
| --- | --- | --- |
| `model` | `BAAI/bge-base-en-v1.5` | FastEmbed text model. The Docker image bakes in only this one (it has no network at runtime); for another, build with `--build-arg EMBED_MODEL=<model>` |
| `query_prefix` | BGE's retrieval instruction | prepended to queries (not documents) |
| `min_score` | `0.45` | cosine similarity floor; below it, "no good match" |
| `default_limit` / `max_limit` | `5` / `10` | results per `search_tools` call |
| `allow_download` | `true` | download a missing model in the background (once; cached). Until it is there, and always when this is `false`, search matches keywords (BM25) |
| `threads` | ONNX default | CPU threads for embedding |

The defaults were chosen from measurements; see [search-eval.md](search-eval.md)
and rerun `make eval-search` after changing models or tools.

### `policy`

| Key | Default | Meaning |
| --- | --- | --- |
| `reload_seconds` | `2` | how often `policies.yaml` is checked for edits; an edit is loaded on the second check that sees the same file (so never mid-save); `0` disables hot reload |
| `mode` | `enforce` | `enforce`; `audit-only` (forward every call, log the verdict it would have had); `dry-run` (forward nothing, tell the agent the verdict). See [policies.md](policies.md#modes-rolling-a-policy-out) |

### `approval`

| Key | Default | Meaning |
| --- | --- | --- |
| `methods` | `[elicitation, terminal]` | tried in order; first available wins; none = deny |
| `timeout_seconds` | `120` | no answer in time = deny |
| `web.host` / `web.port` | `127.0.0.1` / `8765` | the approval page (loopback addresses only, unless `web.team.allow_remote`; port 0, or a port that is taken, picks a free one: the URL is in the log) |
| `web.team` | none | team mode: an authenticated admin page; see below |

#### Team mode (`approval.web.team`)

Named admins decide other people's calls from their own browser, and the
call's audit entry names both: `principal` (who asked) and `decided_by` (who
decided). Needs `serve.transport: streamable_http` with `serve.auth.oidc`, and
`web` in `methods` (put it first, or alone: with `elicitation` first, a client
that supports it lets the requester approve their own call). Design and threat
model: [design/team-mode.md](design/team-mode.md).

```yaml
approval:
  methods: [web]
  web:
    team:
      admins: {users: [alice@example.com], groups: [gateway-admins]}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `admins.users` / `admins.groups` | (one required) | exact names from the OIDC token's user and groups claims |
| `allow_remote` | `false` | allow `web.host` to be a non-loopback address; the gateway logs a warning and the page shows one. Put TLS in front: bearer tokens cross the network |
| `allowed_hosts` | `[]` | `Host` names the page answers to besides the loopback names (plain names or IPs, lowercase, no port) |
| `separate_approver` | `false` | nobody may decide a call they asked for (nor a call with no named requester) |

The page asks for a bearer token for the gateway's audience (how admins get
one is up to the identity provider) and keeps it in the tab's
`sessionStorage`. It shows the waiting calls with who asked, the newest audit
entries with filters, the audit chain's verification and the policy's version
and last reload. Policies are read-only here.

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
| `path` | `logs/audit.jsonl` | relative to `gateway.yaml`'s folder (with no `gateway.yaml`, to the state folder) |
| `max_bytes` | `10485760` | rotate at this size (on Windows, as soon as no other program has the log open) |
| `backup_count` | `5` | rotated files kept (`audit.jsonl.1` is the newest) |
| `max_value_chars` | `256` | longer argument values are cut, with their sha256 |

Audit entries (`event` field): `gateway.start`, `gateway.stop`, `search`,
`forward`, `call`, `approval.requested`, `approval.expired`, `policy.reload`,
`search.model_ready`, `search.model_unavailable` (the background model download),
`tool.definition_changed`, `tool.rejected` (a downstream tool that is not
offered at all: unsafe name, oversized or over-deep schema, hidden characters
in a property name; once per tool and reason). A `call` entry has `correlation_id`, `session`,
`tool`, `arguments` (redacted), `decision`, `rule`, `check`, `reason`,
`approver`, `approval`, `status`, `duration_ms`, `result_bytes`, `truncated`,
`redacted` (counts by kind), `suspicious_result`, `hidden_injection` (the
phrase was spelled in invisible characters, which were removed), `result_stripped`,
`result_blocked`, `policy_version`, and for [information-flow
labels](policies.md#information-flow-labels): `labels_added` (a source call),
`label` and `label_source` (the label behind a denial or an escalation, and the
read that added it), `labels_held` (on an approval). A `policy.reload` entry
lists `labels_orphaned`: labels some session holds that the new policy no
longer defines.

Every entry starts with `prev`, the sha256 of the line before it (64 zeros for
the very first entry), and the chain runs on across rotated files. When rotation
overwrites the oldest file, the next entry carries `history_dropped_through`
(the hash that file ended with), so a log whose oldest entries were deleted by
hand fails verification. Check it:

```bash
mcp-gateway-guard audit verify          # exit 0: intact; 1: an entry was changed, removed or inserted
mcp-gateway-guard audit verify --json
mcp-gateway-guard audit verify --expect <last hash printed earlier>   # also: was the log cut or rewritten?
```

`mcp-gateway-guard doctor` runs the same check. Several gateways (one per stdio client)
can share one log: writes take a lock on `audit.jsonl.lock`. A chain on its
own cannot show that the newest entries were cut off, or that the whole log was
rewritten. For that, note the last hash `verify` prints somewhere the gateway's
user cannot write (a ticket, another machine, a scheduled job's output), and
pass it back with `--expect` later: if that entry is gone, `verify` fails.
Entries written after the noted one are protected only once a newer hash is
noted.

#### Signed checkpoints

`audit checkpoint` does the noting for you, with a signature: it verifies the
chain, signs the hash of the newest entry with an Ed25519 key, and writes the
checkpoint (a small JSON file, never overwritten) to a folder outside the log's.
`audit verify --checkpoints DIR` checks every checkpoint's signature, then that
every checkpointed entry is still in the log:

```bash
mcp-gateway-guard audit keygen --out /secure/audit-signing.key   # writes .key and .key.pub
mcp-gateway-guard audit checkpoint --key /secure/audit-signing.key --out /archive/checkpoints
mcp-gateway-guard audit verify --checkpoints /archive/checkpoints --public-key /secure/audit-signing.key.pub
```

- **What it finds:** the log cut off through a checkpointed entry, or rewritten
  (a new, self-consistent chain), even if the checkpoint folder sits where the
  log's writer can reach it: a checkpoint cannot be forged or edited without
  the key. A checkpoint signed by another key, altered, or unreadable fails
  verification; so does an empty or missing folder.
- **The key:** from `--key FILE`, or the PEM text in `MCP_GATEWAY_AUDIT_KEY`
  (for schedulers that pass secrets in the environment). Never read from, and
  checkpoints never written to, the audit log's folder. Keep the private key
  away from the account the gateway runs as, so a compromised gateway cannot
  sign a rewritten log. Verifying needs only the `.pub` file.
- **Rotation:** an old checkpoint whose entry was rotated away is accepted when
  a checkpoint signed later is still in the log (the intact chain through it
  vouches for everything before), and reported as a warning. The newest
  checkpoint must always be found, so take checkpoints more often than
  `backup_count` rotations.
- **What it does not do:** entries newer than the last checkpoint can still be
  cut off unseen, and a checkpoint folder deleted together with the log only
  shows as "no checkpoints". Run `audit checkpoint` on a schedule, as a user
  other than the gateway's, and copy checkpoints off the machine. The gateway
  does not sign checkpoints itself: it would need the key.

`status` is one of: `ok`, `tool_error` (the tool ran and reported an error),
`denied`, `not_found`, `invalid_arguments`, `too_large`,
`blocked_changed_definition`, `approval_pending`, `approval_rejected`,
`approval_timeout`, `approval_unavailable`, `approval_stale` (approved, but the
tool's definition or the policy changed, or the session gained a label the
rule names, while the person was deciding),
`result_blocked` (the tool ran; its result was withheld), `unavailable`,
`timeout`, `downstream_error`, `audit_unavailable`, `dry_run`, `internal_error`.

### `limits`

| Key | Default | Meaning |
| --- | --- | --- |
| `max_argument_bytes` | `262144` | larger `arguments` are denied |
| `max_result_bytes` | `1048576` | larger results are truncated (text kept up to half, binary removed) |
| `max_description_chars` | `2000` | downstream descriptions are cut to this |
| `max_query_chars` | `1000` | search queries are cut to this |

A policy rule's `result.max_bytes` overrides `max_result_bytes` for one tool.

### `results`

What happens to every tool result before the agent sees it. A policy rule's
`result:` overrides these per tool ([policies.md](policies.md#results)).

| Key | Default | Meaning |
| --- | --- | --- |
| `redact` | `[]` | `secrets` (token-shaped strings, values written next to a secret's name such as `password=...` or `"api_key": "..."`, and the secret values in this file) and/or `pii` (emails, Luhn-valid card numbers, US SSNs, phone numbers), replaced by `[REDACTED:<kind>]` |
| `injection` | `flag` | a result that looks like instructions to the AI: `flag` (warn in front), `strip` (remove those lines; block if anything remains), `block` (withhold it; the agent is told the tool ran) |

### `security`

| Key | Default | Meaning |
| --- | --- | --- |
| `pin_tool_definitions` | `true` | a tool whose description, schema or annotations change after first sight is blocked until restart |

### `serve`

| Key | Default | Meaning |
| --- | --- | --- |
| `transport` | `stdio` | or `streamable_http` |
| `host` / `port` | `127.0.0.1` / `8080` | HTTP bind address (endpoint `/mcp`) |
| `auth_token` | none | one shared secret, 16+ characters; clients send `Authorization: Bearer <token>`. HTTP needs this or `auth.oidc`, not both |
| `auth.oidc` | none | per-user identity from OIDC / JWT bearer tokens; see below |
| `allow_remote` | `false` | required to bind a non-loopback address |
| `read_timeout_seconds` | `10` | a client must send a whole request, headers and body, within this long of opening the connection or starting the request; otherwise the connection is closed. Data that trickles in does not extend it (slow-loris protection). 0 < value <= 300 |
| `keep_alive_seconds` | `5` | an idle connection between requests is closed after this long (uvicorn's `timeout_keep_alive`) |
| `max_incomplete_request_bytes` | `16384` | a request head still incomplete after this many bytes is refused with 400 (h11's `max_incomplete_event_size`) |
| `max_connections` | none | answer 503 once this many connections or requests are open (uvicorn's `limit_concurrency`). Off by default: idle and slow connections count too, so a cap would let slow clients lock out real ones; `read_timeout_seconds` is what limits them |

uvicorn closes a connection that stays idle *between* requests, but sets no
timer while a request is still arriving, so the gateway adds one: its HTTP
protocol is uvicorn's h11 protocol with a read deadline (`http_limits.py`). A
request whose body was still arriving when the deadline passed sees a
disconnect. The approval page (`approval.web`) is loopback-only and keeps
uvicorn's defaults.

#### `serve.auth.oidc`: one principal per user

With `auth_token`, everyone who holds the token is one caller, `token`. With
`auth.oidc`, each request carries a JWT from your identity provider and the
gateway verifies it against the provider's published keys; the token's user and
groups become the caller that policy rules, rate limits, labels, approvals and
the audit log see. The gateway holds no secret of its own.

```yaml
serve:
  transport: streamable_http
  auth:
    oidc:
      issuer: https://login.example.com/          # the `iss` claim, compared exactly
      audience: mcp-gateway                       # must be in the `aud` claim
      jwks_url: https://login.example.com/.well-known/jwks.json
```

| Key | Default | Meaning |
| --- | --- | --- |
| `issuer` | required | exact value of the `iss` claim |
| `audience` | required | must appear in the `aud` claim |
| `jwks_url` | required | where the signing keys are fetched; `https://` (plain `http://` only to a loopback host); no credentials in the URL. Not discovered from the issuer |
| `algorithms` | `[RS256, ES256, EdDSA]` | asymmetric algorithms only (`RS*`, `PS*`, `ES*`, `EdDSA`); `none` and `HS*` are refused at load |
| `leeway_seconds` | `60` | clock skew allowed on `exp`, `nbf`, `iat` (0 to 300) |
| `user_claim` | `sub` | the claim that names the user |
| `groups_claim` | `groups` | a list of group names; optional in the token |
| `required_claims` | `[]` | claims that must be present and not false or empty, in addition to `exp`, `iat`, `iss`, `aud` and `user_claim` |
| `jwks_cache_seconds` | `300` | how long fetched keys are trusted |
| `jwks_refresh_min_seconds` | `30` | a token with an unknown key id refetches the keys at most this often |

A token that fails any check gets 401 with `WWW-Authenticate: Bearer`; there is
no anonymous caller. `/metrics` (when `require_auth` is on) takes the same
tokens. Rules choose callers with `principals:`
([policies.md](policies.md#rules-for-some-callers-principals)); the checks are
listed in [design/identity.md](design/identity.md).

## Example configs

[`examples/configs/`](../examples/configs/) has ready-to-use files: an HTTP
gateway, a strict read-only policy, and client configs for Claude Desktop and
Claude Code.

## `telemetry` and shutdown

```yaml
serve:
  shutdown_grace_seconds: 10   # SIGTERM / Ctrl+C: running calls get this long
telemetry:
  otel:                        # needs: pip install 'mcp-gateway-guard[otel]'
    enabled: false
    endpoint: null             # OTLP/HTTP base URL; default OTEL_EXPORTER_OTLP_* env
    service_name: mcp-gateway-guard
    metric_interval_seconds: 30
  prometheus:                  # GET /metrics, Streamable HTTP mode only
    enabled: true
    require_auth: true         # scrapes send serve.auth_token (or an OIDC token) as a bearer token
```

`MCP_GATEWAY_LOG_FORMAT` (`text` or `json`, also `--log-format`) sets the
stderr log format. Details: [operations.md](operations.md).
