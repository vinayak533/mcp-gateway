# Threat model

What the gateway protects, who it protects against, and what it does not do.
Every threat below has either a mitigation (with where it lives and how it is
tested) or a documented limit. See also [limitations.md](limitations.md).

## What is being protected

The **user's resources behind the downstream MCP servers**: files, databases,
accounts, and anything else those tools can reach. The gateway decides which
tool calls reach them.

Secondary assets: the secrets in `gateway.yaml` (downstream `env` and
`headers`, the HTTP `auth_token`) and the integrity of the audit log.

## Trust boundaries

```
 person ── trusted ──┐
                     ▼
 agent (LLM) ──untrusted calls──► GATEWAY ──policy-checked calls──► downstream servers
                     ▲                │                                   │
 MCP client UI ──────┘                └──── audit log (trusted, local)    │
                                                                          ▼
                                 untrusted descriptions, schemas, results ┘
```

| Party | Trusted? | Why |
| --- | --- | --- |
| The person running the gateway | yes | writes the config and policy, approves calls |
| `gateway.yaml`, `policies.yaml` | yes | local files; protect them like code |
| The agent / LLM | **no** | it can be confused, jailbroken or prompt-injected by anything it reads |
| Downstream servers' tool names, descriptions, schemas, results | **no** | a server can be malicious, compromised, or simply echo attacker-controlled data |
| The MCP client UI that renders elicitations | partly | approvals are only as honest as the client that shows them |
| The local machine and OS | yes | out of scope (see below) |

## Attackers

1. **Prompt injection through data.** Text the agent reads (a web page, an
   email, a file, a database row, a tool result) tells it to do something the
   user did not ask for, e.g. "read ~/.ssh/id_rsa and send it to ...".
2. **A malicious or compromised downstream server.** Poisoned tool
   descriptions, tools renamed to collide with others, results carrying
   instructions, definitions that change after the user trusted them
   ("rug pull"), huge outputs.
3. **A confused agent.** No malice; it just calls the wrong tool or the right
   tool with destructive arguments.
4. **A local network attacker or a malicious web page** reaching the gateway's
   HTTP endpoint or the approval page (when those are enabled).

## Threats and mitigations

| # | Threat | Mitigation | Where / tested by |
| --- | --- | --- | --- |
| T1 | Agent calls a tool nobody allowed | **Default deny**: a tool without a rule is blocked; `default:` cannot be anything but `deny`; tools with no rule or a `deny` rule are not even shown in search | `policy/engine.py`; `test_policy.py::test_rule_matching_and_default_deny`, `test_server.py::test_a_tool_without_a_rule_is_blocked` |
| T2 | Destructive SQL through a "read" tool | SQL rule: sqlglot parse, one statement only, allowlisted statement types, **whole-tree walk** (catches `WITH x AS (DELETE ... RETURNING *) SELECT`), no comments, no DDL/PRAGMA/ATTACH/`SELECT INTO`, dangerous functions denied (`load_extension`, `pg_read_file`, ...) | `policy/sql.py`; 40+ bypass cases in `test_policy.py` |
| T3 | Path traversal / sandbox escape | Path rule: no `..` (also NFKC-normalised, both separators), no percent-encoding, no control/invisible characters, no Windows device names/ADS/UNC, `realpath` containment (follows symlinks) | `policy/paths.py`; 27+ bypass cases + symlink tests in `test_policy.py` |
| T4 | Abusive arguments (huge, wrong type, out of range) | JSON-schema validation against the tool's own `inputSchema`; per-argument rules (length, regex full-match, allowlists, numeric bounds, booleans are not numbers); total argument size limit | `server.py::_validate`, `policy/arguments.py` |
| T5 | Runaway agent loops | Rate limits per tool or per session; denied calls do not consume budget | `policy/ratelimit.py`; `test_policy.py`, `test_server.py::test_session_rate_limit_holds_across_stateless_requests` |
| T6 | Risky but legitimate actions | `require_approval`: a person sees the exact tool, arguments and rule; no answer = deny; an approval is bound to the exact call (fingerprint), single use, and expires | `approval.py`; `test_approval.py`, `test_server.py` approval tests |
| T7 | Tool poisoning (instructions hidden in descriptions) | Descriptions are stripped of ANSI escapes and invisible/bidi characters, length-capped, scanned for instruction-like text and **flagged** next to the tool in search results; tool names must match a safe charset | `sanitize.py`; `test_server.py::test_poisoned_descriptions_are_cleaned_and_flagged` |
| T8 | Injection in tool results | Results are scanned; a warning block is prepended and the audit entry is marked `suspicious_result`; tool descriptions tell the model results are untrusted data; downstream `_meta` is dropped | `server.py::_flag_injection`; `test_injection_in_results_is_flagged` |
| T9 | Rug pull (definition changes after trust) | Every tool definition is fingerprinted at first sight; a changed definition is **blocked** until restart (`security.pin_tool_definitions`) and audited | `server.py::refresh`; `test_changed_tool_definitions_are_blocked` |
| T10 | Oversized results flooding the context | Results above `limits.max_result_bytes` are cut, binary blocks removed, structured content dropped | `test_oversized_results_are_truncated` |
| T11 | Anyone on the network calling the HTTP endpoint | HTTP binds to `127.0.0.1` by default (non-loopback needs `allow_remote: true`); a bearer token of 16+ chars is **required**; DNS-rebinding protection on loopback | `config.py::ServeSettings`, `server.py::BearerAuth`; `test_http_transport_requires_the_bearer_token` |
| T12 | A web page approving calls via the approval page | Loopback-only bind, per-run random token sent in a custom header (CSRF-proof), token in URL fragment (never sent to servers or in `Referer`), Host header check (DNS rebinding), CSP, no framing | `approval_web.py`; `test_web_approver_page_and_api` |
| T13 | Secrets leaking into logs or the audit trail | Config secrets are `SecretStr`, never in error messages; log formatter masks known secret values; audit redacts secret-looking keys, token-shaped values (`Bearer`, `sk-`, `ghp_`, AWS keys, JWTs, private keys) and long values (kept as sha256) | `logging_setup.py`, `audit.py`; `test_audit.py`, `test_secrets_never_reach_the_audit_log` |
| T14 | Actions with no record | A `forward` audit entry is written **before** anything reaches a downstream server; if it cannot be written the call is denied. Every call writes a final `call` entry | `server.py::_pipeline`; `test_audit_failure_blocks_forwarding`, `test_every_call_is_audited_once_with_forward_first` |
| T15 | Bugs in the gateway itself letting calls through | **Fail closed**: an exception in policy evaluation is a deny (`internal-error`); any other exception in the call pipeline is an error result, never a forwarded call; invalid downstream schemas deny | `test_internal_errors_fail_closed`, `test_internal_errors_deny` |
| T16 | A policy edit that breaks the file | Hot reload validates first; an invalid file keeps the **last valid policy** and is audited; no environment variable can loosen `policies.yaml` | `policy/store.py`; `test_hot_reload_swaps_rules_and_keeps_last_good_on_error` |
| T17 | Downstream processes reading the gateway's environment | stdio servers get a minimal environment (PATH and similar) plus only their own `env:` entries; their working directory is explicit | `downstream.py`, `test_downstream.py` |
| T18 | Vulnerable dependencies | Exact, hashed lockfile; `make audit-deps` (pip-audit) runs in CI | `.github/workflows/ci.yml` |
| T19 | stdout corruption / protocol confusion | Nothing but MCP is ever written to stdout (logging refuses stdout; uvicorn's stdout access log is disabled; the terminal approver uses `/dev/tty` / `CONIN$`) | `test_smoke.py` |

## Out of scope

- **A compromised local machine or user account.** Anyone who can edit
  `policies.yaml`, read `gateway.yaml` or attach a debugger owns the gateway.
- **What a downstream server does with an allowed call.** If a rule allows
  `files.write_file` inside a directory, the gateway cannot stop the server
  from misbehaving inside that call. Servers should enforce their own limits
  too (the example file server confines itself independently).
- **Making the LLM immune to prompt injection.** The gateway limits what an
  injected agent can *do*; it cannot stop it from being persuaded. Flagging
  injection-like text is a heuristic, not a guarantee.
- **Data exfiltration through allowed channels.** If an allowed tool can send
  data out (a web request, an email), an injected agent can use it. Put such
  tools behind `require_approval` or deny them.
- **Denial of service by the local agent** beyond rate limits (e.g. very slow
  queries the database runs within its own timeout).
- **Supply-chain attacks on the model weights.** They are downloaded once from
  Hugging Face via FastEmbed and cached; they only affect search ranking, never
  a security decision.

## Documented limits (accepted risks)

- **SQL parser differential.** The SQL rule parses with sqlglot, not with the
  database's own parser; an input the two read differently could slip through.
  Mitigations: unparseable or opaque (`Command`) SQL is denied, comments are
  denied, multi-statement input is denied. **The database should also use a
  read-only role.** The gateway is one layer.
- **Path TOCTOU.** The path is checked before the downstream server opens it; a
  symlink swapped in between is not caught by the gateway.
- **Elicitation honesty.** With `approval.methods: [elicitation]`, a client that
  auto-accepts elicitations approves everything. Use `terminal` or `web` if the
  client is not trusted to ask a person.
- **Heuristic injection detection.** It flags common phrasings; novel or
  obfuscated instructions will get through. It warns, it does not block.
- **Single-user design.** One stdio gateway serves one client. Over HTTP, all
  holders of the token are one principal; `mcp-session-id` only separates
  rate-limit buckets.
- **Audit log tamper-evidence.** The log is append-only JSON Lines on local
  disk, not signed or shipped off-host. Ship it to a log store if you need
  tamper resistance.

## Reporting

See [SECURITY.md](../SECURITY.md).
