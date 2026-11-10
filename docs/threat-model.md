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
| T4 | Abusive arguments (huge, wrong type, out of range) | JSON-schema validation against the tool's own `inputSchema`; per-argument rules (length, regex full-match, allowlists, numeric bounds, booleans are not numbers); total argument size limit | `server.py::_validate`, `policy/arguments.py`; `test_policy.py::test_argument_rules`, `test_max_length_applies_to_non_strings_by_json_size`, `test_server.py::test_errors_are_tool_errors_not_crashes` (wrong types, oversized arguments), `test_schema_defaults_are_filled_before_the_policy` |
| T5 | Runaway agent loops | Rate limits per tool or per session; denied calls do not consume budget. The approved retry of a call is not counted twice, but only a `request_state` the gateway issued for that exact call and session earns that: a forged or replayed one is counted like any new call | `policy/ratelimit.py`, `server.py::_pipeline`; `test_policy.py`, `test_server.py::test_session_rate_limit_holds_across_stateless_requests`, `test_a_forged_request_state_does_not_skip_the_rate_limit`, `test_an_approved_call_is_counted_once_against_the_rate_limit` |
| T6 | Risky but legitimate actions | `require_approval`: a person sees the exact tool, arguments and rule; no answer = deny; an approval is bound to the exact call (fingerprint), single use, and expires | `approval.py`; `test_approval.py`, `test_server.py` approval tests |
| T7 | Tool poisoning (instructions hidden in a tool definition) | Everything the model reads about a tool is cleaned: the description, the title and **every string in the input schema** (parameter descriptions, `enum`, `default`, `examples`, `$comment`) lose ANSI escapes and invisible/bidi characters; prose is length-capped. All of it is scanned for instruction-like text and **flagged** next to the tool in search results. The scan reads the text as the model will (hidden characters removed, control characters as spaces, NFKC), so splitting a phrase with zero-width characters does not hide it. What cannot be cleaned is **refused** and audited (`tool.rejected`): unsafe tool names, schemas over 64 KiB or nested deeper than 12 levels, and keys with hidden characters. Arguments are validated against the schema as the server sent it, so nothing sent downstream is rewritten | `sanitize.py`, `server.py::refresh`; `test_server.py::test_poisoned_descriptions_are_cleaned_and_flagged`, `test_injection_split_by_invisible_characters_is_flagged`, `test_injection_in_schema_values_is_flagged`, `test_schema_values_are_cleaned_for_the_model_but_sent_as_is`, `test_definitions_that_cannot_be_cleaned_are_refused`, `test_the_injection_scan_reads_through_disguises` |
| T8 | Injection in tool results | Every textual part of a result is scanned (text blocks, embedded text resources, resource links, structured content), reading through hidden characters as for T7; a warning block is prepended and the audit entry is marked `suspicious_result`. Results lose terminal escapes, control characters, bidi overrides and Unicode tag characters (carriage returns and zero-width joiners stay: real text needs them). Tool descriptions tell the model results are untrusted data; downstream `_meta` is dropped | `server.py::_clean_result`, `_flag_injection`; `test_injection_in_results_is_flagged`, `test_injection_anywhere_in_a_result_is_flagged`, `test_hidden_characters_are_stripped_from_results`, `test_downstream_meta_is_dropped` |
| T9 | Rug pull (definition changes after trust) | Every tool definition is fingerprinted at first sight; a changed definition is **blocked** until restart (`security.pin_tool_definitions`) and audited | `server.py::refresh`; `test_changed_tool_definitions_are_blocked` |
| T10 | Oversized results flooding the context | Results above `limits.max_result_bytes` are cut, binary blocks removed, structured content dropped | `server.py::_limit_result`; `test_oversized_results_are_truncated`, `test_binary_blocks_are_removed_from_oversized_results` |
| T11 | Anyone on the network calling the HTTP endpoint | HTTP binds to `127.0.0.1` by default (non-loopback needs `allow_remote: true`); a bearer token of 16+ chars is **required**; DNS-rebinding protection on loopback (a foreign `Host` or `Origin` is refused even with the token) | `config.py::ServeSettings`, `server.py::BearerAuth`, `http_app`; `test_http_transport_requires_the_bearer_token`, `test_config.py::test_http_serving_needs_a_token_and_loopback` |
| T12 | A web page approving calls via the approval page | Loopback-only bind, per-run random token sent in a custom header (CSRF-proof), token in URL fragment (never sent to servers or in `Referer`), Host header check (DNS rebinding), CSP, no framing | `approval_web.py`; `test_web_approver_page_and_api` (token, Host check, CSP, `X-Frame-Options`, `Referrer-Policy`) |
| T13 | Secrets leaking into logs or the audit trail | Config secrets are `SecretStr`, never in error messages; log formatter masks known secret values; audit redacts secret-looking keys, token-shaped values (`Bearer`, `sk-`, `ghp_`, AWS keys, JWTs, private keys) and long values (kept as sha256) | `logging_setup.py`, `audit.py`; `test_audit.py`, `test_secrets_never_reach_the_audit_log` |
| T14 | Actions with no record | A `forward` audit entry is written **before** anything reaches a downstream server; if it cannot be written the call is denied. Every call writes a final `call` entry | `server.py::_pipeline`; `test_audit_failure_blocks_forwarding`, `test_every_call_is_audited_once_with_forward_first` |
| T15 | Bugs in the gateway itself letting calls through | **Fail closed**: an exception in policy evaluation is a deny (`internal-error`); any other exception in the call pipeline is an error result, never a forwarded call; invalid downstream schemas deny | `test_internal_errors_fail_closed`, `test_internal_errors_deny`, `test_invalid_downstream_schema_denies` |
| T16 | A policy edit that breaks the file | Hot reload validates first; an invalid file keeps the **last valid policy** and is audited. No environment variable can change a rule: `MCP_GATEWAY__...` overrides apply to `gateway.yaml` only. `MCP_GATEWAY_POLICIES` (like `--policies`) only chooses **which file** is loaded, so whoever controls the gateway's own environment chooses the policy; that is the trusted operator (see "Trust boundaries"), and downstream servers never inherit that environment (T17) | `policy/store.py`, `config.py`; `test_hot_reload_swaps_rules_and_keeps_last_good_on_error`, `test_config.py::test_policies_have_no_env_overrides` |
| T17 | Downstream processes reading the gateway's environment | stdio servers get a minimal environment (PATH and similar) plus only their own `env:` entries; their working directory is explicit | `downstream.py`; `test_downstream.py::test_subprocess_gets_only_a_minimal_environment`, `test_relative_cwd_resolves_against_the_config_folder` |
| T18 | Vulnerable dependencies | Exact, hashed lockfile (`uv.lock`, exported to `requirements.lock`); `make audit-deps` (pip-audit) runs in CI | `uv.lock`, `.github/workflows/ci.yml`; `test_lockfile.py` (every pin hashed, every declared dependency locked, the two lockfiles agree, the audit job is wired) |
| T19 | stdout corruption / protocol confusion | Nothing but MCP is ever written to stdout (logging refuses stdout; uvicorn's stdout access log is disabled; the terminal approver uses `/dev/tty` / `CONIN$`) | `test_smoke.py::test_entry_point_keeps_stdout_clean`, `test_http_mode_keeps_stdout_clean`, `test_logging_refuses_stdout`; `test_approval.py::test_no_terminal_means_unavailable` |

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
  reworded instructions will get through. It reads through hidden characters,
  control characters, terminal escapes and full-width letters, but not through
  look-alike letters from other alphabets, other languages, or encodings such
  as base64. It warns, it does not block.
- **Zero-width characters stay in results.** They are part of real text
  (emoji sequences, Persian, Thai), so results keep them; only the scanner
  ignores them. Tool definitions lose them.
- **Single-user design.** One stdio gateway serves one client. Over HTTP, all
  holders of the token are one principal; `mcp-session-id` only separates
  rate-limit buckets.
- **Audit log tamper-evidence.** The log is append-only JSON Lines on local
  disk, not signed or shipped off-host. Ship it to a log store if you need
  tamper resistance.

## Reporting

See [SECURITY.md](../SECURITY.md).
