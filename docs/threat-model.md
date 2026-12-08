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
| T1 | Agent calls a tool nobody allowed | **Default deny**: a tool without a rule is blocked; `default:` cannot be anything but `deny`. Search never offers a tool every call to which would be denied: no rule, a `deny` rule, or a rule that needs an argument the tool's schema cannot carry (`PolicyEngine.static_denial`). `dry-run` hides the same tools as `enforce`; `audit-only` shows every tool on purpose, so that their use gets logged | `policy/engine.py`; `test_policy.py::test_rule_matching_and_default_deny`, `test_server.py::test_a_tool_without_a_rule_is_blocked`, `test_search_hides_denied_tools_and_marks_approval`, `test_dry_run_forwards_nothing_and_reports_the_verdict`, `test_hardening.py::test_static_denial_finds_tools_no_call_could_pass` |
| T2 | Destructive SQL through a "read" tool | SQL rule: sqlglot parse in the server's **pinned dialect** (`servers: {db: {sql_dialect: ...}}`; a SQL rule with no dialect, or with conflicting ones, fails to load), one statement only, allowlisted statement types, **whole-tree walk** (catches `WITH x AS (DELETE ... RETURNING *) SELECT`), no comments, no DDL/PRAGMA/ATTACH/`SELECT INTO`, dangerous functions denied (`load_extension`, `pg_read_file`, ...). `mode: allowlist` (used by the shipped policies and templates) passes only expression types and functions known to be safe (`policy/sql_catalog.py`, extended per rule with `allow_functions`) and still runs the denylist as a backstop | `policy/sql.py`, `policy/sql_catalog.py`; 40+ bypass cases in `test_policy.py`; `test_hardening.py::test_allowlist_refuses_what_it_does_not_know`, `test_the_denylist_still_backs_up_the_allowlist`, `test_unclear_dialects_are_errors` |
| T3 | Path traversal / sandbox escape | Path rule: no `..` (also NFKC-normalised, both separators), no percent-encoding, no control/invisible characters, no Windows device names/ADS/UNC, no segment ending in a dot or space (Windows strips them), `realpath` (follows symlinks and junctions), then containment by **file identity**: the target or one of its existing parents must be the same folder (device + inode / file ID) as an allowed one, so case-sensitive NTFS folders, case variants and 8.3 short names are judged correctly; by name only when the allowed folder does not exist | `policy/paths.py`; 27+ bypass cases + symlink tests in `test_policy.py`; `test_hardening.py::test_a_junction_out_of_the_allowed_folder_is_denied`, `test_case_variants_name_the_same_folder`, `test_8dot3_short_names_are_the_same_folder`, `test_segments_windows_would_rewrite_are_denied` |
| T4 | Abusive arguments (huge, wrong type, out of range) | JSON-schema validation against the tool's own `inputSchema`, which is untrusted too: references never leave the schema (no URL or file is read), patterns run with a deadline, and what cannot be checked in a second is denied; per-argument rules (length, regex full-match, allowlists, numeric bounds, booleans are not numbers); total argument size limit | `server.py::_validate`, `policy/arguments.py`; `test_policy.py::test_argument_rules`, `test_max_length_applies_to_non_strings_by_json_size`, `test_server.py::test_errors_are_tool_errors_not_crashes` (wrong types, oversized arguments), `test_schema_defaults_are_filled_before_the_policy`, `test_policy_edges.py::test_a_number_too_big_for_a_float_is_denied_with_its_own_reason`, `test_a_value_nested_too_deep_to_measure_is_denied_with_its_own_reason`; `schema_check.py`, `safe_regex.py`; `test_untrusted_input.py::test_a_schema_cannot_make_the_gateway_fetch_a_url`, `test_a_schema_cannot_make_the_gateway_read_a_file`, `test_a_schema_cannot_hang_the_gateway`, `test_hostile_schemas_are_denied_and_the_gateway_keeps_answering`, `test_a_policy_pattern_cannot_be_hung_by_an_argument` |
| T5 | Runaway agent loops | Rate limits per tool or per session; denied calls do not consume budget. The approved retry of a call is not counted twice, but only a `request_state` the gateway issued for that exact call and session earns that: a forged or replayed one is counted like any new call | `policy/ratelimit.py`, `server.py::_pipeline`; `test_policy.py`, `test_server.py::test_session_rate_limit_holds_across_stateless_requests`, `test_a_forged_request_state_does_not_skip_the_rate_limit`, `test_an_approved_call_is_counted_once_against_the_rate_limit` |
| T6 | Risky but legitimate actions | `require_approval`: a person sees the exact tool, arguments (hidden and disguising characters written as `\uXXXX`) and rule; no answer = deny. An approval is bound to the exact call (fingerprint), the session and the **tool definition** the person was shown; it is single use (every `request_state` is consumed, also when the retry is denied by the policy or never reaches the approval step) and expires. After a person approves, the server's tool list is fetched again (so a change it did not announce counts too), and the registry and the policy are checked again: a rug pull or a policy reload while they decided voids it (`approval_stale`); a server that cannot be asked voids it as well. The web page refuses an answer that arrives after the deadline. In team mode (`approval.web.team`) only an admin's verified OIDC token gets in, a decision must name the fingerprint of the call shown, is taken once, and must be a same-origin JSON POST; the entry names who asked and who decided | `approval.py`, `approval_web.py`, `server.py::_still_approvable`; `test_team_mode.py`, `bypass-corpus/approvals.yaml`; `test_approval.py` (incl. `test_a_resume_for_a_changed_definition_is_stale`, `test_web_answer_after_the_deadline_is_refused`), `test_server.py::test_a_retry_the_policy_now_denies_still_consumes_its_state`, `test_a_policy_reload_while_the_person_decides_voids_the_approval`, `test_a_rug_pull_while_the_person_decides_voids_the_approval`, `test_a_silent_rug_pull_while_the_person_decides_voids_the_approval`, `test_a_silent_rug_pull_between_approval_rounds_voids_the_approval`, `test_untrusted_input.py::test_an_approval_shows_characters_that_hide_or_disguise` |
| T7 | Tool poisoning (instructions hidden in a tool definition) | The **whole definition** the model reads is cleaned: the title, the description, the annotations' title, and the input and output schemas; icons and `_meta` are dropped. Prose (descriptions, titles, `examples`, `$comment`) loses ANSI escapes and invisible/bidi characters and is length-capped. Data values (`enum`, `default`, `const`, `pattern`, property names) are shown **exactly as the server checks them**; a tool whose data contains escape, bidi or tag characters is **refused** rather than shown differently from what runs. Everything is scanned for instruction-like text and **flagged** in search results; the scan reads through hidden characters, control characters and full-width letters. Also refused and audited (`tool.rejected`): unsafe names, schemas over 64 KiB or nested deeper than 12 levels, keys with hidden characters. Downstream error messages are cleaned and withheld if they look like instructions | `sanitize.py`, `server.py::refresh`; `test_server.py::test_poisoned_descriptions_are_cleaned_and_flagged`, `test_the_whole_tool_definition_is_cleaned_and_scanned`, `test_schema_data_is_shown_exactly_as_the_server_checks_it`, `test_injection_split_by_invisible_characters_is_flagged`, `test_injection_in_schema_values_is_flagged`, `test_definitions_that_cannot_be_cleaned_are_refused`, `test_downstream_error_messages_are_untrusted_text`, `test_the_injection_scan_reads_through_disguises` |
| T8 | Injection in tool results | Every textual part of a result is scanned (text blocks, embedded text resources, resource links, structured content), reading through hidden characters as for T7, through look-alike letters from other alphabets (folded to the skeletons of Unicode's confusables list, UTS #39 version 18.0.0, vendored with a pinned checksum and never fetched) and through runs of base64 or hex (decoded two layers deep, within a budget per scan, and scanned too). Structured content is read string by string, decoded as the model reads it (in its JSON text a newline is `\n`, which hid split phrases until a property test found it). `results.injection` (or a rule's `result.injection`) decides: `flag` (default) prepends a warning; `strip` removes the matching lines and scans again, blocking if anything is still found; `block` withholds the result with an error that says the tool **did run**. The audit entry records `suspicious_result`, `result_stripped` or `result_blocked`. Results lose terminal escapes, control characters, bidi overrides and Unicode tag characters (carriage returns and zero-width joiners stay: real text needs them); downstream `_meta` (of the result and of each block) and icons are dropped, resource URIs are cleaned, scanned and redacted. Opt-in redaction (`results.redact: [secrets, pii]`) masks token-shaped strings, the gateway's configured secrets, emails, Luhn-valid card numbers, US SSNs and phone numbers | `results.py`; `test_server.py::test_injection_in_results_is_flagged`, `test_injection_anywhere_in_a_result_is_flagged`, `test_hidden_characters_are_stripped_from_results`, `test_downstream_meta_is_dropped`; `test_results.py`; `test_properties_sanitize.py::test_an_injection_anywhere_in_a_result_is_flagged`, `test_strip_or_block_leaves_no_injection_for_the_model`; `test_results.py::test_instructions_hidden_in_tag_characters_are_caught`, `test_injection_block_says_the_tool_ran`; `test_untrusted_input.py::test_every_corner_of_a_result_block_is_cleaned_redacted_and_scanned`; `test_confusables.py::test_disguised_payloads_are_found`, `test_decoding_stops_at_the_depth_limit`, `test_decoding_has_a_budget`, `test_an_altered_data_file_is_refused`, `test_nothing_is_fetched_to_load_the_data`; `bypass-corpus/injection.yaml` |
| T9 | Rug pull (definition changes after trust) | Every tool definition is fingerprinted (over the cleaned copy the model sees and the schema validation reads) at first sight; a changed definition is **blocked** until restart (`security.pin_tool_definitions`) and audited. A change is seen when the server announces it (`tools/list_changed`; on 2026-07-28 only servers that offer `subscriptions/listen` can), at the next health probe (`health_check_seconds`, 10 s by default), or, for an approved call, right before it runs; a change while a person is deciding on an approval voids that approval (T6). Calls in the window before a silent change is seen are still checked against the pinned schema | `server.py::refresh`, `sanitize.py::definition_fingerprint`; `test_changed_tool_definitions_are_blocked`, `test_the_fingerprint_covers_what_the_model_sees_and_what_validation_reads`, `test_a_rug_pull_while_the_person_decides_voids_the_approval`, `test_a_silent_rug_pull_while_the_person_decides_voids_the_approval` |
| T10 | Oversized results flooding the context | Results above `limits.max_result_bytes` (or a rule's `result.max_bytes`) are cut, binary blocks removed, structured content dropped | `results.py::limit_result`; `test_oversized_results_are_truncated`, `test_binary_blocks_are_removed_from_oversized_results`, `test_results.py::test_a_rule_sets_its_own_size_limit`, `test_untrusted_input.py::test_the_size_limit_holds_whatever_the_result_is_made_of`, `test_a_huge_result_is_processed_quickly_and_still_redacted` |
| T11 | Anyone on the network calling the HTTP endpoint | HTTP binds to `127.0.0.1` by default (non-loopback needs `allow_remote: true`); authentication is **required**: a bearer token of 16+ chars, or an OIDC token (T21); DNS-rebinding protection on loopback (a foreign `Host` or `Origin` is refused even with the token); slow clients cannot hold connections: a request must arrive whole within `serve.read_timeout_seconds`, which data trickling in does not extend | `config.py::ServeSettings`, `server.py::Authenticate`, `http_app`, `http_limits.py`; `test_http_transport_requires_the_bearer_token`, `test_config.py::test_http_serving_needs_a_token_and_loopback`, `test_http_limits.py::test_half_open_connections_are_closed_while_the_gateway_keeps_serving`, `test_a_trickled_request_is_cut_at_the_deadline_not_extended` |
| T12 | A web page approving calls via the approval page | Loopback-only bind, per-run random token sent in a custom header (CSRF-proof), token in URL fragment (never sent to servers or in `Referer`), Host header check (DNS rebinding), CSP, no framing | `approval_web.py`; `test_web_approver_page_and_api` (token, Host check, CSP, `X-Frame-Options`, `Referrer-Policy`) |
| T13 | Secrets leaking into logs or the audit trail | Config secrets are `SecretStr`, never in error messages; log formatter masks known secret values; audit redacts secret-looking keys, token-shaped values (`Bearer`, `sk-`, `ghp_`, AWS keys, JWTs, private keys) and long values (kept as sha256) | `logging_setup.py`, `audit.py`; `test_audit.py`, `test_secrets_never_reach_the_audit_log`, `test_results.py::test_secret_assignments_are_redacted` |
| T14 | Actions with no record, or a record edited afterwards | A `forward` audit entry is written **before** anything reaches a downstream server; if it cannot be written the call is denied. Every call writes a final `call` entry. Entries are **hash-chained** (`prev` = sha256 of the previous line, across rotated files, under a cross-process lock so several gateways can share one log); `mcp-gateway-guard audit verify` and `mcp-gateway-guard doctor` find an entry changed, removed or inserted in the middle, and the oldest entries removed (rotation records in the chain what it drops); `verify --expect HASH` also finds a log cut off through, or rewritten since, an entry whose hash was noted earlier; `audit checkpoint` signs the newest entry's hash with an Ed25519 key kept out of the log's folder, and `verify --checkpoints DIR` finds the log cut off through, or rewritten since, any signed checkpoint (a forged or altered checkpoint fails its signature) | `server.py::_pipeline`, `audit.py`; `test_audit_failure_blocks_forwarding`, `test_every_call_is_audited_once_with_forward_first`, `test_audit.py::test_verify_finds_changed_removed_and_inserted_entries`, `test_several_processes_share_one_chain`, `test_a_line_cut_short_by_a_crash_is_ended_and_chained`, `test_a_cut_off_tail_is_found_against_a_hash_noted_earlier`, `test_a_rewritten_log_is_found_against_a_hash_noted_earlier`, `test_audit_verify_cli_checks_noted_hashes`, `test_removing_the_oldest_entries_is_found`, `test_deleting_the_oldest_rotated_file_is_found`, `test_rotation_records_the_history_it_drops`, `test_untrusted_input.py::test_a_reader_never_costs_audit_entries_or_denies_calls`, `test_a_rotation_that_fails_half_way_loses_nothing`, `test_audit_checkpoint.py::test_truncating_the_log_after_a_checkpoint_is_detected`, `test_rewriting_the_log_after_a_checkpoint_is_detected`, `test_a_checkpoint_pointing_at_a_rewritten_head_needs_the_key`, `test_a_rewrite_cannot_pass_as_rotation` |
| T15 | Bugs in the gateway itself letting calls through | **Fail closed**: an exception in policy evaluation is a deny (`internal-error`); any other exception in the call pipeline is an error result, never a forwarded call; invalid downstream schemas deny | `test_internal_errors_fail_closed`, `test_internal_errors_deny`, `test_invalid_downstream_schema_denies` |
| T16 | A policy edit that breaks the file | Hot reload validates first; an invalid file keeps the **last valid policy** and is audited. No environment variable can change a rule: `MCP_GATEWAY__...` overrides apply to `gateway.yaml` only. `MCP_GATEWAY_POLICIES` (like `--policies`) only chooses **which file** is loaded, so whoever controls the gateway's own environment chooses the policy; that is the trusted operator (see "Trust boundaries"), and downstream servers never inherit that environment (T17) | `policy/store.py`, `config.py`; `test_hot_reload_swaps_rules_and_keeps_last_good_on_error`, `test_config.py::test_policies_have_no_env_overrides`, `test_e2e_regressions.py::test_f005_a_policy_file_caught_mid_write_is_not_loaded`, `test_untrusted_input.py::test_a_broken_policy_edit_keeps_the_last_policy_and_the_watcher` |
| T17 | Downstream processes reading the gateway's environment | stdio servers get a minimal environment (PATH and similar) plus only their own `env:` entries; their working directory is explicit | `downstream.py`; `test_downstream.py::test_subprocess_gets_only_a_minimal_environment`, `test_relative_cwd_resolves_against_the_config_folder` |
| T18 | Vulnerable dependencies | Exact, hashed lockfile (`uv.lock`, exported to `requirements.lock`); `make audit-deps` (pip-audit) runs in CI | `uv.lock`, `.github/workflows/ci.yml`; `test_lockfile.py` (every pin hashed, every declared dependency locked, the two lockfiles agree, the audit job is wired) |
| T19 | stdout corruption / protocol confusion | Nothing but MCP is ever written to stdout (logging refuses stdout; uvicorn's stdout access log is disabled; the terminal approver uses `/dev/tty` / `CONIN$`) | `test_smoke.py::test_entry_point_keeps_stdout_clean`, `test_http_mode_keeps_stdout_clean`, `test_logging_refuses_stdout`; `test_approval.py::test_no_terminal_means_unavailable` |
| T20 | An injected agent reads a secret with one allowed tool and sends it out with another | **Information-flow labels**: a call that reads a declared source (a path whose names match, a SQL table, a resource, or any call of a tool) puts a label on the session (the stdio process, or the HTTP principal) once its text reaches the agent; a rule's `blocked_after` then denies and `approval_after` escalates, naming the earlier read. Labels are computed before forwarding (a failure denies, nothing is sent); an input the matcher cannot decide adds the label; a full store denies a new session's source call and never drops labels; labels survive a policy reload; a label gained while a person decides voids the approval. Only declared sources and marked tools are covered (limitations.md) | `policy/labels.py`, `policy/engine.py`, `server.py::_forward_logged`; `test_labels.py::test_read_env_then_post_to_slack_is_denied_naming_the_read`, `test_property_no_blocked_call_is_forwarded_through_the_gateway`, `test_property_no_blocked_call_is_ever_allowed`, `test_a_label_computation_failure_forwards_nothing`, `test_a_full_store_denies_a_new_sessions_source_call_and_keeps_labels`, `test_a_label_gained_while_the_person_decides_voids_the_approval`, `test_labels_survive_a_reload_and_new_rules_apply_at_once`, `test_two_sessions_do_not_share_labels`; `test_bypass_corpus.py::test_taint_sequence`; `bypass-corpus/taint.yaml` |
| T21 | A caller forging, borrowing or stretching an identity over HTTP (`serve.auth.oidc`) | Every request needs a JWT that verifies against the configured JWKS; a failure is 401, never an anonymous caller. `alg: none` and `HS*` are refused before a key is looked at (no algorithm confusion with a public key as the HMAC secret), the key must be the JWKS key of the token's `kid` with the same algorithm (embedded `jwk`, `jku`, `x5u`, `x5c` are ignored), `iss` exact, `aud`, `exp`/`nbf`/`iat` numbers within the leeway, required claims present and not empty, user and groups names without control or invisible characters; an unknown `kid` refetches keys at most once per interval. The principal travels in the ASGI scope, never a header. Rules choose callers with `principals:`; a tool's rules never fall through to a broader pattern, so a per-group grant is not everyone's. Rate limits, labels, approvals and audit entries are per user | `identity.py`, `principal.py`, `server.py::Authenticate`, `policy/models.py::PrincipalMatch`, `policy/engine.py`; `test_identity.py` (expiry, skew, missing claims, issuer, audience, `alg: none`, algorithm confusion, unknown and rotated keys, refetch rate limit), `test_principals.py::test_no_match_never_falls_through_to_the_wildcard`, `test_identity_http.py::test_two_users_get_different_verdicts_and_both_are_audited_by_name`; `bypass-corpus/identity.yaml` |

## Out of scope

- **Paths around the gateway.** Tools the agent reaches without the gateway (MCP
  servers configured next to it, the client's own shell, file or web tools)
  are neither checked nor audited. `doctor` reports the ones it can detect;
  see [limitations.md](limitations.md).
- **A compromised local machine or user account.** Anyone who can edit
  `policies.yaml`, read `gateway.yaml` or attach a debugger owns the gateway.
- **What a downstream server does with an allowed call.** If a rule allows
  `files.write_file` inside a directory, the gateway cannot stop the server
  from misbehaving inside that call. Servers should enforce their own limits
  too (the example file server confines itself independently).
- **Making the LLM immune to prompt injection.** The gateway limits what an
  injected agent can *do*; it cannot stop it from being persuaded. Flagging
  injection-like text is a heuristic, not a guarantee.
- **Data exfiltration through channels nobody marked.** Labels (T20) stop a
  session that read a declared source from using tools marked `blocked_after` /
  `approval_after`. An outbound tool with no mark, or a secret read through a
  source nobody declared, is not covered. Put outbound tools behind
  `require_approval`, deny them, or mark them.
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
- **Path TOCTOU.** The path is checked before the downstream server opens it.
  A symlink or junction created or swapped in between (by the downstream server
  itself, by another tool call running at the same time, or by any process that
  can write inside an allowed folder) is not caught by the gateway. The
  downstream server should confine itself too (open without following links, or
  check the opened handle), and nothing untrusted should be able to write inside
  an allowed folder. Path segments ending in a dot or a space are refused because
  Windows strips them; other renaming a filesystem may do (Unicode
  normalisation on macOS) is not modelled.
- **Elicitation honesty.** With `approval.methods: [elicitation]`, a client that
  auto-accepts elicitations approves everything. Use `terminal` or `web` if the
  client is not trusted to ask a person.
- **Heuristic injection detection.** It flags common phrasings; novel or
  reworded instructions will get through. It reads through hidden characters,
  control characters, terminal escapes and full-width letters, but not through
  look-alike letters from other alphabets, other languages, or encodings such
  as base64. By default it warns; `results.injection: strip` or `block` act on
  it, and are only as good as the patterns.
- **Redaction is pattern matching.** `results.redact` masks token-shaped
  secrets, the gateway's own configured secrets, emails, Luhn-valid card
  numbers, US SSNs in `123-45-6789` form and common phone formats. A secret in
  an unknown format, or PII written out in words, gets through. It is off by
  default.
- **Zero-width characters stay in results.** They are part of real text
  (emoji sequences, Persian, Thai), so results keep them; only the scanner
  ignores them. Tool definitions lose them.
- **Identity is only as good as the identity provider.** With
  `serve.auth.oidc`, a stolen token works until it expires (no introspection or
  revocation list), and group claims are trusted as issued. With a static
  `auth_token`, all holders are one principal; `mcp-session-id` only separates
  rate-limit buckets. One stdio gateway serves one client.
- **Audit log tamper-evidence.** Entries are hash-chained, so an entry changed,
  removed or inserted in the middle, or the oldest entries removed, is found by
  `mcp-gateway-guard audit verify`. A
  plain chain cannot detect the **newest entries being cut off** (what is left
  is still a valid chain) or the **whole log being rewritten** with a fresh,
  self-consistent chain; anyone who can write the file can do either. Signed
  checkpoints (`audit checkpoint`, `verify --checkpoints DIR`) or a noted hash
  (`verify --expect HASH`) find both, for everything up to the newest
  checkpoint; entries after it are not covered, and deleting the log together
  with every checkpoint leaves nothing to compare. Keep the signing key and a
  copy of the checkpoints where the gateway's account cannot reach them. Entries written before the chain
  existed are counted but cannot be verified.

## Reporting

See [SECURITY.md](../SECURITY.md).
