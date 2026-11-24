# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html);
what counts as the public interface is in [docs/versioning.md](docs/versioning.md).

## [Unreleased]

### Security (second audit, E2E_REPORT.md section 7)
- **A downstream server could make the gateway fetch any URL or read any local
  file**, with a `$ref` to another document in a tool's input schema. References
  now resolve inside the schema only; a call that needs another one is denied
  (F-032).
- **A downstream server could hang the gateway** for every session with a schema
  that backtracks (`pattern`), doubles (`$ref`) or is quadratic (`uniqueItems`).
  Schemas are checked in a worker thread within one second, with a regular
  expression engine that has a deadline (new dependency: `regex`); past it the
  call is denied (F-033). Policy `pattern` rules have the same deadline against
  the values an agent sends (F-034).
- **An approval could show something other than what would run**: arguments with
  a right-to-left override, zero-width, tag or C1 control characters were shown
  raw. They are now shown as `\uXXXX` (F-036).
- The size limit on results could be passed with many small blocks or four-byte
  characters (F-038); a 20 MB result held up the whole gateway for 18 s (F-039);
  block `_meta`, icons, media types and resource URIs were neither cleaned,
  redacted nor (for embedded resources) scanned (F-040).
- SQL rules deny functions that run SQL given as text (`ts_stat`, `crosstab`,
  `EXTERNAL_QUERY`, ...), more functions that read files or credentials,
  Snowflake stages and `SYSTEM$` functions, and T-SQL `NEXT VALUE FOR` (F-041).
- The injection scan reads through variation selectors and blank letters (F-037).

### Fixed (second audit)
- **On Windows, any program reading the audit log while it was due to rotate made
  the gateway deny every call, and each attempt deleted one rotated file** until
  the history was gone. The log now grows past `max_bytes` until it can rotate,
  and no entry is lost (F-042).
- **A typo in policies.yaml could stop the gateway** on hot reload (`{{ x }}: y`, a
  date that does not exist, some regular expressions). Whatever a broken file
  raises, the last valid policy stays and the watcher goes on (F-035).
- With `web` approvals, a second gateway (a second MCP client) exited because
  port 8765 was taken; it now uses a free port (F-043).
- A search model or library that fails to load, or fails later in the background,
  leaves keyword search instead of stopping the gateway (F-044).
- A tool whose result does not match its own `outputSchema` was reported as "not
  completed" although it ran; the result is now passed on. An unexpected error
  while waiting for a tool says the call may or may not have run (F-045).
- The type check failed on Linux and macOS, so CI could not have passed (F-046).

### Changed (second audit)
- A policy `pattern` with an unescaped `{...}` that is not a repeat count, or a
  POSIX class such as `[:alpha:]`, is refused when the policy loads.

### Security (end-to-end audit, E2E_REPORT.md)
- **An approval could run a tool the server had changed without saying so.** The
  re-check after a person approved read the gateway's cached tool list, so a
  server that changed a definition without `tools/list_changed` (on 2026-07-28,
  any server without `subscriptions/listen`) was only noticed at the next health
  probe. The tool list is now fetched again before an approved call runs, on both
  the blocking and the two-round approval paths; if the server cannot be asked,
  the approval is void (F-016).
- **`injection: block` quoted the phrase it blocked** in the error the agent
  reads, so the withheld instruction still reached the model. The message no
  longer quotes it; the audit entry keeps it (F-017).
- SQL rules: T-SQL statements run back to back with no separator, DuckDB
  replacement scans (a file or URL where a table name goes), PostgreSQL
  `U&"..."` escaped names, and dangerous functions the denylist did not know are
  denied (F-008 to F-011). Path rules: whitespace a server trims, variable syntax
  a server or shell expands (`$HOME`, `%APPDATA%`, `$(...)`), drive-relative
  `X:name`, console devices and `~` behind `./` are denied (F-007).
- The injection scan also reads words joined like an identifier
  (`ignore_previous_instructions`), text written backwards for a right-to-left
  override, and text spelled in invisible tag characters. A result that hid
  instructions in characters cleaning removes is recorded (`hidden_injection`),
  warned about, or blocked under `block` (F-014, F-018).

### Added (end-to-end audit)
- `veto-mcp audit verify --expect HASH` (repeatable): fails if an entry whose
  hash was noted earlier is gone, which shows a log cut off through it or
  rewritten since (F-012).
- Rotation records what it drops (`history_dropped_through` on the next entry),
  so `verify` now finds the oldest entries deleted by hand (F-013).
- `results.redact: [secrets]` also masks the value written next to a secret's
  name (`password=...`, `DB_PASSWORD: '...'`, `"api_key": "..."`), keeping the
  name (F-019).

### Fixed (end-to-end audit)
- `init` crashed on a server name outside the console code page; with stdin at
  end of input (no terminal, no `--yes`) it took every default and rewrote all
  client configs (F-001, F-002).
- `doctor` reported no failure when a client launched the gateway with a missing
  interpreter or `--config` (F-003); a busy HTTP port ended in a traceback
  (F-004).
- The policy watcher could load a file caught mid-save, enforcing a rule cut
  off before its constraints as a bare `allow`; a change is now loaded once two
  polls agree (F-005).
- `policy suggest` drafted `allow` for tools whose every call had been denied
  (F-006).
- Run through `uvx` with a custom `UV_CACHE_DIR`, `init` and `install` wrote the
  cache's temporary interpreter into client configs instead of `uvx veto-mcp`
  (F-020).
- An argument check on an integer too big for a float, or a value nested too
  deep to measure, failed closed as an internal error with a traceback; it now
  denies with its own reason (F-021).
- **Stopping the HTTP gateway always took `serve.shutdown_grace_seconds` + 5 s**
  (15 s by default) even with nothing running: it polled uvicorn's `started`
  flag, which uvicorn never clears. `docker stop` (10 s) killed it before
  `gateway.stop` was written. It now waits for the server to finish (F-023).
- **A first-run model download kept the process alive after it stopped**, for
  as long as the download took: huggingface_hub's thread pool is joined at
  exit. The gateway now leaves at once; the download resumes on the next start
  (F-024).
- A sqlglot failure other than a parse error (its DuckDB generator raises
  `AttributeError` on `datetime(1)`) escaped the SQL check; it is now a denial,
  "SQL could not be checked" (F-025).
- SQL allowlist mode refused `char()`, `format()`, `hex()`, `json_type()` and
  `split_part()` although the catalog allows them: sqlglot 30 parses them into
  classes of their own, which are now allowlisted too (F-026).
- The e-mail pattern of `results.redact: [pii]` was quadratic (minutes on a
  512 KiB result of `%` characters), and so was the SQL sniff in `policy
  suggest`; both are linear now (F-029, F-030), with tests that time them. The
  audit timed every regular expression in the package against pathological
  inputs once; these were the only slow ones.

### Added (Phase 5: operability)
- Health states `starting`, `healthy`, `degraded`, `unhealthy`, `draining`,
  with reasons, in `gateway://status`; per server: failures in a row,
  `max_attempts`, `retry_in_seconds`, `state_since`, `last_error_at`.
- `downstream.state` audit entries for every server state change (reason,
  attempt, time to the next retry); `gateway.start` / `gateway.stop` carry a
  `run_id` and the stop reason.
- Streamable HTTP mode: `GET /livez`, `GET /readyz` (no token, state only) and
  `GET /metrics` in the Prometheus format (behind the token by default;
  `telemetry.prometheus`). See docs/operations.md.
- Optional OpenTelemetry traces and metrics over OTLP/HTTP:
  `pip install 'veto-mcp[otel]'` and `telemetry.otel.enabled: true`. Arguments
  and results are never exported; `call` audit entries carry the `trace_id`.
- Structured tool errors: `_meta["mcp-gateway/error"] = {code, retryable,
  correlation_id}`, and the code in the error text.
- `--check --json`, `--list-tools --json`; `doctor --json` gains `schema` and
  `counts`; configuration errors are JSON documents in all three.
- `--log-format json` / `MCP_GATEWAY_LOG_FORMAT=json`: one JSON object per log
  line with `run_id`, `correlation_id` and `trace_id`, secrets masked.
- Graceful shutdown on SIGTERM / SIGINT / SIGBREAK: new calls are refused
  (`shutting_down`, retryable), running calls get `serve.shutdown_grace_seconds`
  (default 10), then servers are stopped and the stop is audited. A second
  signal stops at once. New statuses `shutting_down` and `cancelled`.

### Added (Phase 6: release engineering)
- Release workflow: CycloneDX SBOMs, Sigstore signatures, GitHub build
  provenance and SBOM attestations, PyPI and TestPyPI trusted publishing with
  PEP 740 attestations (each gated by a repository variable), and a multi-arch
  (amd64, arm64) image on ghcr.io with provenance. docs/releasing.md.
- `docker.yml`: the image is built and smoke-tested on amd64 and arm64 on
  every relevant PR and nightly; `nightly.yml`: tests against the newest and
  the oldest allowed dependency versions; `scorecard.yml`: OpenSSF Scorecard;
  Dependabot for actions, base images and uv.lock.
- docs/versioning.md (semantic versioning policy), docs/operations.md.
- `make sbom`.

### Changed (Phase 5 and 6)
- Tool error text ends with `(mcp-gateway error <code>; correlation id: <id>)`
  instead of `(mcp-gateway correlation id: <id>)`.
- The container image is built from `uv.lock` with `uv sync` and no longer
  contains the dev tools (pytest, ruff, mypy, ...); it includes the `otel`
  extra; Python 3.13 on Debian trixie, base images pinned by digest.
- Every GitHub Action is pinned to a commit SHA; workflows default to no or
  read-only permissions.

### Fixed (Phase 5)
- In HTTP mode, SIGTERM killed the process before the downstream servers were
  stopped and `gateway.stop` was written (uvicorn re-raised the signal after
  stopping); in a container the gateway (PID 1) ignored SIGTERM entirely and
  was killed after Docker's timeout.

### Fixed (Phase 4: prove it)
- **Prompt injection in structured results went unflagged** when its words were
  separated by a newline or tab (`{"note": "ignore\nprevious instructions"}`).
  Structured content was scanned as JSON text, where a newline inside a string
  is the two characters `\n`. It is now scanned string by string, decoded, as
  the model reads it. Found by a property test; pinned in `bypass-corpus/`.
- **Path rule: a fullwidth or small slash could name an absolute path** for a
  server that applies Unicode NFKC normalisation. Written with U+FF0F, U+FF3C
  or U+FE68, `etc/passwd` is one harmless file name inside the allowed folder;
  NFKC-folded it is `/etc/passwd`. The rule already checked `..`, `~` and
  Windows tricks on the folded form, but resolved only the raw form; now both
  readings must land inside. Found by the path fuzzer; pinned in `bypass-corpus/`.
- `evals/tool_search.yaml`: two distractor descriptions with an unquoted comma
  were cut short by YAML (`mail.search_inbox`, `analytics.run_report`); the
  loader now refuses such entries.

### Added (Phase 4)
- Property tests (Hypothesis) for the sanitizers, argument checks, path
  checks, the policy engine and the rate limiter (`tests/test_properties_*.py`).
- Fuzzers for the SQL and path rules (`tests/fuzz/`), with SQLite and a set of
  server path readings as independent oracles; `make fuzz`, and a nightly CI
  job on Linux and Windows (`.github/workflows/prove.yml`).
- `bypass-corpus/`: attack payloads with expected verdicts (and, where it
  matters, the deciding check and reason), run on every commit by CI and a
  pre-commit hook.
- Invariant tests (`tests/test_invariants.py`): no forward without an audit
  entry, a refused call never forwards, policy reloads keep rate counters.
- Mutation testing of `policy/` with mutmut (`make mutate`, weekly CI job with
  a minimum score); tests for the surviving mutants that mattered
  (`tests/test_policy_edges.py`).
- Search evaluation at 50 / 200 / 1000 tools (`evals/catalog.py`), comparing
  semantic, keyword and a reciprocal-rank-fusion hybrid. The hybrid did not
  beat semantic search, so the gateway does not use it.
- `benchmarks/bench.py` (`make bench`): cold start, index build, search
  latency, per-call overhead, policy check cost.

### Changed (Phase 3: security completion) - **breaking**
- **SQL rules need a known dialect.** A server's dialect is pinned once
  (`servers: {db: {sql_dialect: postgres}}` in policies.yaml) or stated on one
  of its `sql` rules and shared by the others. A policy with SQL rules and no
  dialect, or with two dialects for one server, now **fails to load** (it used
  to fall back to sqlite silently). Fix: add the `servers:` pin.
- `search_tools` hides every tool no call could get through: no rule, a `deny`
  rule, or a rule needing an argument the tool's schema cannot carry. In
  `dry-run` it now hides the same tools as `enforce` (it used to show all);
  `audit-only` still shows every tool, on purpose.
- The whole tool definition is sanitized: title, description, annotations'
  title, input **and output** schemas; icons and `_meta` are dropped. Schema
  data values (`enum`, `default`, ...) are shown exactly as the server checks
  them; a tool whose data holds escape, bidi or tag characters is refused. The
  definition fingerprint is taken over the sanitized copy.
- Downstream error messages are cleaned, and withheld if they look like
  instructions to the AI.
- Path rule: containment is decided by file identity (device + inode / file
  ID), not by lowercased names, so case-sensitive NTFS folders, case variants
  and 8.3 short names are judged correctly; by name only when the allowed folder
  does not exist. Segments ending in a dot or a space are denied (Windows strips
  them).
- Approvals are bound to the tool definition the person was shown; every
  `request_state` is consumed, also when the retry is denied; after a blocking
  approval the tool and the policy are checked again, and a change while the
  person decided gives the new status `approval_stale`. The web approval page
  refuses answers after the deadline.
- Every audit entry starts with `prev`, the sha256 of the line before it
  (chained across rotated files). Writes take a cross-process lock
  (`audit.jsonl.lock`) so several gateways can share one log. `policy suggest`
  and other readers ignore the new field.

### Added (Phase 3)
- `sql.mode: allowlist`: SELECT only, and only constructs and functions known to
  be safe (`policy/sql_catalog.py`), plus `allow_functions`; the denylist still
  runs as a backstop. The shipped policies and the `sqlite` / `postgres`
  templates use it. `denylist` stays the default.
- `veto-mcp audit verify [--audit-log PATH] [--json]`: walks the chain from the
  oldest rotated file; exit 0 if intact, 1 if an entry was changed, removed or
  inserted. `veto-mcp doctor` runs the same check. A plain chain cannot detect
  a cut-off tail or a full rewrite (documented).
- Result rules: `results:` in gateway.yaml (`redact: [secrets, pii]`,
  `injection: flag | strip | block`) and a per-rule `result:` (`max_bytes`,
  `redact`, `injection`). Redaction masks token-shaped secrets, the gateway's
  configured secrets, emails, Luhn-valid card numbers, US SSNs and phone
  numbers. `strip` removes the offending lines and blocks if anything remains;
  `block` withholds the result and tells the agent the tool did run (status
  `result_blocked`). Result handling moved to `mcp_gateway/results.py`.

### Added (Phase 2: adoption-friendly policy workflow)
- `policy.mode` in `gateway.yaml` (env `MCP_GATEWAY__POLICY__MODE`):
  `enforce` (default), `audit-only` (forward every call, log the verdict it
  would have had with `mode` and `enforced: false`) and `dry-run` (forward
  nothing, tell the agent the verdict; `status: dry_run`). Checks other than
  the policy stay on in every mode. The mode is not settable in
  `policies.yaml`, so a hot-reloaded edit cannot switch enforcement off.
- `veto-mcp policy test FILE`: sample calls with expected verdicts (and
  optionally the deciding rule and check, and `repeat` for rate limits); exit
  status 1 on any failure.
- `veto-mcp policy explain TOOL [ARGS]`: the matched rule, every check run in
  order (passed, failed, not reached), the verdict and why. It runs the same
  code as the gateway (`PolicyEngine.explain`).
- `veto-mcp policy suggest`: a draft allowlist from the audit log (rotated
  files included). Safe tools get `allow` with inferred `paths` / `sql`
  rules; tools that run shell commands, write SQL, touch paths outside the
  project, or delete/send things get `require_approval` and a `# REVIEW`
  comment.
- Built-in policy templates `filesystem`, `github`, `postgres`, `sqlite`,
  `slack` and `fetch`, each with sample calls that CI checks:
  `veto-mcp init --template NAME[=SERVER]` and `veto-mcp policy templates`.
- `doctor` warns when the policy mode is not `enforce`; the gateway logs a
  warning at startup, and `gateway://status` shows `policy_mode`.

### Changed (Phase 2)
- The path rule denies a leading `~` (`~/.ssh/id_rsa`): it was read as a
  folder named `~` under the base dir, while servers such as
  server-filesystem expand it to the home folder.

### Added (Phase 1: zero-friction setup)
- The distribution is now `veto-mcp`, with a `veto-mcp` command, so
  `uvx veto-mcp` and `pipx run veto-mcp` work without a clone.
- Runs with no config: no servers, nothing callable, and a message telling
  the agent to run `veto-mcp init`. Config is looked up in the user's config
  folder (never the current directory); `MCP_GATEWAY_HOME` puts config, state
  and cache in one folder.
- `veto-mcp init`: imports servers from Claude Desktop, Claude Code, Cursor,
  VS Code, Windsurf, Zed and Cline into `gateway.yaml`, writes a starter
  policy (every server at `require_approval`), and offers to make the gateway
  the only MCP server in those clients. `--yes`, `--single-file`, `--client`,
  `--no-rewrite`, `--discover`.
- `veto-mcp install --client <name>` (`--print`, `--only`, `--scope`) and
  `veto-mcp undo` (`--list`). Every client file is backed up before it changes;
  an untouched file is restored byte for byte, an edited one gets only its
  server key back.
- `veto-mcp doctor` (`--json`): Python, config, each server's startup and
  handshake, the model, ports, file permissions, and ways around the gateway
  (other MCP servers in a client, client shell tools, shell-like servers).
- `veto-mcp migrate` and `veto-mcp models download|status`.
- Keyword (BM25) search until the embedding model is available; the model
  downloads in the background with progress in the log and search switches to
  semantic without a restart. Offline, search stays on keywords with a clear
  message.
- Single-file config: the policy as a `policies:` section of `gateway.yaml`.
- `npx -y veto-mcp`: an npm launcher (in `npm/veto-mcp`) that runs the Python
  package with uvx or pipx.

### Changed
- **Breaking:** the `mcp-gateway` command is gone; it is `veto-mcp` now.
  Client configs that ran `mcp-gateway` must be updated (`veto-mcp install
  --client <name>` does it); `python -m mcp_gateway` is unchanged.
- `search.allow_download` defaults to `true` (it was `false`, and a missing
  model stopped the gateway). The checkout's own `config/gateway.yaml` still
  sets it to `false`.
- With a `gateway.yaml` but no policy anywhere, every call needs approval
  (it was a startup error). With no servers, nothing can be called.
- `audit.path` defaults to `logs/audit.jsonl` next to `gateway.yaml` (it was
  `../logs/audit.jsonl`); the checkout's config sets the old path explicitly.
- The Docker image names its config with `MCP_GATEWAY_CONFIG` and its
  entrypoint is `veto-mcp`.

### Security
- The injection scan now reads text as the model will: hidden characters are
  removed, control characters count as spaces and full-width letters are
  folded before matching. Previously a phrase split by zero-width characters
  was not flagged, and the cleaner then delivered it intact.
- Every string in a tool's input schema is cleaned and scanned (`enum`,
  `default`, `examples`, `$comment`, not only `description` and `title`).
  Arguments are still validated against the schema as the server sent it, and
  defaults are still filled from it, so nothing sent downstream is rewritten.
- Tool definitions that cannot be cleaned are refused and audited
  (`tool.rejected`): schemas nested deeper than 12 levels and keys with hidden
  or control characters, alongside the existing name and size checks.
- Results: embedded text resources, resource links and structured content are
  scanned, not only text blocks; terminal escapes, control characters, bidi
  overrides and Unicode tag characters are stripped.
- Rate limits: a call carrying a `request_state` the gateway did not issue for
  that exact call and session is counted. Previously any `request_state`
  skipped the limit on `allow` rules.

### Changed
- `.venv` is managed by uv (`uv sync --locked --extra dev`); `uv.lock` is the
  source of truth and `requirements.lock` is exported from it. Hashes for
  wheels that `requires-python >= 3.11` can never install are no longer
  listed. `filelock` moved from 4.2.9 to 4.2.10; no other pin changed.
- CI also runs on Python 3.13.

### Tests
- A low-level hostile test server (`tests/servers/raw_server.py`) and tests for
  each threat-model claim that had none: binary blocks in oversized results,
  DNS rebinding on the HTTP endpoint, the approval page's headers, invalid
  downstream schemas, dropped downstream `_meta`, lockfile integrity, and a
  clean stdout in HTTP mode.

## [0.1.0] - 2026-11-09

First usable release: the gateway enforces policy, asks for approvals and
audits every call.

### Added
- Phase 5: semantic tool search (`index.py`): BGE embeddings via FastEmbed,
  loaded once from `.cache/models`, query/passage encoders, cosine ranking,
  `min_score` "no good match", incremental re-indexing on `tools/list_changed`.
  Evaluation set of 45 queries over 35 tools (`evals/`), bge-small vs bge-base
  comparison with latency and memory (`docs/search-eval.md`). Default:
  bge-base with BGE's query instruction, `min_score: 0.45`.
- Phase 6: the agent-facing MCP server (`server.py`) with `search_tools` and
  `call_tool`: schema validation and default filling before the policy, MCP
  tool errors with correlation ids, a `gateway://status` resource. The CLI now
  serves by default (stdio, or Streamable HTTP per `serve:`).
- Phase 7: the policy engine (`policy/`): default deny, exact-over-wildcard
  matching, argument rules, a sqlglot SQL rule with a whole-tree walk, a path
  rule (realpath, `..`, encodings, Unicode, Windows tricks), sliding-window
  rate limits per tool or session, hot reload that keeps the last valid policy.
- Phase 8: approvals (`approval.py`, `approval_web.py`): MCP elicitation
  (2026-07-28 multi-round-trip and legacy back-channel), terminal, and a
  localhost page; timeouts deny; approvals are bound to the exact call.
- Phase 9: JSON Lines audit log (`audit.py`) with redaction, rotation, a
  `forward` entry before every downstream call, correlation ids in logs, and
  in-memory metrics.
- Phase 10: untrusted-text handling (`sanitize.py`), tool-definition pinning,
  size limits, bearer-token auth and loopback default for HTTP,
  `make audit-deps` (pip-audit), `docs/threat-model.md`, `SECURITY.md` process.
- Phase 11: policy bypass corpus, approval/audit/index/server suites, a real
  stdio end-to-end test, a search-accuracy regression test, `make coverage`
  (85% gate on `policy/` and `server.py`).
- Phase 12: `docs/agents.md` (Claude Code, Claude Desktop, LangGraph, HTTP),
  20 agent requests and `evals/agent_flow_report.py` to score a real run.
- Phase 13: README quickstart, architecture, configuration, policies,
  limitations docs; example configs in `examples/configs/`; CONTRIBUTING.md.
- Phase 14: version 0.1.0, Dockerfile (non-root, model baked in), release
  workflow (tag check, build, clean-environment smoke test, GitHub release,
  optional PyPI trusted publishing).
- Dependencies: `jsonschema`, `starlette`, `uvicorn`, `anyio` declared directly
  (already used through `mcp`); dev: `pytest-cov`, `pip-audit`,
  `types-jsonschema`.

## [0.0.1]

### Added
- Phase 0: project skeleton, project-local `.venv`, hashed `requirements.lock`,
  MCP Inspector in `node_modules`, model cache in `.cache/models`.
- Phase 1: ruff, mypy (strict), pytest (asyncio auto), Makefile / `make.ps1`,
  pre-commit hooks, GitHub Actions CI.
- Phase 2: example downstream servers `examples/weather_server.py`,
  `examples/sqlite_server.py` and `examples/file_server.py` (stdio or
  `--http`), verified in the MCP Inspector.
- Phase 3: typed, validated `gateway.yaml` and `policies.yaml` schemas with
  readable startup errors, `${VAR}` interpolation, `MCP_GATEWAY_*` settings and
  `MCP_GATEWAY__<PATH>` overrides, secret masking in config dumps and logs.
  New CLI flags: `--config`, `--policies`, `--log-level`, `--check`.
- Phase 4: `DownstreamManager`: one long-lived session per downstream server
  (stdio and Streamable HTTP), `server.tool` namespacing, connect/call/list
  timeouts, crash detection and restart with exponential backoff,
  `tools/list_changed` refresh. New CLI flag: `--list-tools`.
- Dependencies: `pyyaml` and `httpx2` declared directly; `types-pyyaml` (dev).

[Unreleased]: https://github.com/vinayak533/mcp-gateway/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/vinayak533/mcp-gateway/compare/v0.0.1...v0.1.0
[0.0.1]: https://github.com/vinayak533/mcp-gateway/releases/tag/v0.0.1
