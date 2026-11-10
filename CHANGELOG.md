# Changelog

All notable changes are recorded here. The project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
