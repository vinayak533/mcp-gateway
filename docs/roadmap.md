# MCP Security Gateway: Phase-by-Phase Build Plan

A local MCP gateway that sits between an AI agent and downstream MCP servers.

- **Tool search:** BAAI/bge-base-en-v1.5 (via FastEmbed) finds the right tools, so the model only sees a few.
- **Policy firewall:** deterministic, default-deny rules check every call. No LLM in the security path.
- **Approvals and audit:** risky calls need human approval, and every call is logged.

## Ground Rules (apply to every phase)

- [x] All dependencies live inside the project folder. Nothing is installed globally.
  - Python packages go in ./.venv
  - Node tools (MCP Inspector) go in ./node_modules via npm install --save-dev
  - Model weights are cached in ./.cache/models (pass cache_dir= to FastEmbed)
- [x] Pin every version (lockfile committed). No latest.
- [x] Never write to stdout except MCP protocol messages. Logs go to stderr or a file.
- [x] Default deny. A tool or action is blocked unless a rule allows it.
- [x] Be honest in docs. Say what the gateway protects against and what it does not.
- [ ] Every phase ends with its Exit check passing before the next one starts. (Phases 0 to 11, 13 and 14 pass; Phase 12's exit check needs a real agent run)

---

## Phase 0: Project Foundation

**Goal:** a clean, isolated, reproducible project.

- [x] Create the folder mcp-gateway/ and run git init
- [x] Create the virtual environment inside the project: python3 -m venv .venv
- [x] Activate it: source .venv/bin/activate (Windows: .venv\Scripts\activate)
- [x] Create pyproject.toml with project metadata and requires-python = ">=3.11"
- [x] Install runtime deps into .venv: mcp, fastembed, numpy, sqlglot, pydantic, pydantic-settings
- [x] Install dev deps into .venv: pytest, pytest-asyncio, ruff, mypy
- [x] Freeze exact versions into a lockfile (requirements.lock, or use uv / pip-tools)
- [x] Install MCP Inspector locally: npm init -y && npm install --save-dev @modelcontextprotocol/inspector
- [x] Create .gitignore (.venv/, .cache/, node_modules/, *.log, .env)
- [x] Create the source layout:

  ```text
  mcp-gateway/
  ├── pyproject.toml
  ├── requirements.lock
  ├── README.md
  ├── SECURITY.md
  ├── CHANGELOG.md
  ├── config/
  │   ├── gateway.yaml # downstream servers
  │   └── policies.yaml # firewall rules
  ├── src/mcp_gateway/
  │   ├── __init__.py
  │   ├── server.py # MCP server exposed to the agent
  │   ├── downstream.py # MCP client sessions to real servers
  │   ├── index.py # bge embeddings + tool search
  │   ├── policy/ # firewall engine + rule types
  │   ├── approval.py # human approval
  │   ├── audit.py # audit log
  │   ├── config.py # typed settings
  │   └── logging_setup.py
  ├── tests/
  ├── examples/
  │   └── weather_server.py # tiny downstream server for testing
  └── docs/
  ```

- [x] Set the model cache location: FASTEMBED_CACHE_PATH=./.cache/models (also pass cache_dir in code)

**Exit check:** which python points inside the project, pip list shows the pinned packages, and nothing was installed outside the folder.

---

## Phase 1: Tooling and Quality Gates

**Goal:** the safety net exists before any real code.

- [x] Configure ruff (lint and format) in pyproject.toml
- [x] Configure mypy in strict mode
- [x] Configure pytest with asyncio_mode = "auto"
- [x] Add a Makefile or justfile with lint, typecheck, test, run, inspect (Makefile for Linux/macOS, make.ps1 for Windows)
- [x] Add pre-commit hooks (ruff, mypy)
- [x] Add a CI workflow (GitHub Actions): lint, typecheck, tests on Linux and macOS, Python 3.11 and 3.12
- [x] Write a first trivial test so CI goes green

**Exit check:** make lint typecheck test passes locally and in CI.

---

## Phase 2: Test Downstream Server

**Goal:** a real MCP server to build against.

- [x] Write examples/weather_server.py using FastMCP with get_weather(city) (mcp 2.x renamed FastMCP to MCPServer; also get_forecast; deterministic fake data)
- [x] Add a second example server with a SQLite database (run_query, read and write tools) for policy testing (examples/sqlite_server.py: list_tables, describe_table, run_query, add_note, delete_note)
- [x] Add a third small server with file tools (read_file, write_file) for path-policy testing (examples/file_server.py, also list_directory; confined to its own root)
- [x] Verify each one in the Inspector: npx @modelcontextprotocol/inspector python examples/weather_server.py (verified with the Inspector CLI, `--cli ... --method tools/list|tools/call`; `make inspect-example EXAMPLE=sqlite` opens the UI)

**Exit check:** each example server's tools can be listed and called from the Inspector.

---

## Phase 3: Configuration System

**Goal:** everything configurable, typed, and validated.

- [x] Define pydantic models for gateway.yaml (list of downstream servers: name, command, args, env, transport)
- [x] Define pydantic models for policies.yaml (per-tool rules) (schema only; enforcement is Phase 7)
- [x] Load config with clear error messages on invalid input (all problems at once, path + server name, 'did you mean' for typos, duplicate YAML keys rejected)
- [x] Support environment-variable overrides (MCP_GATEWAY_CONFIG/POLICIES/LOG_LEVEL, MCP_GATEWAY__<PATH> overrides, ${VAR} interpolation; none for policies.yaml by design)
- [x] Never log secrets; redact env values in logs (SecretStr for env/headers, values never in error messages, log formatter masks known secrets)
- [x] Unit tests: valid config, invalid config, missing file (tests/test_config.py)

**Exit check:** a bad config fails at startup with a readable message, not a stack trace mid-run.

---

## Phase 4: Downstream Connection Manager

**Goal:** the gateway acts as an MCP client to the real servers.

- [x] Spawn or connect to each configured downstream server (stdio first, then streamable HTTP)
- [x] Run initialize and fetch each server's real tools/list (SDK auto-negotiates 2026-07-28 or the legacy handshake; paginated)
- [x] Keep sessions open, not reopened per call
- [x] Namespace tools as server.tool_name to avoid name collisions
- [x] Handle a downstream crash (detect, log, restart with backoff) (transport EOF, lost listen subscription, periodic probe)
- [x] Add timeouts on every downstream call (connect, call, tools/list)
- [x] Refresh the tool list when a server sends notifications/tools/list_changed (via subscriptions/listen on 2026-07-28 connections)
- [x] Unit and integration tests with the example servers (tests/test_downstream.py)

**Exit check:** the gateway lists tools from all three example servers and survives killing one of them.

---

## Phase 5: Semantic Tool Search (bge-base)

**Goal:** search_tools returns the right tools for a request.

- [x] Build ToolIndex: embed name + description + parameter names for every tool (also title and parameter descriptions; src/mcp_gateway/index.py)
- [x] Load BAAI/bge-base-en-v1.5 once at startup from the project-local cache (local_files_only; `make models` downloads)
- [x] Use query_embed for queries and embed for documents (passage_embed; the BGE query instruction was measured and kept)
- [x] Normalize vectors and rank by cosine similarity, return top-k with scores
- [x] Add a minimum-score threshold (return "no good match" instead of junk) (min_score 0.45, chosen from the eval)
- [x] Rebuild the index when the tool list changes (incremental: only new documents are embedded)
- [x] Build an evaluation set: 30+ requests with the expected tool, and measure top-1 and top-3 accuracy (45 queries, 35 tools incl. 25 distractors, 8 unrelated queries; evals/)
- [x] Compare bge-small and bge-base on that set and keep what the data supports (bge-base: 95.6% vs 88.9% top-3 with the prefix)
- [x] Measure embedding latency and memory use (docs/search-eval.md, one fresh process per model)

**Exit check:** target at least 90% top-3 accuracy on your eval set, and results are reported honestly in the docs.

---

## Phase 6: The Gateway MCP Server

**Goal:** the agent-facing server with two tools.

- [x] Build the server with the official mcp SDK (FastMCP) (MCPServer in mcp 2.x; src/mcp_gateway/server.py)
- [x] Tool search_tools(query, limit) returns matching tool names, descriptions, and input schemas (plus policy and score; structured output)
- [x] Tool call_tool(tool, arguments) forwards to the downstream server (policy hook added in Phase 7)
- [x] Write clear tool descriptions, because the model reads them (also server instructions)
- [x] Validate arguments against the downstream tool's inputSchema before forwarding (jsonschema; schema defaults filled before the policy)
- [x] Return errors as MCP tool errors (isError) with helpful messages, not crashes (with correlation ids)
- [x] Enforce that call_tool only runs tools that exist in the registry
- [x] Keep stdout clean, log to stderr

**Exit check:** in the Inspector, search then call works end to end for all three example servers.

---

## Phase 7: Policy Engine (the Firewall)

**Goal:** deterministic, default-deny checks on every call.

- [x] Define decisions: allow, deny, require_approval
- [x] Default decision is deny for any tool without a rule (such tools are also hidden from search)
- [x] SQL rule: parse with sqlglot, allow only SELECT, reject multi-statement input and comment tricks (whole-tree walk catches writes inside CTEs; dangerous functions denied)
- [x] Path rule: resolve with os.path.realpath, allow only inside configured directories, block .. and symlink escapes
- [x] Argument rules: allowlists, max lengths, regexes, and numeric limits per tool
- [x] Rate limits: per tool and per session
- [x] Rules are loaded from policies.yaml and hot-reloadable (an invalid edit keeps the last valid policy)
- [x] Every decision records which rule matched (and which check decided)
- [x] Write tests for bypass attempts: SQL comments, case tricks, encoded paths, unicode lookalikes, very long inputs (tests/test_policy.py; symlink cases skip on Windows without Developer Mode)
- [x] Document the limits: this is one layer, and the downstream DB should also use a read-only role (docs/policies.md, docs/limitations.md)

**Exit check:** all bypass tests pass, and a tool with no rule is blocked.

---

## Phase 8: Human Approval

**Goal:** risky actions wait for a person.

- [x] Define an Approver interface so the method is swappable
- [x] Implement MCP elicitation as the primary method (asks the client UI) (2026-07-28 input_required round trip and the legacy back-channel)
- [x] Implement a terminal prompt fallback for local development (/dev/tty or CONIN$, never stdio)
- [x] Optional: a small localhost approval page or notification (approval_web.py)
- [x] Add an approval timeout (no answer means deny)
- [x] Show the user exactly what will run, with arguments, before they decide (and the approval is bound to that exact call)
- [x] Never block the event loop while waiting
- [x] Tests with a fake approver (approve, reject, timeout)

**Exit check:** a require_approval call pauses, runs only on approval, and is denied on rejection or timeout.

---

## Phase 9: Audit Logging and Observability

**Goal:** know exactly what happened.

- [x] Write structured JSON audit entries: timestamp, tool, redacted arguments, decision, rule, approver, duration, result status
- [x] Redact secrets and long payloads
- [x] Rotate log files
- [x] Add a correlation ID per request (in the audit entry, every log line, and the result _meta)
- [x] Optional: add basic metrics (calls, denies, latency) (gateway://status resource)
- [x] Test that blocked calls are always logged (and nothing is forwarded if the audit log cannot be written)

**Exit check:** every allowed, denied, and approved call appears in the audit log.

---

## Phase 10: Security Hardening

**Goal:** treat the gateway itself as an attack target.

- [x] Write docs/threat-model.md (what is protected, who the attacker is, what is out of scope)
- [x] Treat tool descriptions and results from downstream servers as untrusted (prompt-injection risk) (sanitize, flag, pin definitions, drop downstream _meta)
- [x] Limit the size of arguments and results
- [x] Run downstream servers with least privilege (limited env, working directory)
- [x] For HTTP transport: require authentication, bind to localhost by default
- [x] Scan dependencies (pip-audit) (make audit-deps; no known vulnerabilities at 0.1.0; CI job)
- [x] Add SECURITY.md with a vulnerability reporting process
- [x] Review and test fail-closed behavior: any internal error results in a deny

**Exit check:** the threat model is written and each listed threat has a mitigation or a documented limit.

---

## Phase 11: Test Suite

**Goal:** confidence at every layer.

- [x] Unit tests: config, index, policy, approval, audit
- [x] Integration tests: gateway plus real example servers (tests/test_server.py, also hostile test servers)
- [x] End-to-end test using an MCP client against the gateway (tests/test_e2e.py: the real process over stdio with the real model)
- [x] Search-accuracy regression test (fails if accuracy drops below a threshold)
- [x] Policy bypass test corpus
- [x] Target at least 85% coverage on policy/ and server.py (make coverage gates it)

**Exit check:** the full suite is green in CI.

---

## Phase 12: Connect the Agent

**Goal:** a real agent uses the gateway.

- [x] Verify everything in the Inspector first: npx @modelcontextprotocol/inspector python -m mcp_gateway (verified with the Inspector CLI: tools/list, search, an allowed call, a denied call)
- [ ] Connect Claude Desktop or Claude Code (add the gateway as an MCP server) (configs and steps ready in docs/agents.md and examples/configs/; a person has to add it to their client)
- [ ] Connect your own agent (for a LangGraph agent, use langchain-mcp-adapters) (snippet in docs/agents.md; not run here)
- [x] Add the system-prompt instruction: call search_tools first, then call_tool (server instructions + docs/agents.md)
- [ ] Test with 20 realistic requests and record how often the agent follows the two-step flow (requests in evals/agent_requests.yaml, scoring in evals/agent_flow_report.py; needs a real LLM run)
- [x] Test blocked and approval-required requests from the agent's side (scripted MCP client in tests/test_e2e.py; a real-LLM run is still to do)

**Exit check:** the agent completes a task through the gateway, and a risky task is blocked or approved correctly.

---

## Phase 13: Documentation

**Goal:** someone else can install, use, and trust it.

- [x] README.md: what it is, why, a quickstart under 5 minutes, and an architecture diagram
- [x] docs/configuration.md: every setting explained
- [x] docs/policies.md: how to write rules, with examples
- [x] docs/architecture.md: components and the request flow
- [x] docs/limitations.md: honest list of what it does not protect against
- [x] Example configs in examples/ (examples/configs/, validated by tests)
- [x] CHANGELOG.md and CONTRIBUTING.md

**Exit check:** a fresh clone can follow the README and have it running, with no steps missing.

---

## Phase 14: Packaging and Release

**Goal:** easy to install and run.

- [x] Make the package installable with a console entry point: mcp-gateway
- [x] Add a Dockerfile (non-root user, model pre-downloaded into the image) (written; not built here (no Docker available))
- [ ] Version with semantic versioning, tag a v0.1.0 release (version is 0.1.0; tag after merging to main)
- [ ] Publish to PyPI (optional) (the release workflow can, behind PUBLISH_TO_PYPI)
- [x] Add a release workflow in CI

**Exit check:** pip install . in a clean environment works and mcp-gateway --help runs.

## Definition of "Done" (Quality Bar)

- [x] Typed (mypy strict), linted, formatted, tested, and CI-gated (CI workflow on GitHub Actions)
- [ ] No global installs. A fresh clone plus make setup reproduces everything
- [x] Fails closed on any error
- [x] Clean MCP protocol behavior (handshake, notifications, errors) (tested on 2026-07-28 and the legacy handshake)
- [x] Measured search accuracy and latency, published in the docs
- [x] Threat model and limitations written honestly
- [x] Clear logs, clear error messages, clear docs

## Suggested Order of Work

1. Phases 0 to 2, foundation and test servers
1. Phases 3 to 6, a working gateway with no safety yet
1. Phases 7 to 9, firewall, approval, audit
1. Phases 10 to 11, hardening and tests
1. Phases 12 to 14, connect the agent, document, release
