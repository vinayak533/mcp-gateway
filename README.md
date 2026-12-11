# MCP Gateway Guard

[![PyPI](https://img.shields.io/pypi/v/mcp-gateway-guard.svg)](https://pypi.org/project/mcp-gateway-guard/)
[![npm](https://img.shields.io/npm/v/mcp-gateway-guard.svg)](https://www.npmjs.com/package/mcp-gateway-guard)
[![CI](https://github.com/vinayak533/mcp-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/vinayak533/mcp-gateway/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

<!-- The MCP Registry checks this line on PyPI to verify ownership (server.json):
mcp-name: io.github.vinayak533/mcp-gateway-guard
-->

An AI agent can call any tool its MCP servers expose, with any arguments, and
text planted in a web page or a file can tell it to read `.env` or drop a table
([threat model](docs/threat-model.md#attackers)). MCP Gateway Guard is a local
security gateway between the agent and those servers: every tool call is
checked, approved when needed, and recorded.

<!-- DEMO GIF SLOT (ROADMAP.md task 1.2). Once docs/demo/demo.gif is recorded
(docs/demo/README.md), replace this whole comment with:
![A denied .env read, a denied DROP TABLE, an approved write, audit verify](docs/demo/demo.gif)
-->

- **Default deny, decided on the arguments.** SQL statement allowlists, path
  sandboxes that refuse `.env` and keys, argument limits. 519 known bypass
  payloads are re-checked on every commit ([bypass corpus](bypass-corpus/README.md)).
- **No language model in any allow/deny decision.** Rules are YAML, and
  `policy explain` shows which rule and check decide a call
  ([policies](docs/policies.md#policy-explain)).
- **A person approves risky calls; every call is logged.** Approval in the
  agent's own UI, a terminal or a localhost page, and a hash-chained audit log
  that `audit verify` checks ([approval](docs/configuration.md#approval),
  [audit](docs/configuration.md#audit)).

**Status:** v0.2.0, alpha. The MCP tools, config files, CLI and audit format
follow [semantic versioning](docs/versioning.md), but while the version is 0.x
a minor release may break them (announced in the changelog). Python imports and
message wording are not covered. Known gaps: [limitations](docs/limitations.md).

## Installation

**macOS and Linux**

```bash
curl -LsSf https://raw.githubusercontent.com/vinayak533/mcp-gateway/main/install.sh | sh
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/vinayak533/mcp-gateway/main/install.ps1 | iex
```

The installer sets up [uv](https://docs.astral.sh/uv/) if needed (uv provides
Python 3.11+ when the system has none), installs the gateway in an isolated
environment, downloads the search model, then runs `mcp-gateway-guard init` and
`mcp-gateway-guard doctor`. Installer options are documented in
[docs/setup.md](docs/setup.md#installer-options).

Prefer a package manager? Any of these works:

```bash
uv tool install mcp-gateway-guard      # or: pipx install mcp-gateway-guard
uvx mcp-gateway-guard init             # run without installing
npx -y mcp-gateway-guard init          # for clients that only launch npm packages
```

## Quick start

From the project whose MCP servers you want to protect:

```bash
mcp-gateway-guard init      # move your clients' MCP servers behind the gateway
mcp-gateway-guard doctor    # check the setup and start each server once
```

`init` finds the MCP configurations of Claude Desktop, Claude Code, Cursor,
VS Code, Windsurf, Zed and Cline, imports their servers into `gateway.yaml`,
writes a starter `policies.yaml` in which **every call needs your approval**, and
offers to make the gateway the only MCP server in each client. Every client file
is backed up first, and `mcp-gateway-guard undo` restores them.

Restart your MCP client. It now sees `search_tools` and `call_tool`.

## How it works

- **Tool search.** The agent sees two tools instead of hundreds: `search_tools`
  finds the right ones with local embeddings (`BAAI/bge-base-en-v1.5`, CPU), and
  `call_tool` runs one.
- **Policy firewall.** Deterministic, default-deny rules: SQL statement
  allowlists, path sandboxes with secret-file protection, argument limits, rate
  limits. No language model is in the security path.
- **Human approval.** Risky calls wait for a person, in the agent's own UI, a
  terminal, or a localhost page.
- **Audit log.** Every call is recorded as a hash-chained JSON line, with secrets
  redacted.
- **Resources and prompts** pass through the same policy, cleaning and audit as tools.

```mermaid
flowchart LR
    A["Agent<br/>(Claude Code, Claude Desktop,<br/>Cursor, LangGraph, ...)"] -- "search_tools<br/>call_tool" --> G
    subgraph G["mcp-gateway-guard"]
        direction TB
        S["tool search"] --- P["policy firewall<br/>(default deny)"] --- H["human approval"] --- L["audit log"]
    end
    G -- "allowed calls only" --> D1["filesystem"]
    G --> D2["database"]
    G --> D3["GitHub"]
    G --> D4["...any MCP server"]
```

## Example: an existing project

A project whose `.mcp.json` gives Claude Code the official filesystem server:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

Apply the built-in filesystem policy while importing it:

```bash
mcp-gateway-guard init --template filesystem
```

Reads inside the project now run, writes wait for approval, and secrets such as
`.env`, private keys and `.git` are refused. Check any decision without an agent:

```text
$ mcp-gateway-guard policy explain filesystem.read_text_file path=$PWD/.env
verdict    DENY
reason     '.env' is off-limits (denied name '.env')

$ mcp-gateway-guard policy explain filesystem.write_file path=$PWD/src/new.py content=x
verdict    REQUIRE APPROVAL (a person must say yes to each call)
reason     Changes files in the project.
```

Built-in templates cover `filesystem`, `github`, `postgres`, `sqlite`, `slack`,
`fetch`, `memory`, `brave-search`, `playwright`, `notion`, `stripe`, `gitlab`,
`google-drive`, `aws` and `atlassian` (Jira and Confluence). For other servers, write rules in `policies.yaml`
([docs/policies.md](docs/policies.md)), or draft them from real traffic with
`mcp-gateway-guard policy suggest`.

## Configuration

A complete `gateway.yaml` can be five lines. Without a policy file, every call
asks for approval:

```yaml
version: 1
servers:
  - name: notes
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/home/me/notes"]
```

A policy that lets one tool run read-only SQL and asks before anything else:

```yaml
version: 1
rules:
  - tool: db.run_query
    decision: allow
    sql: {argument: sql, allowed_statements: [select], dialect: postgres}
  - tool: db.*
    decision: require_approval
```

| File | Reference |
| --- | --- |
| `gateway.yaml`: servers, search, approval, audit, limits, transport | [docs/configuration.md](docs/configuration.md) |
| `policies.yaml`: firewall rules, templates, resources and prompts | [docs/policies.md](docs/policies.md) |

## How the agent uses it

| Tool | Behavior |
| --- | --- |
| `search_tools(query, limit)` | Returns the best-matching downstream tools with their input schemas and whether a call needs approval. Tools the policy denies are never shown. |
| `call_tool(tool, arguments)` | Validates arguments against the tool's schema, applies the policy, asks for approval if required, forwards the call, and returns the result, size-limited and checked for prompt injection. A denial names the rule that refused it. |

The gateway answers its client immediately and connects downstream servers in the
background, so a slow first `npx` download never makes the client give up on it.

## Tested with real agents

- **Claude Code**, 20 everyday requests: 20/20 handled as expected over HTTP
  (search, multi-step SQL, approvals, refused deletes, path escapes, oversized
  input). See [docs/agent-trial.md](docs/agent-trial.md).
- **The official MCP SDK client** against `server-everything` and
  `server-filesystem` behind the gateway: images, structured output, progress
  notifications, paginated resources, templates, prompts and concurrent calls.
- **2475 automated test cases** from 825 test functions, counted with
  `pytest --collect-only -q`. They include 55 Hypothesis property tests and
  fuzzers, the 519 cases of the bypass corpus, and invariant checks
  ([how they are counted](docs/testing.md#how-many-tests)).

| Search and performance (CPU only) | |
| --- | --- |
| top-3 search accuracy, 45 queries over 35 tools | 95.6% |
| the same queries among 1,000 tools ([what was tried](docs/search-at-scale.md)) | 75.6% |
| `search_tools` latency, p50 at 1,000 tools | 22 ms |
| keyword search before the model is downloaded, p50 at 1,000 tools | 1.3 ms |

Method and full results: [docs/search-eval.md](docs/search-eval.md) and
[docs/benchmarks.md](docs/benchmarks.md).

## Documentation

| | |
| --- | --- |
| [Setup](docs/setup.md) | install, `init`, `install`, `undo`, `doctor`, troubleshooting |
| [Agents and clients](docs/agents.md) | Claude Code, Claude Desktop, LangGraph, Streamable HTTP |
| [Configuration](docs/configuration.md) | every setting in `gateway.yaml` |
| [Policies](docs/policies.md) | rules, recipes, templates, testing a policy |
| [Operations](docs/operations.md) | health, HTTP endpoints, OpenTelemetry, logs |
| [Architecture](docs/architecture.md) | components and the request flow |
| [Threat model](docs/threat-model.md) | what is protected, from whom, and how |
| [Limitations](docs/limitations.md) | what the gateway does not do |
| [How it compares](docs/comparison.md) | other MCP gateways, with sources, and when to choose one instead |

The gateway is one security layer. Keep least privilege on the servers behind it
as well.

## Development

```bash
git clone https://github.com/vinayak533/mcp-gateway.git
cd mcp-gateway
make setup        # Windows: .\make.ps1 setup
make check        # lint, type-check, test
```

`make setup` creates a project-local `.venv` from `uv.lock` and downloads the
models into `.cache/models`; nothing is installed outside the folder. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and [SECURITY.md](SECURITY.md)
to report a vulnerability.

## License

[MIT](LICENSE)
