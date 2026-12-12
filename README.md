# MCP Gateway Guard

[![PyPI](https://img.shields.io/pypi/v/mcp-gateway-guard.svg)](https://pypi.org/project/mcp-gateway-guard/)
[![npm](https://img.shields.io/npm/v/mcp-gateway-guard.svg)](https://www.npmjs.com/package/mcp-gateway-guard)
[![CI](https://github.com/vinayak533/mcp-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/vinayak533/mcp-gateway/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

<!-- The MCP Registry checks this line on PyPI to verify ownership (server.json):
mcp-name: io.github.vinayak533/mcp-gateway-guard
-->

**A security guard for AI assistants.** It checks every action an AI assistant
tries to take on your computer, blocks the dangerous ones, asks you about the
risky ones, and keeps a record of all of them.

<!-- DEMO GIF SLOT (ROADMAP.md task 1.2). Once docs/demo/demo.gif is recorded
(docs/demo/README.md), replace this whole comment with:
![A denied .env read, a denied DROP TABLE, an approved write, audit verify](docs/demo/demo.gif)
-->

## What problem does it solve?

AI assistants such as Claude, Cursor or ChatGPT can do more than chat. Through
a standard called **MCP** (Model Context Protocol) they can use *tools*: read
and write your files, query a database, open GitHub issues, send messages.

That is useful, but an assistant does what it is told, and not only by you.
A sentence hidden in a web page or a document it reads can tell it to send
your passwords somewhere or delete a database table
([how such attacks work](docs/threat-model.md#attackers)).

MCP Gateway Guard sits between the assistant and its tools, like a guard at a
door. Every request passes through it:

```mermaid
flowchart LR
    A["AI assistant<br/>(Claude Code, Claude Desktop,<br/>Cursor, LangGraph, ...)"] -- "every request" --> G
    subgraph G["MCP Gateway Guard"]
        direction TB
        S["finds the right tool"] --- P["checks your rules<br/>(blocked unless allowed)"] --- H["asks you when needed"] --- L["writes it in the log"]
    end
    G -- "allowed requests only" --> D1["files"]
    G --> D2["database"]
    G --> D3["GitHub"]
    G --> D4["...any MCP tool"]
```

## What it does

- **Blocks anything you have not allowed.** Rules are short text files you can
  read. They can allow read-only database queries, keep the assistant inside
  one folder, and always refuse secret files such as `.env` and private keys.
  519 known tricks for getting around such rules are re-tested on every change
  ([bypass corpus](bypass-corpus/README.md)).
- **Asks a person before risky actions.** You approve or refuse in the
  assistant's own window, in a terminal, or on a page in your browser.
- **Keeps a tamper-evident record.** Every request is logged, with passwords
  and keys blanked out. Each entry is chained to the one before, so
  `audit verify` notices if anything was changed or deleted.
- **Uses no AI to decide.** Whether a request is allowed is decided by your
  rules alone, so the result is predictable. `policy explain` shows which rule
  decided and why ([policies](docs/policies.md#policy-explain)).
- **Keeps the assistant focused.** Instead of hundreds of tools, the assistant
  sees two: `search_tools` finds the right one (with a small search model that
  runs on your own computer) and `call_tool` uses it.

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

Two files control the gateway. A complete `gateway.yaml` can be five lines.
Without a policy file, every call asks for approval:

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

Resources and prompts pass through the same policy, cleaning and audit as tools.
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

## What's in this repository

| Folder | What you will find there |
| --- | --- |
| [`docs/`](docs) | **all the guides**: setup, rules, security, measurements ([index](docs/README.md)) |
| [`examples/`](examples) | ready-to-copy setups for assistants and agents, and small servers to try it on |
| [`src/mcp_gateway/`](src/mcp_gateway) | the program itself; [`policy/`](src/mcp_gateway/policy) holds the rule checking |
| [`config/`](config) | the settings used when running from this folder |
| [`tests/`](tests) | automated checks that run on every change |
| [`bypass-corpus/`](bypass-corpus) | known attacks the firewall must keep blocking |
| [`evals/`](evals) | measurements of search accuracy, speed, and a real agent trial |
| [`scripts/`](scripts) | helpers for people working on the project |
| [`deploy/helm/`](deploy/helm/mcp-gateway-guard) | running it on Kubernetes |
| [`actions/policy-test/`](actions/policy-test) | a GitHub Action that tests your rules in your own repository |
| [`npm/`](npm/mcp-gateway-guard) | the small npm package behind `npx mcp-gateway-guard` |
| [`.github/`](.github) | the automatic checks and release steps GitHub runs |

The files at the top level are the installers (`install.sh`, `install.ps1`),
the project's packaging and tool settings, and these documents:

| File | What it is |
| --- | --- |
| [CHANGELOG.md](CHANGELOG.md) | what changed in each version |
| [ROADMAP.md](ROADMAP.md) | what is planned next |
| [CONTRIBUTING.md](CONTRIBUTING.md) | how to propose a change |
| [SECURITY.md](SECURITY.md) | how to report a vulnerability |
| [LICENSE](LICENSE) | the MIT license |

## Documentation

| | |
| --- | --- |
| [Setup](docs/setup.md) | install, `init`, `install`, `undo`, `doctor`, troubleshooting |
| [Agents and clients](docs/agents.md) | Claude Code, Claude Desktop, LangGraph, Streamable HTTP |
| [Configuration](docs/configuration.md) | every setting in `gateway.yaml` |
| [Policies](docs/policies.md) | rules, recipes, templates, testing a policy |
| [Threat model](docs/threat-model.md) | what is protected, from whom, and how |
| [Limitations](docs/limitations.md) | what the gateway does not do |
| [All documents](docs/README.md) | operations, architecture, comparison, measurements, design notes |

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
