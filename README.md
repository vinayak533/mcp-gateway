# MCP Security Gateway

[![CI](https://github.com/vinayak533/mcp-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/vinayak533/mcp-gateway/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A local MCP gateway that sits between an AI agent and your MCP servers.

- **Tool search.** The agent sees two tools instead of hundreds. `search_tools`
  finds the right ones with `BAAI/bge-base-en-v1.5` embeddings (FastEmbed, CPU);
  `call_tool` runs one.
- **Policy firewall.** Every call is checked by deterministic, default-deny
  rules: SQL statement allowlists, path sandboxes, argument limits, rate
  limits. No LLM in the security path.
- **Approvals and audit.** Risky calls wait for a person (in the agent's own UI,
  a terminal, or a localhost page). Every call is logged as JSON, with secrets
  redacted.

```mermaid
flowchart LR
    A["Agent<br/>(Claude Code, Claude Desktop,<br/>LangGraph, ...)"] -- "search_tools<br/>call_tool" --> G
    subgraph G["mcp-gateway"]
        direction TB
        S["semantic search"] --- P["policy firewall<br/>(default deny)"] --- H["human approval"] --- L["audit log"]
    end
    G -- "allowed calls only" --> D1["weather"]
    G --> D2["sqlite"]
    G --> D3["files"]
    G --> D4["...any MCP server"]
```

> **Status: 0.1.0, alpha.** Phases 0 to 14 of [the roadmap](docs/roadmap.md)
> are built and tested (369 tests; 95.6% top-3 search accuracy on the eval set).
> What it does **not** protect against is in [docs/limitations.md](docs/limitations.md).
> It is one security layer: keep least privilege on the servers behind it too.

## Quickstart: no clone, no config

Needs Python 3.11+ and [uv](https://docs.astral.sh/uv/) (or pipx).

```bash
uvx veto-mcp init      # import the MCP servers your clients already use
uvx veto-mcp doctor    # check the setup, each server, and ways around the gateway
```

`init` finds the MCP configs of Claude Desktop, Claude Code (`.mcp.json`),
Cursor, VS Code, Windsurf, Zed and Cline, copies their servers into
`gateway.yaml`, writes a starter `policies.yaml` in which **every call needs
your approval**, and offers to make the gateway the only MCP server in each of
those clients. Each client file is backed up first; `veto-mcp undo` puts it
back. `--yes` answers every question (for scripts); `--single-file` puts the
policy inside `gateway.yaml`. Restart the client and you are done.

To add the gateway to one client by hand:

```bash
uvx veto-mcp install --client claude-desktop          # or claude-code, cursor, vscode, windsurf, zed, cline
uvx veto-mcp install --client cursor --print          # only show the snippet
```

The same commands work as `pipx run veto-mcp ...`, and as `npx -y veto-mcp ...`
for clients that only launch npm packages (a small launcher that runs the
Python package with uvx or pipx; see [npm/veto-mcp](npm/veto-mcp)).

With no configuration at all, `uvx veto-mcp` still starts: no downstream
servers, nothing callable, and a message telling the agent to run `init`.
Search works from the first second: until the embedding model (about 200 MB)
has downloaded in the background, it matches keywords (BM25), and offline it
stays that way with a clear message. `veto-mcp models download` fetches the
model up front, with a progress bar.

A complete `gateway.yaml` can be five lines (with no policy file, every call
asks for approval):

```yaml
version: 1
servers:
  - name: notes
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/home/me/notes"]
```

> **Not on PyPI or npm yet.** Until the first release, run the same commands
> from a clone with `uvx --from . veto-mcp init` (or `.venv/bin/veto-mcp`).

## Developing from a clone (about 6 minutes, mostly downloads)

Requires Python 3.11+, [uv](https://docs.astral.sh/uv/), Node 18+ (for the MCP
Inspector), and git.

```bash
git clone https://github.com/vinayak533/mcp-gateway.git && cd mcp-gateway
make setup          # Windows: .\make.ps1 setup
```

`setup` creates `.venv` with `uv sync` (the exact hashed versions in
`uv.lock`), installs the MCP Inspector into `node_modules`, installs
git hooks, and downloads the two BGE models (about 275 MB; bge-small is only
for `make eval-search`) into `.cache/models`. Nothing is installed outside the
folder. A checkout uses `config/gateway.yaml` and `config/policies.yaml`, which
run three example servers.

```bash
make check-config   # validate config/gateway.yaml and config/policies.yaml
make list-tools     # start the three example servers and list their tools
make inspect        # open the gateway in the MCP Inspector
```

In the Inspector, call `search_tools` with `{"query": "read a text file"}`,
then `call_tool` with `{"tool": "files.read_file", "arguments": {"path": "hello.txt"}}`.
Try `{"tool": "sqlite.run_query", "arguments": {"sql": "DELETE FROM notes"}}`
to see the firewall deny it.

Clients, LangGraph and HTTP: [docs/agents.md](docs/agents.md). All setup
commands: [docs/setup.md](docs/setup.md).

## What the agent sees

| Tool | Does |
| --- | --- |
| `search_tools(query, limit)` | returns the best-matching downstream tools (name, description, input schema, whether a call needs approval). Tools the policy denies outright are never shown. |
| `call_tool(tool, arguments)` | validates the arguments against the tool's schema, applies the policy, asks for approval if needed, forwards the call, and returns the result (size-limited, flagged if it looks like a prompt injection). Denials are tool errors that name the rule. |

## Configuration

- `gateway.yaml`: downstream servers (stdio or Streamable HTTP), search,
  approval, audit, limits, how the agent connects. Only `servers` is needed.
  Reference: [docs/configuration.md](docs/configuration.md).
- `policies.yaml` (or a `policies:` section of `gateway.yaml`): the firewall
  rules. Guide: [docs/policies.md](docs/policies.md).

`init` writes both to your config folder (`%APPDATA%\mcp-gateway`,
`~/Library/Application Support/mcp-gateway`, `~/.config/mcp-gateway`); a clone
uses [`config/`](config). Both files carry `version: 1`; `veto-mcp migrate`
updates older ones.

A bad file stops the gateway with a readable report, never a stack trace:

```text
veto-mcp: invalid configuration in config/gateway.yaml (2 problems):
  - servers[0] (weather).comand: unknown key (did you mean 'command'?)
  - servers[0] (weather).command: Field required
```

## Measured, not assumed

| | bge-small | **bge-base** (default) |
| --- | --- | --- |
| top-1 / top-3 accuracy | 80.0% / 88.9% | **82.2% / 95.6%** |
| query latency p50 (CPU) | 6.8 ms | 18.5 ms |
| memory (model + index) | 207 MiB | 528 MiB |

45 queries over 35 tools (10 real, 25 realistic distractors), with BGE's query
instruction; full report in [docs/search-eval.md](docs/search-eval.md),
reproduce with `make eval-search`. A regression test keeps top-3 at 90% or more.

## Example downstream servers

| Server | Tools | Used for |
| --- | --- | --- |
| `examples/weather_server.py` | `get_weather`, `get_forecast` | basic routing (fake, deterministic data) |
| `examples/sqlite_server.py` | `list_tables`, `describe_table`, `run_query`, `add_note`, `delete_note` | SQL policy; `run_query` runs *any* statement on purpose |
| `examples/file_server.py` | `list_directory`, `read_file`, `write_file` | path policy; confined to its own root |

## Everyday commands

| Task | Linux / macOS | Windows |
| --- | --- | --- |
| Check the whole setup | `veto-mcp doctor` | `veto-mcp doctor` |
| Check a policy against sample calls | `veto-mcp policy test FILE` | `veto-mcp policy test FILE` |
| See why a call is allowed or denied | `veto-mcp policy explain TOOL key=value` | `veto-mcp policy explain TOOL key=value` |
| Draft a policy from the audit log | `veto-mcp policy suggest -o draft.yaml` | `veto-mcp policy suggest -o draft.yaml` |
| Lint, type-check, test | `make check` | `.\make.ps1 check` |
| Tests with the coverage gate | `make coverage` | `.\make.ps1 coverage` |
| Dependency vulnerability scan | `make audit-deps` | `.\make.ps1 audit-deps` |
| Search accuracy report | `make eval-search` | `.\make.ps1 eval-search` |
| Run the gateway (stdio) | `make run` | `.\make.ps1 run` |
| Open the Inspector | `make inspect` | `.\make.ps1 inspect` |
| Docker image | `make docker` | `.\make.ps1 docker` |
| Re-lock dependencies | `make lock` | `.\make.ps1 lock` |

## Project layout

```text
mcp-gateway/
├── src/mcp_gateway/        # the gateway package
│   ├── server.py           #   MCP server: search_tools / call_tool
│   ├── downstream.py       #   connections to downstream MCP servers
│   ├── index.py            #   semantic tool search (FastEmbed + BGE)
│   ├── policy/             #   default-deny firewall: SQL, paths, args, rate limits
│   ├── approval.py         #   human-in-the-loop approvals (+ approval_web.py)
│   ├── audit.py            #   JSON audit log with secret redaction
│   ├── sanitize.py         #   result size limits and injection flags
│   ├── config.py           #   typed configuration (pydantic)
│   ├── clients.py          #   reading and rewriting MCP client configs
│   ├── wizard.py           #   init / install / undo
│   ├── doctor.py           #   veto-mcp doctor
│   ├── migrate.py          #   schema versions
│   └── model_cache.py      #   lazy model download with progress
├── config/                 # the checkout's gateway.yaml and policies.yaml (examples)
├── npm/veto-mcp/           # `npx veto-mcp` launcher
├── examples/               # example downstream servers and client configs
├── tests/                  # unit, integration and end-to-end tests
├── evals/                  # search-accuracy and agent-flow evaluations
├── scripts/                # model download and venv helpers
├── docs/                   # architecture, configuration, policies, threat model
├── Makefile / make.ps1     # task runners (Linux/macOS / Windows)
└── Dockerfile
```

## Docs

| | |
| --- | --- |
| [architecture.md](docs/architecture.md) | components and the request flow |
| [setup.md](docs/setup.md) | init, install, undo, doctor, migrate, models |
| [configuration.md](docs/configuration.md) | every setting |
| [policies.md](docs/policies.md) | writing rules, with recipes |
| [agents.md](docs/agents.md) | Claude Code, Claude Desktop, LangGraph, HTTP |
| [threat-model.md](docs/threat-model.md) | what is protected, from whom, and how |
| [limitations.md](docs/limitations.md) | what it does not do |
| [search-eval.md](docs/search-eval.md) | search accuracy, latency, memory |
| [roadmap.md](docs/roadmap.md) | the phase-by-phase build plan and its exit checks |

## Contributing and license

Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Security reports:
[SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md).

Released under the [MIT License](LICENSE).
