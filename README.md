# MCP Security Gateway

A local MCP gateway that sits between an AI agent and downstream MCP servers.

- **Tool search**: `BAAI/bge-base-en-v1.5` (via FastEmbed) finds the right tools, so the model only sees a few.
- **Policy firewall**: deterministic, default-deny rules check every call. No LLM in the security path.
- **Approvals and audit**: risky calls need human approval, and every call is logged.

> Status: **pre-release, Phases 0 to 4 done**: foundation, quality gates, example
> servers, configuration, and the downstream connection manager.
> **The gateway does not enforce anything yet.** `policies.yaml` is validated at
> startup but its rules are only enforced from Phase 7, and there is no
> agent-facing server until Phase 6. See [implementation.md](implementation.md).

## Everything stays inside this folder

| What | Where |
| --- | --- |
| Python packages | `./.venv` |
| Node tools (MCP Inspector) | `./node_modules` |
| Model weights | `./.cache/models` |
| pip / uv / npm download caches | `./.cache/{pip,uv,npm}` |

## Setup

Requires Python 3.11+ and Node 18+.

Linux / macOS:

```bash
make setup
```

Windows (PowerShell, no `make` needed):

```powershell
.\make.ps1 setup
```

`setup` creates `.venv`, installs the exact hashed versions from `requirements.lock`,
installs the package in editable mode, installs the MCP Inspector into `node_modules`,
and installs the git pre-commit hooks.

## Example downstream servers

Three small MCP servers in `examples/` give the gateway something real to talk to.
Each runs over stdio by default, or Streamable HTTP with `--http --port N`.

| Server | Tools | Used for |
| --- | --- | --- |
| `weather_server.py` | `get_weather`, `get_forecast` | basic routing (fake, deterministic data) |
| `sqlite_server.py` | `list_tables`, `describe_table`, `run_query`, `add_note`, `delete_note` | SQL policy testing; `run_query` runs *any* single statement on purpose |
| `file_server.py` | `list_directory`, `read_file`, `write_file` | path policy testing; confined to its own root |

Their data lives in `.cache/examples/` (git-ignored) unless `SQLITE_DB_PATH` /
`FILE_SERVER_ROOT` say otherwise. Open one in the Inspector with
`make inspect-example EXAMPLE=sqlite` (Windows: `.\make.ps1 inspect-example -Example sqlite`).

## Configuration

- [`config/gateway.yaml`](config/gateway.yaml): the downstream servers (stdio or
  Streamable HTTP), timeouts, and restart policy. The comments in the file document
  every key.
- [`config/policies.yaml`](config/policies.yaml): firewall rules (default deny).

Both are validated strictly at startup. A bad file stops the gateway with a
readable report, never a stack trace mid-run:

```text
mcp-gateway: invalid configuration in config/gateway.yaml (2 problems):
  - servers[0] (weather).comand: unknown key (did you mean 'command'?)
  - servers[0] (weather).command: Field required
```

| Environment variable | Effect |
| --- | --- |
| `MCP_GATEWAY_CONFIG`, `MCP_GATEWAY_POLICIES` | paths to the two files |
| `MCP_GATEWAY_LOG_LEVEL` | `DEBUG` ... `CRITICAL` (default `INFO`) |
| `MCP_GATEWAY__<KEY>__<KEY>` | override a `gateway.yaml` value, e.g. `MCP_GATEWAY__SERVERS__WEATHER__ENABLED=false` |
| `${VAR}` / `${VAR:-default}` in `gateway.yaml` | read secrets from the environment instead of the file |

`policies.yaml` has no environment overrides, so an environment variable cannot
loosen the firewall. Secret values (`env`, `headers`) are never logged or shown
in error messages.

A stdio downstream server does **not** inherit the gateway's environment: it
gets a minimal safe set (`PATH` and similar) plus its own `env:` entries.

## Everyday commands

| Task | Linux / macOS | Windows |
| --- | --- | --- |
| Lint + format check | `make lint` | `.\make.ps1 lint` |
| Auto-format | `make format` | `.\make.ps1 format` |
| Type-check (mypy strict) | `make typecheck` | `.\make.ps1 typecheck` |
| Tests | `make test` | `.\make.ps1 test` |
| All three gates | `make check` | `.\make.ps1 check` |
| Validate the config | `make check-config` | `.\make.ps1 check-config` |
| Connect downstream and list tools | `make list-tools` | `.\make.ps1 list-tools` |
| Run the gateway | `make run` | `.\make.ps1 run` |
| Open MCP Inspector | `make inspect` | `.\make.ps1 inspect` |
| Re-lock dependencies | `make lock` | `.\make.ps1 lock` |

## Updating dependencies

1. Edit the version ranges in `pyproject.toml`.
2. Run `make lock` to regenerate `requirements.lock` (a universal, hashed lockfile
   produced by the `uv` inside `.venv`, valid on Linux, macOS and Windows).
3. Run `make setup` and `make check`, then commit both files.
