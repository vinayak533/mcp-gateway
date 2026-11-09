# MCP Security Gateway

A local MCP gateway that sits between an AI agent and downstream MCP servers.

- **Tool search**: `BAAI/bge-base-en-v1.5` (via FastEmbed) finds the right tools, so the model only sees a few.
- **Policy firewall**: deterministic, default-deny rules check every call. No LLM in the security path.
- **Approvals and audit**: risky calls need human approval, and every call is logged.

> Status: **pre-release, Phases 0 and 1 done** (foundation and quality gates).
> The gateway does not enforce anything yet. See [implementation.md](implementation.md) for the plan.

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

## Everyday commands

| Task | Linux / macOS | Windows |
| --- | --- | --- |
| Lint + format check | `make lint` | `.\make.ps1 lint` |
| Auto-format | `make format` | `.\make.ps1 format` |
| Type-check (mypy strict) | `make typecheck` | `.\make.ps1 typecheck` |
| Tests | `make test` | `.\make.ps1 test` |
| All three gates | `make check` | `.\make.ps1 check` |
| Run the gateway | `make run` | `.\make.ps1 run` |
| Open MCP Inspector | `make inspect` | `.\make.ps1 inspect` |
| Re-lock dependencies | `make lock` | `.\make.ps1 lock` |

## Updating dependencies

1. Edit the version ranges in `pyproject.toml`.
2. Run `make lock` to regenerate `requirements.lock` (a universal, hashed lockfile
   produced by the `uv` inside `.venv`, valid on Linux, macOS and Windows).
3. Run `make setup` and `make check`, then commit both files.
