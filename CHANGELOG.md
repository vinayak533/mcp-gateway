# Changelog

All notable changes are recorded here. The project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
