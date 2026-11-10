# Contributing

## Setup

```bash
make setup        # Windows: .\make.ps1 setup
```

Everything (Python packages, Node tools, model weights, caches) stays inside
the project folder. Never `pip install` globally for this project.

## Before you push

```bash
make check        # ruff lint + format check, mypy --strict, pytest
make coverage     # policy/ and server.py must stay at 85% or more
```

The pre-commit hooks run ruff and mypy from `.venv`.

## Ground rules

- **stdout is the MCP channel.** Never print. Log with `logging` (it goes to
  stderr); ruff's `T20` rule enforces this.
- **Default deny, fail closed.** New checks must deny on anything unexpected
  (wrong type, parse failure, exception). An error must never become an allow.
- **No LLM in the security path.** Policy decisions are deterministic.
- **Every security fix comes with a test** in the bypass corpus
  (`tests/test_policy.py`) or the integration suite (`tests/test_server.py`).
- **Pinned dependencies.** Change ranges in `pyproject.toml`, then
  `make lock`, `make setup`, `make audit-deps`, and commit both files.
- **Honest docs.** If something is not protected, say so in
  `docs/limitations.md`.

## Tests

| File | Covers |
| --- | --- |
| `test_config.py` | config schema, errors, env overrides, secrets |
| `test_downstream.py` | connection manager against real subprocess servers |
| `test_policy.py` | engine semantics and the bypass corpus |
| `test_index.py` | tool index (fake embedder) |
| `test_search_accuracy.py` | real-model accuracy regression (`model` marker) |
| `test_approval.py` | approvers: fake, terminal, web, elicitation bookkeeping |
| `test_audit.py` | audit entries, redaction, rotation, metrics |
| `test_server.py` | the whole gateway through an MCP client, incl. hostile servers |
| `test_e2e.py` | the real process over stdio with the real model (`model` marker) |

Tests marked `model` need `.cache/models` (`make models`); they skip locally
without it and fail in CI (`MCP_GATEWAY_REQUIRE_MODEL=1`).

## Releasing

1. Update `__version__` in `src/mcp_gateway/__init__.py` and `version` in
   `pyproject.toml`, and move the `Unreleased` notes in `CHANGELOG.md` under the
   new version.
2. Merge to `main`, then tag: `git tag v0.1.0 && git push origin v0.1.0`.
3. The release workflow checks the tag matches the version, builds the sdist and
   wheel, smoke-tests the wheel in a clean environment, and creates the GitHub
   release. PyPI publishing runs only if the `PUBLISH_TO_PYPI` repository
   variable is `true` and trusted publishing is configured.
