# Task runner for Linux / macOS (and Windows with GNU make). On Windows without
# make, use .\make.ps1 <target>, which mirrors these targets.
.DEFAULT_GOAL := help
.PHONY: help setup venv deps node hooks lock lint format typecheck test check run check-config list-tools inspect inspect-example clean

PYTHON ?= python3
VENV   := .venv
ifeq ($(OS),Windows_NT)
  BIN := $(VENV)/Scripts
else
  BIN := $(VENV)/bin
endif
PY := $(BIN)/python

# Keep every download cache inside the project.
export PIP_CACHE_DIR        := $(CURDIR)/.cache/pip
export UV_CACHE_DIR         := $(CURDIR)/.cache/uv
export npm_config_cache     := $(CURDIR)/.cache/npm
export FASTEMBED_CACHE_PATH := $(CURDIR)/.cache/models
export PRE_COMMIT_HOME      := $(CURDIR)/.cache/pre-commit

help: ## Show targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

setup: deps node hooks ## Create .venv, install pinned deps, Inspector, git hooks

venv:
	@test -x $(PY) || $(PYTHON) -m venv $(VENV)

deps: venv ## Install exact hashed versions from requirements.lock
	$(PY) -m pip install --require-hashes -r requirements.lock
	$(PY) -m pip install --no-deps -e .

node: ## Install MCP Inspector into ./node_modules (exact lockfile)
	npm ci

hooks: ## Install git pre-commit hooks
	$(BIN)/pre-commit install

lock: ## Regenerate requirements.lock from pyproject.toml (universal + hashed)
	$(BIN)/uv pip compile pyproject.toml --extra dev --universal --python-version 3.11 \
		--generate-hashes --no-emit-package mcp-gateway -o requirements.lock

lint: ## ruff lint + format check
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .

format: ## Apply ruff fixes and formatting
	$(BIN)/ruff check --fix .
	$(BIN)/ruff format .

typecheck: ## mypy --strict
	$(BIN)/mypy

test: ## pytest
	$(BIN)/pytest

check: lint typecheck test ## All quality gates

run: ## Run the gateway over stdio
	$(PY) -m mcp_gateway

check-config: ## Validate config/gateway.yaml and config/policies.yaml
	$(PY) -m mcp_gateway --check

list-tools: ## Connect to every downstream server and log its tools
	$(PY) -m mcp_gateway --list-tools

inspect: ## Open the gateway in MCP Inspector
	npx --no-install mcp-inspector $(PY) -m mcp_gateway

EXAMPLE ?= weather
inspect-example: ## Open an example server in MCP Inspector (EXAMPLE=weather|sqlite|file)
	npx --no-install mcp-inspector $(PY) examples/$(EXAMPLE)_server.py

clean: ## Remove tool caches (keeps .venv, node_modules, models)
	rm -rf .mypy_cache .ruff_cache .pytest_cache build dist
