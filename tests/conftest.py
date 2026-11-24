"""Shared fixtures."""

from __future__ import annotations

import hashlib
import os
import re
import sys
import textwrap
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import numpy as np
import pytest
import yaml
from hypothesis import HealthCheck, settings
from hypothesis.database import DirectoryBasedExampleDatabase

from mcp_gateway.config import (
    LoadedConfig,
    RuntimeSettings,
    load_gateway_config,
    load_policy_config,
)
from mcp_gateway.index import Embedder, Vectors

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
TEST_SERVERS = Path(__file__).resolve().parent / "servers"

# CI sets this so model-dependent tests fail instead of silently skipping.
REQUIRE_MODEL = os.environ.get("MCP_GATEWAY_REQUIRE_MODEL") == "1"

# --------------------------------------------------------------------------- #
# Hypothesis profiles (HYPOTHESIS_PROFILE=...). Failing examples are kept in
# .cache/hypothesis and replayed first on the next run.
# --------------------------------------------------------------------------- #
_HYPOTHESIS_DB = DirectoryBasedExampleDatabase(ROOT / ".cache" / "hypothesis")
# The everyday run: enough examples to matter, quick enough for every commit.
settings.register_profile(
    "default",
    max_examples=200,
    deadline=None,
    database=_HYPOTHESIS_DB,
    suppress_health_check=[HealthCheck.too_slow],
)
# The scheduled fuzz job (make fuzz): many more examples, same database, so a
# failure it finds is replayed by every later run on that machine.
settings.register_profile(
    "fuzz",
    max_examples=int(os.environ.get("FUZZ_EXAMPLES", "20000")),
    deadline=None,
    database=_HYPOTHESIS_DB,
    suppress_health_check=list(HealthCheck),
)
# Mutation testing (make mutate) runs the suite once per mutant: few examples,
# no database and no randomness, so a mutant's verdict does not depend on luck.
settings.register_profile(
    "mutation",
    max_examples=40,
    deadline=None,
    database=None,
    derandomize=True,
    suppress_health_check=list(HealthCheck),
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))


@pytest.fixture
def example_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """Point the example servers at throwaway data (in-process and subprocess)."""
    paths = {
        "SQLITE_DB_PATH": tmp_path / "data" / "example.db",
        "FILE_SERVER_ROOT": tmp_path / "files",
    }
    for key, value in paths.items():
        monkeypatch.setenv(key, str(value))
    return paths


def stdio_server(name: str, script: Path, *args: str, **fields: Any) -> dict[str, Any]:
    """A gateway.yaml server entry that runs ``script`` with this interpreter."""
    return {
        "name": name,
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(script), *args],
        "cwd": str(ROOT),
        **fields,
    }


# --------------------------------------------------------------------------- #
# Embeddings
# --------------------------------------------------------------------------- #
class FakeEmbedder:
    """Deterministic bag-of-words hashing embedder: fast, no model, good enough
    for tests where the query shares words with the right tool."""

    name = "fake"
    dim = 512

    def _one(self, text: str) -> np.ndarray[Any, np.dtype[np.float32]]:
        vec = np.zeros(self.dim, dtype=np.float32)
        for word in re.findall(r"[a-z0-9]+", text.lower()):
            bucket = int(hashlib.md5(word.encode(), usedforsecurity=False).hexdigest(), 16)
            vec[bucket % self.dim] += 1.0
        norm = float(np.linalg.norm(vec))
        return (vec / norm if norm else vec).astype(np.float32)

    def embed_documents(self, texts: Sequence[str]) -> Vectors:
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)
        return np.vstack([self._one(t) for t in texts]).astype(np.float32)

    def embed_queries(self, texts: Sequence[str]) -> Vectors:
        return self.embed_documents(texts)


@pytest.fixture
def fake_embedder() -> Embedder:
    return FakeEmbedder()


@pytest.fixture(scope="session")
def real_embedder() -> Embedder:
    """The configured BGE model from the project cache; skips (or fails in CI) if absent."""
    from mcp_gateway.config import SearchSettings, model_cache_dir  # noqa: PLC0415
    from mcp_gateway.index import FastEmbedEmbedder, ModelUnavailableError  # noqa: PLC0415

    search = SearchSettings()
    try:
        return FastEmbedEmbedder(search.model, model_cache_dir(), query_prefix=search.query_prefix)
    except ModelUnavailableError as exc:
        if REQUIRE_MODEL:
            raise
        pytest.skip(f"{exc}")


# --------------------------------------------------------------------------- #
# Whole-gateway configuration
# --------------------------------------------------------------------------- #
def example_server_entries(data: dict[str, Path]) -> list[dict[str, Any]]:
    env = {k: str(v) for k, v in data.items()}
    return [
        stdio_server(name, EXAMPLES / script, env=env)
        for name, script in (
            ("weather", "weather_server.py"),
            ("sqlite", "sqlite_server.py"),
            ("files", "file_server.py"),
        )
    ]


FAST_DEFAULTS: dict[str, Any] = {
    "timeouts": {"connect_seconds": 30, "call_seconds": 15, "list_tools_seconds": 10},
    "restart": {"max_attempts": 2, "initial_backoff_seconds": 0.05, "max_backoff_seconds": 0.2},
    "health_check_seconds": 30,
}


def example_policies(files_root: Path) -> str:
    """The shipped policy, with the file rules pointed at the test's sandbox."""
    text = (ROOT / "config" / "policies.yaml").read_text(encoding="utf-8")
    return text.replace("../.cache/examples/files", files_root.as_posix())


def write_config(
    tmp_path: Path,
    servers: list[dict[str, Any]],
    policies: str,
    **sections: Any,
) -> LoadedConfig:
    """Write gateway.yaml + policies.yaml into ``tmp_path`` and load them like at startup."""
    gateway: dict[str, Any] = {
        "defaults": FAST_DEFAULTS,
        "servers": servers,
        "audit": {"path": str(tmp_path / "audit" / "audit.jsonl")},
        "approval": {"methods": ["elicitation"], "timeout_seconds": 5},
        "policy": {"reload_seconds": 0},
        # min_score is calibrated for bge-base; the fake embedder scores lower.
        "search": {"min_score": 0.15, "query_prefix": ""},
        **sections,
    }
    config_path = tmp_path / "gateway.yaml"
    policy_path = tmp_path / "policies.yaml"
    config_path.write_text(yaml.safe_dump(gateway), encoding="utf-8")
    policy_path.write_text(textwrap.dedent(policies), encoding="utf-8")
    settings = RuntimeSettings(config=config_path, policies=policy_path)
    return LoadedConfig(
        settings=settings,
        gateway=load_gateway_config(config_path, {}),
        policies=load_policy_config(policy_path),
    )
