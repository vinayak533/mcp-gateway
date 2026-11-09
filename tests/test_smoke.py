"""First tests: the package imports, logging never touches stdout, and the
model cache stays inside the project."""

from __future__ import annotations

import io
import logging
import subprocess
import sys
from pathlib import Path

import pytest

import mcp_gateway
from mcp_gateway import config
from mcp_gateway.logging_setup import configure_logging


def test_version_is_exposed() -> None:
    assert mcp_gateway.__version__ == "0.0.1"


def test_logging_goes_to_given_stream_not_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    logging.getLogger("mcp_gateway.test").info("hello")

    assert "hello" in buf.getvalue()
    assert capsys.readouterr().out == ""


def test_logging_refuses_stdout() -> None:
    with pytest.raises(ValueError, match="stdout is reserved"):
        configure_logging(stream=sys.stdout)


def test_entry_point_keeps_stdout_clean() -> None:
    """`python -m mcp_gateway` must print nothing to stdout (it is the MCP channel)."""
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_gateway"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert proc.stdout == ""
    assert "mcp-gateway" in proc.stderr


def test_model_cache_defaults_inside_project(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FASTEMBED_CACHE_PATH", raising=False)
    cache = config.model_cache_dir()
    assert cache == config.PROJECT_ROOT / ".cache" / "models"
    assert cache.is_relative_to(config.PROJECT_ROOT)


def test_model_cache_relative_env_resolves_against_project(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FASTEMBED_CACHE_PATH", "./.cache/models")
    assert config.model_cache_dir() == (config.PROJECT_ROOT / ".cache" / "models").resolve()


def test_model_cache_absolute_env_is_respected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("FASTEMBED_CACHE_PATH", str(tmp_path))
    assert config.model_cache_dir() == tmp_path
