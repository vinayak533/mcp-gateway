"""First tests: the package imports, logging never touches stdout, and the
model cache stays inside the project."""

from __future__ import annotations

import io
import logging
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

import mcp_gateway
from mcp_gateway import config
from mcp_gateway.logging_setup import configure_logging


def test_version_is_exposed() -> None:
    assert mcp_gateway.__version__ == "0.1.0"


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
    """`python -m mcp_gateway` must print nothing to stdout (it is the MCP channel).

    stdin is closed at once, so the gateway starts (servers, model), sees EOF and
    exits. Without a cached model it searches by keyword: still nothing on stdout.
    (3 is a startup failure, such as a port that cannot be bound.)
    """
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_gateway"],
        input="",
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert proc.stdout == ""
    assert proc.returncode in (0, 3), proc.stderr
    assert "mcp-gateway-guard" in proc.stderr


@pytest.mark.model
def test_http_mode_keeps_stdout_clean(tmp_path: Path, real_embedder: object) -> None:
    """Serving over HTTP must not print either: no banner, no access log.

    The real process serves Streamable HTTP, answers a few requests (which an
    access log would record), and is stopped. Its stdout must be empty.
    """
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config_path = tmp_path / "gateway.yaml"
    policy_path = tmp_path / "policies.yaml"
    config_path.write_text(
        "servers: []\n"
        f"audit: {{path: {(tmp_path / 'audit.jsonl').as_posix()}}}\n"
        f"serve: {{transport: streamable_http, port: {port}, "
        "auth_token: test-token-0123456789abcdef}\n",
        encoding="utf-8",
    )
    policy_path.write_text("rules: []\n", encoding="utf-8")
    args = ["-m", "mcp_gateway", "--config", str(config_path), "--policies", str(policy_path)]
    out_path, err_path = tmp_path / "stdout.txt", tmp_path / "stderr.txt"
    with out_path.open("wb") as out, err_path.open("wb") as err:
        proc = subprocess.Popen([sys.executable, *args], stdout=out, stderr=err)  # noqa: S603
        try:
            statuses: list[int] = []
            deadline = time.monotonic() + 120
            while len(statuses) < 3 and time.monotonic() < deadline and proc.poll() is None:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/mcp", timeout=2):
                        pass
                except urllib.error.HTTPError as exc:
                    statuses.append(exc.code)
                except OSError:
                    time.sleep(0.2)  # not listening yet
        finally:
            proc.kill()
            proc.wait(timeout=30)
    stderr = err_path.read_text(encoding="utf-8", errors="replace")
    assert statuses == [401, 401, 401], stderr  # it really served requests
    assert "listening on http://127.0.0.1" in stderr  # and logs go to stderr
    assert out_path.read_bytes() == b""


def test_help_runs() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_gateway", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert "policy" in proc.stdout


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
