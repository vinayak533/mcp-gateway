"""The downstream connection manager, against real subprocess servers.

Exit check: the gateway lists tools from all three example servers and
survives killing one of them (``test_survives_killing_an_example_server``).
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
import mcp_types
import pytest

from conftest import EXAMPLES, ROOT, TEST_SERVERS, stdio_server
from mcp_gateway.config import GatewayConfig
from mcp_gateway.downstream import (
    DownstreamManager,
    DownstreamServer,
    DownstreamTimeoutError,
    ServerUnavailableError,
    ToolNotFoundError,
    split_qualified,
)

# Fast timings so failures and restarts happen within a test's patience.
FAST: dict[str, Any] = {
    "timeouts": {"connect_seconds": 20, "call_seconds": 10, "list_tools_seconds": 5},
    "restart": {
        "max_attempts": 3,
        "initial_backoff_seconds": 0.05,
        "max_backoff_seconds": 0.2,
        "reset_after_seconds": 60,
    },
    "health_check_seconds": 1.0,
}
WAIT = 30  # generous upper bound for anything involving a Python subprocess


def gateway_config(*servers: dict[str, Any], **defaults: Any) -> GatewayConfig:
    return GatewayConfig.model_validate(
        {"defaults": {**FAST, **defaults}, "servers": list(servers)},
        context={"base_dir": ROOT},
    )


def example_servers(data: dict[str, Path], pid_dir: Path | None = None) -> list[dict[str, Any]]:
    """The three example servers. Their data paths go through ``env:`` because a
    stdio subprocess only inherits a minimal environment, not the test's."""
    env = {k: str(v) for k, v in data.items()}
    entries = []
    for name, script in (
        ("weather", "weather_server.py"),
        ("sqlite", "sqlite_server.py"),
        ("files", "file_server.py"),
    ):
        if pid_dir is None:
            entries.append(stdio_server(name, EXAMPLES / script, env=env))
        else:
            wrapper = TEST_SERVERS / "pid_wrapper.py"
            pid_file = str(pid_dir / f"{name}.pid")
            entries.append(stdio_server(name, wrapper, pid_file, str(EXAMPLES / script), env=env))
    return entries


def flaky(name: str = "flaky", **fields: Any) -> dict[str, Any]:
    return stdio_server(name, TEST_SERVERS / "flaky_server.py", **fields)


@asynccontextmanager
async def running(config: GatewayConfig, **kwargs: Any) -> AsyncIterator[DownstreamManager]:
    # No fail_after around the manager itself: its task group must not be nested
    # inside a cancel scope that closes first. Startup is bounded by connect_seconds.
    async with DownstreamManager(config, **kwargs) as manager:
        yield manager


async def eventually(predicate: Any, within: float = WAIT) -> None:
    """Poll a condition the code under test exposes no event for."""
    with anyio.fail_after(within):
        while not predicate():  # noqa: ASYNC110 - polling is the point here
            await anyio.sleep(0.05)


def kill(pid: int) -> None:
    os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))


def text_of(result: mcp_types.CallToolResult) -> str:
    return " ".join(getattr(c, "text", "") for c in result.content)


# --------------------------------------------------------------------------- #
# Listing and calling
# --------------------------------------------------------------------------- #
async def test_lists_tools_from_all_three_example_servers(example_data: dict[str, Path]) -> None:
    async with running(gateway_config(*example_servers(example_data))) as manager:
        names = [t.qualified_name for t in manager.tools()]
        assert names == sorted(names)
        assert set(names) == {
            "weather.get_weather",
            "weather.get_forecast",
            "sqlite.list_tables",
            "sqlite.describe_table",
            "sqlite.run_query",
            "sqlite.add_note",
            "sqlite.delete_note",
            "files.list_directory",
            "files.read_file",
            "files.write_file",
        }
        assert all(s.state == "ready" for s in manager.status())

        tool = manager.get_tool("weather.get_weather")
        assert tool is not None
        assert tool.server == "weather"
        assert tool.tool.input_schema["required"] == ["city"]  # the real downstream schema

        weather = await manager.call_tool("weather.get_weather", {"city": "Paris"})
        rows = await manager.call_tool("sqlite.run_query", {"sql": "SELECT count(*) FROM orders"})
        hello = await manager.call_tool("files.read_file", {"path": "hello.txt"})
        assert weather.structured_content is not None
        assert weather.structured_content["condition"] == "cloudy"
        assert rows.structured_content is not None
        assert rows.structured_content["rows"] == [[5]]
        assert hello.structured_content is not None
        assert hello.structured_content["content"].startswith("Hello")
        # ...and they really used the per-test data, not the project defaults.
        assert example_data["SQLITE_DB_PATH"].is_file()
        assert (example_data["FILE_SERVER_ROOT"] / "hello.txt").is_file()


async def test_unknown_tools_and_names() -> None:
    async with running(gateway_config(flaky())) as manager:
        with pytest.raises(ToolNotFoundError, match=r"unknown tool 'flaky\.nope'"):
            await manager.call_tool("flaky.nope", {})
        with pytest.raises(ToolNotFoundError, match="no downstream server named 'ghost'"):
            await manager.call_tool("ghost.echo", {})
        with pytest.raises(ToolNotFoundError, match=r"<server>\.<tool>"):
            await manager.call_tool("echo", {})
        assert manager.get_tool("ghost.echo") is None
        assert manager.get_tool("not-qualified") is None


async def test_tool_errors_pass_through_as_results() -> None:
    async with running(gateway_config(flaky())) as manager:
        result = await manager.call_tool("flaky.echo", {})  # missing required argument
        assert result.is_error
        ok = await manager.call_tool("flaky.echo", {"text": "hi"})
        assert not ok.is_error
        assert text_of(ok) == "hi"


async def test_session_stays_open_across_calls(tmp_path: Path) -> None:
    pid_file = tmp_path / "flaky.pid"
    wrapper = stdio_server(
        "flaky",
        TEST_SERVERS / "pid_wrapper.py",
        str(pid_file),
        str(TEST_SERVERS / "flaky_server.py"),
    )
    async with running(gateway_config(wrapper)) as manager:
        first_pid = pid_file.read_text(encoding="utf-8")
        for i in range(5):
            result = await manager.call_tool("flaky.echo", {"text": str(i)})
            assert text_of(result) == str(i)
        assert pid_file.read_text(encoding="utf-8") == first_pid  # never respawned
        assert manager.server("flaky").status().restarts == 0


async def test_concurrent_calls_share_the_session() -> None:
    async with running(gateway_config(flaky())) as manager:
        results: list[str] = []

        async def one(i: int) -> None:
            results.append(text_of(await manager.call_tool("flaky.echo", {"text": str(i)})))

        async with anyio.create_task_group() as tg:
            for i in range(10):
                tg.start_soon(one, i)
        assert sorted(results, key=int) == [str(i) for i in range(10)]


def test_split_qualified() -> None:
    assert split_qualified("files.read_file") == ("files", "read_file")
    assert split_qualified("srv.tool.with.dots") == ("srv", "tool.with.dots")
    for bad in ("nodot", ".tool", "server."):
        with pytest.raises(ToolNotFoundError):
            split_qualified(bad)


# --------------------------------------------------------------------------- #
# Timeouts
# --------------------------------------------------------------------------- #
async def test_call_timeout_does_not_kill_the_session() -> None:
    async with running(gateway_config(flaky())) as manager:
        started = time.monotonic()
        with pytest.raises(DownstreamTimeoutError, match=r"flaky\.slow did not answer within"):
            await manager.call_tool("flaky.slow", {"seconds": 30}, timeout_seconds=0.5)
        assert time.monotonic() - started < 5
        assert manager.server("flaky").state == "ready"
        assert text_of(await manager.call_tool("flaky.echo", {"text": "still here"})) == (
            "still here"
        )


async def test_configured_call_timeout_applies() -> None:
    cfg = gateway_config(flaky(timeouts={"call_seconds": 0.5}))
    async with running(cfg) as manager:
        with pytest.raises(DownstreamTimeoutError):
            await manager.call_tool("flaky.slow", {"seconds": 30})


async def test_connect_timeout_for_a_server_that_never_answers() -> None:
    silent = {
        "name": "silent",
        "command": sys.executable,
        "args": ["-c", "import time; time.sleep(120)"],
        "timeouts": {"connect_seconds": 1},
        "restart": {"max_attempts": 0},
    }
    async with running(gateway_config(silent, flaky())) as manager:
        status = manager.server("silent").status()
        assert status.state == "failed"
        assert status.last_error is not None
        assert "not ready within 1s" in status.last_error
        assert manager.server("flaky").state == "ready"  # the others are unaffected
        with pytest.raises(ServerUnavailableError, match="'silent' is not available"):
            await manager.call_tool("silent.anything", {})


# --------------------------------------------------------------------------- #
# Crashes and restarts
# --------------------------------------------------------------------------- #
async def test_survives_killing_an_example_server(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    """Exit check: kill the weather server; the rest keep working, weather comes back."""
    changes: list[int] = []
    cfg = gateway_config(*example_servers(example_data, pid_dir=tmp_path))
    async with running(cfg, on_tools_changed=lambda: changes.append(1)) as manager:
        weather = manager.server("weather")
        assert len(manager.tools()) == 10
        changes.clear()

        kill(int((tmp_path / "weather.pid").read_text(encoding="utf-8")))
        await eventually(lambda: weather.state != "ready")

        # While weather is down, its tools are gone and everything else works.
        assert not any(t.server == "weather" for t in manager.tools())
        rows = await manager.call_tool("sqlite.list_tables", {})
        assert not rows.is_error
        hello = await manager.call_tool("files.read_file", {"path": "hello.txt"})
        assert not hello.is_error

        with anyio.fail_after(WAIT):
            await weather.wait_for_state("ready")
        status = weather.status()
        assert status.restarts == 1
        assert status.last_error is None
        assert len(manager.tools()) == 10
        assert changes  # the tool list change was announced (down, then up)
        result = await manager.call_tool("weather.get_weather", {"city": "Tokyo"})
        assert result.structured_content is not None
        assert result.structured_content["condition"] == "sunny"
        assert all(s.state == "ready" for s in manager.status())


async def test_crash_during_a_call() -> None:
    async with running(gateway_config(flaky())) as manager:
        server = manager.server("flaky")
        with pytest.raises(ServerUnavailableError):
            await manager.call_tool("flaky.crash", {})
        with anyio.fail_after(WAIT):
            await server.wait_for_state("backoff", "starting")
            await server.wait_for_state("ready")
        assert server.status().restarts == 1
        assert text_of(await manager.call_tool("flaky.echo", {"text": "back"})) == "back"


async def test_crash_loop_gives_up_after_max_attempts() -> None:
    cfg = gateway_config(flaky(restart={"max_attempts": 2}, env={"FLAKY_EXIT_ON_START": "1"}))
    async with running(cfg) as manager:
        server = manager.server("flaky")
        with anyio.fail_after(WAIT):
            await server.wait_for_state("failed")
        status = server.status()
        assert status.restarts == 2  # initial start + 2 restarts, then give up
        assert status.last_error
        assert manager.tools() == []


async def test_missing_command_fails_cleanly() -> None:
    broken = {
        "name": "broken",
        "command": "definitely-not-a-real-command-xyz",
        "restart": {"max_attempts": 0},
    }
    async with running(gateway_config(broken, flaky())) as manager:
        assert manager.server("broken").state == "failed"
        assert manager.server("flaky").state == "ready"
        assert {t.server for t in manager.tools()} == {"flaky"}


async def test_disabled_servers_are_not_started() -> None:
    async with running(gateway_config(flaky(), flaky("off", enabled=False))) as manager:
        assert set(manager.servers) == {"flaky"}


async def test_shutdown_is_prompt_even_while_restarting() -> None:
    restart = {"max_attempts": 100, "initial_backoff_seconds": 30, "max_backoff_seconds": 30}
    cfg = gateway_config(flaky(restart=restart, env={"FLAKY_EXIT_ON_START": "1"}))
    async with DownstreamManager(cfg) as manager:
        await eventually(lambda: manager.server("flaky").state == "backoff")
        started = time.monotonic()
    assert time.monotonic() - started < 5  # did not sit out the 30s backoff
    assert manager.server("flaky").state == "stopped"


async def test_subprocess_gets_only_a_minimal_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Least privilege: the gateway's own environment does not leak downstream;
    only the SDK's safe defaults (PATH, ...) plus the server's ``env:``."""
    monkeypatch.setenv("GATEWAY_TEST_LEAK", "leaked")
    async with running(gateway_config(flaky(env={"EXTRA": "given"}))) as manager:
        leak = await manager.call_tool("flaky.get_env", {"name": "GATEWAY_TEST_LEAK"})
        extra = await manager.call_tool("flaky.get_env", {"name": "EXTRA"})
    assert text_of(leak) == "<unset>"
    assert text_of(extra) == "given"


# --------------------------------------------------------------------------- #
# Tool list changes
# --------------------------------------------------------------------------- #
async def test_tools_list_changed_refreshes_the_registry() -> None:
    calls: list[int] = []
    async with running(gateway_config(flaky()), on_tools_changed=lambda: calls.append(1)) as m:
        generation = m.generation
        calls.clear()
        result = await m.call_tool("flaky.grow", {"name": "fresh_tool"})
        assert text_of(result) == "added"
        # Notification-driven: well before the 1s health probe would notice.
        await eventually(lambda: m.get_tool("flaky.fresh_tool") is not None, within=5)
        assert calls
        assert m.generation > generation
        assert text_of(await m.call_tool("flaky.fresh_tool", {})) == "I am fresh_tool"


async def test_health_probe_catches_unannounced_changes() -> None:
    """Even with no notification, the periodic tools/list probe picks up changes."""
    async with running(gateway_config(flaky(health_check_seconds=0.3))) as manager:
        server = manager.server("flaky")
        server._tools.pop("echo")  # simulate drift between our registry and the server
        await eventually(lambda: server.has_tool("echo"), within=10)


async def test_legacy_list_changed_notification_triggers_refresh() -> None:
    """Pre-2026 servers send notifications/tools/list_changed unsolicited."""
    cfg = gateway_config(flaky())
    server = DownstreamServer(cfg.servers[0], lambda: None)
    server._refresh_wanted = anyio.Event()
    await server._on_message(mcp_types.ToolListChangedNotification())
    assert server._refresh_wanted.is_set()


# --------------------------------------------------------------------------- #
# Streamable HTTP
# --------------------------------------------------------------------------- #
def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


@pytest.fixture
def http_weather() -> Iterator[str]:
    port = free_port()
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, str(EXAMPLES / "weather_server.py"), "--http", "--port", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + WAIT
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                if time.monotonic() > deadline or proc.poll() is not None:
                    pytest.fail("HTTP weather server did not start")
                time.sleep(0.1)
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        proc.terminate()
        proc.wait(timeout=10)


async def test_streamable_http_server(http_weather: str) -> None:
    entry = {
        "name": "remote",
        "transport": "streamable_http",
        "url": http_weather,
        "headers": {"X-Test-Token": "not-checked-by-the-example"},
    }
    async with running(gateway_config(entry, flaky())) as manager:
        assert manager.server("remote").state == "ready"
        names = {t.qualified_name for t in manager.tools()}
        assert {"remote.get_weather", "remote.get_forecast", "flaky.echo"} <= names
        result = await manager.call_tool("remote.get_weather", {"city": "London"})
        assert result.structured_content is not None
        assert result.structured_content["condition"] == "rain"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def test_cli_list_tools(example_data: dict[str, Path]) -> None:
    env = {**os.environ, **{k: str(v) for k, v in example_data.items()}}
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_gateway", "--list-tools"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env=env,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""  # stdout stays reserved for MCP
    for name in ("weather.get_weather", "sqlite.run_query", "files.write_file"):
        assert name in proc.stderr
    assert "3/3 servers ready" in proc.stderr


def test_a_package_runner_that_dies_at_start_gets_a_hint() -> None:
    """npx killed mid-install leaves a broken _npx folder; say how to fix it."""
    from mcp_gateway.config import StdioServerConfig  # noqa: PLC0415
    from mcp_gateway.downstream import NPX_CACHE_HINT, _startup_hint  # noqa: PLC0415

    npx = StdioServerConfig(name="fs", command="npx", args=["-y", "pkg"])
    local = StdioServerConfig(name="py", command="python", args=["server.py"])
    closed = "MCP error -32000: Connection closed"
    assert _startup_hint(npx, closed) == closed + NPX_CACHE_HINT
    assert "npm config get cache" in NPX_CACHE_HINT
    assert _startup_hint(local, closed) == closed
    assert _startup_hint(npx, "TimeoutError: not ready within 180s") == (
        "TimeoutError: not ready within 180s"
    )
