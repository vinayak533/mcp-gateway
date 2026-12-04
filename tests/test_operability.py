"""Operability. Structured errors, JSON reports, health states, backoff
visibility, the ops HTTP endpoints, OpenTelemetry, graceful shutdown."""

from __future__ import annotations

import io
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import anyio
import httpx2
import mcp_types
import pytest
from mcp import Client
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from conftest import ROOT, FakeEmbedder, example_server_entries, write_config
from mcp_gateway import errors
from mcp_gateway.__main__ import main
from mcp_gateway.audit import Metrics
from mcp_gateway.config import LoadedConfig, OtelSettings
from mcp_gateway.logging_setup import (
    JsonFormatter,
    configure_logging,
    correlation_id,
    install_secret_redaction,
)
from mcp_gateway.ops import render_prometheus
from mcp_gateway.server import Gateway, run
from mcp_gateway.shutdown import Shutdown
from mcp_gateway.telemetry import Telemetry

TOKEN = "test-token-0123456789abcdef"  # noqa: S105 - fake
WEATHER_POLICY = "rules: [{tool: weather.*, decision: allow}]"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


def audit(loaded: LoadedConfig, event: str) -> list[dict[str, Any]]:
    lines = loaded.gateway.audit.path.read_text(encoding="utf-8").splitlines()
    return [e for e in map(json.loads, lines) if e["event"] == event]


@pytest.fixture
def weather(tmp_path: Path, example_data: dict[str, Path]) -> LoadedConfig:
    return write_config(tmp_path, example_server_entries(example_data)[:1], WEATHER_POLICY)


def broken_server() -> dict[str, Any]:
    return {
        "name": "broken",
        "transport": "stdio",
        "command": sys.executable,
        "args": ["-c", "import sys; sys.exit(3)"],
        "restart": {"max_attempts": 3, "initial_backoff_seconds": 5, "max_backoff_seconds": 5},
    }


# --------------------------------------------------------------------------- #
# Structured errors and JSON reports
# --------------------------------------------------------------------------- #
async def test_tool_errors_carry_a_code_retryability_and_correlation_id(
    weather: LoadedConfig,
) -> None:
    async with Gateway(weather, embedder=FakeEmbedder(), approvers={}) as gw:
        result = await gw.call_tool("weather.nope", {})
        assert isinstance(result, mcp_types.CallToolResult)
        assert result.is_error
        assert result.meta is not None
        error = result.meta[errors.META_ERROR]
        cid = result.meta["mcp-gateway/correlation_id"]
        assert error == {"code": "not_found", "retryable": False, "correlation_id": cid}
        assert "not_found" in result.content[0].text  # type: ignore[union-attr]
        assert audit(weather, "call")[-1]["correlation_id"] == cid


def test_check_json_reports_the_config(
    weather: LoadedConfig, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["--config", str(weather.settings.config), "--check", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["ok"] is True
    assert report["servers"]["enabled"] == ["weather"]
    assert report["policy_rules"] == 1
    assert report["transport"] == "stdio"


def test_check_json_reports_config_errors_as_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "gateway.yaml"
    bad.write_text("version: 1\nservers: [{name: Bad.Name, command: x}]\n", encoding="utf-8")
    code = main(["--config", str(bad), "--check", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 2
    assert report["ok"] is False
    assert report["error"]["code"] == errors.CONFIG_INVALID
    assert report["error"]["problems"]
    assert report["error"]["run_id"]


def test_json_is_refused_outside_check(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--json"]) == 2
    assert "--json" in capsys.readouterr().err


def test_doctor_json_has_a_schema_and_counts(
    weather: LoadedConfig, capsys: pytest.CaptureFixture[str]
) -> None:
    main(
        ["doctor", "--json", "--no-servers", "--no-model", "--config", str(weather.settings.config)]
    )
    report = json.loads(capsys.readouterr().out)
    assert report["schema"] == 1
    assert set(report["counts"]) == {"ok", "warn", "fail", "skip"}


def test_json_logs_carry_the_correlation_id_and_mask_secrets() -> None:
    stream = io.StringIO()
    configure_logging("INFO", stream=stream, fmt="json")
    install_secret_redaction(['sec"ret-value'])
    try:
        token = correlation_id.set("abc123")
        logging.getLogger("mcp_gateway.test").info('leaked sec"ret-value here')
        correlation_id.reset(token)
    finally:
        install_secret_redaction([])
        configure_logging("CRITICAL")
    line = json.loads(stream.getvalue())
    assert line["correlation_id"] == "abc123"
    assert line["message"] == "leaked *** here"
    assert line["run_id"]
    assert isinstance(JsonFormatter().format(logging.makeLogRecord({"msg": "x"})), str)


# --------------------------------------------------------------------------- #
# Health states and downstream backoff visibility
# --------------------------------------------------------------------------- #
async def test_health_goes_from_starting_to_healthy_to_draining(weather: LoadedConfig) -> None:
    gw = Gateway(weather, embedder=FakeEmbedder(), approvers={})
    assert gw.health()[0] == "starting"
    async with gw:
        assert gw.health() == ("healthy", [])
        assert gw.status()["health"]["state"] == "healthy"
        await gw.drain(0.1)
        assert gw.health()[0] == "draining"
        refused = await gw.call_tool("weather.get_weather", {"city": "Paris"})
        assert isinstance(refused, mcp_types.CallToolResult)
        assert refused.meta is not None
        assert refused.meta[errors.META_ERROR]["code"] == "shutting_down"
        assert refused.meta[errors.META_ERROR]["retryable"] is True
    assert audit(weather, "gateway.draining")


async def test_a_server_in_backoff_degrades_health_and_shows_its_retry(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    servers = [*example_server_entries(example_data)[:1], broken_server()]
    loaded = write_config(tmp_path, servers, WEATHER_POLICY)
    async with Gateway(loaded, embedder=FakeEmbedder(), approvers={}) as gw:
        with anyio.fail_after(10):
            await gw.manager.server("broken").wait_for_state("backoff")
        state, reasons = gw.health()
        assert state == "degraded"
        assert any("broken: reconnecting (attempt 1/3" in r for r in reasons)
        broken = next(s for s in gw.status()["servers"] if s["name"] == "broken")
        assert broken["failures"] == 1
        assert broken["max_attempts"] == 3
        assert 0 < broken["retry_in_seconds"] <= 5
        assert broken["last_error"]
    states = [(e["server"], e["state"]) for e in audit(loaded, "downstream.state")]
    assert ("weather", "ready") in states
    assert ("broken", "backoff") in states
    backoff = next(e for e in audit(loaded, "downstream.state") if e["state"] == "backoff")
    assert backoff["failures"] == 1
    assert backoff["retry_in_s"] > 0
    assert backoff["reason"]


async def test_every_server_failed_is_unhealthy(tmp_path: Path) -> None:
    server = {**broken_server(), "restart": {"max_attempts": 0}}
    loaded = write_config(tmp_path, [server], "rules: []")
    async with Gateway(loaded, embedder=FakeEmbedder(), approvers={}) as gw:
        with anyio.fail_after(10):
            await gw.manager.server("broken").wait_for_state("failed")
        assert gw.health()[0] == "unhealthy"


# --------------------------------------------------------------------------- #
# Prometheus and the HTTP ops endpoints
# --------------------------------------------------------------------------- #
def test_prometheus_text_is_well_formed() -> None:
    metrics = Metrics()
    metrics.record_call("allow", "ok", "r1", 12.0, "weather")
    metrics.record_call("deny", "denied", 'rule "x"', 0.5, None)
    status = {
        "health": {"state": "degraded"},
        "servers": [
            {
                "name": "weather",
                "state": "backoff",
                "tools": 2,
                "restarts": 1,
                "failures": 2,
                "retry_in_seconds": 1.5,
            },
        ],
        "visible_tools": 2,
        "blocked_changed_tools": [],
        "pending_approvals": 0,
        "policy_mode": "enforce",
        "policy_version": 3,
        "search": {"mode": "keyword"},
        "audit_writable": True,
    }
    text = render_prometheus(status, metrics)
    assert 'mcp_gateway_guard_health{state="degraded"} 1' in text
    assert (
        'mcp_gateway_guard_tool_calls_total{server="weather",decision="allow",status="ok"} 1'
        in text
    )
    assert 'mcp_gateway_guard_denials_by_rule_total{rule="rule \\"x\\""} 1' in text
    assert 'mcp_gateway_guard_tool_call_duration_seconds_bucket{le="0.025"} 2' in text
    assert 'mcp_gateway_guard_tool_call_duration_seconds_bucket{le="+Inf"} 2' in text
    assert "mcp_gateway_guard_tool_call_duration_seconds_count 2" in text
    assert 'mcp_gateway_guard_downstream_retry_in_seconds{server="weather"} 1.5' in text
    for line in text.splitlines():
        assert line.startswith("#") or " " in line


async def test_http_ops_endpoints_and_graceful_stop(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    port = free_port()
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data)[:1],
        WEATHER_POLICY,
        serve={"transport": "streamable_http", "port": port, "auth_token": TOKEN},
        search={"allow_download": False, "min_score": 0.15, "query_prefix": ""},
    )
    stop = Shutdown(handle_signals=False)
    base = f"http://127.0.0.1:{port}"
    finished: list[float] = []

    async def serve() -> None:
        await run(loaded, shutdown=stop, embedder=FakeEmbedder(), approvers={})
        finished.append(anyio.current_time())

    async with anyio.create_task_group() as tg:
        tg.start_soon(serve)
        async with httpx2.AsyncClient() as http:
            # The port opens before the servers connect (the MCP handshake must not
            # wait for them), so /readyz says "starting" (503) until warm-up is done.
            seen: list[tuple[int, str]] = []
            with anyio.fail_after(30):
                while True:
                    try:
                        ready = await http.get(f"{base}/readyz")
                    except httpx2.TransportError:
                        await anyio.sleep(0.1)
                        continue
                    seen.append((ready.status_code, ready.json()["status"]))
                    if ready.status_code == 200:
                        break
                    await anyio.sleep(0.05)
            assert set(seen) <= {(503, "starting"), (200, "healthy")}
            assert ready.json() == {"status": "healthy"}
            assert (await http.get(f"{base}/livez")).status_code == 200
            assert (await http.get(f"{base}/metrics")).status_code == 401
            scraped = await http.get(
                f"{base}/metrics", headers={"Authorization": f"Bearer {TOKEN}"}
            )
            assert scraped.status_code == 200
            assert 'mcp_gateway_guard_downstream_up{server="weather"} 1' in scraped.text
            rebound = await http.get(f"{base}/readyz", headers={"Host": f"evil.example:{port}"})
            assert rebound.status_code == 421
            # Everything else still needs the token.
            assert (await http.post(f"{base}/mcp", json={})).status_code == 401
        stop.request("test")
        asked = anyio.current_time()
    # With nothing running the stop is quick. (It used to wait out grace + 5 s:
    # uvicorn never clears `started`, which the gateway polled.)
    assert finished[0] - asked < 5
    starts, stops = audit(loaded, "gateway.start"), audit(loaded, "gateway.stop")
    assert len(starts) == len(stops) == 1
    assert stops[0]["reason"] == "test"
    assert stops[0]["run_id"] == starts[0]["run_id"]


# --------------------------------------------------------------------------- #
# OpenTelemetry
# --------------------------------------------------------------------------- #
async def test_otel_spans_and_metrics_without_arguments(weather: LoadedConfig) -> None:
    spans = InMemorySpanExporter()
    reader = InMemoryMetricReader()
    telemetry = Telemetry(
        OtelSettings(enabled=True), span_exporter=spans, metric_reader=reader, set_global=False
    )
    async with (
        Gateway(weather, embedder=FakeEmbedder(), approvers={}, telemetry=telemetry) as gw,
        Client(gw.build_server()) as client,
    ):
        await client.call_tool("search_tools", {"query": "weather"})
        await client.call_tool(
            "call_tool", {"tool": "weather.get_weather", "arguments": {"city": "Secretville"}}
        )
        data = reader.get_metrics_data()
    finished = {s.name: s for s in spans.get_finished_spans()}
    assert {
        "mcp_gateway_guard.search_tools",
        "mcp_gateway_guard.call_tool",
        "mcp_gateway_guard.downstream.call",
    } <= set(finished)
    call = finished["mcp_gateway_guard.call_tool"]
    attrs = dict(call.attributes or {})
    assert attrs["mcp_gateway_guard.tool"] == "weather.get_weather"
    assert attrs["mcp_gateway_guard.status"] == "ok"
    assert attrs["mcp_gateway_guard.server"] == "weather"
    every_value = json.dumps([dict(s.attributes or {}) for s in finished.values()])
    assert "Secretville" not in every_value
    entry = audit(weather, "call")[-1]
    assert entry["trace_id"] == format(call.context.trace_id, "032x")
    assert entry["correlation_id"] == attrs["mcp_gateway_guard.correlation_id"]
    assert data is not None
    names = {m.name for rm in data.resource_metrics for sm in rm.scope_metrics for m in sm.metrics}
    assert {
        "mcp_gateway_guard.tool_calls",
        "mcp_gateway_guard.tool_call.duration",
        "mcp_gateway_guard.health",
        "mcp_gateway_guard.downstream.up",
    } <= (names)


def test_otel_needs_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    from mcp_gateway import config  # noqa: PLC0415

    monkeypatch.setattr(config, "otel_installed", lambda: False)
    with pytest.raises(ValueError, match=r"mcp-gateway-guard\[otel\]"):
        OtelSettings(enabled=True)
    assert not Telemetry(OtelSettings()).enabled


# --------------------------------------------------------------------------- #
# A real SIGTERM (POSIX: Windows has no deliverable SIGTERM)
# --------------------------------------------------------------------------- #
@pytest.mark.skipif(sys.platform == "win32", reason="SIGTERM cannot be sent on Windows")
def test_sigterm_drains_and_audits_the_stop(tmp_path: Path, example_data: dict[str, Path]) -> None:
    port = free_port()
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data)[:1],
        WEATHER_POLICY,
        serve={"transport": "streamable_http", "port": port, "auth_token": TOKEN},
        search={"allow_download": False, "model": "BAAI/not-downloaded"},
    )
    env = {**os.environ, "MCP_GATEWAY_LOG_FORMAT": "json"}
    proc = subprocess.Popen(  # noqa: S603 - our own interpreter and module
        [sys.executable, "-m", "mcp_gateway", "--config", str(loaded.settings.config)],
        cwd=ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        with httpx2.Client() as http:
            for _ in range(300):
                try:
                    if http.get(f"http://127.0.0.1:{port}/readyz").status_code == 200:
                        break
                except httpx2.TransportError:
                    pass
                anyio.run(anyio.sleep, 0.1)
        proc.send_signal(signal.SIGTERM)
        _, err = proc.communicate(timeout=30)
    finally:
        proc.kill()
    assert proc.returncode == 0, err
    stops = audit(loaded, "gateway.stop")
    assert stops
    assert stops[0]["reason"] == "signal SIGTERM"
    assert any(
        json.loads(line).get("message", "").startswith("mcp-gateway-guard: stopping")
        for line in err.splitlines()
        if line.startswith("{")
    )


def test_an_unfinished_model_download_does_not_hold_the_exit(tmp_path: Path) -> None:
    """huggingface_hub downloads in a ThreadPoolExecutor, whose workers Python
    joins at exit even when the pool was started from a daemon thread. A stop
    during a first-run download then waited for the whole download (found by the
    end-to-end audit: 43 s after SIGBREAK). The gateway now leaves at once."""
    script = tmp_path / "linger.py"
    script.write_text(
        "import threading, time, concurrent.futures, sys\n"
        "from mcp_gateway.__main__ import _exit_without_waiting_for_downloads\n"
        "def download():\n"
        "    with concurrent.futures.ThreadPoolExecutor(1) as pool:\n"
        "        pool.submit(time.sleep, 60).result()\n"
        "threading.Thread(target=download, name='model-download', daemon=True).start()\n"
        "time.sleep(0.5)\n"
        "sys.exit(_exit_without_waiting_for_downloads(7))\n",
        encoding="utf-8",
    )
    started = time.monotonic()
    done = subprocess.run(  # noqa: S603 - our own interpreter and script
        [sys.executable, str(script)], capture_output=True, timeout=50, check=False
    )
    assert done.returncode == 7, done.stderr
    assert time.monotonic() - started < 15
