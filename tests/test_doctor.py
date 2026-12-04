"""`mcp-gateway-guard doctor`."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from conftest import EXAMPLES
from mcp_gateway import clients, doctor, paths
from mcp_gateway.config import load_runtime_settings


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    monkeypatch.setattr(paths, "source_root", lambda: None)
    home = tmp_path / "home"
    home.mkdir()
    return {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "APPDATA": str(home / "AppData" / "Roaming"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "MCP_GATEWAY_HOME": str(tmp_path / "guard-home"),
    }


def write_gateway(folder: Path, servers: list[dict[str, object]], **extra: object) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "gateway.yaml"
    data = {"version": 1, "servers": servers, "audit": {"path": str(folder / "audit.jsonl")}}
    path.write_text(yaml.safe_dump({**data, **extra}), encoding="utf-8")
    return path


WEATHER: dict[str, object] = {
    "name": "weather",
    "command": sys.executable,
    "args": [str(EXAMPLES / "weather_server.py")],
}


def by_id(checks: list[doctor.Check]) -> dict[str, doctor.Check]:
    return {c.id: c for c in checks}


def test_a_healthy_server_and_the_missing_client_entry(tmp_path: Path, env: dict[str, str]) -> None:
    path = write_gateway(tmp_path / "cfg", [WEATHER])
    (tmp_path / "cfg" / "policies.yaml").write_text(
        "rules:\n  - {tool: weather.*, decision: allow}\n", encoding="utf-8"
    )
    checks = by_id(
        doctor.run(load_runtime_settings(config=path), env=env, cwd=tmp_path, model=False)
    )
    assert checks["python"].status == "ok"
    assert checks["config"].status == "ok"
    assert checks["server:weather"].status == "ok"
    assert "2 tools" in checks["server:weather"].summary
    assert checks["ports"].status == "skip"
    assert checks["permissions"].status == "ok"
    assert checks["audit"].status == "skip"  # no log yet
    assert checks["bypass:none"].status == "warn"  # no client starts the gateway yet


def test_a_broken_server_fails_with_its_error(tmp_path: Path, env: dict[str, str]) -> None:
    broken: dict[str, object] = {
        "name": "broken",
        "command": sys.executable,
        "args": ["-c", "raise SystemExit(3)"],
    }
    path = write_gateway(tmp_path / "cfg", [broken])
    checks = doctor.run(load_runtime_settings(config=path), env=env, cwd=tmp_path, model=False)
    check = by_id(checks)["server:broken"]
    assert check.status == "fail"
    assert check.fix is not None
    assert not doctor.as_json(checks)["ok"]


@pytest.mark.parametrize("mode", ["audit-only", "dry-run"])
def test_a_policy_that_is_not_enforced_is_a_warning(
    tmp_path: Path, env: dict[str, str], mode: str
) -> None:
    path = write_gateway(tmp_path / "cfg", [WEATHER], policy={"mode": mode})
    (tmp_path / "cfg" / "policies.yaml").write_text("rules: []\n", encoding="utf-8")
    check = doctor.check_config(load_runtime_settings(config=path), env)[0]
    assert check.status == "warn"
    assert "NOT enforced" in check.summary
    assert f"policy mode: {mode}" in check.details


def test_an_invalid_config_fails_and_stops_there(tmp_path: Path, env: dict[str, str]) -> None:
    path = tmp_path / "gateway.yaml"
    path.write_text("servers:\n  - name: x\n    comand: y\n", encoding="utf-8")
    checks = by_id(doctor.run(load_runtime_settings(config=path), env=env, cwd=tmp_path))
    assert checks["config"].status == "fail"
    assert "did you mean 'command'?" in checks["config"].details[0]
    assert "model" not in checks  # nothing that needs a valid config ran


def test_bypass_other_servers_and_shells(tmp_path: Path, env: dict[str, str]) -> None:
    path = write_gateway(
        tmp_path / "cfg",
        [{"name": "shell", "command": "npx", "args": ["-y", "some-shell-server"]}],
    )
    desktop = clients.location_for("claude-desktop", None, tmp_path, env).path
    desktop.parent.mkdir(parents=True)
    desktop.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "mcp-gateway-guard": {
                        "command": "uvx",
                        "args": ["mcp-gateway-guard", "--config", str(path)],
                    },
                    "filesystem": {"command": "npx"},
                }
            }
        ),
        encoding="utf-8",
    )
    code = clients.location_for("claude-code", "project", tmp_path, env).path
    same = {"command": "mcp-gateway-guard", "args": ["--config", str(path)]}
    code.write_text(json.dumps({"mcpServers": {"mcp-gateway-guard": same}}), "utf-8")

    checks = by_id(
        doctor.run(load_runtime_settings(), env=env, cwd=tmp_path, servers=False, model=False)
    )
    bypass = checks["bypass:claude-desktop:user"]
    assert bypass.status == "warn"
    assert "filesystem" in bypass.summary
    assert checks["shell:claude-code"].status == "warn"  # its own Bash tool
    assert checks["shell:downstream"].status == "warn"  # a server named "shell"

    # Denying Bash in Claude Code's settings clears that warning.
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text(json.dumps({"permissions": {"deny": ["Bash"]}}), encoding="utf-8")
    checks = by_id(
        doctor.run(load_runtime_settings(), env=env, cwd=tmp_path, servers=False, model=False)
    )
    assert checks["shell:claude-code"].status == "ok"


def test_the_config_the_clients_use_is_the_one_checked(tmp_path: Path, env: dict[str, str]) -> None:
    path = write_gateway(tmp_path / "elsewhere", [])
    desktop = clients.location_for("claude-desktop", None, tmp_path, env).path
    desktop.parent.mkdir(parents=True)
    entry = {"command": "uvx", "args": ["mcp-gateway-guard", "--config", str(path)]}
    desktop.write_text(json.dumps({"mcpServers": {"mcp-gateway-guard": entry}}), encoding="utf-8")
    checks = by_id(
        doctor.run(load_runtime_settings(), env=env, cwd=tmp_path, servers=False, model=False)
    )
    assert f"gateway.yaml: {path}" in checks["config"].details
    assert "Claude Desktop (user) starts the gateway with" in checks["config"].details[0]


def test_a_busy_port_is_reported(tmp_path: Path, env: dict[str, str]) -> None:
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        path = write_gateway(
            tmp_path / "cfg", [], approval={"methods": ["web"], "web": {"port": port}}
        )
        checks = by_id(
            doctor.run(load_runtime_settings(config=path), env=env, cwd=tmp_path, model=False)
        )
    assert checks["ports"].status == "warn"
    assert str(port) in checks["ports"].summary


def test_doctor_json_on_the_command_line(tmp_path: Path) -> None:
    path = write_gateway(tmp_path / "cfg", [])
    proc = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "mcp_gateway",
            "doctor",
            "--json",
            "--no-servers",
            "--no-model",
            "--config",
            str(path),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env={
            "MCP_GATEWAY_HOME": str(tmp_path / "guard-home"),
            "HOME": str(tmp_path),
            "USERPROFILE": str(tmp_path),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        },
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    assert report["ok"] is True
    assert {"python", "config", "ports", "permissions"} <= {c["id"] for c in report["checks"]}


def test_audit_chain_check(tmp_path: Path) -> None:
    from mcp_gateway.audit import AuditLog  # noqa: PLC0415

    path = tmp_path / "audit.jsonl"
    assert doctor.check_audit_chain(path).status == "skip"
    log = AuditLog(path)
    for i in range(3):
        log.write("call", i=i)
    ok = doctor.check_audit_chain(path)
    assert (ok.status, ok.summary) == ("ok", "hash chain intact (3 entries)")
    rows = path.read_bytes().split(b"\n")
    rows[1] = rows[1].replace(b'"i":1', b'"i":9')
    path.write_bytes(b"\n".join(rows))
    broken = doctor.check_audit_chain(path)
    assert broken.status == "fail"
    assert "chain broken" in broken.summary
