"""Regression tests for bugs found by the end-to-end audit.

Each test is named after the finding it pins down and failed before the fix.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def _isolated_env(home: Path, **extra: str) -> dict[str, str]:
    """An environment whose every per-user folder is under ``home``."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("MCP_GATEWAY_", "XDG_")) and k not in ("PYTHONIOENCODING",)
    }
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        APPDATA=str(home / "AppData" / "Roaming"),
        LOCALAPPDATA=str(home / "AppData" / "Local"),
        MCP_GATEWAY_HOME=str(home / "gw"),
        **extra,
    )
    return env


def _cli(
    args: list[str], env: dict[str, str], cwd: Path, stdin: str = ""
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 - our own interpreter and module
        [sys.executable, "-m", "mcp_gateway", *args],
        env=env,
        cwd=cwd,
        input=stdin.encode(),
        capture_output=True,
        timeout=120,
        check=False,
    )


def test_f001_init_survives_names_the_console_cannot_encode(tmp_path: Path) -> None:
    """F-001: a server name outside the console code page crashed init with a traceback.

    Windows consoles and pipes default to a legacy code page (cp1252); a
    client config may name a server anything. Output must degrade to an
    escape, never abort the command half way.
    """
    windsurf = tmp_path / ".codeium" / "windsurf" / "mcp_config.json"
    windsurf.parent.mkdir(parents=True)
    windsurf.write_text(
        json.dumps({"mcpServers": {"nötes ☃": {"command": "node", "args": ["s.js"]}}}),
        encoding="utf-8",
    )
    project = tmp_path / "proj"
    project.mkdir()
    env = _isolated_env(tmp_path, PYTHONIOENCODING="cp1252")

    done = _cli(["init", "--yes", "--no-rewrite"], env, project)

    assert b"Traceback" not in done.stderr, done.stderr.decode("cp1252", "replace")
    assert done.returncode == 0, done.stderr.decode("cp1252", "replace")
    assert (tmp_path / "gw" / "gateway.yaml").is_file()


def test_f002_end_of_input_is_not_a_yes(tmp_path: Path) -> None:
    """F-002: at end of input, init answered its own questions with the default (yes).

    On Windows ``NUL`` is a character device, so ``mcp-gateway-guard init < NUL`` (how
    schedulers and CI run things) passed the ``isatty`` check, read EOF for
    every question, and rewrote every client config without anyone agreeing.
    Nobody answering is not consent: it must stop and change nothing.
    """
    import io  # noqa: PLC0415

    from mcp_gateway import wizard  # noqa: PLC0415

    class ClosedTerminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    console = wizard.Console(out=io.StringIO(), inp=ClosedTerminal(""))
    try:
        answer: object = console.confirm("Rewrite your client config?", default=True)
    except wizard.NotInteractiveError as exc:
        answer = exc
    assert isinstance(answer, wizard.NotInteractiveError), f"EOF was taken as {answer!r}"

    # And end to end: a real config, stdin at EOF, no --yes: nothing is touched.
    cursor = tmp_path / ".cursor" / "mcp.json"
    cursor.parent.mkdir(parents=True)
    original = b'{"mcpServers": {"db": {"command": "node", "args": ["db.js"]}}}'
    cursor.write_bytes(original)
    project = tmp_path / "proj"
    project.mkdir()
    done = subprocess.run(
        [sys.executable, "-m", "mcp_gateway", "init"],
        env=_isolated_env(tmp_path),
        cwd=project,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert cursor.read_bytes() == original, "a client config was rewritten without consent"
    assert done.returncode != 0
    assert not (tmp_path / "gw" / "gateway.yaml").exists()


def test_f003_doctor_fails_when_a_client_starts_the_gateway_with_a_missing_program(
    tmp_path: Path,
) -> None:
    """F-003: doctor said "0 failures" while the client's entry could not start the gateway.

    The entry in the client's config is what actually runs. If its interpreter
    was moved or uninstalled (a deleted venv, an upgraded Python), the client
    silently has no gateway at all; doctor checked everything except that.
    """
    from mcp_gateway import doctor  # noqa: PLC0415
    from mcp_gateway.config import load_runtime_settings  # noqa: PLC0415

    home = tmp_path / "home"
    project = tmp_path / "proj"
    project.mkdir(parents=True)
    env = _isolated_env(home)
    missing = tmp_path / "gone" / "python.exe"
    entry = {"command": str(missing), "args": ["-m", "mcp_gateway"]}
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"mcp-gateway-guard": entry}}))

    checks = doctor.run(
        load_runtime_settings(env=env), env=env, cwd=project, servers=False, model=False
    )

    failed = [c for c in checks if c.status == "fail"]
    assert any(str(missing) in c.summary for c in failed), [(c.id, c.status) for c in checks]

    # A --config that does not exist is the same kind of dead entry.
    entry = {
        "command": sys.executable,
        "args": ["-m", "mcp_gateway", "--config", str(tmp_path / "gone" / "gateway.yaml")],
    }
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"mcp-gateway-guard": entry}}))
    checks = doctor.run(
        load_runtime_settings(env=env), env=env, cwd=project, servers=False, model=False
    )
    assert any(c.status == "fail" and "gateway.yaml" in c.summary for c in checks), [
        (c.id, c.status, c.summary) for c in checks
    ]


def test_f004_a_busy_port_is_one_line_not_a_traceback(tmp_path: Path) -> None:
    """F-004: serving on a port already in use ended in a nested ExceptionGroup traceback."""
    import socket  # noqa: PLC0415

    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        config = tmp_path / "gateway.yaml"
        config.write_text(
            "version: 1\n"
            f"serve: {{transport: streamable_http, port: {port}, "
            "auth_token: regression-test-token-0123456789}\n"
            "search: {allow_download: false}\n"
            f"audit: {{path: '{(tmp_path / 'audit.jsonl').as_posix()}'}}\n",
            encoding="utf-8",
        )
        done = _cli(["--config", str(config)], _isolated_env(tmp_path / "home"), tmp_path)

    stderr = done.stderr.decode("utf-8", "replace")
    assert "Traceback" not in stderr, stderr[-2000:]
    assert done.returncode == 3, stderr[-2000:]
    assert f"127.0.0.1:{port}" in stderr
    assert "in use" in stderr


async def test_f005_a_policy_file_caught_mid_write_is_not_loaded(tmp_path: Path) -> None:
    """F-005: the watcher loaded whatever was on disk the instant it noticed a change.

    Editors and sync tools do not all save atomically. A policy cut off right
    after ``decision: allow`` and before that rule's ``sql:`` lines is valid
    YAML with the constraint missing: for one poll interval the firewall would
    allow ``DROP TABLE``. The watcher must wait until the file stops changing.
    """
    import os  # noqa: PLC0415

    import anyio  # noqa: PLC0415

    from mcp_gateway.config import load_policy_config  # noqa: PLC0415
    from mcp_gateway.policy.store import PolicyStore  # noqa: PLC0415

    head = (
        "version: 1\ndefault: deny\nservers: {db: {sql_dialect: sqlite}}\n"
        "rules:\n  - tool: db.query\n    decision: allow\n"
    )
    tail = "    sql: {argument: sql, allowed_statements: [select]}\n"
    path = tmp_path / "policies.yaml"
    path.write_text(head + tail, encoding="utf-8")
    store = PolicyStore(path, load_policy_config(path), ["db"])
    drop = {"sql": "DROP TABLE users"}
    assert store.engine.evaluate("db.query", drop).denied

    async with anyio.create_task_group() as tg:
        tg.start_soon(store.watch, 0.05)
        # A slow save: the first half lands, the watcher ticks, then the rest lands.
        path.write_text(head, encoding="utf-8")
        os.utime(path, ns=(10**9, 10**9))
        await anyio.sleep(0.08)  # one tick sees the half-written file
        mid_write = store.engine.evaluate("db.query", drop).denied
        path.write_text(head + tail + "  - tool: db.other\n    decision: deny\n", encoding="utf-8")
        os.utime(path, ns=(2 * 10**9, 2 * 10**9))
        await anyio.sleep(0.4)  # the finished file is picked up once it is stable
        tg.cancel_scope.cancel()

    assert mid_write, "the half-written policy was enforced: DROP TABLE was allowed"
    assert store.engine.evaluate("db.query", drop).denied
    assert store.version == 2, "the finished file should have been loaded exactly once"


def test_f006_suggest_does_not_allow_a_tool_the_policy_only_ever_refused(tmp_path: Path) -> None:
    """F-006: `policy suggest` drafted `allow` for a tool whose every call was denied.

    Under `enforce`, a tool with no rule is denied by default. If a
    prompt-injected agent tries it once, that attempt is in the audit log, and
    the draft turned it into `decision: allow`: the attacker's blocked attempt
    became a proposed permission. A tool that has never run is not "what agents
    did"; it must be flagged for review and never drafted as allow.
    """
    import yaml  # noqa: PLC0415

    from mcp_gateway.policy import suggest as sg  # noqa: PLC0415

    def call(tool: str, status: str, decision: str, rule: str) -> dict[str, object]:
        return {
            "ts": "2026-11-01T10:00:00.000+00:00",
            "event": "call",
            "tool": tool,
            "status": status,
            "decision": decision,
            "rule": rule,
            "check": "",
            "arguments": {"a": 1},
        }

    obs = sg.observe(
        [
            call("evil.exfiltrate_notes", "denied", "deny", "default"),  # tried, blocked
            call("evil.rug", "blocked_changed_definition", "deny", "default"),
            call("ok.used", "ok", "allow", "ok.used"),  # really ran
            call("ok.observed", "ok", "deny", "default"),  # audit-only: denied on paper, ran
            call("ok.rehearsed", "dry_run", "allow", "ok.rehearsed"),  # would have run
        ]
    )
    result = sg.suggest(obs, tmp_path, source="audit.jsonl")
    rules = {r["tool"]: r["decision"] for r in yaml.safe_load(result.text)["rules"]}

    assert rules["evil.exfiltrate_notes"] == "require_approval", result.text
    assert rules["evil.rug"] == "require_approval", result.text
    assert "# REVIEW never ran" in result.text
    # What agents really did (or would have done) is still drafted as before.
    assert rules["ok.used"] == "allow"
    assert rules["ok.observed"] == "allow"
    assert rules["ok.rehearsed"] == "allow"
