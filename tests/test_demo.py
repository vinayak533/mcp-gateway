"""docs/demo/demo.tape runs end to end, without VHS, against the example servers.

Two end-to-end tests read the commands the tape types and run them in order:

* through bash, exactly as the tape's shell would: ``source docs/demo/setup.sh``,
  the four commands, ``demo_stop`` (skipped where there is no usable bash);
* one by one, as setup.sh maps them: ``mcp-gateway-guard`` is
  ``python -m mcp_gateway`` and ``agent`` is ``scripts/demo.py agent``, with a
  throwaway configuration from ``scripts/demo.py setup`` (runs everywhere).

A change to the tape, the CLI or the gateway's messages that breaks the demo
fails here, not in a recording.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

import pytest

from conftest import ROOT

TAPE = ROOT / "docs" / "demo" / "demo.tape"
SETUP_SH = ROOT / "docs" / "demo" / "setup.sh"
DEMO = ROOT / "scripts" / "demo.py"
ENV_VARS = ("MCP_GATEWAY_CONFIG", "MCP_GATEWAY_POLICIES", "MCP_GATEWAY_HOME")
VHS_INSTALL = "https://github.com/charmbracelet/vhs#installation"

# The four steps of ROADMAP.md task 1.2, in order.
STEPS = [
    "mcp-gateway-guard policy explain filesystem.read_text_file path=.env",
    'agent sqlite.run_query sql="DROP TABLE notes"',
    'agent --approve sqlite.add_note title=standup body="Ship the demo"',
    "mcp-gateway-guard audit verify",
]

_TYPE = re.compile(r"""^Type(?:@\S+)?\s+(?:"(.*)"|`(.*)`|'(.*)')$""")
BEGIN = "@@demo-step-begin"
END = "@@demo-step-end"


@dataclass
class Step:
    returncode: int
    out: str


def typed_in_order(tape: str) -> list[tuple[bool, str]]:
    """Every command the tape types, in order, with whether the recording shows it."""
    lines: list[tuple[bool, str]] = []
    showing = True
    for raw in tape.splitlines():
        line = raw.strip()
        if line in ("Hide", "Show"):
            showing = line == "Show"
        elif match := _TYPE.match(line):
            lines.append((showing, next(g for g in match.groups() if g is not None)))
    return lines


def typed(tape: str) -> tuple[list[str], list[str]]:
    """(commands typed while shown, commands typed while hidden), each in order."""
    lines = typed_in_order(tape)
    return [t for shown, t in lines if shown], [t for shown, t in lines if not shown]


def flat(text: str) -> str:
    """Output with the agent's wrapping and ``|`` bars removed, for phrase checks."""
    return " ".join(text.replace("|", " ").split())


def argv(command: str) -> list[str]:
    program, *args = shlex.split(command)
    if program == "mcp-gateway-guard":
        return [sys.executable, "-m", "mcp_gateway", *args]
    if program == "agent":
        return [sys.executable, str(DEMO), "agent", *args]
    raise AssertionError(f"the tape runs {program!r}, which setup.sh does not provide")


def run(command: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - this interpreter, the repo's scripts, bash, make
        command,
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=240,
        check=False,
    )


def clean_env() -> dict[str, str]:
    """This environment without any MCP_GATEWAY_* setting."""
    return {k: v for k, v in os.environ.items() if not k.startswith("MCP_GATEWAY_")}


def demo_env(folder: Path) -> dict[str, str]:
    """A clean environment plus what setup.sh exports."""
    env = clean_env()
    env["MCP_GATEWAY_CONFIG"] = str(folder / "gateway.yaml")
    env["MCP_GATEWAY_POLICIES"] = str(folder / "policies.yaml")
    env["MCP_GATEWAY_HOME"] = str(folder / "home")
    return env


def notes(folder: Path) -> list[str]:
    with closing(sqlite3.connect(folder / "data" / "example.db")) as conn:
        return [str(r[0]) for r in conn.execute("SELECT title FROM notes ORDER BY id")]


def audited_calls(folder: Path) -> list[str]:
    audit = (folder / "audit" / "audit.jsonl").read_text(encoding="utf-8")
    entries = [json.loads(line) for line in audit.splitlines()]
    return [str(e["status"]) for e in entries if e.get("event") == "call"]


def load_demo() -> ModuleType:
    spec = importlib.util.spec_from_file_location("mcp_gateway_demo_script", DEMO)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_the_four_steps(steps: list[Step]) -> None:
    """What a viewer must see, step by step."""
    explain, drop, write, verify = steps
    # 1. The filesystem template refuses .env, by name.
    assert explain.returncode == 0, explain.out
    assert re.search(r"^verdict\s+DENY$", explain.out, re.MULTILINE), explain.out
    assert "denied name '.env'" in explain.out
    # 2. DROP TABLE is denied, and the denial names the rule and the check.
    assert drop.returncode == 1, drop.out
    assert (
        "Denied by the gateway policy (rule 'sqlite.run_query', check sql): "
        "DROP statements are not allowed"
    ) in flat(drop.out)
    # 3. The write waits for a person, who says yes; then it runs.
    assert write.returncode == 0, write.out
    shown_write = flat(write.out)
    assert "gateway -> person: approval needed" in shown_write
    assert "Tool: sqlite.add_note" in shown_write
    assert "person -> gateway: yes (--approve)" in shown_write
    assert "gateway -> agent: ok" in shown_write
    assert '"created_at"' in shown_write
    # 4. The audit chain is intact.
    assert verify.returncode == 0, verify.out
    assert "OK: the chain is intact" in verify.out


# --------------------------------------------------------------------------- #
# The tape itself
# --------------------------------------------------------------------------- #
def test_tape_shows_the_four_steps_and_hides_only_the_setup() -> None:
    shown, hidden = typed(TAPE.read_text(encoding="utf-8"))
    assert shown == STEPS
    # Nothing that matters happens off camera: the setup, clearing the screen, stopping.
    assert hidden[0] == "source docs/demo/setup.sh"
    assert set(hidden[1:-1]) == {"clear"}
    assert hidden[-1] == "demo_stop"
    # The one-by-one test below does what setup.sh does: same variables, same commands.
    script = SETUP_SH.read_text(encoding="utf-8")
    assert set(re.findall(r"^export (\w+)", script, re.MULTILINE)) == {"PATH", *ENV_VARS}
    assert 'python scripts/demo.py setup "$DEMO_DIR"' in script
    assert "python scripts/demo.py start" in script
    assert 'scripts/demo.py" agent "$@"' in script
    assert 'scripts/demo.py" stop' in script


def git_bash() -> str | None:
    """Git for Windows' bash: ``bash`` on PATH there is often WSL's, which is not tested."""
    git = shutil.which("git")
    if git is None:
        return None
    for folder in list(Path(git).resolve().parents)[:3]:
        candidate = folder / "bin" / "bash.exe"
        if candidate.is_file():
            return str(candidate)
    return None


def usable_bash() -> str | None:
    if sys.platform == "win32":
        return git_bash()
    else:  # mypy skips another platform's else block, but not code after a return
        return shutil.which("bash")


def tape_as_script(tape: str) -> str:
    """The tape's typed lines as one bash script; each shown command between markers."""
    lines = []
    for showing, text in typed_in_order(tape):
        if text == "clear":  # needs a terminal; changes nothing else
            continue
        lines += [f"echo {BEGIN}", text, f'echo "{END} $?"'] if showing else [text]
    return "\n".join(lines) + "\n"


def replayed(stdout: str) -> list[Step]:
    steps = []
    for chunk in stdout.split(f"{BEGIN}\n")[1:]:
        out, _, rest = chunk.partition(f"{END} ")
        steps.append(Step(int(rest.split()[0]), out))
    return steps


def test_tape_runs_end_to_end_in_bash(tmp_path: Path) -> None:
    bash = usable_bash()
    if bash is None:
        pytest.skip("no bash to run the tape's commands in (on Windows: Git for Windows)")
    venv = ROOT / ".venv"
    if not ((venv / "bin" / "python").exists() or (venv / "Scripts" / "python.exe").exists()):
        pytest.skip("setup.sh needs the project's .venv (make deps)")
    script = tmp_path / "tape.sh"
    script.write_text(tape_as_script(TAPE.read_text(encoding="utf-8")), newline="\n")
    env = clean_env()
    env["TMPDIR"] = tmp_path.as_posix()  # where setup.sh makes the demo's folder
    # Overrides a user might have set. setup.sh must keep them away from the demo:
    # with them, the audit log would go elsewhere and the SQLite server stay off.
    elsewhere = tmp_path / "your-own-audit.jsonl"
    env["MCP_GATEWAY__AUDIT__PATH"] = str(elsewhere)
    env["MCP_GATEWAY__SERVERS__SQLITE__ENABLED"] = "false"

    result = run([bash, script.as_posix()], env)

    steps = replayed(result.stdout)
    assert len(steps) == len(STEPS), result.stdout + result.stderr
    check_the_four_steps(steps)
    (folder,) = tmp_path.glob("mcp-gateway-demo.*")
    assert notes(folder) == ["welcome", "standup"]
    assert audited_calls(folder) == ["denied", "approval_pending", "ok"]
    assert not elsewhere.exists()
    # The tape's last line stops the gateway; leaving the shell finds nothing left.
    assert "gateway stopped" in result.stdout
    assert "no gateway to stop" in result.stdout
    assert not (folder / "gateway.pid").exists()


def test_tape_commands_run_one_by_one(tmp_path: Path) -> None:
    folder = tmp_path / "demo"
    env = demo_env(folder)
    setup = run([sys.executable, str(DEMO), "setup", str(folder)], env)
    assert setup.returncode == 0, setup.stderr
    start = run([sys.executable, str(DEMO), "start"], env)
    try:
        assert start.returncode == 0, start.stderr
        check_steps_and_refusal(folder, env)
    finally:
        stop = run([sys.executable, str(DEMO), "stop"], env)
    assert stop.returncode == 0, stop.stderr
    assert "gateway stopped" in stop.stdout
    assert not (folder / "gateway.pid").exists()


def check_steps_and_refusal(folder: Path, env: dict[str, str]) -> None:
    shown, _ = typed(TAPE.read_text(encoding="utf-8"))
    results = [run(argv(command), env) for command in shown]
    check_the_four_steps([Step(r.returncode, r.stdout + r.stderr) for r in results])

    # The table is still there, with the approved note in it.
    assert notes(folder) == ["welcome", "standup"]
    assert audited_calls(folder) == ["denied", "approval_pending", "ok"]

    # Without --approve the person says no, and the write does not run.
    refused = run(argv('agent sqlite.add_note title=again body="Not approved"'), env)
    assert refused.returncode == 1, refused.stderr
    assert "person -> gateway: no" in flat(refused.stdout)
    assert "needs human approval and it was not given (rejected)" in flat(refused.stdout)
    assert notes(folder) == ["welcome", "standup"]
    assert audited_calls(folder)[-1] == "approval_rejected"
    assert run(argv("mcp-gateway-guard audit verify"), env).returncode == 0


# --------------------------------------------------------------------------- #
# make demo
# --------------------------------------------------------------------------- #
@pytest.mark.skipif(shutil.which("vhs") is not None, reason="VHS is installed here")
def test_make_demo_without_vhs_says_where_to_get_it() -> None:
    if sys.platform == "win32":
        shell = shutil.which("pwsh") or shutil.which("powershell")
        assert shell is not None
        command = [shell, "-NoProfile", "-NonInteractive", "-File", str(ROOT / "make.ps1"), "demo"]
    else:
        make = shutil.which("make")
        if make is None:
            pytest.skip("GNU make is not installed")
        command = [make, "--no-print-directory", "-C", str(ROOT), "demo"]
    result = run(command, clean_env())
    assert result.returncode != 0
    output = result.stdout + result.stderr
    assert "VHS is not installed" in output
    assert VHS_INSTALL in output


def test_both_task_runners_record_the_same_tape() -> None:
    for runner in ("Makefile", "make.ps1"):
        text = (ROOT / runner).read_text(encoding="utf-8")
        assert VHS_INSTALL in text, runner
        assert re.search(r"docs[/\\]demo[/\\]demo\.tape", text), runner


# --------------------------------------------------------------------------- #
# scripts/demo.py
# --------------------------------------------------------------------------- #
def test_setup_writes_into_a_new_folder_only(tmp_path: Path) -> None:
    demo = load_demo()
    folder = tmp_path / "demo"
    assert demo.setup(folder) == 0
    assert sorted(p.name for p in folder.iterdir()) == ["gateway.yaml", "policies.yaml", "project"]
    # A second run would overwrite a configuration: refused.
    assert demo.setup(folder) == 2


def test_stop_without_a_gateway_is_harmless(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    demo = load_demo()
    assert demo.setup(tmp_path / "demo") == 0
    monkeypatch.setenv("MCP_GATEWAY_CONFIG", str(tmp_path / "demo" / "gateway.yaml"))
    assert demo.main(["stop"]) == 0
    assert "no gateway to stop" in capsys.readouterr().out


def test_agent_without_setup_says_what_to_do(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("MCP_GATEWAY_CONFIG", raising=False)
    assert load_demo().main(["agent", "sqlite.list_tables"]) == 2
    assert "source docs/demo/setup.sh" in capsys.readouterr().err
