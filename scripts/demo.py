"""The demo recorded by docs/demo/demo.tape: a throwaway gateway and a tiny agent.

Run from the repository root with the project's ``.venv``. ``docs/demo/setup.sh``
runs the first two and defines ``agent`` and ``demo_stop`` for the last two::

    python scripts/demo.py setup DIR
    python scripts/demo.py start
    python scripts/demo.py agent [--approve] SERVER.TOOL [KEY=VALUE ...]
    python scripts/demo.py stop

``setup`` writes ``DIR/gateway.yaml`` and ``DIR/policies.yaml``. Everything the
demo creates stays in DIR; setup.sh points the gateway at it with
``MCP_GATEWAY_CONFIG``, ``MCP_GATEWAY_POLICIES`` and ``MCP_GATEWAY_HOME``, so the
user's own configuration and audit log are never read or written:

* one downstream server, the example SQLite server (``examples/sqlite_server.py``),
  with its database in ``DIR/data``;
* the SQLite rules of the shipped example policy (``config/policies.yaml``: one
  SELECT at a time, ``add_note`` needs approval) and the built-in ``filesystem``
  template for the folder ``DIR/project``;
* Streamable HTTP on 127.0.0.1, a free port and a random bearer token;
  approvals through the agent's MCP client (elicitation); the audit log in
  ``DIR/audit``; no model download (``search.allow_download: false``).

``start`` runs that gateway in the background (``python -m mcp_gateway serve``,
log in ``DIR/gateway.log``) and waits until ``/readyz`` says it is ready. It
gets an empty model cache, so search matches keywords on every machine and the
gateway is ready without loading a model the demo never uses. ``stop`` ends it.
One gateway serves every ``agent`` call, so each call takes well under a second
once the agent has started, as with a gateway that is already running.

``agent`` stands in for an MCP client such as Claude Code or Cursor. It connects
to that gateway, sends one ``call_tool``, and prints what comes back. When the
gateway asks for approval, it prints the question exactly as the gateway sent
it. ``--approve`` answers yes, as a person clicking Approve in their client
would; without it the answer is no.

Exit status: 0 on success (for ``agent``: the tool ran), 1 if not (denied, not
approved, failed), 2 for a usage error.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

if TYPE_CHECKING:
    import mcp_types

ROOT = Path(__file__).resolve().parent.parent
GATEWAY_LOG = "gateway.log"
PID_FILE = "gateway.pid"
LOG_TAIL = 8
MAX_WIDTH = 100
READY_SECONDS = 120.0
STOP_SECONDS = 15.0


# --------------------------------------------------------------------------- #
# setup
# --------------------------------------------------------------------------- #
def demo_policy(project: Path) -> dict[str, Any]:
    """The shipped example policy's SQLite rules plus the filesystem template."""
    from mcp_gateway.policy import templates  # noqa: PLC0415 - setup only

    shipped = yaml.safe_load((ROOT / "config" / "policies.yaml").read_text(encoding="utf-8"))
    template = templates.get("filesystem")
    if template is None:  # pragma: no cover - the template ships with the package
        raise SystemExit("demo setup: the built-in filesystem template is missing")
    filesystem = yaml.safe_load(templates.document("filesystem", template, project))
    sqlite_rules = [r for r in shipped["rules"] if str(r["tool"]).startswith("sqlite.")]
    return {
        "version": 1,
        "default": "deny",
        "servers": {"sqlite": shipped["servers"]["sqlite"]},
        "rules": sqlite_rules + filesystem["rules"],
    }


def free_port() -> int:
    """A port on 127.0.0.1 that nothing listens on now."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def demo_gateway(folder: Path, port: int, token: str) -> dict[str, Any]:
    """The example SQLite server behind a local HTTP gateway, everything kept in ``folder``.

    A policy may only name servers that gateway.yaml defines, so the filesystem
    server the template is written for is defined too, but disabled: the demo
    only asks ``policy explain`` about it and never starts it (no Node needed).
    """
    return {
        "version": 1,
        "servers": [
            {
                "name": "sqlite",
                "description": "Sample SQLite database (examples/sqlite_server.py).",
                "transport": "stdio",
                "command": sys.executable,
                "args": [str(ROOT / "examples" / "sqlite_server.py")],
                "cwd": str(ROOT),
                "env": {"SQLITE_DB_PATH": str(folder / "data" / "example.db")},
            },
            {
                "name": "filesystem",
                "description": "Defined for the filesystem template's rules; not started.",
                "enabled": False,
                "transport": "stdio",
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", str(folder / "project")],
            },
        ],
        "serve": {
            "transport": "streamable_http",
            "host": "127.0.0.1",
            "port": port,
            "auth_token": token,
        },
        "approval": {"methods": ["elicitation"], "timeout_seconds": 60},
        "audit": {"path": str(folder / "audit" / "audit.jsonl")},
        "search": {"allow_download": False},
    }


def _write_yaml(path: Path, header: str, document: dict[str, Any]) -> None:
    text = header + yaml.safe_dump(document, sort_keys=False, allow_unicode=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def setup(folder: Path) -> int:
    from mcp_gateway.config import (  # noqa: PLC0415 - setup only
        ConfigError,
        load_config,
        load_runtime_settings,
    )

    folder = folder.resolve()
    config, policies = folder / "gateway.yaml", folder / "policies.yaml"
    for path in (config, policies):
        if path.exists():
            sys.stderr.write(f"demo setup: {path} exists; give a new or empty folder\n")
            return 2
    project = folder / "project"
    project.mkdir(parents=True, exist_ok=True)
    _write_yaml(
        config,
        "# Written by scripts/demo.py setup for the demo (docs/demo/). Safe to delete.\n"
        "# The token below only guards this throwaway gateway on 127.0.0.1.\n",
        demo_gateway(folder, free_port(), secrets.token_urlsafe(24)),
    )
    _write_yaml(
        policies,
        "# Written by scripts/demo.py setup: the SQLite rules of config/policies.yaml\n"
        f"# and the built-in filesystem template for {project.as_posix()}.\n",
        demo_policy(project),
    )
    try:  # Load both as the gateway will, to fail here and not halfway through a recording.
        load_config(load_runtime_settings(config=config, policies=policies))
    except ConfigError as exc:  # pragma: no cover - the inputs are fixed
        sys.stderr.write(f"demo setup: the generated configuration is invalid: {exc}\n")
        return 2
    sys.stdout.write(f"demo: wrote {config} and {policies}\n")
    return 0


# --------------------------------------------------------------------------- #
# start / stop
# --------------------------------------------------------------------------- #
class Demo:
    """Where the demo's files are, from ``MCP_GATEWAY_CONFIG``."""

    def __init__(self, config: Path) -> None:
        self.config = config.resolve()
        self.folder = self.config.parent
        self.log = self.folder / GATEWAY_LOG
        self.pid_file = self.folder / PID_FILE
        serve = yaml.safe_load(self.config.read_text(encoding="utf-8"))["serve"]
        self.base = f"http://127.0.0.1:{int(serve['port'])}"
        self.token = str(serve["auth_token"])

    @classmethod
    def from_env(cls, command: str) -> Demo | None:
        config = os.environ.get("MCP_GATEWAY_CONFIG")
        if not config:
            sys.stderr.write(
                f"demo {command}: MCP_GATEWAY_CONFIG is not set. Run `source "
                "docs/demo/setup.sh` from the repository root first.\n"
            )
            return None
        return cls(Path(config))

    def log_tail(self) -> str:
        try:
            lines = self.log.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return ""
        return f"last lines of {self.log}:\n" + "".join(f"  {t}\n" for t in lines[-LOG_TAIL:])

    def ready(self) -> bool:
        try:
            with urllib.request.urlopen(f"{self.base}/readyz", timeout=2) as response:  # noqa: S310 - http://127.0.0.1 only
                return int(response.status) == 200  # noqa: PLR2004
        except (urllib.error.URLError, OSError):
            return False


def start() -> int:
    demo = Demo.from_env("start")
    if demo is None:
        return 2
    env = dict(os.environ)
    # An empty model cache: search matches keywords, as on a clean machine.
    env["FASTEMBED_CACHE_PATH"] = str(demo.folder / "models")
    detach: dict[str, Any]
    if sys.platform == "win32":
        detach = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    else:
        detach = {"start_new_session": True}
    with demo.log.open("ab") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "mcp_gateway", "serve"],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            **detach,
        )
    demo.pid_file.write_text(f"{process.pid}\n", encoding="utf-8")
    deadline = time.monotonic() + READY_SECONDS
    while time.monotonic() < deadline:
        if process.poll() is not None:
            sys.stderr.write(f"demo start: the gateway exited ({process.returncode})\n")
            sys.stderr.write(demo.log_tail())
            return 1
        if demo.ready():
            sys.stdout.write(f"demo: gateway ready on {demo.base}/mcp (pid {process.pid})\n")
            return 0
        time.sleep(0.2)
    sys.stderr.write(f"demo start: the gateway was not ready within {READY_SECONDS:g}s\n")
    sys.stderr.write(demo.log_tail())
    _terminate(process.pid)
    return 1


def _terminate(pid: int) -> None:
    """End the gateway. Its stdio servers exit when their stdin closes with it."""
    with contextlib.suppress(OSError):  # already gone
        os.kill(pid, signal.SIGTERM)  # on Windows: TerminateProcess


def _alive(pid: int) -> bool:
    if sys.platform == "win32":
        import ctypes  # noqa: PLC0415

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        code = ctypes.c_ulong()
        kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        kernel32.CloseHandle(handle)
        return code.value == 259  # noqa: PLR2004 - STILL_ACTIVE
    else:
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True


def stop() -> int:
    demo = Demo.from_env("stop")
    if demo is None:
        return 2
    try:
        pid = int(demo.pid_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        sys.stdout.write("demo: no gateway to stop\n")
        return 0
    _terminate(pid)
    deadline = time.monotonic() + STOP_SECONDS
    while _alive(pid) and time.monotonic() < deadline:
        time.sleep(0.1)
    demo.pid_file.unlink(missing_ok=True)
    if _alive(pid):
        sys.stderr.write(f"demo stop: the gateway (pid {pid}) is still running\n")
        return 1
    sys.stdout.write(f"demo: gateway stopped; files kept in {demo.folder}\n")
    return 0


# --------------------------------------------------------------------------- #
# agent
# --------------------------------------------------------------------------- #
def _write(text: str) -> None:
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _show(label: str, text: str) -> None:
    """``label``, then ``text`` indented behind a bar and wrapped to the terminal."""
    _write(label)
    width = max(40, min(shutil.get_terminal_size((MAX_WIDTH, 24)).columns, MAX_WIDTH))
    for line in text.splitlines() or [""]:
        body = line.lstrip(" ")
        indent = "  | " + " " * (len(line) - len(body))
        if not body:
            _write("  |")
            continue
        _write(
            textwrap.fill(
                body,
                width=width,
                initial_indent=indent,
                subsequent_indent=indent + "  ",
                break_long_words=False,
                break_on_hyphens=False,
            )
        )


async def _call(
    demo: Demo, tool: str, arguments: dict[str, Any], approve: bool
) -> mcp_types.CallToolResult:
    """Connect to the running gateway, send one ``call_tool``, answer approval if asked."""
    import httpx2  # noqa: PLC0415 - agent only
    import mcp_types  # noqa: PLC0415
    from mcp import Client  # noqa: PLC0415
    from mcp.client.session import ClientRequestContext  # noqa: PLC0415
    from mcp.client.streamable_http import streamable_http_client  # noqa: PLC0415

    async def on_approval(
        context: ClientRequestContext, params: mcp_types.ElicitRequestParams
    ) -> mcp_types.ElicitResult | mcp_types.ErrorData:
        _show("gateway -> person: approval needed", params.message)
        if approve:
            _write("person -> gateway: yes (--approve)")
            return mcp_types.ElicitResult(action="accept", content={"approve": True})
        _write("person -> gateway: no (pass --approve to say yes)")
        return mcp_types.ElicitResult(action="decline")

    headers = {"Authorization": f"Bearer {demo.token}"}
    async with (
        httpx2.AsyncClient(headers=headers, timeout=60) as http,
        Client(
            streamable_http_client(f"{demo.base}/mcp", http_client=http),
            elicitation_callback=on_approval,
        ) as client,
    ):
        return await client.call_tool("call_tool", {"tool": tool, "arguments": arguments})


def agent(tool: str, arguments: dict[str, Any], *, approve: bool) -> int:
    import anyio  # noqa: PLC0415 - agent only
    import mcp_types  # noqa: PLC0415

    demo = Demo.from_env("agent")
    if demo is None:
        return 2
    _write(f"agent -> gateway: call_tool {tool} {json.dumps(arguments, ensure_ascii=False)}")
    try:
        result = anyio.run(_call, demo, tool, arguments, approve)
    except Exception as exc:  # any failure is reported, never a traceback
        sys.stderr.write(f"demo agent: the gateway call failed: {exc!r}\n{demo.log_tail()}")
        return 1
    text = "\n".join(b.text for b in result.content if isinstance(b, mcp_types.TextContent))
    if result.is_error:
        _show("gateway -> agent: not run", text)
        return 1
    _show("gateway -> agent: ok", text)
    return 0


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="demo.py", description="Throwaway gateway and a tiny MCP agent for docs/demo."
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    setup_cmd = commands.add_parser("setup", help="write the demo's gateway.yaml + policies.yaml")
    setup_cmd.add_argument("folder", type=Path)
    commands.add_parser("start", help="run the demo's gateway in the background")
    commands.add_parser("stop", help="stop it")
    agent_cmd = commands.add_parser("agent", help="call one tool through the gateway")
    agent_cmd.add_argument("--approve", action="store_true", help="say yes if asked to approve")
    agent_cmd.add_argument("tool", help="<server>.<tool>")
    agent_cmd.add_argument("args", nargs="*", metavar="KEY=VALUE", help="as in policy explain")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "setup":
        return setup(args.folder)
    if args.command == "start":
        return start()
    if args.command == "stop":
        return stop()
    from mcp_gateway.policy.testing import parse_arguments  # noqa: PLC0415

    try:
        arguments = parse_arguments(args.args)
    except ValueError as exc:
        sys.stderr.write(f"demo agent: {exc}\n")
        return 2
    return agent(args.tool, arguments, approve=args.approve)


if __name__ == "__main__":
    raise SystemExit(main())
