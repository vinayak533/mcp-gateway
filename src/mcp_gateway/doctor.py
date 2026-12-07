"""``mcp-gateway-guard doctor``: is this gateway set up right, and can the agent get around it?

Each check is independent and returns a :class:`Check` (ok, warn, fail or
skip) with what was found and, when something is wrong, what to do. Output
is a readable report, or JSON with ``--json``. The exit status is 1 when any
check fails.

The bypass checks are the point of the exercise: a perfect policy protects
nothing if the agent also has a direct MCP server or a shell tool.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import stat
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal, TextIO

from mcp_gateway import __version__, clients
from mcp_gateway.config import (
    ConfigError,
    GatewayConfig,
    LoadedConfig,
    RuntimeSettings,
    StdioServerConfig,
    find_gateway_file,
    load_config,
    model_cache_dir,
)

Status = Literal["ok", "warn", "fail", "skip"]
MIN_PYTHON = (3, 11)

# Names and commands of MCP servers that hand the agent a shell or arbitrary commands.
SHELL_SERVER = re.compile(
    r"shell|terminal|bash|powershell|cmd\.exe|zsh|desktop-commander|exec|run[-_]?command|ssh",
    re.IGNORECASE,
)
SHELL_TOOL = re.compile(
    r"(^|[._-])(shell|bash|exec|execute|run_command|run_shell|terminal|powershell|cmd)"
    r"([._-]|$)",
    re.IGNORECASE,
)


@dataclass
class Check:
    id: str
    title: str
    status: Status
    summary: str
    details: list[str] = field(default_factory=list)
    fix: str | None = None


# --------------------------------------------------------------------------- #
# Individual checks
# --------------------------------------------------------------------------- #
def check_python() -> Check:
    version = ".".join(map(str, sys.version_info[:3]))
    ok = sys.version_info[:2] >= MIN_PYTHON
    return Check(
        "python",
        "Python",
        "ok" if ok else "fail",
        f"Python {version} ({sys.executable})",
        fix=None if ok else "mcp-gateway-guard needs Python 3.11 or newer",
    )


def check_config(
    settings: RuntimeSettings, env: Mapping[str, str]
) -> tuple[Check, LoadedConfig | None]:
    try:
        loaded = load_config(settings, env)
    except ConfigError as exc:
        return (
            Check(
                "config",
                "Configuration",
                "fail",
                "the configuration does not load, so the gateway will not start",
                details=[str(exc)],
                fix="fix the problems above (`mcp-gateway-guard migrate` if it is about `version`)",
            ),
            None,
        )
    cfg, where = loaded.gateway, loaded.settings
    details = [
        f"gateway.yaml: {where.config or 'none (built-in defaults: no servers)'}",
        {
            "file": f"policy: {where.policies}",
            "inline": f"policy: the `policies:` section of {where.policies}",
            "none": "policy: none configured (every call needs approval)",
        }[loaded.policy_source],
        f"{len(cfg.enabled_servers)} of {len(cfg.servers)} servers enabled, "
        f"{len(loaded.policies.rules)} policy rules",
        f"approval methods: {', '.join(cfg.approval.methods)}",
        f"policy mode: {cfg.policy.mode}",
    ]
    status: Status = "ok"
    summary = "valid"
    fix = None
    if cfg.policy.mode != "enforce":
        what = (
            "every call is forwarded" if cfg.policy.mode == "audit-only" else "no call is forwarded"
        )
        status, summary = (
            "warn",
            f"valid, but the policy is NOT enforced (mode {cfg.policy.mode}: {what})",
        )
        fix = "set `policy: {mode: enforce}` in gateway.yaml when you are done observing"
    elif not cfg.servers:
        status, summary = "warn", "valid, but there are no downstream servers"
        fix = "`mcp-gateway-guard init` imports the servers your MCP clients already use"
    elif loaded.policy_source == "none":
        status, summary = "warn", "valid; no policy file, so every call needs approval"
        fix = "write policies.yaml next to gateway.yaml to allow the tools you trust"
    return Check("config", "Configuration", status, summary, details, fix), loaded


def _probe_config(cfg: GatewayConfig, timeout: float) -> GatewayConfig:
    """The same servers, each tried once with at most ``timeout`` seconds to connect."""
    servers = []
    for server in cfg.servers:
        timeouts = server.timeouts.model_copy(
            update={"connect_seconds": min(server.timeouts.connect_seconds, timeout)}
        )
        restart = server.restart.model_copy(update={"max_attempts": 0})
        servers.append(server.model_copy(update={"timeouts": timeouts, "restart": restart}))
    return cfg.model_copy(update={"servers": servers})


def check_servers(loaded: LoadedConfig, timeout: float) -> list[Check]:
    """Start every enabled server once: does it start, complete the handshake and list tools?"""
    import anyio  # noqa: PLC0415

    from mcp_gateway.downstream import DownstreamManager  # noqa: PLC0415
    from mcp_gateway.policy.engine import PolicyEngine  # noqa: PLC0415

    cfg = loaded.gateway
    if not cfg.enabled_servers:
        return []
    engine = PolicyEngine(loaded.policies)

    async def run() -> list[Check]:
        started = time.perf_counter()
        out: list[Check] = []
        async with DownstreamManager(_probe_config(cfg, timeout)) as manager:
            took = time.perf_counter() - started
            for status in manager.status():
                server = cfg.server(status.name)
                tools = [t for t in manager.tools() if t.server == status.name]
                if status.state != "ready":
                    out.append(
                        Check(
                            f"server:{status.name}",
                            f"Server {status.name}",
                            "fail",
                            f"did not start or complete the MCP handshake ({status.state})",
                            details=[
                                server.describe() if server else "",
                                f"error: {status.last_error or 'none reported'}",
                            ],
                            fix="run the command above in a terminal to see why; check the "
                            "command, its arguments and the environment variables it needs",
                        )
                    )
                    continue
                details = [server.describe() if server else ""]
                if status.protocol_version:
                    details.append(f"protocol {status.protocol_version}")
                ruled = [t for t in tools if engine.rules_for(t.qualified_name)]
                denied = len(tools) - len(ruled)
                if denied:
                    details.append(f"{denied} of {len(tools)} tools have no rule (denied)")
                shells = [
                    t.qualified_name
                    for t in tools
                    if SHELL_TOOL.search(t.name)
                    # Allowed for anyone: a rule for one group counts too.
                    and any(r.decision == "allow" for r in engine.rules_for(t.qualified_name))
                ]
                check = Check(
                    f"server:{status.name}",
                    f"Server {status.name}",
                    "ok",
                    f"ready, {len(tools)} tools (all servers up in {took:.1f}s)",
                    details,
                )
                if shells:
                    check.status = "warn"
                    check.details.append(f"allowed without approval: {', '.join(shells)}")
                    check.fix = "a tool that runs commands should be require_approval or denied"
                out.append(check)
        return out

    try:
        return anyio.run(run)
    except Exception as exc:  # pragma: no cover - the manager reports per server
        return [Check("servers", "Servers", "fail", f"could not start them: {exc}")]


def check_model(cfg: GatewayConfig) -> Check:
    from mcp_gateway.model_cache import is_cached  # noqa: PLC0415

    model = cfg.search.model
    cache = model_cache_dir()
    if is_cached(model, cache):
        return Check("model", "Search model", "ok", f"{model} is cached in {cache}")
    if cfg.search.allow_download:
        return Check(
            "model",
            "Search model",
            "warn",
            f"{model} is not downloaded yet; search matches keywords until it is",
            details=[f"cache: {cache}", "the gateway downloads it in the background on start"],
            fix="`mcp-gateway-guard models download` fetches it now, with progress",
        )
    return Check(
        "model",
        "Search model",
        "warn",
        f"{model} is not downloaded and search.allow_download is false: keyword search only",
        details=[f"cache: {cache}"],
        fix="`mcp-gateway-guard models download`",
    )


def _port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as sock:
        try:
            sock.bind((host.strip("[]"), port))
        except OSError:
            return True
    return False


def check_ports(cfg: GatewayConfig) -> Check:
    wanted: list[tuple[str, str, int]] = []
    if cfg.serve.transport == "streamable_http":
        wanted.append(("serve (Streamable HTTP)", cfg.serve.host, cfg.serve.port))
    if "web" in cfg.approval.methods and cfg.approval.web.port:
        wanted.append(("approval page", cfg.approval.web.host, cfg.approval.web.port))
    if not wanted:
        return Check("ports", "Ports", "skip", "stdio only; no port is needed")
    busy = [f"{what}: {host}:{port}" for what, host, port in wanted if _port_in_use(host, port)]
    free = [f"{what}: {host}:{port} is free" for what, host, port in wanted]
    if busy:
        return Check(
            "ports",
            "Ports",
            "warn",
            "in use: " + "; ".join(busy),
            details=["another program (or a running gateway) is listening there"],
            fix="stop it, or change the port in gateway.yaml",
        )
    return Check("ports", "Ports", "ok", "; ".join(free))


def _writable_by_others(path: Path) -> bool:
    try:
        mode = path.stat().st_mode
    except OSError:
        return False
    return bool(mode & (stat.S_IWGRP | stat.S_IWOTH))


def _can_write_in(folder: Path) -> bool:
    try:
        folder.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=folder, prefix=".mcp-gateway-guard-doctor-"):
            pass
    except OSError:
        return False
    return True


def check_permissions(loaded: LoadedConfig) -> Check:
    details: list[str] = []
    problems: list[str] = []
    fails: list[str] = []
    files = [p for p in (loaded.settings.config, loaded.settings.policies) if p is not None]
    if os.name == "posix":
        for path in {*files, *(p.parent for p in files)}:
            if _writable_by_others(path):
                problems.append(f"{path} can be written by other users")
        details.append("config files: owner-only write checked")
    else:
        details.append("config files: Windows ACLs are not checked; keep them in your profile")
    audit_dir = loaded.gateway.audit.path.parent
    if _can_write_in(audit_dir):
        details.append(f"audit log folder is writable: {audit_dir}")
    else:
        fails.append(f"cannot write the audit log folder {audit_dir}: every call would be denied")
    if loaded.gateway.search.allow_download and not _can_write_in(model_cache_dir()):
        problems.append(f"cannot write the model cache {model_cache_dir()}")
    if fails:
        return Check(
            "permissions",
            "File permissions",
            "fail",
            "; ".join(fails),
            details + problems,
            fix="set audit.path in gateway.yaml to a folder you can write",
        )
    if problems:
        return Check(
            "permissions",
            "File permissions",
            "warn",
            "; ".join(problems),
            details,
            fix="anyone who can edit the policy can loosen the firewall: chmod go-w",
        )
    return Check(
        "permissions", "File permissions", "ok", "config readable, audit log writable", details
    )


def check_audit_chain(path: Path) -> Check:
    """The audit log's hash chain (``mcp-gateway-guard audit verify``), if there is a log yet."""
    from mcp_gateway.audit import verify_chain  # noqa: PLC0415

    try:
        report = verify_chain(path)
    except OSError as exc:
        return Check("audit", "Audit log", "warn", f"cannot read {path}: {exc}")
    if not report.files:
        return Check("audit", "Audit log", "skip", "no audit log yet")
    details = [*report.problems, *report.warnings]
    if not report.ok:
        return Check(
            "audit",
            "Audit log",
            "fail",
            f"the hash chain is broken: {report.problems[0]}",
            details,
            fix="entries were changed, removed or inserted; run `mcp-gateway-guard audit verify`",
        )
    summary = f"hash chain intact ({report.entries} entries)"
    if report.unchained:
        summary += f"; {report.unchained} older entries predate the chain"
    return Check("audit", "Audit log", "warn" if report.warnings else "ok", summary, details)


def _claude_code_denies_bash(cwd: Path, env: Mapping[str, str]) -> bool:
    home = Path(env.get("HOME") or env.get("USERPROFILE") or Path.home())
    for path in (
        cwd / ".claude" / "settings.local.json",
        cwd / ".claude" / "settings.json",
        home / ".claude" / "settings.json",
    ):
        try:
            data = clients.read_json(path) if path.is_file() else {}
        except clients.ClientConfigError:
            continue
        deny = (data.get("permissions") or {}).get("deny") or []
        if any(isinstance(d, str) and (d == "Bash" or d.startswith("Bash(*")) for d in deny):
            return True
    return False


def _dead_launch(entry: Mapping[str, Any]) -> str | None:
    """Why a client's gateway entry cannot start the gateway, or ``None`` if it can.

    The entry is what the client really runs. A venv that was deleted or a
    Python that was upgraded leaves the client with no gateway at all (and the
    agent with whatever else it can reach), while everything else looks fine.
    """
    command: Any = entry.get("command")
    args: Any = entry.get("args")
    if isinstance(command, dict):  # older Zed format
        command, args = command.get("path"), command.get("args")
    if not isinstance(command, str) or not command.strip():
        return "the entry that starts the gateway has no command"
    if any(sep in command for sep in ("/", "\\")):
        if not Path(command).is_file():
            return f"the client starts the gateway with {command}, which does not exist"
    elif shutil.which(command) is None:
        return (
            f"the client starts the gateway with `{command}`, which is not on this PATH "
            "(a client started from a desktop icon may see an even shorter PATH)"
        )
    words = [a for a in args if isinstance(a, str)] if isinstance(args, list) else []
    for i, word in enumerate(words):
        named: str | None = None
        if word in ("--config", "--gateway-config") and i + 1 < len(words):
            named = words[i + 1]
        elif word.startswith(("--config=", "--gateway-config=")):
            named = word.split("=", 1)[1]
        if named is not None and not Path(named).is_file():
            return f"the client starts the gateway with --config {named}, which does not exist"
    return None


def _launch_checks(config: clients.ConfigFile, entries: Sequence[Mapping[str, Any]]) -> list[Check]:
    return [
        Check(
            f"launch:{config.client.id}:{config.scope}",
            f"Launch from {config.label}",
            "fail",
            broken,
            details=[str(config.path)],
            fix=f"`mcp-gateway-guard install --client {config.client.id}` writes a working entry "
            "(run it with the mcp-gateway-guard you want the client to use)",
        )
        for broken in map(_dead_launch, entries)
        if broken is not None
    ]


def check_bypass(
    loaded: LoadedConfig | None, cwd: Path | None, env: Mapping[str, str]
) -> list[Check]:
    """Can the agent reach tools without the gateway? Other MCP servers, or a shell."""
    cwd = cwd or Path.cwd()
    discovery = clients.discover(cwd, env)
    out: list[Check] = []
    using: list[clients.ConfigFile] = []
    for config, servers in discovery.files:
        mine = [n for n, e in servers.items() if isinstance(e, dict) and clients.is_gateway(n, e)]
        others = [n for n in servers if n not in mine]
        if not mine and not others:
            continue
        if mine:
            using.append(config)
            out.extend(_launch_checks(config, [servers[name] for name in mine]))
        if others:
            out.append(
                Check(
                    f"bypass:{config.client.id}:{config.scope}",
                    f"Bypass via {config.label}",
                    "warn" if mine else "skip",
                    (
                        f"{len(others)} other MCP server(s) next to the gateway: "
                        if mine
                        else f"the gateway is not configured here; {len(others)} server(s): "
                    )
                    + ", ".join(others),
                    details=[str(config.path)],
                    fix="`mcp-gateway-guard init` imports them into the gateway "
                    "and makes it the only "
                    "entry (undo with `mcp-gateway-guard undo`)",
                )
            )
    for error in discovery.errors:
        out.append(Check("bypass:unreadable", "Client config", "warn", error))
    if not using:
        out.insert(
            0,
            Check(
                "bypass:none",
                "Clients",
                "warn",
                "no MCP client config starts the gateway yet",
                fix="`mcp-gateway-guard install --client <name>` "
                "(claude-desktop, claude-code, cursor, "
                "vscode, windsurf, zed, cline)",
            ),
        )
    for config in {c.client.id: c for c in using}.values():
        note = config.client.builtin_shell
        if note is None:
            continue
        if config.client.id == "claude-code" and _claude_code_denies_bash(cwd, env):
            out.append(
                Check(
                    "shell:claude-code",
                    "Shell access (Claude Code)",
                    "ok",
                    "Bash is denied in Claude Code's permissions",
                )
            )
            continue
        out.append(
            Check(
                f"shell:{config.client.id}",
                f"Shell access ({config.client.label})",
                "warn",
                note,
                fix="the gateway can only guard what goes through it; restrict or disable "
                "the client's own terminal tool if you need the policy to be the only path",
            )
        )
    if loaded is not None:
        shells = [
            s.name
            for s in loaded.gateway.enabled_servers
            if SHELL_SERVER.search(s.name)
            or (isinstance(s, StdioServerConfig) and SHELL_SERVER.search(" ".join(s.args)))
        ]
        if shells:
            out.append(
                Check(
                    "shell:downstream",
                    "Shell access (downstream)",
                    "warn",
                    f"server(s) that look like they run commands: {', '.join(shells)}",
                    fix="keep their tools at require_approval or deny, and constrain arguments",
                )
            )
    return out


# --------------------------------------------------------------------------- #
# Running and reporting
# --------------------------------------------------------------------------- #
def _config_clients_use(
    settings: RuntimeSettings, cwd: Path | None, env: Mapping[str, str]
) -> tuple[RuntimeSettings, str | None]:
    """Check the gateway.yaml the clients start the gateway with, unless one was named.

    ``init`` and ``install`` write ``--config <path>`` into each client entry,
    and that file can differ from the one found by default (a source checkout's
    ``config/gateway.yaml`` comes first there).
    """
    if settings.config is not None:
        return settings, None
    found = find_gateway_file(env)
    used: dict[Path | None, list[clients.ConfigFile]] = {}
    for path, files in clients.configs_in_use(clients.discover(cwd, env)).items():
        # An entry without --config uses whatever the gateway finds by default.
        used.setdefault(path or found, []).extend(files)
    if len(used) == 1:
        path = next(iter(used))
        if path is not None:
            labels = sorted({c.label for c in used[path]})
            verb = "starts" if len(labels) == 1 else "start"
            return (
                settings.model_copy(update={"config": path}),
                f"checking the file that {', '.join(labels)} {verb} the gateway with",
            )
    if len(used) > 1:
        listed = "; ".join(
            f"{p or 'found by default'} ({', '.join(c.label for c in cs)})"
            for p, cs in used.items()
        )
        return settings, f"clients start the gateway with different configs: {listed}"
    return settings, None


def run(
    settings: RuntimeSettings,
    *,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    servers: bool = True,
    model: bool = True,
    timeout: float = 20.0,
) -> list[Check]:
    env = os.environ if env is None else env
    checks = [check_python()]
    settings, note = _config_clients_use(settings, cwd, env)
    config_check, loaded = check_config(settings, env)
    if note is not None:
        config_check.details.insert(0, note)
    checks.append(config_check)
    if loaded is not None:
        if servers:
            checks.extend(check_servers(loaded, timeout))
        else:
            checks.append(Check("servers", "Servers", "skip", "not started (--no-servers)"))
        if model:
            checks.append(check_model(loaded.gateway))
        else:
            checks.append(Check("model", "Search model", "skip", "not checked (--no-model)"))
        checks.append(check_ports(loaded.gateway))
        checks.append(check_permissions(loaded))
        checks.append(check_audit_chain(loaded.gateway.audit.path))
    checks.extend(check_bypass(loaded, cwd, env))
    return checks


MARK = {"ok": "[ ok ]", "warn": "[warn]", "fail": "[FAIL]", "skip": "[ -- ]"}


def render(checks: Sequence[Check], out: TextIO) -> None:
    out.write(f"mcp-gateway-guard {__version__} doctor\n\n")
    for check in checks:
        out.write(f"{MARK[check.status]} {check.title}: {check.summary}\n")
        for line in check.details:
            for part in str(line).splitlines():
                if part:
                    out.write(f"       {part}\n")
        if check.fix and check.status in ("warn", "fail"):
            out.write(f"       fix: {check.fix}\n")
    counts = {s: sum(1 for c in checks if c.status == s) for s in ("ok", "warn", "fail")}
    out.write(f"\n{counts['ok']} ok, {counts['warn']} warning(s), {counts['fail']} failure(s)\n")


def as_json(checks: Sequence[Check]) -> dict[str, Any]:
    counts = {s: sum(1 for c in checks if c.status == s) for s in ("ok", "warn", "fail", "skip")}
    return {
        "schema": 1,
        "version": __version__,
        "ok": not any(c.status == "fail" for c in checks),
        "counts": counts,
        "checks": [asdict(c) for c in checks],
    }


def dump_json(checks: Sequence[Check], out: TextIO) -> None:
    out.write(json.dumps(as_json(checks), indent=2) + "\n")
