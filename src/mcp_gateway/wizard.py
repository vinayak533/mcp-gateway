"""``mcp-gateway-guard init``, ``install`` and ``undo``: set the gateway up from existing clients.

``init`` reads the MCP servers every installed client already has
(:mod:`mcp_gateway.clients`), writes them into ``gateway.yaml``, writes a
starter policy in which every server needs approval, and offers to make the
gateway the only MCP server in those clients. Every client file it changes is
backed up first; ``undo`` puts it back.

These commands talk to a person, so unlike the server they write to stdout.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

import yaml

from mcp_gateway import clients, paths
from mcp_gateway.clients import ConfigFile, ImportedServer, Skipped
from mcp_gateway.config import (
    GATEWAY_FILE,
    INLINE_POLICY_KEY,
    POLICY_FILE,
    ConfigError,
    find_gateway_file,
    load_config,
    load_runtime_settings,
)
from mcp_gateway.policy import templates
from mcp_gateway.policy.templates import Template

_VAR = re.compile(r"\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(:-[^}]*)?\}")


# --------------------------------------------------------------------------- #
# Talking to the person
# --------------------------------------------------------------------------- #
class NotInteractiveError(Exception):
    """A question needs an answer but there is nobody to ask."""


@dataclass
class Console:
    """Output and yes/no questions. ``assume_yes`` answers every question with yes."""

    assume_yes: bool = False
    out: TextIO = field(default_factory=lambda: sys.stdout)
    inp: TextIO = field(default_factory=lambda: sys.stdin)

    def say(self, text: str = "") -> None:
        self.out.write(text + "\n")
        self.out.flush()

    def confirm(self, question: str, default: bool = True) -> bool:
        if self.assume_yes:
            self.say(f"{question} yes (--yes)")
            return True
        if not self.inp.isatty():
            raise NotInteractiveError(
                f"{question!r} needs an answer, but stdin is not a terminal; pass --yes"
            )
        hint = "[Y/n]" if default else "[y/N]"
        while True:
            self.out.write(f"{question} {hint} ")
            self.out.flush()
            answer = self.inp.readline()
            if not answer:
                # End of input: nobody is there. Windows' NUL device passes the
                # isatty() check above, so this is where `init < NUL` lands. An
                # unanswered question is not a yes (the defaults rewrite client
                # configs), so stop instead of taking the default.
                raise NotInteractiveError(
                    f"{question!r} needs an answer, but the input ended; pass --yes"
                )
            answer = answer.strip().lower()
            if not answer:
                return default
            if answer in ("y", "yes"):
                return True
            if answer in ("n", "no"):
                return False


# --------------------------------------------------------------------------- #
# Writing gateway.yaml and the starter policy
# --------------------------------------------------------------------------- #
def missing_variables(entries: Sequence[Mapping[str, Any]], env: Mapping[str, str]) -> list[str]:
    """``${VAR}`` references (without a default) whose variable is not set."""
    found: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif isinstance(node, str):
            for match in _VAR.finditer(node):
                name, default = match.group(1), match.group(2)
                if name and default is None and name not in env and name != "GATEWAY_PYTHON":
                    found.add(name)

    walk(list(entries))
    return sorted(found)


def _yaml_block(data: Any, indent: int = 0) -> str:
    text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100)
    pad = " " * indent
    return "".join(pad + line if line.strip() else line for line in text.splitlines(True))


def _comment(lines: Sequence[str]) -> str:
    return "".join(f"# {line}".rstrip() + "\n" for line in lines)


def gateway_yaml(
    servers: Sequence[ImportedServer],
    *,
    policy: str | None = None,
    when: datetime | None = None,
) -> str:
    """The text of gateway.yaml. ``policy``: the policy document, as a section (single file)."""
    when = when or datetime.now(UTC)
    sources = sorted({f"{s.source.label}: {s.source.path}" for s in servers})
    head = [
        "mcp-gateway-guard gateway configuration, "
        f"written by `mcp-gateway-guard init` on {when:%Y-%m-%d}.",
        "",
        "Only `servers` is needed; everything else has a safe default (see",
        "docs/configuration.md). `mcp-gateway-guard doctor` checks this file and each server.",
    ]
    if sources:
        head += ["", "Imported from:", *(f"  {s}" for s in sources)]
    if any("env" in s.entry or "headers" in s.entry for s in servers):
        head += [
            "",
            "Values under env/headers were copied from the client configs as they were.",
            "For secrets, prefer ${VAR} and set the variable where the client starts",
            "the gateway.",
        ]
    text = _comment(head) + "version: 1\n\n"
    if servers:
        text += "servers:\n"
        for server in servers:
            notes = [f"from {server.source.label} ({server.original_name!r})"]
            notes += [f"NOTE: {w}" for w in server.warnings]
            text += "".join(f"  # {n}\n" for n in notes)
            text += _yaml_block([server.entry], indent=2)
    else:
        text += _comment(
            [
                "No servers yet. Add one like this:",
                "  - name: files",
                "    command: npx",
                '    args: ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/notes"]',
            ]
        )
        text += "servers: []\n"
    if policy is not None:
        text += f"\n{INLINE_POLICY_KEY}:\n" + "".join(
            ("  " + line if line.strip() else line) for line in policy.splitlines(True)
        )
    return text


@dataclass(frozen=True)
class DiscoveredTool:
    name: str
    read_only_hint: bool | None


def resolve_templates(
    specs: Sequence[str], servers: Sequence[ImportedServer]
) -> tuple[dict[str, Template], list[str]]:
    """Map ``--template NAME[=SERVER]`` options to imported servers.

    Without ``=SERVER`` the template applies to every imported server that
    runs its package (or is named after it). Returns (server -> template, errors).
    """
    chosen: dict[str, Template] = {}
    errors: list[str] = []
    names = {s.name for s in servers}
    for spec in specs:
        name, _, server = spec.partition("=")
        template = templates.get(name)
        if template is None:
            errors.append(f"no template {name!r} (choose from {', '.join(templates.names())})")
            continue
        if server:
            if server not in names:
                shown = ", ".join(sorted(names)) or "none"
                errors.append(f"--template {spec}: no imported server {server!r} ({shown})")
                continue
            targets = [server]
        else:
            targets = [s.name for s in servers if template.matches(s.entry)] or [
                s.name for s in servers if s.name in (template.name, *template.aliases)
            ]
            if not targets:
                errors.append(
                    f"--template {spec}: no imported server runs {template.name}; name it "
                    f"with --template {name}=<server>"
                )
        for target in targets:
            if target in chosen and chosen[target] is not template:
                errors.append(f"{target!r} has two templates ({chosen[target].name}, {name})")
            chosen[target] = template
    return chosen, errors


def policy_yaml(
    servers: Sequence[ImportedServer],
    tools: Mapping[str, Sequence[DiscoveredTool]] | None = None,
    *,
    when: datetime | None = None,
    chosen_templates: Mapping[str, Template] | None = None,
    project: Path | None = None,
) -> str:
    """The starter policy: default deny, every server at require_approval.

    ``tools`` (from ``init --discover``) adds each server's tools as
    commented-out rules, ready to be switched on one by one.
    ``chosen_templates`` (from ``init --template``) replaces a server's
    require_approval wildcard with that template's rules.
    """
    chosen_templates = chosen_templates or {}
    project = project or Path.cwd()
    when = when or datetime.now(UTC)
    text = _comment(
        [
            f"Starter policy written by `mcp-gateway-guard init` on {when:%Y-%m-%d}.",
            "",
            "Anything without a rule is denied. Every imported server starts at",
            "require_approval: each call waits for your yes. When you trust a tool,",
            "give it its own rule (an exact rule wins over the server's wildcard):",
            "  - tool: <server>.<tool>",
            "    decision: allow",
            "Constraints (paths, sql, arguments, rate_limit) are in docs/policies.md.",
            "Edits are picked up while the gateway runs.",
        ]
    )
    text += "version: 1\ndefault: deny\n\n"
    if not servers:
        return text + "rules: []\n"
    text += "rules:\n"
    for server in servers:
        if server.entry.get("enabled") is False:
            text += f"  # {server.name} is disabled in gateway.yaml\n"
        template = chosen_templates.get(server.name)
        if template is not None:
            text += f"  # {server.name}: the {template.name} template (`init --template`)\n"
            text += template.render_rules(server.name, project) + "\n"
            continue
        text += _yaml_block(
            [
                {
                    "tool": f"{server.name}.*",
                    "decision": "require_approval",
                    "reason": f"Imported from {server.source.client.label}; not reviewed yet.",
                }
            ],
            indent=2,
        )
        found = (tools or {}).get(server.name)
        if found:
            text += f"  # {server.name}'s tools (hints come from the server; not verified):\n"
            for tool in found:
                hint = "  # read-only hint" if tool.read_only_hint else ""
                text += f"  # - {{tool: {server.name}.{tool.name}, decision: allow}}{hint}\n"
        text += "\n"
    return text


def validate_generated(
    gateway_text: str, policy_text: str | None, folder: Path, env: Mapping[str, str]
) -> None:
    """Load the generated files exactly as the gateway will (in a scratch folder).

    ``${VAR}`` references to unset variables are given a placeholder for the
    check; :func:`missing_variables` reports them separately.
    """
    import tempfile  # noqa: PLC0415

    with tempfile.TemporaryDirectory(dir=folder if folder.is_dir() else None) as tmp:
        gpath = Path(tmp) / GATEWAY_FILE
        gpath.write_text(gateway_text, encoding="utf-8")
        policy_path = None
        if policy_text is not None:
            policy_path = Path(tmp) / POLICY_FILE
            policy_path.write_text(policy_text, encoding="utf-8")
        data = yaml.safe_load(gateway_text) or {}
        placeholder = dict(env)
        for name in missing_variables(data.get("servers") or [], env):
            placeholder[name] = "placeholder"
        settings = load_runtime_settings(config=gpath, policies=policy_path)
        load_config(settings, env=placeholder)


# --------------------------------------------------------------------------- #
# Discovering tools (init --discover)
# --------------------------------------------------------------------------- #
def discover_tools(
    gateway_text: str, folder: Path, timeout: float = 30.0
) -> dict[str, list[DiscoveredTool]]:
    """Start each server once and list its tools (only with ``init --discover``)."""
    import tempfile  # noqa: PLC0415

    import anyio  # noqa: PLC0415

    from mcp_gateway.config import load_gateway_config  # noqa: PLC0415
    from mcp_gateway.downstream import DownstreamManager  # noqa: PLC0415

    with tempfile.TemporaryDirectory(dir=folder if folder.is_dir() else None) as tmp:
        gpath = Path(tmp) / GATEWAY_FILE
        gpath.write_text(gateway_text, encoding="utf-8")
        env = dict(os.environ)
        env["MCP_GATEWAY__DEFAULTS__TIMEOUTS__CONNECT_SECONDS"] = str(timeout)
        env["MCP_GATEWAY__DEFAULTS__RESTART__MAX_ATTEMPTS"] = "0"
        config = load_gateway_config(gpath, env)

    async def run() -> dict[str, list[DiscoveredTool]]:
        found: dict[str, list[DiscoveredTool]] = {}
        async with DownstreamManager(config) as manager:
            for tool in manager.tools():
                hints = tool.tool.annotations
                found.setdefault(tool.server, []).append(
                    DiscoveredTool(tool.name, hints.read_only_hint if hints else None)
                )
        return found

    return anyio.run(run)


# --------------------------------------------------------------------------- #
# init
# --------------------------------------------------------------------------- #
@dataclass
class InitOptions:
    config_dir: Path | None = None
    single_file: bool = False
    only_clients: list[str] | None = None
    rewrite: bool = True
    discover: bool = False
    force: bool = False
    cwd: Path | None = None
    templates: list[str] = field(default_factory=list)
    """``--template NAME[=SERVER]`` options."""
    project: Path | None = None
    """The folder path-scoped templates allow (default: ``cwd``, else the current folder)."""


def _backup_existing(path: Path) -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    target = path.with_name(f"{path.name}.bak-{stamp}")
    path.replace(target)
    return target


def init(console: Console, options: InitOptions, env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    folder = options.config_dir or paths.config_dir(env)
    gateway_path = folder / GATEWAY_FILE
    policy_path = folder / POLICY_FILE

    console.say("Looking for MCP client configs...")
    discovery = clients.discover(options.cwd, env, only=options.only_clients)
    for error in discovery.errors:
        console.say(f"  ! {error}")
    if not discovery.files:
        console.say(
            "  none found (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Zed, Cline)"
        )

    chosen: list[ConfigFile] = []
    for config, servers in discovery.files:
        others = [n for n, e in servers.items() if not clients.is_gateway(str(n), e or {})]
        if not others:
            console.say(f"  {config.label}: {config.path} (no servers besides the gateway)")
            continue
        console.say(f"  {config.label}: {config.path}")
        console.say(f"    {len(others)} server(s): {', '.join(map(str, others))}")
        if console.confirm(f"    Import them into {gateway_path}?", default=True):
            chosen.append(config)

    imported, skipped = clients.import_servers(discovery, cwd=options.cwd, env=env, include=chosen)
    _report_import(console, imported, skipped)

    project = (options.project or options.cwd or Path.cwd()).resolve()
    chosen_templates, template_errors = resolve_templates(options.templates, imported)
    if template_errors:
        for error in template_errors:
            console.say(f"  ! {error}")
        console.say("Nothing written.")
        return 2
    for server_name, template in sorted(chosen_templates.items()):
        scope = f", project {project}" if template.name == "filesystem" else ""
        console.say(f"  {server_name}: {template.name} template{scope}")

    existing = [p for p in (gateway_path, policy_path) if p.exists()]
    if existing and not options.force:
        names = " and ".join(str(p) for p in existing)
        if not console.confirm(
            f"{names} already exist{'s' if len(existing) == 1 else ''}. Replace (the old "
            "file is kept as .bak)?",
            default=False,
        ):
            console.say("Nothing written. Pass --config-dir to write somewhere else.")
            return 1

    tools: dict[str, list[DiscoveredTool]] = {}
    draft = gateway_yaml(imported)
    if options.discover and imported:
        console.say("Starting each server once to list its tools (--discover)...")
        try:
            tools = discover_tools(draft, folder)
        except Exception as exc:  # discovery is a convenience; the policy works without it
            console.say(f"  ! could not list tools: {type(exc).__name__}: {exc}")
        for server in imported:
            console.say(f"  {server.name}: {len(tools.get(server.name, []))} tools")

    policy_text = policy_yaml(imported, tools, chosen_templates=chosen_templates, project=project)
    if options.single_file:
        gateway_text, separate = gateway_yaml(imported, policy=policy_text), None
    else:
        gateway_text, separate = draft, policy_text

    try:
        validate_generated(gateway_text, separate, folder, env)
    except ConfigError as exc:  # a bug in the importer, not the user's fault
        console.say(f"The generated configuration does not load, so nothing was written:\n{exc}")
        return 2

    folder.mkdir(parents=True, exist_ok=True)
    for path in existing:
        if path == policy_path and options.single_file:
            console.say(f"Moved {path} to {_backup_existing(path)} (the policy is in gateway.yaml)")
        else:
            console.say(f"Kept the old {path.name} as {_backup_existing(path)}")
    gateway_path.write_text(gateway_text, encoding="utf-8")
    console.say(f"Wrote {gateway_path}")
    if separate is not None:
        policy_path.write_text(separate, encoding="utf-8")
        console.say(f"Wrote {policy_path}")

    missing = missing_variables([s.entry for s in imported], env)
    if missing:
        console.say(
            "  ! These environment variables are referenced but not set here: "
            f"{', '.join(missing)}. The gateway will not start until they are set "
            "where the client launches it."
        )

    rewritten = _offer_rewrite(
        console,
        options=options,
        chosen=chosen,
        gateway_path=gateway_path,
        env=env,
        skipped=skipped,
    )
    console.say()
    console.say("Next:")
    if rewritten:
        console.say("  - restart the client(s) above so they pick up the change")
        console.say("  - `mcp-gateway-guard undo` puts the client configs back")
    else:
        console.say("  - `mcp-gateway-guard install --client <name>` adds the gateway to a client")
    untemplated = "every tool" if not chosen_templates else "every server without a template"
    console.say(
        f"  - review {policy_path if separate else gateway_path}: {untemplated} needs approval"
    )
    console.say(
        "  - `mcp-gateway-guard policy explain <server>.<tool> key=value` "
        "shows how a call is decided"
    )
    console.say("  - `mcp-gateway-guard doctor` checks everything, including each server's startup")
    return 0


def _report_import(
    console: Console, imported: Sequence[ImportedServer], skipped: Sequence[Skipped]
) -> None:
    if imported:
        console.say(f"Importing {len(imported)} server(s):")
        for server in imported:
            renamed = (
                f" (was {server.original_name!r})" if server.name != server.original_name else ""
            )
            console.say(f"  + {server.name}{renamed}  [{server.source.label}]")
            for warning in server.warnings:
                console.say(f"      ! {warning}")
    for skip in skipped:
        console.say(f"  - not imported: {skip.name} [{skip.source.label}]: {skip.reason}")


def _offer_rewrite(
    console: Console,
    *,
    options: InitOptions,
    chosen: Sequence[ConfigFile],
    gateway_path: Path,
    env: Mapping[str, str],
    skipped: Sequence[Skipped] = (),
) -> bool:
    if not options.rewrite or not chosen:
        return False
    command, args = clients.gateway_command(gateway_path)
    backups = clients.Backups("init", env)
    done = False
    for config in chosen:
        lost = [s.name for s in skipped if s.source == config]
        question = (
            f"Make mcp-gateway-guard the only MCP server in {config.label} ({config.path})? "
            "The original is backed up; `mcp-gateway-guard undo` restores it."
        )
        if lost:
            question = (
                f"{', '.join(lost)} could not be imported and would be removed from "
                f"{config.label} (it stays in the backup). " + question
            )
        if not console.confirm(question, default=True):
            continue
        entry = clients.gateway_entry(config.client, command, args)
        clients_map = {clients.GATEWAY_ENTRY: entry}
        backups.write(config, clients_map)
        console.say(f"  rewrote {config.path} (backup in {backups.root})")
        done = True
    return done


# --------------------------------------------------------------------------- #
# install
# --------------------------------------------------------------------------- #
@dataclass
class InstallOptions:
    client: str
    scope: clients.Scope | None = None
    print_only: bool = False
    only: bool = False
    config_path: Path | None = None
    cwd: Path | None = None


def install(console: Console, options: InstallOptions, env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    config_path = options.config_path or find_gateway_file(env)
    if config_path is not None:
        config_path = config_path.resolve()
    command, args = clients.gateway_command(config_path)
    target = clients.location_for(options.client, options.scope, options.cwd, env)
    client = target.client
    if options.print_only:
        console.say(f"// {client.label}: add this to {target.path}")
        console.say(clients.snippet(client, command, args))
        return 0
    servers: dict[str, Any] = {}
    if target.path.is_file():
        servers = clients.server_map(target, clients.read_json(target.path))
    others = [n for n in servers if n != clients.GATEWAY_ENTRY]
    entry = clients.gateway_entry(client, command, args)
    if options.only:
        new_map = {clients.GATEWAY_ENTRY: entry}
    else:
        new_map = {**servers, clients.GATEWAY_ENTRY: entry}
    backups = clients.Backups("install", env)
    backups.write(target, new_map)
    verb = "updated" if clients.GATEWAY_ENTRY in servers else "added"
    console.say(f"{verb} {clients.GATEWAY_ENTRY} in {target.path} ({client.label})")
    if config_path is None:
        console.say(
            "  no gateway.yaml yet: the gateway runs with no servers until `mcp-gateway-guard init`"
        )
    if others and not options.only:
        console.say(
            f"  ! {client.label} still has {len(others)} other server(s) ({', '.join(others)}) "
            "that the agent can use without the gateway. `mcp-gateway-guard init` imports them; "
            "`--only` removes them from this file."
        )
    elif others:
        console.say(f"  removed {', '.join(others)} from {target.path} (kept in the backup)")
    console.say(f"  restart {client.label}; `mcp-gateway-guard undo` reverts this")
    return 0


# --------------------------------------------------------------------------- #
# undo
# --------------------------------------------------------------------------- #
def undo(console: Console, list_only: bool = False, env: Mapping[str, str] | None = None) -> int:
    recorded = clients.manifests(env)
    if list_only:
        if not recorded:
            console.say("No recorded changes.")
        for manifest in recorded:
            state = "undone" if manifest.undone else "active"
            files = ", ".join(c.path for c in manifest.changes)
            console.say(f"{manifest.created}  {manifest.command:<8} {state:<7} {files}")
        return 0
    pending = [m for m in recorded if not m.undone and m.changes]
    if not pending:
        console.say("Nothing to undo: no client config has been changed by mcp-gateway-guard.")
        return 0
    latest = pending[0]
    for line in clients.undo(latest):
        console.say(line)
    console.say(
        f"Undid `mcp-gateway-guard {latest.command}` from {latest.created}. Restart the client(s)."
    )
    remaining = len(pending) - 1
    if remaining:
        console.say(f"{remaining} earlier change(s) can still be undone (run undo again).")
    return 0
