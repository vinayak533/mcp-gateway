"""MCP client configuration files: find them, read their servers, and rewrite them.

Seven clients are known (:data:`CLIENTS`). Each keeps its MCP servers in a
JSON (or JSON-with-comments) file under one key, in one of three shapes:

``mcp``
    ``{"mcpServers": {"name": {"command", "args", "env"} | {"url", "headers"}}}``:
    Claude Desktop, Claude Code, Cursor, Windsurf, Cline.
``vscode``
    ``{"servers": {"name": {"type": "stdio" | "http" | "sse", ...}}}``: VS Code.
``zed``
    ``{"context_servers": {"name": {"command", "args", "env"}}}`` (or the older
    ``{"command": {"path", "args", "env"}}``): Zed.

Every write goes through :class:`Backups`: the original file is copied first
and recorded in a manifest, so ``mcp-gateway-guard undo`` can put it back. Only the
server key is ever changed; everything else in the file is kept (comments in
JSONC files are lost on rewrite, which is why the full original is kept too).

Nothing here starts a server or talks to the network.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from mcp_gateway import paths

GATEWAY_ENTRY = "mcp-gateway-guard"
_NPM_RUNNERS = {"npx", "pnpx", "bunx"}
"""The name the gateway is registered under in a client's config."""

Shape = Literal["mcp", "vscode", "zed"]
Dialect = Literal["shell", "vscode", "literal"]
Scope = Literal["user", "project"]


@dataclass(frozen=True)
class Client:
    id: str
    label: str
    key: str
    shape: Shape
    dialect: Dialect
    """How the client expands ``$`` in values (see :func:`translate_value`)."""
    builtin_shell: str | None
    """What the client's agent can run without MCP, if anything (for ``doctor``)."""


CLIENTS: dict[str, Client] = {
    c.id: c
    for c in (
        Client("claude-desktop", "Claude Desktop", "mcpServers", "mcp", "literal", None),
        Client(
            "claude-code",
            "Claude Code",
            "mcpServers",
            "mcp",
            "shell",
            "Claude Code has a built-in Bash tool and file editing tools that do not go "
            "through MCP; deny them in .claude/settings.json (permissions.deny) to force "
            "everything through the gateway",
        ),
        Client(
            "cursor",
            "Cursor",
            "mcpServers",
            "mcp",
            "vscode",
            "Cursor's agent has a built-in terminal tool that does not go through MCP",
        ),
        Client(
            "vscode",
            "VS Code",
            "servers",
            "vscode",
            "vscode",
            "VS Code's agent mode has built-in terminal and edit tools that do not go through MCP",
        ),
        Client(
            "windsurf",
            "Windsurf",
            "mcpServers",
            "mcp",
            "literal",
            "Windsurf's Cascade agent has a built-in terminal tool that does not go through MCP",
        ),
        Client(
            "zed",
            "Zed",
            "context_servers",
            "zed",
            "literal",
            "Zed's agent has built-in terminal and edit tools that do not go through MCP",
        ),
        Client(
            "cline",
            "Cline",
            "mcpServers",
            "mcp",
            "literal",
            "Cline has a built-in execute_command tool that does not go through MCP",
        ),
    )
}


@dataclass(frozen=True)
class ConfigFile:
    """One place a client keeps MCP servers."""

    client: Client
    path: Path
    scope: Scope

    @property
    def label(self) -> str:
        return f"{self.client.label} ({self.scope})"


# --------------------------------------------------------------------------- #
# Where each client keeps its config
# --------------------------------------------------------------------------- #
def _home(env: Mapping[str, str]) -> Path:
    for name in ("HOME", "USERPROFILE"):
        if env.get(name):
            return Path(env[name])
    return Path.home()


def _app_config(env: Mapping[str, str], platform: str) -> Path:
    """The per-user application settings folder (``%APPDATA%``, ``~/Library/...``, XDG)."""
    home = _home(env)
    if platform == "win32":
        return Path(env["APPDATA"]) if env.get("APPDATA") else home / "AppData" / "Roaming"
    if platform == "darwin":
        return home / "Library" / "Application Support"
    raw = env.get("XDG_CONFIG_HOME")
    return Path(raw) if raw else home / ".config"


def locations(
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> list[ConfigFile]:
    """Every config file any known client would read, whether it exists or not.

    ``cwd`` is the project folder for project-scoped configs (default: the
    current directory).
    """
    env = os.environ if env is None else env
    platform = platform or sys.platform
    cwd = cwd or Path.cwd()
    home = _home(env)
    app = _app_config(env, platform)
    code_user = app / "Code" / "User"
    zed_user = (app / "Zed") if platform == "win32" else _xdg_or_dot_config(env, home) / "zed"
    found = [
        ("claude-desktop", app / "Claude" / "claude_desktop_config.json", "user"),
        ("claude-code", cwd / ".mcp.json", "project"),
        ("claude-code", home / ".claude.json", "user"),
        ("cursor", cwd / ".cursor" / "mcp.json", "project"),
        ("cursor", home / ".cursor" / "mcp.json", "user"),
        ("vscode", cwd / ".vscode" / "mcp.json", "project"),
        ("vscode", code_user / "mcp.json", "user"),
        ("windsurf", home / ".codeium" / "windsurf" / "mcp_config.json", "user"),
        ("zed", cwd / ".zed" / "settings.json", "project"),
        ("zed", zed_user / "settings.json", "user"),
        (
            "cline",
            code_user
            / "globalStorage"
            / "saoudrizwan.claude-dev"
            / "settings"
            / "cline_mcp_settings.json",
            "user",
        ),
    ]
    return [ConfigFile(CLIENTS[cid], path, scope) for cid, path, scope in found]  # type: ignore[arg-type]


def _xdg_or_dot_config(env: Mapping[str, str], home: Path) -> Path:
    raw = env.get("XDG_CONFIG_HOME")
    return Path(raw) if raw else home / ".config"


def location_for(
    client_id: str,
    scope: Scope | None = None,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> ConfigFile:
    """The config file ``install`` writes for a client: the user one unless ``scope``
    says otherwise (Claude Code defaults to the project's ``.mcp.json``)."""
    if client_id not in CLIENTS:
        raise KeyError(client_id)
    options = [c for c in locations(cwd, env, platform) if c.client.id == client_id]
    wanted = scope or ("project" if client_id == "claude-code" else "user")
    for option in options:
        if option.scope == wanted:
            return option
    return options[0]


# --------------------------------------------------------------------------- #
# Reading (JSON with comments and trailing commas)
# --------------------------------------------------------------------------- #
class ClientConfigError(Exception):
    """A client config file exists but cannot be read or understood."""


def strip_jsonc(text: str) -> str:
    """JSON text from JSONC: ``//`` and ``/* */`` comments and trailing commas removed."""
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end == -1 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    return _strip_trailing_commas("".join(out))


def _strip_trailing_commas(text: str) -> str:
    out: list[str] = []
    in_string = False
    i = 0
    while i < len(text):
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
            out.append(ch)
        elif ch == ",":
            j = i + 1
            while j < len(text) and text[j] in " \t\r\n":
                j += 1
            if j < len(text) and text[j] in "}]":
                i += 1
                continue
            out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def read_json(path: Path) -> dict[str, Any]:
    """The file's top-level object. An empty file is ``{}``."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ClientConfigError(f"{path}: cannot read it ({exc.strerror or exc})") from None
    except UnicodeDecodeError:
        raise ClientConfigError(f"{path}: not valid UTF-8") from None
    if not text.strip():
        return {}
    try:
        data = json.loads(strip_jsonc(text))
    except json.JSONDecodeError as exc:
        raise ClientConfigError(f"{path}: not valid JSON (line {exc.lineno}: {exc.msg})") from None
    if not isinstance(data, dict):
        raise ClientConfigError(f"{path}: the top level is not an object")
    return data


def server_map(config: ConfigFile, data: Mapping[str, Any]) -> dict[str, Any]:
    raw = data.get(config.client.key)
    return dict(raw) if isinstance(raw, dict) else {}


# --------------------------------------------------------------------------- #
# Importing: client entries -> gateway.yaml server entries
# --------------------------------------------------------------------------- #
@dataclass
class ImportedServer:
    name: str
    """The gateway server name (normalised, unique)."""
    original_name: str
    source: ConfigFile
    entry: dict[str, Any]
    """The gateway.yaml server mapping."""
    warnings: list[str] = field(default_factory=list)

    def identity(self) -> str:
        """Equal for the same server configured in two clients."""
        keep = {k: v for k, v in self.entry.items() if k not in ("name", "description")}
        return json.dumps(keep, sort_keys=True)


@dataclass
class Skipped:
    name: str
    source: ConfigFile
    reason: str


_VAR = re.compile(r"\$\{([^}]*)\}|\$")
_SHELL_VAR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(:-.*)?$")


def translate_value(
    value: str, dialect: Dialect, project: Path | None, home: Path
) -> tuple[str, list[str]]:
    """A client config string in gateway.yaml syntax, and what could not be carried over.

    The gateway expands ``${VAR}`` and ``${VAR:-default}`` and reads ``$$`` as
    ``$``. ``shell`` clients (Claude Code) use the same syntax; ``vscode``
    clients write ``${env:VAR}``, ``${workspaceFolder}`` and ``${userHome}``;
    ``literal`` clients expand nothing, so every ``$`` is escaped.
    """
    warnings: list[str] = []

    def sub(match: re.Match[str]) -> str:
        inner = match.group(1)
        if inner is None:
            return "$$"
        if dialect == "shell" and _SHELL_VAR.match(inner):
            return match.group(0)
        if dialect == "vscode":
            if inner.startswith("env:") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", inner[4:]):
                return "${" + inner[4:] + "}"
            if inner == "workspaceFolder" and project is not None:
                return str(project).replace("$", "$$")
            if inner == "userHome":
                return str(home).replace("$", "$$")
            if inner.startswith("input:"):
                var = re.sub(r"[^A-Za-z0-9_]", "_", inner[6:]).upper() or "INPUT"
                warnings.append(
                    f"${{{inner}}} is a value the client asks for; it is now ${{{var}}}: "
                    f"set the environment variable {var} for the gateway"
                )
                return "${" + var + "}"
        return "$$" + "{" + inner + "}"

    return _VAR.sub(sub, value), warnings


def normalise_name(name: str, taken: Iterable[str] = ()) -> str:
    """A valid, unused gateway server name (lowercase, starts with a letter, <= 32 chars)."""
    base = re.sub(r"[^a-z0-9_-]+", "_", name.lower()).strip("_-")
    base = re.sub(r"^[^a-z]+", "", base) or "server"
    base = base[:28]
    used = set(taken)
    candidate, n = base, 2
    while candidate in used:
        candidate = f"{base}_{n}"
        n += 1
    return candidate


def is_gateway(name: str, entry: Mapping[str, Any]) -> bool:
    """Whether a client entry is this gateway (never imported into itself).

    Whole words only: the program's own name as the command (``mcp-gateway-guard``,
    or ``mcp-gateway``, the command of releases before the rename), ``-m mcp_gateway``,
    or ``mcp-gateway-guard`` as an argument
    (``uvx mcp-gateway-guard``, ``--from mcp-gateway-guard==0.1.0``), or the npm launcher
    (``npx -y mcp-gateway-guard``). A path that merely contains the name, like a
    script in a folder called ``mcp-gateway``, is not it; nor is
    ``npx veto-mcp`` (this gateway's name before 0.1.0 was released), which runs
    somebody else's npm package of that name.
    """
    names = {GATEWAY_ENTRY, "veto-mcp", "mcp-gateway", "mcp_gateway"}
    if name.lower() in names:
        return True
    command = entry.get("command")
    args = entry.get("args") or []
    if isinstance(command, dict):  # older Zed format
        zed: dict[str, Any] = command
        command, args = zed.get("path"), zed.get("args") or []
    if (
        isinstance(command, str)
        and re.split(r"[\\/]", command)[-1].lower().removesuffix(".exe").removesuffix(".cmd")
        in names
    ):
        return True
    words = [a.lower() for a in args if isinstance(a, str)] if isinstance(args, list) else []
    program = (
        re.split(r"[\\/]", command)[-1].lower().removesuffix(".exe").removesuffix(".cmd")
        if isinstance(command, str)
        else ""
    )
    pattern = (
        r"mcp-gateway-guard(@.*)?"
        if program in _NPM_RUNNERS
        else r"(mcp-gateway-guard|veto-mcp|mcp-gateway)([=@<>~!].*)?"
    )
    for i, word in enumerate(words):
        if word == "-m" and i + 1 < len(words) and words[i + 1] == "mcp_gateway":
            return True
        if re.fullmatch(pattern, word):
            return True
    return False


def _str_map(raw: Any) -> dict[str, str] | None:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        return None
    return {str(k): str(v) for k, v in raw.items() if v is not None}


def convert_entry(
    config: ConfigFile, name: str, raw: Any, project: Path | None, home: Path
) -> tuple[dict[str, Any] | None, list[str]]:
    """A client entry as a gateway.yaml server mapping (without ``name``), or
    ``None`` and the reason it cannot be imported."""
    if not isinstance(raw, dict):
        return None, ["the entry is not an object"]
    entry: dict[str, Any] = dict(raw)
    warnings: list[str] = []
    dialect = config.client.dialect

    def tr(value: str) -> str:
        text, notes = translate_value(value, dialect, project, home)
        warnings.extend(notes)
        return text

    command: Any = entry.get("command")
    args: Any = entry.get("args") or []
    env: Any = entry.get("env")
    if config.client.shape == "zed" and isinstance(command, dict):  # older Zed format
        args = command.get("args") or []
        env = command.get("env")
        command = command.get("path")
    if config.client.shape == "zed" and command is None and "url" not in entry:
        return None, ["it is provided by a Zed extension; add it to gateway.yaml by hand"]

    kind = str(entry.get("type") or entry.get("transportType") or "").lower()
    url = entry.get("url") or entry.get("serverUrl")
    if command is None and url is None:
        return None, ["it has neither a command nor a url"]

    out: dict[str, Any] = {}
    if command is not None:
        if not isinstance(command, str) or not command.strip():
            return None, ["its command is not a string"]
        if not isinstance(args, list) or not all(isinstance(a, str | int | float) for a in args):
            return None, ["its args are not a list of strings"]
        env_map = _str_map(env)
        if env_map is None:
            return None, ["its env is not an object"]
        out["transport"] = "stdio"
        out["command"] = tr(command)
        if args:
            out["args"] = [tr(str(a)) for a in args]
        if env_map:
            out["env"] = {k: tr(v) for k, v in env_map.items()}
        cwd = entry.get("cwd")
        if isinstance(cwd, str) and cwd:
            out["cwd"] = tr(cwd)
        elif config.scope == "project" and project is not None:
            out["cwd"] = str(project).replace("$", "$$")
        if entry.get("envFile"):
            warnings.append("its envFile is not imported; copy the variables into env")
    else:
        if not isinstance(url, str):
            return None, ["its url is not a string"]
        if kind == "sse" or (not kind and url.rstrip("/").endswith("/sse")):
            return None, [
                "it uses the old SSE transport, which the gateway does not connect to "
                "(use the server's Streamable HTTP endpoint)"
            ]
        out["transport"] = "streamable_http"
        out["url"] = tr(url)
        headers = _str_map(entry.get("headers"))
        if headers is None:
            return None, ["its headers are not an object"]
        if headers:
            out["headers"] = {k: tr(v) for k, v in headers.items()}
    if entry.get("disabled") is True or entry.get("enabled") is False:
        out["enabled"] = False
    return out, warnings


@dataclass
class Discovery:
    """What :func:`discover` found: readable configs with their servers, and problems."""

    files: list[tuple[ConfigFile, dict[str, Any]]]
    """Each existing config file and its server map (may be empty)."""
    errors: list[str]

    def servers(self, config: ConfigFile) -> dict[str, Any]:
        return next((m for c, m in self.files if c == config), {})


def discover(
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
    only: Iterable[str] | None = None,
) -> Discovery:
    """Read every client config that exists (``only``: just these client ids)."""
    wanted = set(only) if only is not None else None
    files: list[tuple[ConfigFile, dict[str, Any]]] = []
    errors: list[str] = []
    seen: set[Path] = set()
    for config in locations(cwd, env, platform):
        if wanted is not None and config.client.id not in wanted:
            continue
        try:
            resolved = config.path.resolve()
        except OSError:
            resolved = config.path
        if resolved in seen or not config.path.is_file():
            continue
        seen.add(resolved)
        try:
            data = read_json(config.path)
        except ClientConfigError as exc:
            errors.append(f"{config.label}: {exc}")
            continue
        files.append((config, server_map(config, data)))
    return Discovery(files, errors)


def import_servers(
    discovery: Discovery,
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    include: Iterable[ConfigFile] | None = None,
) -> tuple[list[ImportedServer], list[Skipped]]:
    """Gateway server entries for every server in the discovered configs.

    The gateway itself is left out; the same server in two clients is
    imported once; names are made valid and unique.
    """
    env = os.environ if env is None else env
    home = _home(env)
    project = cwd or Path.cwd()
    chosen = list(include) if include is not None else [c for c, _ in discovery.files]
    imported: list[ImportedServer] = []
    skipped: list[Skipped] = []
    identities: dict[str, ImportedServer] = {}
    for config, servers in discovery.files:
        if config not in chosen:
            continue
        for name, raw in servers.items():
            if isinstance(raw, dict) and is_gateway(str(name), raw):
                continue
            entry, notes = convert_entry(
                config, str(name), raw, project if config.scope == "project" else None, home
            )
            if entry is None:
                skipped.append(Skipped(str(name), config, "; ".join(notes)))
                continue
            server = ImportedServer(
                name="", original_name=str(name), source=config, entry=entry, warnings=notes
            )
            twin = identities.get(server.identity())
            if twin is not None:
                continue
            server.name = normalise_name(str(name), (s.name for s in imported))
            server.entry = {"name": server.name, **entry}
            identities[server.identity()] = server
            imported.append(server)
    return imported, skipped


# --------------------------------------------------------------------------- #
# The gateway's own entry
# --------------------------------------------------------------------------- #
_ARCHIVE = re.compile(r"archive-v[0-9]+")
"""The folder uv keeps unpacked environments in, inside its cache."""


UVX = ("uvx", "--compile-bytecode")
"""uvx, writing bytecode when it builds the environment: under PYTHONDONTWRITEBYTECODE
(Docker images, some setups) every start would otherwise compile every module again,
which doubled the time to the MCP handshake (Claude Code waits 5 s for it)."""


def _ephemeral_launcher(executable: str, prefix: Path) -> list[str] | None:
    """``uvx`` / ``pipx run`` when this process runs from their throwaway environments.

    uvx runs from uv's cache (``<cache>/archive-v0/<hash>/``), wherever
    ``UV_CACHE_DIR`` puts it: recognised by that layout and the ``CACHEDIR.TAG``
    uv writes at the cache root, or by the default ``.../uv/...`` location.
    ``pipx run`` uses a venv with ``pipx_metadata.json`` directly in
    ``<PIPX_HOME>/.cache/``; a lasting ``pipx install`` is in ``venvs/`` instead
    and is used as it is.
    """
    normal = executable.replace("\\", "/").lower()
    if "/archive-v" in normal and "/uv/" in normal:
        return [*UVX, "mcp-gateway-guard"]
    if _ARCHIVE.fullmatch(prefix.parent.name) and (prefix.parent.parent / "CACHEDIR.TAG").is_file():
        return [*UVX, "mcp-gateway-guard"]
    if prefix.parent.name == ".cache" and (prefix / "pipx_metadata.json").is_file():
        return ["pipx", "run", "mcp-gateway-guard"]
    return None


def gateway_command(
    config_path: Path | None = None,
    executable: str | None = None,
    prefix: Path | None = None,
) -> tuple[str, list[str]]:
    """The command a client should run to start this gateway, and its arguments.

    The interpreter running now when it is a lasting install (pipx, uv tool,
    a venv, a checkout); ``uvx mcp-gateway-guard`` or ``pipx run mcp-gateway-guard`` when this
    process is itself a throwaway uvx/pipx run. ``--config`` names
    ``config_path`` so the client finds the same files no matter where it
    starts the gateway.
    """
    executable = executable or sys.executable
    prefix = prefix or Path(sys.prefix)
    launcher = _ephemeral_launcher(executable, prefix) or [executable, "-m", "mcp_gateway"]
    args = launcher[1:]
    if config_path is not None:
        args += ["--config", str(config_path)]
    return launcher[0], args


def configs_in_use(discovery: Discovery) -> dict[Path | None, list[ConfigFile]]:
    """For each client config that starts the gateway: the ``--config`` it passes.

    ``None`` means the entry names no file, so the gateway finds one itself.
    """
    used: dict[Path | None, list[ConfigFile]] = {}
    for config, servers in discovery.files:
        for name, entry in servers.items():
            if not isinstance(entry, dict) or not is_gateway(str(name), entry):
                continue
            args = entry.get("args")
            if isinstance(entry.get("command"), dict):  # older Zed format
                args = entry["command"].get("args")
            words = [a for a in args if isinstance(a, str)] if isinstance(args, list) else []
            path: Path | None = None
            for i, word in enumerate(words):
                if word in ("--config", "--gateway-config") and i + 1 < len(words):
                    path = Path(words[i + 1])
                elif word.startswith("--config="):
                    path = Path(word.split("=", 1)[1])
            used.setdefault(path, []).append(config)
    return used


def gateway_entry(client: Client, command: str, args: list[str]) -> dict[str, Any]:
    """The client config entry that starts the gateway, in the client's shape."""
    if client.shape == "vscode":
        return {"type": "stdio", "command": command, "args": args}
    if client.shape == "zed":
        return {"source": "custom", "command": command, "args": args, "env": {}}
    if client.id == "claude-code":
        # alwaysLoad: Claude Code otherwise defers MCP tools behind its own ToolSearch
        # and, in headless `claude -p`, starts answering before the server is connected,
        # so the agent never sees search_tools (found in the real-agent trial). The
        # gateway is meant to be the one server with two tools: load them up front.
        return {"type": "stdio", "command": command, "args": args, "env": {}, "alwaysLoad": True}
    return {"command": command, "args": args}


def snippet(client: Client, command: str, args: list[str]) -> str:
    """What to paste into the client's config file by hand."""
    body = {client.key: {GATEWAY_ENTRY: gateway_entry(client, command, args)}}
    return json.dumps(body, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# Writing, with backups
# --------------------------------------------------------------------------- #
def _sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode if path.exists() else None
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        if mode is not None:
            tmp.chmod(mode & 0o7777)
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def dump_json(data: Mapping[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


@dataclass
class Change:
    """One client config file changed by one command."""

    client: str
    path: str
    key: str
    backup: str | None
    """The copy of the original, or ``None`` if the file did not exist."""
    written_sha256: str | None = None


class Backups:
    """A folder of original files plus ``manifest.json``, one per command run.

    Lives under the state folder (:func:`mcp_gateway.paths.state_dir`), in
    ``backups/<timestamp>-<command>/``.
    """

    def __init__(self, command: str, env: Mapping[str, str] | None = None) -> None:
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        self.root = backups_dir(env) / f"{stamp}-{command}"
        self.command = command
        self.changes: list[Change] = []

    def _save_manifest(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        manifest = {
            "created": datetime.now(UTC).isoformat(timespec="seconds"),
            "command": self.command,
            "undone": False,
            "changes": [vars(c) for c in self.changes],
        }
        _write_atomic(self.root / "manifest.json", dump_json(manifest))

    def write(self, config: ConfigFile, servers: dict[str, Any]) -> Change:
        """Set the client's server map to ``servers``, keeping the rest of the file."""
        path = config.path
        data = read_json(path) if path.is_file() else {}
        backup: str | None = None
        if path.is_file():
            self.root.mkdir(parents=True, exist_ok=True)
            target = self.root / f"{len(self.changes):02d}-{config.client.id}-{path.name}"
            shutil.copy2(path, target)
            backup = str(target)
        change = Change(config.client.id, str(path), config.client.key, backup)
        self.changes.append(change)
        self._save_manifest()  # recorded before the file changes, so undo always knows
        data[config.client.key] = servers
        _write_atomic(path, dump_json(data))
        change.written_sha256 = _sha256(path)
        self._save_manifest()
        return change


def backups_dir(env: Mapping[str, str] | None = None) -> Path:
    return paths.state_dir(env) / "backups"


@dataclass
class Manifest:
    root: Path
    command: str
    created: str
    undone: bool
    changes: list[Change]


def manifests(env: Mapping[str, str] | None = None) -> list[Manifest]:
    """Recorded changes, newest first."""
    out: list[Manifest] = []
    folder = backups_dir(env)
    if not folder.is_dir():
        return out
    for item in sorted(folder.iterdir(), reverse=True):
        try:
            data = json.loads((item / "manifest.json").read_text(encoding="utf-8"))
            changes = [Change(**c) for c in data["changes"]]
            out.append(
                Manifest(item, data["command"], data["created"], bool(data["undone"]), changes)
            )
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return out


def undo(manifest: Manifest) -> list[str]:
    """Put back what ``manifest`` changed. Returns one line per file.

    A file nobody touched since is restored byte for byte (comments
    included). A file edited since has only its server key put back, so the
    later edits survive. A file the command created is removed if unchanged.
    """
    lines: list[str] = []
    for change in reversed(manifest.changes):
        path = Path(change.path)
        current = _sha256(path)
        untouched = current is not None and current == change.written_sha256
        if change.backup is None:
            if untouched:
                path.unlink()
                lines.append(f"removed {path} (it did not exist before)")
            elif current is not None:
                data = read_json(path)
                servers = data.get(change.key)
                if isinstance(servers, dict):
                    servers.pop(GATEWAY_ENTRY, None)
                _write_atomic(path, dump_json(data))
                lines.append(f"removed the {GATEWAY_ENTRY} entry from {path} (edited since)")
            continue
        backup = Path(change.backup)
        if untouched or current is None:
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(backup, path)
            lines.append(f"restored {path}")
            continue
        original = read_json(backup)
        data = read_json(path)
        if change.key in original:
            data[change.key] = original[change.key]
        else:
            data.pop(change.key, None)
        _write_atomic(path, dump_json(data))
        lines.append(
            f"restored the {change.key!r} section of {path} (the file was edited since, so "
            f"the rest is kept; the full original is {backup})"
        )
    data = json.loads((manifest.root / "manifest.json").read_text(encoding="utf-8"))
    data["undone"] = True
    _write_atomic(manifest.root / "manifest.json", dump_json(data))
    return lines
