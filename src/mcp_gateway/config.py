"""Typed, validated configuration.

Two YAML files configure the gateway:

* ``config/gateway.yaml``: the downstream MCP servers (:class:`GatewayConfig`)
* ``config/policies.yaml``: the firewall rules (:class:`~mcp_gateway.policy.models.PolicyConfig`)

Loading is strict and happens once, at startup. Unknown keys, wrong types,
duplicate YAML keys and references to undefined servers all raise
:class:`ConfigError`, whose message is readable and never contains secret
values. Nothing is half-loaded: either the whole config is valid or the
gateway does not start.

Environment variables
---------------------
``MCP_GATEWAY_CONFIG`` / ``MCP_GATEWAY_POLICIES``
    Paths to the two files (defaults: ``<project>/config/*.yaml``).
``MCP_GATEWAY_LOG_LEVEL``
    ``DEBUG``, ``INFO`` (default), ``WARNING``, ``ERROR`` or ``CRITICAL``.
``MCP_GATEWAY__<KEY>__<KEY>...``
    Override any value in gateway.yaml. Servers are addressed by name, e.g.
    ``MCP_GATEWAY__SERVERS__WEATHER__ENABLED=false`` or
    ``MCP_GATEWAY__DEFAULTS__TIMEOUTS__CALL_SECONDS=10``. Values are parsed as
    YAML scalars (``false``, ``10``), except under ``env`` / ``headers`` where
    they stay strings. policies.yaml deliberately has **no** environment
    overrides, so an environment variable cannot loosen the firewall.
``${VAR}`` / ``${VAR:-default}`` inside gateway.yaml strings
    Replaced with the environment variable (use this for secrets rather than
    writing them into the file). ``$$`` is a literal ``$``. ``${GATEWAY_PYTHON}``
    defaults to the interpreter running the gateway.
"""

from __future__ import annotations

import difflib
import ipaddress
import logging
import os
import re
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    PositiveFloat,
    SecretStr,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

from mcp_gateway.policy.models import (
    ArgumentConstraint,
    PathRule,
    PolicyConfig,
    RateLimit,
    SqlRule,
    ToolRule,
)

log = logging.getLogger(__name__)

_SOURCE_ROOT = Path(__file__).resolve().parents[2]


def _project_root() -> Path:
    """The source checkout when running from one, else the current directory.

    From a checkout (``pip install -e .``) everything lives in the project folder.
    From an installed wheel there is no project folder, so ``./config`` and
    ``./.cache`` are relative to where the gateway is started (``/app`` in Docker).
    """
    if (_SOURCE_ROOT / "pyproject.toml").is_file():
        return _SOURCE_ROOT
    return Path.cwd()


PROJECT_ROOT = _project_root()
DEFAULT_MODEL_CACHE = PROJECT_ROOT / ".cache" / "models"
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "config"

ENV_PREFIX = "MCP_GATEWAY_"
OVERRIDE_PREFIX = "MCP_GATEWAY__"
SERVER_NAME_PATTERN = r"^[a-z][a-z0-9_-]{0,31}$"
ENV_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HEADER_NAME_PATTERN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


def model_cache_dir() -> Path:
    """Directory FastEmbed must use for model weights (pass as ``cache_dir=``).

    Honours ``FASTEMBED_CACHE_PATH`` when set, otherwise the project-local
    ``.cache/models``. Relative paths resolve against the project root so the
    result does not depend on the current working directory.
    """
    raw = os.environ.get("FASTEMBED_CACHE_PATH")
    if not raw:
        return DEFAULT_MODEL_CACHE
    path = Path(raw)
    return path if path.is_absolute() else (PROJECT_ROOT / path).resolve()


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class ConfigError(Exception):
    """The configuration is missing or invalid.

    ``str(error)`` is a complete, human-readable report meant to be shown as-is
    at startup. It never includes the offending *values*, only where they are
    and what is wrong, so secrets cannot leak through it.
    """

    def __init__(self, source: str | Path, problems: list[str]) -> None:
        self.source = str(source)
        self.problems = list(problems)
        super().__init__(self._render())

    def _render(self) -> str:
        if len(self.problems) == 1:
            return f"invalid configuration in {self.source}: {self.problems[0]}"
        lines = "\n".join(f"  - {p}" for p in self.problems)
        return f"invalid configuration in {self.source} ({len(self.problems)} problems):\n{lines}"


# --------------------------------------------------------------------------- #
# gateway.yaml schema
# --------------------------------------------------------------------------- #
class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


ServerName = Annotated[
    str,
    Field(
        pattern=SERVER_NAME_PATTERN,
        description="Lowercase, starts with a letter, no dots ('.' separates server and tool).",
    ),
]


class Timeouts(_Strict):
    connect_seconds: PositiveFloat = Field(
        30.0, description="Spawn/connect, initialize and the first tools/list."
    )
    call_seconds: PositiveFloat = Field(60.0, description="One tools/call round trip.")
    list_tools_seconds: PositiveFloat = Field(15.0, description="One tools/list refresh.")


class RestartPolicy(_Strict):
    max_attempts: Annotated[int, Field(ge=0)] = Field(
        5, description="Restarts allowed after consecutive failures. 0 disables restarts."
    )
    initial_backoff_seconds: PositiveFloat = 0.5
    max_backoff_seconds: PositiveFloat = 30.0
    reset_after_seconds: PositiveFloat = Field(
        60.0, description="A connection that stays up this long resets the attempt counter."
    )

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.max_backoff_seconds < self.initial_backoff_seconds:
            raise ValueError("max_backoff_seconds must be >= initial_backoff_seconds")
        return self

    def backoff(self, attempt: int) -> float:
        """Delay before restart ``attempt`` (1-based): exponential, capped."""
        exponent = min(max(attempt - 1, 0), 32)
        return float(min(self.initial_backoff_seconds * 2**exponent, self.max_backoff_seconds))


# Keys of a server entry that fall back to the top-level ``defaults`` block.
_DEFAULTED_KEYS = ("timeouts", "restart", "health_check_seconds")


class ServerDefaults(_Strict):
    timeouts: Timeouts = Field(default_factory=Timeouts)
    restart: RestartPolicy = Field(default_factory=RestartPolicy)
    health_check_seconds: PositiveFloat = Field(
        10.0, description="How often an idle connection is probed to detect a dead server."
    )


class _ServerBase(_Strict):
    name: ServerName
    enabled: bool = True
    description: str | None = None
    timeouts: Timeouts = Field(default_factory=Timeouts)
    restart: RestartPolicy = Field(default_factory=RestartPolicy)
    health_check_seconds: PositiveFloat = 10.0


class StdioServerConfig(_ServerBase):
    """A server the gateway launches as a subprocess and talks to over stdin/stdout."""

    transport: Literal["stdio"] = "stdio"
    command: Annotated[str, Field(min_length=1)]
    args: list[str] = Field(default_factory=list)
    env: dict[str, SecretStr] = Field(
        default_factory=dict,
        description="Extra environment for the subprocess. Values are secret and never logged.",
    )
    cwd: Path | None = Field(
        None, description="Working directory. Relative paths resolve against gateway.yaml's folder."
    )

    @field_validator("env")
    @classmethod
    def _env_names(cls, value: dict[str, SecretStr]) -> dict[str, SecretStr]:
        bad = [k for k in value if not ENV_NAME_PATTERN.match(k)]
        if bad:
            raise ValueError(f"invalid environment variable name(s): {', '.join(sorted(bad))}")
        return value

    @field_validator("cwd")
    @classmethod
    def _resolve_cwd(cls, value: Path | None, info: ValidationInfo) -> Path | None:
        base = info.context.get("base_dir") if isinstance(info.context, dict) else None
        if value is None or value.is_absolute() or not isinstance(base, Path):
            return value
        return (base / value).resolve()

    def describe(self) -> str:
        """One-line summary that is safe to log (env *values* are never shown)."""
        parts = [self.command, *self.args]
        text = f"stdio: {' '.join(parts)}"
        if self.env:
            text += f" (env: {', '.join(f'{k}=***' for k in sorted(self.env))})"
        return text


class HttpServerConfig(_ServerBase):
    """A server the gateway connects to over Streamable HTTP."""

    transport: Literal["streamable_http"]
    url: AnyHttpUrl
    headers: dict[str, SecretStr] = Field(
        default_factory=dict,
        description="Extra HTTP headers (e.g. Authorization). Values are secret and never logged.",
    )
    allow_insecure_http: bool = Field(
        False, description="Allow plain http:// to a non-loopback host (sends data unencrypted)."
    )

    @field_validator("headers")
    @classmethod
    def _header_names(cls, value: dict[str, SecretStr]) -> dict[str, SecretStr]:
        bad = [k for k in value if not HEADER_NAME_PATTERN.match(k)]
        if bad:
            raise ValueError(f"invalid HTTP header name(s): {', '.join(sorted(bad))}")
        return value

    @model_validator(mode="after")
    def _https_unless_local(self) -> Self:
        if self.url.username or self.url.password:
            raise ValueError("put credentials in headers, not in the url")
        if (
            self.url.scheme == "http"
            and not _is_loopback(self.url.host)
            and not self.allow_insecure_http
        ):
            raise ValueError(
                "plain http:// is only allowed to localhost; use https:// "
                "or set allow_insecure_http: true"
            )
        return self

    def describe(self) -> str:
        text = f"streamable_http: {self.url}"
        if self.headers:
            text += f" (headers: {', '.join(f'{k}=***' for k in sorted(self.headers))})"
        return text


ServerConfig = Annotated[StdioServerConfig | HttpServerConfig, Field(discriminator="transport")]


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _resolve_against_base(value: Path, info: ValidationInfo) -> Path:
    base = info.context.get("base_dir") if isinstance(info.context, dict) else None
    if value.is_absolute() or not isinstance(base, Path):
        return value
    return (base / value).resolve()


DEFAULT_MODEL = "BAAI/bge-base-en-v1.5"
BGE_QUERY_INSTRUCTION = "Represent this sentence for searching relevant passages: "


class SearchSettings(_Strict):
    """Semantic tool search (Phase 5). Defaults come from docs/search-eval.md."""

    model: str = Field(DEFAULT_MODEL, description="FastEmbed model name.")
    query_prefix: str = Field(
        BGE_QUERY_INSTRUCTION,
        description="Text prepended to every query before embedding (BGE's retrieval instruction).",
    )
    min_score: Annotated[float, Field(ge=-1.0, le=1.0)] = Field(
        0.45, description="Hits below this cosine similarity are not returned."
    )
    default_limit: Annotated[int, Field(ge=1, le=50)] = 5
    max_limit: Annotated[int, Field(ge=1, le=50)] = 10
    allow_download: bool = Field(
        False,
        description=(
            "Download the model at startup if it is not cached. Off by default so the gateway "
            "never reaches the network on its own; run `make models` once instead."
        ),
    )
    threads: Annotated[int, Field(ge=1)] | None = None

    @model_validator(mode="after")
    def _limits(self) -> Self:
        if self.default_limit > self.max_limit:
            raise ValueError("default_limit must be <= max_limit")
        return self


class PolicySettings(_Strict):
    reload_seconds: Annotated[float, Field(ge=0)] = Field(
        2.0, description="How often policies.yaml is checked for changes. 0 disables hot reload."
    )


ApprovalMethod = Literal["elicitation", "terminal", "web"]
DEFAULT_APPROVAL_METHODS: tuple[ApprovalMethod, ...] = ("elicitation", "terminal")


class WebApprovalSettings(_Strict):
    host: str = "127.0.0.1"
    port: Annotated[int, Field(ge=0, le=65535)] = 8765

    @model_validator(mode="after")
    def _local_only(self) -> Self:
        if not _is_loopback(self.host):
            raise ValueError("the approval page only binds to a loopback address")
        return self


class ApprovalSettings(_Strict):
    """Human approval for ``require_approval`` rules (Phase 8)."""

    methods: Annotated[list[ApprovalMethod], Field(min_length=1)] = Field(
        default_factory=lambda: list(DEFAULT_APPROVAL_METHODS),
        description="Tried in order; the first one available for the call is used. None: deny.",
    )
    timeout_seconds: PositiveFloat = Field(120.0, description="No answer in time means deny.")
    web: WebApprovalSettings = Field(default_factory=WebApprovalSettings)

    @field_validator("methods")
    @classmethod
    def _unique_methods(cls, value: list[ApprovalMethod]) -> list[ApprovalMethod]:
        if len(set(value)) != len(value):
            raise ValueError("methods has duplicates")
        return value


class AuditSettings(_Strict):
    """Structured JSON audit log (Phase 9)."""

    path: Path = Field(
        Path("../logs/audit.jsonl"),
        description="Relative paths resolve against gateway.yaml.",
        validate_default=True,  # so the default resolves against gateway.yaml too, not the cwd
    )
    max_bytes: Annotated[int, Field(ge=1024)] = 10 * 1024 * 1024
    backup_count: Annotated[int, Field(ge=1)] = 5
    max_value_chars: Annotated[int, Field(ge=16)] = Field(
        256, description="Longer argument values are truncated (with their sha256) in the log."
    )

    @field_validator("path")
    @classmethod
    def _resolve_path(cls, value: Path, info: ValidationInfo) -> Path:
        return _resolve_against_base(value, info)


class LimitSettings(_Strict):
    """Size limits (Phase 10). Oversized arguments are denied; oversized results are cut."""

    max_argument_bytes: Annotated[int, Field(ge=1024)] = 256 * 1024
    max_result_bytes: Annotated[int, Field(ge=1024)] = 1024 * 1024
    max_description_chars: Annotated[int, Field(ge=64)] = 2000
    max_query_chars: Annotated[int, Field(ge=16)] = 1000


class SecuritySettings(_Strict):
    pin_tool_definitions: bool = Field(
        True,
        description=(
            "Remember each tool's description and schema at first sight; if a server later "
            "changes them, block the tool until the gateway restarts."
        ),
    )


class ServeSettings(_Strict):
    """How the agent reaches the gateway itself."""

    transport: Literal["stdio", "streamable_http"] = "stdio"
    host: str = "127.0.0.1"
    port: Annotated[int, Field(ge=1, le=65535)] = 8080
    auth_token: SecretStr | None = Field(
        None, description="Bearer token the agent must send. Required for streamable_http."
    )
    allow_remote: bool = Field(False, description="Allow binding to a non-loopback address.")

    @model_validator(mode="after")
    def _secure_http(self) -> Self:
        if self.transport != "streamable_http":
            return self
        token = self.auth_token.get_secret_value() if self.auth_token else ""
        if len(token) < 16:  # noqa: PLR2004
            raise ValueError("streamable_http needs an auth_token of at least 16 characters")
        if not _is_loopback(self.host) and not self.allow_remote:
            raise ValueError("binding to a non-loopback host needs allow_remote: true")
        return self


class GatewayConfig(_Strict):
    version: Literal[1] = 1
    defaults: ServerDefaults = Field(default_factory=ServerDefaults)
    servers: list[ServerConfig] = Field(default_factory=list)
    search: SearchSettings = Field(default_factory=SearchSettings)
    policy: PolicySettings = Field(default_factory=PolicySettings)
    approval: ApprovalSettings = Field(default_factory=ApprovalSettings)
    audit: AuditSettings = Field(default_factory=AuditSettings)
    limits: LimitSettings = Field(default_factory=LimitSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    serve: ServeSettings = Field(default_factory=ServeSettings)

    @model_validator(mode="before")
    @classmethod
    def _fill_server_defaults(cls, data: Any) -> Any:
        """Merge ``defaults`` into each server entry (server values win) and default
        ``transport`` to ``stdio``. Runs on raw data, so partial overrides such as
        ``timeouts: {call_seconds: 5}`` keep the other default timeouts."""
        if isinstance(data, dict) and "audit" not in data:
            data = {**data, "audit": {}}  # validated with the file's base_dir context
        if not isinstance(data, dict) or not isinstance(data.get("servers"), list):
            return data
        defaults = data.get("defaults")
        defaults = defaults if isinstance(defaults, dict) else {}
        servers: list[Any] = []
        for entry in data["servers"]:
            if not isinstance(entry, dict):
                servers.append(entry)
                continue
            merged = dict(entry)
            merged.setdefault("transport", "stdio")
            for key in _DEFAULTED_KEYS:
                if key not in defaults:
                    continue
                base, own = defaults[key], merged.get(key)
                if isinstance(base, dict) and (own is None or isinstance(own, dict)):
                    merged[key] = {**base, **(own or {})}
                elif own is None:
                    merged[key] = base
            servers.append(merged)
        return {**data, "servers": servers}

    @field_validator("servers")
    @classmethod
    def _unique_names(cls, servers: list[ServerConfig]) -> list[ServerConfig]:
        seen: set[str] = set()
        for server in servers:
            if server.name in seen:
                raise ValueError(f"more than one server is named {server.name!r}")
            seen.add(server.name)
        return servers

    @property
    def enabled_servers(self) -> list[StdioServerConfig | HttpServerConfig]:
        return [s for s in self.servers if s.enabled]

    def server(self, name: str) -> StdioServerConfig | HttpServerConfig | None:
        return next((s for s in self.servers if s.name == name), None)


# --------------------------------------------------------------------------- #
# Process-level settings (pydantic-settings, from MCP_GATEWAY_* env vars)
# --------------------------------------------------------------------------- #
class RuntimeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix=ENV_PREFIX, extra="ignore", frozen=True)

    config: Path = DEFAULT_CONFIG_DIR / "gateway.yaml"
    policies: Path = DEFAULT_CONFIG_DIR / "policies.yaml"
    log_level: LogLevel = "INFO"

    @field_validator("log_level", mode="before")
    @classmethod
    def _upper(cls, value: object) -> object:
        return value.upper() if isinstance(value, str) else value


def load_runtime_settings(**overrides: Any) -> RuntimeSettings:
    """Read ``MCP_GATEWAY_*`` settings; ``overrides`` (e.g. from the CLI) win."""
    clean = {k: v for k, v in overrides.items() if v is not None}
    try:
        return RuntimeSettings(**clean)
    except ValidationError as exc:
        problems = [
            f"{ENV_PREFIX}{'_'.join(str(p) for p in e['loc']).upper()}: {_clean_msg(e['msg'])}"
            for e in exc.errors(include_url=False, include_input=False)
        ]
        raise ConfigError("environment", problems) from None


# --------------------------------------------------------------------------- #
# YAML reading
# --------------------------------------------------------------------------- #
class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys instead of silently keeping the last.

    A duplicated key in policies.yaml could otherwise hide a rule from a reviewer.
    """


def _construct_unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        seen.add(key)
    return loader.construct_mapping(node, deep=True)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _read_yaml(path: Path, what: str, env_var: str) -> dict[str, Any]:
    if path.is_dir():  # checked first: Windows reports reading a directory as EACCES
        raise ConfigError(path, [f"expected a {what} file but found a directory"])
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ConfigError(
            path, [f"{what} file not found (set {env_var} or pass the path on the command line)"]
        ) from None
    except IsADirectoryError:
        raise ConfigError(path, [f"expected a {what} file but found a directory"]) from None
    except PermissionError:
        raise ConfigError(path, [f"permission denied reading the {what} file"]) from None
    except UnicodeDecodeError:
        raise ConfigError(path, ["file is not valid UTF-8"]) from None
    except OSError as exc:
        raise ConfigError(path, [f"cannot read the {what} file: {exc.strerror}"]) from None

    try:
        data = yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.MarkedYAMLError as exc:
        where = ""
        if exc.problem_mark is not None:
            where = f"line {exc.problem_mark.line + 1}, column {exc.problem_mark.column + 1}: "
        problem = exc.problem or "invalid YAML"
        raise ConfigError(path, [f"{where}{problem}"]) from None
    except yaml.YAMLError as exc:
        raise ConfigError(path, [f"invalid YAML: {exc}"]) from None

    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(path, ["the top level must be a mapping (key: value pairs)"])
    return data


# --------------------------------------------------------------------------- #
# ${VAR} interpolation and MCP_GATEWAY__ overrides
# --------------------------------------------------------------------------- #
_VAR_RE = re.compile(r"\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
Loc = tuple[str | int, ...]


def _builtin_vars() -> dict[str, str]:
    return {"GATEWAY_PYTHON": sys.executable}


def _interpolate(
    node: Any, env: Mapping[str, str], loc: Loc, problems: list[tuple[Loc, str]]
) -> Any:
    if isinstance(node, dict):
        return {k: _interpolate(v, env, (*loc, str(k)), problems) for k, v in node.items()}
    if isinstance(node, list):
        return [_interpolate(v, env, (*loc, i), problems) for i, v in enumerate(node)]
    if not isinstance(node, str):
        return node

    builtins = _builtin_vars()

    def replace(match: re.Match[str]) -> str:
        if match.group(0) == "$$":
            return "$"
        name, default = match.group(1), match.group(2)
        if name in env:
            return env[name]
        if default is not None:
            return default
        if name in builtins:
            return builtins[name]
        problems.append((loc, f"environment variable {name} is not set (use ${{{name}:-default}})"))
        return ""

    return _VAR_RE.sub(replace, node)


def _apply_overrides(
    data: dict[str, Any], env: Mapping[str, str], problems: list[tuple[Loc, str]]
) -> None:
    for key in sorted(k for k in env if k.startswith(OVERRIDE_PREFIX)):
        raw_value = env[key]
        raw_parts = key[len(OVERRIDE_PREFIX) :].split("__")
        # Config keys are lowercase; names *inside* env/headers keep their case.
        # (SERVERS, <name>, ENV|HEADERS, <NAME>): index 2 is the field.
        parts = [p.lower() for p in raw_parts]
        if len(parts) > 3 and parts[0] == "servers" and parts[2] in ("env", "headers"):  # noqa: PLR2004
            parts[3:] = raw_parts[3:]
        if not all(parts):
            problems.append(((), f"{key}: malformed override name (empty segment)"))
            continue

        target: dict[str, Any] = data
        path = parts
        if parts[0] == "servers":
            if len(parts) < 3:  # noqa: PLR2004 - servers, <name>, <field>
                problems.append(((), f"{key}: use {OVERRIDE_PREFIX}SERVERS__<NAME>__<FIELD>"))
                continue
            servers = data.get("servers")
            match = None
            if isinstance(servers, list):
                match = next(
                    (s for s in servers if isinstance(s, dict) and s.get("name") == parts[1]), None
                )
            if match is None:
                problems.append(((), f"{key}: no server named {parts[1]!r} in the config"))
                continue
            target, path = match, parts[2:]

        keep_string = path[0] in ("env", "headers") or path[-1] == "auth_token"
        value: Any = raw_value if keep_string else _parse_scalar(raw_value)
        for segment in path[:-1]:
            child = target.get(segment)
            if child is None:
                child = target[segment] = {}
            if not isinstance(child, dict):
                problems.append(((), f"{key}: {segment!r} is not a mapping, cannot override in it"))
                break
            target = child
        else:
            target[path[-1]] = value


def _parse_scalar(raw: str) -> Any:
    try:
        value = yaml.safe_load(raw)
    except yaml.YAMLError:
        return raw
    return raw if value is None and raw.strip() else value


# --------------------------------------------------------------------------- #
# Validation error formatting
# --------------------------------------------------------------------------- #
_UNION_TAGS = {"stdio", "streamable_http"}


def _known_keys() -> set[str]:
    models: list[type[BaseModel]] = [
        GatewayConfig,
        ServerDefaults,
        Timeouts,
        RestartPolicy,
        StdioServerConfig,
        HttpServerConfig,
        SearchSettings,
        PolicySettings,
        ApprovalSettings,
        WebApprovalSettings,
        AuditSettings,
        LimitSettings,
        SecuritySettings,
        ServeSettings,
        PolicyConfig,
        ToolRule,
        ArgumentConstraint,
        SqlRule,
        PathRule,
        RateLimit,
    ]
    return {name for model in models for name in model.model_fields}


def _format_loc(loc: Loc, data: Any) -> str:
    out = ""
    node = data
    for i, part in enumerate(loc):
        prev = loc[i - 1] if i else None
        if isinstance(part, str) and part in _UNION_TAGS and isinstance(prev, int):
            continue  # discriminated-union tag pydantic inserts after a list index
        if isinstance(part, int):
            out += f"[{part}]"
            node = node[part] if isinstance(node, list) and part < len(node) else None
            if isinstance(node, dict) and isinstance(node.get("name"), str):
                out += f" ({node['name']})"
            elif isinstance(node, dict) and isinstance(node.get("tool"), str):
                out += f" ({node['tool']})"
        else:
            out += f".{part}" if out else part
            node = node.get(part) if isinstance(node, dict) else None
    return out or "(top level)"


def _clean_msg(msg: str) -> str:
    return msg.removeprefix("Value error, ").removeprefix("Assertion failed, ")


def _format_problems(exc: ValidationError, data: Any) -> list[str]:
    known = _known_keys()
    problems: list[str] = []
    for err in exc.errors(include_url=False, include_input=False):
        loc = tuple(err["loc"])
        msg = _clean_msg(err["msg"])
        if err["type"] == "extra_forbidden" and loc and isinstance(loc[-1], str):
            msg = "unknown key"
            close = difflib.get_close_matches(loc[-1], known, n=1, cutoff=0.6)
            if close:
                msg += f" (did you mean {close[0]!r}?)"
        problems.append(f"{_format_loc(loc, data)}: {msg}")
    return problems


def _loc_problems(problems: list[tuple[Loc, str]], data: Any) -> list[str]:
    return [f"{_format_loc(loc, data)}: {msg}" if loc else msg for loc, msg in problems]


# --------------------------------------------------------------------------- #
# Public loaders
# --------------------------------------------------------------------------- #
def load_gateway_config(path: Path, env: Mapping[str, str] | None = None) -> GatewayConfig:
    """Read, interpolate, override and validate gateway.yaml."""
    env = os.environ if env is None else env
    raw = _read_yaml(path, "gateway config", f"{ENV_PREFIX}CONFIG")
    pre: list[tuple[Loc, str]] = []
    data = _interpolate(raw, env, (), pre)
    _apply_overrides(data, env, pre)
    if pre:
        raise ConfigError(path, _loc_problems(pre, data))
    try:
        return GatewayConfig.model_validate(data, context={"base_dir": path.resolve().parent})
    except ValidationError as exc:
        raise ConfigError(path, _format_problems(exc, data)) from None


def load_policy_config(path: Path) -> PolicyConfig:
    """Read and validate policies.yaml. No interpolation, no env overrides (by design)."""
    data = _read_yaml(path, "policy", f"{ENV_PREFIX}POLICIES")
    try:
        return PolicyConfig.model_validate(data, context={"base_dir": path.resolve().parent})
    except ValidationError as exc:
        raise ConfigError(path, _format_problems(exc, data)) from None


@dataclass(frozen=True)
class LoadedConfig:
    settings: RuntimeSettings
    gateway: GatewayConfig
    policies: PolicyConfig


def load_config(
    settings: RuntimeSettings | None = None, env: Mapping[str, str] | None = None
) -> LoadedConfig:
    """Load and cross-check everything the gateway needs. Raises :class:`ConfigError`."""
    settings = settings or load_runtime_settings()
    gateway = load_gateway_config(settings.config, env)
    policies = load_policy_config(settings.policies)

    names = {s.name for s in gateway.servers}
    unknown = [
        f"rules[{i}] ({rule.tool}): server {rule.server!r} is not defined in {settings.config.name}"
        for i, rule in enumerate(policies.rules)
        if rule.server not in names
    ]
    if unknown:
        raise ConfigError(settings.policies, unknown)
    return LoadedConfig(settings=settings, gateway=gateway, policies=policies)


def iter_secret_values(config: GatewayConfig) -> Iterator[str]:
    """Every secret value in the config (for log redaction filters)."""
    for server in config.servers:
        secrets = server.env if isinstance(server, StdioServerConfig) else server.headers
        for secret in secrets.values():
            value = secret.get_secret_value()
            if value:
                yield value
    if config.serve.auth_token is not None and config.serve.auth_token.get_secret_value():
        yield config.serve.auth_token.get_secret_value()
