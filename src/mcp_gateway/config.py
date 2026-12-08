"""Typed, validated configuration.

Two documents configure the gateway:

* ``gateway.yaml``: the downstream MCP servers (:class:`GatewayConfig`)
* ``policies.yaml``: the firewall rules (:class:`~mcp_gateway.policy.models.PolicyConfig`),
  or the same document under a ``policies:`` key inside ``gateway.yaml``
  (the single-file form).

Loading is strict and happens once, at startup. Unknown keys, wrong types,
duplicate YAML keys and references to undefined servers all raise
:class:`ConfigError`, whose message is readable and never contains secret
values. Nothing is half-loaded: either the whole config is valid or the
gateway does not start.

Where the files are found (:func:`load_config`)
------------------------------------------------
``gateway.yaml``: the path given (flag or ``MCP_GATEWAY_CONFIG``); else
``config/gateway.yaml`` when running from a source checkout; else the user's
config folder (:func:`mcp_gateway.paths.config_dir`); else none, and the
gateway runs with built-in defaults: no downstream servers.

Policy: the path given (flag or ``MCP_GATEWAY_POLICIES``); else the
``policies:`` section of ``gateway.yaml``; else ``policies.yaml`` next to
``gateway.yaml``; else none, and **every call needs a person's approval**
(:func:`implicit_policy`; with no servers, nothing can be called at all). Two
policies for one gateway (a section and a file) is an error, never a merge.

The current directory is never searched: see :mod:`mcp_gateway.paths`.

Environment variables
---------------------
``MCP_GATEWAY_CONFIG`` / ``MCP_GATEWAY_POLICIES``
    Paths to the two files.
``MCP_GATEWAY_HOME``
    One folder for the user-level config, state and cache.
``MCP_GATEWAY_LOG_LEVEL``
    ``DEBUG``, ``INFO`` (default), ``WARNING``, ``ERROR`` or ``CRITICAL``.
``MCP_GATEWAY__<KEY>__<KEY>...``
    Override any value in gateway.yaml. Servers are addressed by name, e.g.
    ``MCP_GATEWAY__SERVERS__WEATHER__ENABLED=false`` or
    ``MCP_GATEWAY__DEFAULTS__TIMEOUTS__CALL_SECONDS=10``. Values are parsed as
    YAML scalars (``false``, ``10``), except under ``env`` / ``headers`` where
    they stay strings. The policy deliberately has **no** environment
    overrides and no ``${VAR}`` interpolation, in its own file or as a section
    of gateway.yaml, so an environment variable cannot loosen the firewall.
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
from collections.abc import Hashable, Iterator, Mapping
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

from mcp_gateway import paths
from mcp_gateway.policy.models import (
    ArgumentConstraint,
    InjectionAction,
    PathRule,
    PolicyConfig,
    PrincipalMatch,
    RateLimit,
    RedactKind,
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
CONFIG_VERSION = 1
GATEWAY_FILE = "gateway.yaml"
POLICY_FILE = "policies.yaml"
INLINE_POLICY_KEY = "policies"

ENV_PREFIX = "MCP_GATEWAY_"
OVERRIDE_PREFIX = "MCP_GATEWAY__"
SERVER_NAME_PATTERN = r"^[a-z][a-z0-9_-]{0,31}$"
ENV_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HEADER_NAME_PATTERN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
LogFormat = Literal["text", "json"]


def model_cache_dir() -> Path:
    """Directory FastEmbed must use for model weights (pass as ``cache_dir=``).

    Honours ``FASTEMBED_CACHE_PATH`` when set (relative paths resolve against
    the project root). Otherwise ``.cache/models`` inside a source checkout, or
    the user's cache folder for an installed gateway.
    """
    raw = os.environ.get("FASTEMBED_CACHE_PATH")
    if raw:
        path = Path(raw)
        return path if path.is_absolute() else (PROJECT_ROOT / path).resolve()
    checkout = paths.source_root()
    if checkout is not None:
        return checkout / ".cache" / "models"
    return paths.cache_dir() / "models"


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

PACKAGE_RUNNER_CONNECT_SECONDS = 180.0
"""The least ``connect_seconds`` for a server started through a package runner.

``npx -y``, ``uvx`` and the like download and install the server on its first
start, which can take minutes. Stopping one at the usual 30 s does lasting
harm: npx killed mid-install leaves ``_npx/<hash>`` without a package.json,
and every later start fails at once until that folder is deleted (seen in
a clean-room ``mcp-gateway-guard init --discover``). A ``connect_seconds`` on the
server's own entry still wins."""

_RUNNERS = frozenset({"npx", "pnpx", "bunx", "uvx", "pipx", "deno"})
_RUNNER_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "docker": frozenset({"run"}),
    "podman": frozenset({"run"}),
    "pnpm": frozenset({"dlx"}),
    "yarn": frozenset({"dlx"}),
    "bun": frozenset({"x"}),
    "uv": frozenset({"tool"}),
}


def launches_package(command: object, args: object) -> bool:
    """Whether a stdio command fetches its server on first start (``npx -y ...``)."""
    if not isinstance(command, str):
        return False
    name = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        name = name.removesuffix(suffix)
    if name in _RUNNERS:
        return True
    subcommands = _RUNNER_SUBCOMMANDS.get(name)
    if subcommands is None or not isinstance(args, list):
        return False
    first = next((a for a in args if isinstance(a, str) and not a.startswith("-")), None)
    return first in subcommands


def _runner_connect_floor(entry: Mapping[str, Any], merged: dict[str, Any]) -> None:
    """Raise ``connect_seconds`` to :data:`PACKAGE_RUNNER_CONNECT_SECONDS` for a
    package-runner server whose own entry does not set it."""
    own = entry.get("timeouts")
    if isinstance(own, dict) and "connect_seconds" in own:
        return
    if merged.get("transport") != "stdio":
        return
    if not launches_package(merged.get("command"), merged.get("args")):
        return
    timeouts = merged.get("timeouts")
    timeouts = dict(timeouts) if isinstance(timeouts, dict) else {}
    current = timeouts.get("connect_seconds", 30.0)
    if isinstance(current, int | float) and current < PACKAGE_RUNNER_CONNECT_SECONDS:
        timeouts["connect_seconds"] = PACKAGE_RUNNER_CONNECT_SECONDS
        merged["timeouts"] = timeouts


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
    """Semantic tool search. Defaults come from docs/search-eval.md."""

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
        True,
        description=(
            "Download the model in the background the first time it is needed (once; it is "
            "cached). Until it is there, search matches keywords instead. Set to false and "
            "the gateway never reaches the network on its own: keyword search only, unless "
            "the model is already in the cache."
        ),
    )
    threads: Annotated[int, Field(ge=1)] | None = None

    @model_validator(mode="after")
    def _limits(self) -> Self:
        if self.default_limit > self.max_limit:
            raise ValueError("default_limit must be <= max_limit")
        return self


PolicyMode = Literal["enforce", "audit-only", "dry-run"]


class PolicySettings(_Strict):
    reload_seconds: Annotated[float, Field(ge=0)] = Field(
        2.0, description="How often policies.yaml is checked for changes. 0 disables hot reload."
    )
    mode: PolicyMode = Field(
        "enforce",
        description=(
            "enforce: the policy decides. audit-only: every call is forwarded and the "
            "verdict the policy would have given is only logged. dry-run: nothing is "
            "forwarded; the agent is told what the policy would have done. Lives here, "
            "not in policies.yaml, so a hot-reloaded policy edit can never switch "
            "enforcement off."
        ),
    )


ApprovalMethod = Literal["elicitation", "terminal", "web"]
DEFAULT_APPROVAL_METHODS: tuple[ApprovalMethod, ...] = ("elicitation", "terminal")


MAX_HOST_NAME_CHARS = 253
_HOST_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")


def _host_name_problem(name: str) -> str | None:
    """Why ``name`` is not a plain host name or IP address (no scheme, port or path)."""
    try:
        ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        pass
    else:
        return None
    if len(name) > MAX_HOST_NAME_CHARS or not all(
        _HOST_LABEL.match(part) for part in name.split(".")
    ):
        return "is not a lowercase host name or IP address (no scheme, port or path)"
    return None


class TeamSettings(_Strict):
    """Team mode for the approval page: named admins decide (docs/design/team-mode.md)."""

    admins: PrincipalMatch = Field(
        description="Who may decide: users and/or groups, exact names from the OIDC token."
    )
    allow_remote: bool = Field(
        False, description="Allow approval.web.host to be a non-loopback address (warned)."
    )
    allowed_hosts: list[str] = Field(
        default_factory=list,
        description="Host header names accepted besides the loopback names.",
    )
    separate_approver: bool = Field(False, description="Nobody may decide a call they asked for.")

    @field_validator("allowed_hosts")
    @classmethod
    def _plain_host_names(cls, value: list[str]) -> list[str]:
        for name in value:
            problem = _host_name_problem(name)
            if problem:
                raise ValueError(f"allowed_hosts: {name[:64]!r} {problem}")
        return value


class WebApprovalSettings(_Strict):
    host: str = "127.0.0.1"
    port: Annotated[int, Field(ge=0, le=65535)] = 8765
    team: TeamSettings | None = Field(
        None, description="Team mode: an authenticated admin page (needs serve.auth.oidc)."
    )

    @model_validator(mode="after")
    def _local_only(self) -> Self:
        if not _is_loopback(self.host) and not (self.team and self.team.allow_remote):
            raise ValueError(
                "the approval page only binds to a loopback address "
                "(in team mode, set team.allow_remote: true to bind elsewhere)"
            )
        return self


class ApprovalSettings(_Strict):
    """Human approval for ``require_approval`` rules."""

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
    """Structured JSON audit log."""

    path: Path = Field(
        Path("logs/audit.jsonl"),
        description=(
            "Relative paths resolve against gateway.yaml's folder (with no gateway.yaml, "
            "against the user's state folder)."
        ),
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
    """Size limits. Oversized arguments are denied; oversized results are cut."""

    max_argument_bytes: Annotated[int, Field(ge=1024)] = 256 * 1024
    max_result_bytes: Annotated[int, Field(ge=1024)] = 1024 * 1024
    max_description_chars: Annotated[int, Field(ge=64)] = 2000
    max_query_chars: Annotated[int, Field(ge=16)] = 1000


class ResultSettings(_Strict):
    """What happens to every tool result. A policy rule's ``result:`` overrides it per tool."""

    redact: list[RedactKind] = Field(
        default_factory=list,
        description=(
            "Mask in results: secrets (token-shaped strings and the secrets in this config) "
            "and/or pii (emails, card numbers, US SSNs, phone numbers). [] for none."
        ),
    )
    injection: InjectionAction = Field(
        "flag",
        description=(
            "A result that looks like instructions to the AI: flag (add a warning), strip "
            "(remove those lines; block if any remains) or block (withhold the result)."
        ),
    )

    @field_validator("redact")
    @classmethod
    def _unique_redact(cls, value: list[RedactKind]) -> list[RedactKind]:
        if len(set(value)) != len(value):
            raise ValueError("redact has duplicates")
        return value


class SecuritySettings(_Strict):
    pin_tool_definitions: bool = Field(
        True,
        description=(
            "Remember each tool's description and schema at first sight; if a server later "
            "changes them, block the tool until the gateway restarts."
        ),
    )


ASYMMETRIC_ALGORITHMS = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)
"""The JWT algorithms ``serve.auth.oidc`` may accept. Never ``none`` or ``HS*``: with a
public key set, a symmetric algorithm would make a public key the shared secret
(algorithm confusion)."""

ClaimName = Annotated[str, Field(min_length=1, max_length=256, pattern=r"^[^\x00-\x1f\x7f]+$")]


class OidcSettings(_Strict):
    """Verify each HTTP request's JWT against one identity provider.

    See docs/design/identity.md. The gateway holds no secret: it only verifies.
    """

    issuer: Annotated[str, Field(min_length=1, max_length=2048)] = Field(
        description="The tokens' `iss` claim must equal this exactly."
    )
    audience: Annotated[str, Field(min_length=1, max_length=2048)] = Field(
        description="The tokens' `aud` claim must be or contain this."
    )
    jwks_url: AnyHttpUrl = Field(
        description=(
            "Where the identity provider publishes its signing keys (a JWKS document). "
            "https:// only, except to localhost. Not discovered from the issuer."
        )
    )
    algorithms: Annotated[list[str], Field(min_length=1)] = Field(
        default_factory=lambda: ["RS256", "ES256", "EdDSA"],
        description="Accepted signature algorithms; asymmetric only.",
    )
    leeway_seconds: Annotated[float, Field(ge=0, le=300)] = Field(
        60.0, description="Clock skew allowed when checking exp, nbf and iat."
    )
    user_claim: ClaimName = Field(
        "sub", description="The claim that names the user (the principal's id)."
    )
    groups_claim: ClaimName = Field(
        "groups", description="The claim that lists the user's groups (a list of strings)."
    )
    required_claims: list[ClaimName] = Field(
        default_factory=list,
        description=(
            "Claims a token must carry with a value that is not false, null or empty, in "
            "addition to exp, iat, iss, aud and user_claim (e.g. email_verified)."
        ),
    )
    jwks_cache_seconds: Annotated[float, Field(ge=1, le=86400)] = Field(
        300.0, description="How long fetched keys are trusted before they are fetched again."
    )
    jwks_refresh_min_seconds: Annotated[float, Field(ge=1, le=3600)] = Field(
        30.0,
        description=(
            "A token signed by a key not in the cached set makes the gateway fetch the "
            "keys again, at most this often (so made-up key ids cannot flood the provider)."
        ),
    )

    @field_validator("algorithms")
    @classmethod
    def _asymmetric_only(cls, value: list[str]) -> list[str]:
        for alg in value:
            if alg not in ASYMMETRIC_ALGORITHMS:
                raise ValueError(
                    f"algorithm {alg[:32]!r} is not allowed; use asymmetric ones only "
                    f"({', '.join(sorted(ASYMMETRIC_ALGORITHMS))}). 'none' and HS* are "
                    "refused: the gateway verifies with public keys, and a symmetric "
                    "algorithm would turn a public key into the shared secret"
                )
        if len(set(value)) != len(value):
            raise ValueError("algorithms has duplicates")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        url = self.jwks_url
        if url.username or url.password:
            raise ValueError("jwks_url must not contain credentials")
        if url.scheme != "https" and not _is_loopback(url.host):
            raise ValueError("jwks_url must be https:// (plain http:// only to localhost)")
        if self.jwks_refresh_min_seconds > self.jwks_cache_seconds:
            raise ValueError("jwks_refresh_min_seconds cannot be longer than jwks_cache_seconds")
        return self


class AuthSettings(_Strict):
    """Other ways than ``serve.auth_token`` to authenticate HTTP requests."""

    oidc: OidcSettings | None = Field(
        None,
        description=(
            "Each request carries a JWT from an OpenID Connect identity provider; each "
            "user is their own principal (policy rules, audit, labels, rate limits)."
        ),
    )


class ServeSettings(_Strict):
    """How the agent reaches the gateway itself."""

    transport: Literal["stdio", "streamable_http"] = "stdio"
    host: str = "127.0.0.1"
    port: Annotated[int, Field(ge=1, le=65535)] = 8080
    auth_token: SecretStr | None = Field(
        None,
        description=(
            "Bearer token the agent must send. streamable_http needs this or auth.oidc; "
            "everyone holding it is one principal."
        ),
    )
    auth: AuthSettings = Field(default_factory=AuthSettings)
    allow_remote: bool = Field(False, description="Allow binding to a non-loopback address.")
    shutdown_grace_seconds: Annotated[float, Field(ge=0, le=3600)] = Field(
        10.0,
        description=(
            "On SIGTERM / Ctrl+C: how long calls already running get to finish before "
            "the gateway stops anyway. New calls are refused meanwhile."
        ),
    )
    read_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = Field(
        10.0,
        description=(
            "HTTP: a client must send a whole request (headers and body) within this many "
            "seconds of opening the connection or starting the request, else the "
            "connection is closed (protection against slow-loris clients)."
        ),
    )
    keep_alive_seconds: Annotated[int, Field(ge=1, le=300)] = Field(
        5, description="HTTP: an idle connection between requests is closed after this long."
    )
    max_incomplete_request_bytes: Annotated[int, Field(ge=1024, le=1_048_576)] = Field(
        16384,
        description=(
            "HTTP: a request head still incomplete after this many bytes is refused (400)."
        ),
    )
    max_connections: Annotated[int, Field(ge=2)] | None = Field(
        None,
        description=(
            "HTTP: answer 503 once this many connections or requests are open. Off by "
            "default: idle and slow connections count too, so a cap lets slow clients "
            "lock out real ones; read_timeout_seconds limits how long they stay."
        ),
    )

    @model_validator(mode="after")
    def _secure_http(self) -> Self:
        token = self.auth_token.get_secret_value() if self.auth_token else ""
        if token and self.auth.oidc is not None:
            raise ValueError(
                "auth_token and auth.oidc cannot both be set: pick one way to authenticate"
            )
        if self.transport != "streamable_http":
            return self
        if self.auth.oidc is None and len(token) < 16:  # noqa: PLR2004
            raise ValueError(
                "streamable_http needs an auth_token of at least 16 characters, or auth.oidc"
            )
        if not _is_loopback(self.host) and not self.allow_remote:
            raise ValueError("binding to a non-loopback host needs allow_remote: true")
        return self


OTEL_EXTRA_HINT = "pip install 'mcp-gateway-guard[otel]'"


def otel_installed() -> bool:
    """Whether the ``otel`` extra (the OpenTelemetry SDK and OTLP exporter) is installed."""
    import importlib.util  # noqa: PLC0415

    try:
        return all(
            importlib.util.find_spec(name) is not None
            for name in ("opentelemetry.sdk", "opentelemetry.exporter.otlp.proto.http")
        )
    except ModuleNotFoundError:  # a parent package is missing
        return False


class OtelSettings(_Strict):
    """OpenTelemetry export over OTLP/HTTP (needs the ``otel`` extra)."""

    enabled: bool = Field(False, description="Export traces and metrics with OpenTelemetry.")
    endpoint: AnyHttpUrl | None = Field(
        None,
        description=(
            "OTLP/HTTP collector base URL, like http://localhost:4318. Default: the "
            "standard OTEL_EXPORTER_OTLP_* environment variables."
        ),
    )
    service_name: Annotated[str, Field(min_length=1, max_length=100)] = "mcp-gateway-guard"
    metric_interval_seconds: Annotated[float, Field(ge=1, le=3600)] = 30.0

    @model_validator(mode="after")
    def _extra_installed(self) -> Self:
        if self.enabled and not otel_installed():
            raise ValueError(
                f"telemetry.otel.enabled needs the OpenTelemetry extra: {OTEL_EXTRA_HINT}"
            )
        return self


class PrometheusSettings(_Strict):
    """``GET /metrics`` in the Prometheus text format (Streamable HTTP mode only)."""

    enabled: bool = True
    require_auth: bool = Field(
        True,
        description=(
            "Scrapes must send the serve.auth_token as a bearer token. Turn off only "
            "when the port is reachable by nothing but the scraper."
        ),
    )


class TelemetrySettings(_Strict):
    otel: OtelSettings = Field(default_factory=OtelSettings)
    prometheus: PrometheusSettings = Field(default_factory=PrometheusSettings)


class GatewayConfig(_Strict):
    version: Literal[1] = 1
    defaults: ServerDefaults = Field(default_factory=ServerDefaults)
    servers: list[ServerConfig] = Field(default_factory=list)
    search: SearchSettings = Field(default_factory=SearchSettings)
    policy: PolicySettings = Field(default_factory=PolicySettings)
    approval: ApprovalSettings = Field(default_factory=ApprovalSettings)
    audit: AuditSettings = Field(default_factory=AuditSettings)
    limits: LimitSettings = Field(default_factory=LimitSettings)
    results: ResultSettings = Field(default_factory=ResultSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    serve: ServeSettings = Field(default_factory=ServeSettings)
    telemetry: TelemetrySettings = Field(default_factory=TelemetrySettings)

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
            _runner_connect_floor(entry, merged)
            servers.append(merged)
        return {**data, "servers": servers}

    @model_validator(mode="after")
    def _team_mode_names_people(self) -> Self:
        if self.approval.web.team is None:
            return self
        if "web" not in self.approval.methods:
            raise ValueError("approval.web.team needs web in approval.methods")
        if self.serve.transport != "streamable_http" or self.serve.auth.oidc is None:
            raise ValueError(
                "approval.web.team needs serve.transport: streamable_http with "
                "serve.auth.oidc: team mode names who asked and who decided, and "
                "only OIDC tokens name people"
            )
        return self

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

    config: Path | None = None
    """gateway.yaml, if one was named or found (see :func:`load_config`)."""
    policies: Path | None = None
    """The policy file, if one was named or found. With the single-file form
    this is gateway.yaml itself."""
    log_level: LogLevel = "INFO"
    log_format: LogFormat = "text"
    """``text`` for people, ``json`` (one object per line) for log collectors."""

    @field_validator("log_format", mode="before")
    @classmethod
    def _lower(cls, value: object) -> object:
        return value.lower() if isinstance(value, str) else value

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
        if not isinstance(key, Hashable):
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "a key must be plain text (is there an unquoted '{' or '['?)",
                key_node.start_mark,
            )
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


def _read_yaml(path: Path, what: str, env_var: str) -> dict[str, Any]:  # noqa: PLR0912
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
    except RecursionError:
        raise ConfigError(path, ["invalid YAML: nested too deeply"]) from None
    except Exception as exc:
        # PyYAML's own constructors raise plain errors for a bad scalar (the date
        # 2024-99-99, `!!int x`). Their messages quote the value, so only the type is shown.
        raise ConfigError(
            path, [f"invalid YAML: a value cannot be read ({type(exc).__name__})"]
        ) from None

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
        TelemetrySettings,
        OtelSettings,
        PrometheusSettings,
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
def check_version(path: Path, data: Mapping[str, Any], where: str = "") -> None:
    """Refuse a file written for another schema version, with what to do about it."""
    version = data.get("version", CONFIG_VERSION)
    if version == CONFIG_VERSION and not isinstance(version, bool):
        return
    key = f"{where}version"
    if isinstance(version, int) and not isinstance(version, bool) and version > CONFIG_VERSION:
        raise ConfigError(
            path,
            [
                f"{key}: this file is version {version}, but this mcp-gateway-guard reads version "
                f"{CONFIG_VERSION}; upgrade mcp-gateway-guard"
            ],
        )
    raise ConfigError(
        path,
        [f"{key}: must be {CONFIG_VERSION} (run `mcp-gateway-guard migrate` to update the file)"],
    )


def _validate_gateway(data: dict[str, Any], source: Path | str, base_dir: Path) -> GatewayConfig:
    try:
        return GatewayConfig.model_validate(data, context={"base_dir": base_dir})
    except ValidationError as exc:
        raise ConfigError(source, _format_problems(exc, data)) from None


def _gateway_data(
    raw: dict[str, Any], source: Path | str, env: Mapping[str, str]
) -> dict[str, Any]:
    """Interpolate ``${VAR}`` and apply ``MCP_GATEWAY__`` overrides to a gateway document.

    The ``policies:`` section, if any, is taken out first: the policy is never
    interpolated or overridden from the environment.
    """
    raw = {k: v for k, v in raw.items() if k != INLINE_POLICY_KEY}
    pre: list[tuple[Loc, str]] = []
    data: dict[str, Any] = _interpolate(raw, env, (), pre)
    _apply_overrides(data, env, pre)
    if INLINE_POLICY_KEY in data:  # only an override can have put it back
        del data[INLINE_POLICY_KEY]
        pre.append(
            ((), f"{OVERRIDE_PREFIX}POLICIES__...: the policy cannot be set from the environment")
        )
    if pre:
        raise ConfigError(source, _loc_problems(pre, data))
    return data


def folder_of(path: Path) -> Path:
    """The folder a config file is listed in: its relative paths start here.

    Not ``path.resolve().parent``, which follows a symlinked file to wherever its
    target lives. Kubernetes mounts a ConfigMap as ``gateway.yaml ->
    ..data/gateway.yaml`` with ``..data -> ..<timestamp>/``, so ``../logs`` would
    land inside the read-only mount and ``cwd: ..`` on the mount itself; dotfile
    managers (stow, chezmoi) symlink files the same way. Symlinked *folders* are
    still followed, when the joined path is resolved.
    """
    return path.absolute().parent


def load_gateway_config(path: Path, env: Mapping[str, str] | None = None) -> GatewayConfig:
    """Read, interpolate, override and validate gateway.yaml."""
    env = os.environ if env is None else env
    raw = _read_yaml(path, "gateway config", f"{ENV_PREFIX}CONFIG")
    check_version(path, raw)
    return _validate_gateway(_gateway_data(raw, path, env), path, folder_of(path))


def builtin_gateway_config(env: Mapping[str, str] | None = None) -> GatewayConfig:
    """The configuration used when there is no gateway.yaml: no downstream servers.

    Everything is a default; ``MCP_GATEWAY__`` overrides still apply. Relative
    paths (the audit log) resolve against the user's state folder.
    """
    env = os.environ if env is None else env
    data = _gateway_data({}, "built-in defaults", env)
    return _validate_gateway(data, "built-in defaults", paths.state_dir(env))


def _validate_policy(data: dict[str, Any], path: Path, where: str = "") -> PolicyConfig:
    check_version(path, data, where)
    try:
        return PolicyConfig.model_validate(data, context={"base_dir": folder_of(path)})
    except ValidationError as exc:
        problems = _format_problems(exc, data)
        raise ConfigError(path, [f"{where}{p}" for p in problems]) from None


def load_policy_config(path: Path) -> PolicyConfig:
    """Read and validate policies.yaml. No interpolation, no env overrides (by design)."""
    return _validate_policy(_read_yaml(path, "policy", f"{ENV_PREFIX}POLICIES"), path)


def has_inline_policy(path: Path) -> bool:
    """Whether gateway.yaml carries its policy in a ``policies:`` section."""
    return INLINE_POLICY_KEY in _read_yaml(path, "gateway config", f"{ENV_PREFIX}CONFIG")


def load_inline_policy(path: Path) -> PolicyConfig:
    """Read and validate the ``policies:`` section of gateway.yaml (the single-file form).

    Same rules as policies.yaml: no interpolation, no env overrides. A missing
    section is an error, not an empty policy, so a hot reload that finds it
    gone keeps the previous policy.
    """
    raw = _read_yaml(path, "gateway config", f"{ENV_PREFIX}CONFIG")
    if INLINE_POLICY_KEY not in raw:
        raise ConfigError(path, [f"there is no `{INLINE_POLICY_KEY}:` section"])
    section = raw[INLINE_POLICY_KEY]
    if not isinstance(section, dict):
        raise ConfigError(path, [f"{INLINE_POLICY_KEY}: must be a mapping (key: value pairs)"])
    return _validate_policy(section, path, f"{INLINE_POLICY_KEY}.")


PolicySource = Literal["file", "inline", "none"]

IMPLICIT_POLICY_REASON = (
    "No policy is configured, so every call needs a person's approval "
    "(write policies.yaml to allow tools without asking)"
)


def implicit_policy(gateway: GatewayConfig) -> PolicyConfig:
    """The policy used when none is configured: every call needs a person's approval.

    One ``<server>.*: require_approval`` rule per configured server. Nothing
    runs without a human yes, and approvals fail closed (no way to ask, or no
    answer in time, is a denial), so this is still default-deny; it is just
    usable from the first minute. With no servers it has no rules: deny all.
    """
    rules = [
        ToolRule(tool=f"{s.name}.*", decision="require_approval", reason=IMPLICIT_POLICY_REASON)
        for s in gateway.servers
    ]
    return PolicyConfig(rules=rules)


@dataclass(frozen=True)
class LoadedConfig:
    settings: RuntimeSettings
    """Paths as resolved: ``config`` is the gateway.yaml in use (``None``: built-in
    defaults), ``policies`` the file the policy came from (``None``: no policy)."""
    gateway: GatewayConfig
    policies: PolicyConfig
    policy_source: PolicySource = "file"

    def load_policy(self) -> PolicyConfig:
        """Read the policy again from where it came from (for hot reload)."""
        path = self.settings.policies
        if path is None:
            return implicit_policy(self.gateway)
        return (
            load_inline_policy(path) if self.policy_source == "inline" else load_policy_config(path)
        )


def find_gateway_file(env: Mapping[str, str] | None = None) -> Path | None:
    """The gateway.yaml used when none is named: the checkout's, then the user's."""
    checkout = paths.source_root()
    candidates = [checkout / "config" / GATEWAY_FILE] if checkout is not None else []
    candidates.append(paths.config_dir(env) / GATEWAY_FILE)
    return next((p for p in candidates if p.is_file()), None)


def load_config(
    settings: RuntimeSettings | None = None, env: Mapping[str, str] | None = None
) -> LoadedConfig:
    """Find, load and cross-check everything the gateway needs. Raises :class:`ConfigError`.

    See the module docstring for where the files are looked for. With nothing
    to find, the result is a gateway with no downstream servers and a policy
    that denies every call. With a gateway.yaml but no policy anywhere, every
    call needs approval (:func:`implicit_policy`).
    """
    settings = settings or load_runtime_settings()
    env = os.environ if env is None else env

    config_path = settings.config or find_gateway_file(env)
    if config_path is None:
        gateway = builtin_gateway_config(env)
        inline = False
    else:
        gateway = load_gateway_config(config_path, env)
        inline = has_inline_policy(config_path)

    sibling = config_path.parent / POLICY_FILE if config_path is not None else None
    separate = settings.policies or (sibling if sibling is not None and sibling.is_file() else None)
    source: PolicySource
    policy_path: Path | None
    if inline and separate is not None:
        assert config_path is not None  # noqa: S101 - inline implies a file
        raise ConfigError(
            config_path,
            [
                f"the policy is defined twice: in the `{INLINE_POLICY_KEY}:` section here and in "
                f"{separate}. Keep one (two policies are never merged)"
            ],
        )
    if inline:
        assert config_path is not None  # noqa: S101
        source, policy_path = "inline", config_path
        policies = load_inline_policy(config_path)
    elif separate is not None:
        source, policy_path = "file", separate
        policies = load_policy_config(separate)
    else:
        source, policy_path = "none", None
        policies = implicit_policy(gateway)

    names = {s.name for s in gateway.servers}
    config_name = config_path.name if config_path is not None else "the built-in defaults"
    prefix = f"{INLINE_POLICY_KEY}." if inline else ""
    unknown = [
        f"{prefix}rules[{i}] ({rule.tool}): server {rule.server!r} is not defined in {config_name}"
        for i, rule in enumerate(policies.rules)
        if rule.server not in names
    ] + [
        f"{prefix}labels.{label}.sources[{i}]: server {source.server!r} is not defined in "
        f"{config_name}"
        for label, definition in policies.labels.items()
        for i, source in enumerate(definition.sources)
        if source.server not in names
    ]
    if unknown:
        raise ConfigError(policy_path or config_name, unknown)
    resolved = settings.model_copy(update={"config": config_path, "policies": policy_path})
    return LoadedConfig(settings=resolved, gateway=gateway, policies=policies, policy_source=source)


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
