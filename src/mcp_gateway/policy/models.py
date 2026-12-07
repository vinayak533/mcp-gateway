"""Typed schema for ``config/policies.yaml``.

These models describe and validate the rules; :mod:`mcp_gateway.policy.engine`
enforces them.

Semantics:

* A call is **denied** unless a rule matches its tool (and, for a rule with
  ``principals``, its caller). ``default`` can only be ``deny``.
* ``decision: allow`` or ``require_approval`` applies only if every constraint
  on the rule passes (arguments, sql, paths, rate_limit). Any failed constraint
  turns the decision into deny.
* An exact tool name (``files.read_file``) takes precedence over a server
  wildcard (``files.*``).
* Several rules may share a tool pattern if they name different ``principals``.
  Among them the first that matches the caller applies; if none does, the call
  is denied: never a fall-through to a broader pattern.
"""

from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PositiveFloat,
    PositiveInt,
    ValidationInfo,
    field_validator,
    model_validator,
)

from mcp_gateway.policy.sql_catalog import DANGEROUS_FUNCTIONS, DANGEROUS_FUNCTIONS_BY_DIALECT
from mcp_gateway.safe_regex import pattern_problem

if TYPE_CHECKING:
    from mcp_gateway.principal import Principal

Decision = Literal["allow", "deny", "require_approval"]
SqlStatement = Literal["select", "insert", "update", "delete"]
SqlDialect = Literal["sqlite", "postgres", "mysql", "duckdb", "tsql", "bigquery", "snowflake"]
SqlMode = Literal["denylist", "allowlist"]
RedactKind = Literal["secrets", "pii"]
"""What result redaction hides: ``secrets`` (token-shaped strings and the
gateway's own configured secrets) and ``pii`` (emails, card numbers, phone and
US social security numbers)."""
InjectionAction = Literal["flag", "strip", "block"]
"""What happens to a tool result that looks like instructions to the model:
``flag`` adds a warning, ``strip`` removes the offending lines, ``block``
withholds the whole result."""

# "<server>.<tool>" or "<server>.*". Server names match gateway.yaml's rule;
# tool names follow the MCP spec's recommended charset.
_SERVER_PART = r"[a-z][a-z0-9_-]{0,31}"
_TOOL_PART = r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}"
TOOL_PATTERN = rf"^{_SERVER_PART}\.(\*|{_TOOL_PART})$"
QUALIFIED_TOOL_NAME = re.compile(rf"{_SERVER_PART}\.{_TOOL_PART}")
"""A concrete ``<server>.<tool>`` name (no wildcard); use with ``fullmatch``."""
ScalarValue = str | int | float | bool


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ArgumentConstraint(_Strict):
    """Checks on one named argument of a tool call."""

    required: bool = False
    max_length: PositiveInt | None = Field(None, description="Max length of a string value.")
    pattern: str | None = Field(None, description="Regex the whole string value must match.")
    allowed_values: Annotated[list[ScalarValue], Field(min_length=1)] | None = None
    minimum: float | None = None
    maximum: float | None = None

    @field_validator("pattern")
    @classmethod
    def _pattern_compiles(cls, value: str | None) -> str | None:
        problem = pattern_problem(value) if value is not None else None
        if problem:
            raise ValueError(problem)
        return value

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise ValueError("minimum must be <= maximum")
        if not (
            self.required
            or self.max_length is not None
            or self.pattern is not None
            or self.allowed_values is not None
            or self.minimum is not None
            or self.maximum is not None
        ):
            raise ValueError("an argument constraint must set at least one check")
        return self


class SqlRule(_Strict):
    """The tool takes SQL in ``argument``; only the listed statement types pass."""

    argument: str = "sql"
    allowed_statements: Annotated[list[SqlStatement], Field(min_length=1)] = ["select"]
    max_length: PositiveInt = 10_000
    dialect: SqlDialect = Field(
        "sqlite",
        description=(
            "sqlglot dialect of the downstream database. In a policy file, pin it once per "
            "server instead (servers: {db: {sql_dialect: postgres}}); a rule may restate it "
            "but never contradict it."
        ),
    )
    mode: SqlMode = Field(
        "denylist",
        description=(
            "denylist: anything not known to be dangerous passes. allowlist: SELECT only, "
            "and only constructs and functions known to be safe (plus allow_functions)."
        ),
    )
    allow_comments: bool = Field(
        False, description="SQL comments are rejected by default: they hide intent from reviewers."
    )
    deny_functions: list[str] = Field(
        default_factory=list,
        description="Extra function names to reject, on top of the built-in dangerous ones.",
    )
    allow_functions: list[str] = Field(
        default_factory=list,
        description="allowlist mode: extra function names to allow (never a dangerous one).",
    )

    @field_validator("allowed_statements")
    @classmethod
    def _unique(cls, value: list[SqlStatement]) -> list[SqlStatement]:
        if len(set(value)) != len(value):
            raise ValueError("allowed_statements has duplicates")
        return value

    @model_validator(mode="after")
    def _mode_consistent(self) -> Self:
        if self.mode == "allowlist" and self.allowed_statements != ["select"]:
            raise ValueError(
                "sql mode allowlist is SELECT-only: allowed_statements must be [select]"
            )
        if self.allow_functions and self.mode != "allowlist":
            raise ValueError("allow_functions only applies to sql mode allowlist")
        denied = (
            DANGEROUS_FUNCTIONS
            | DANGEROUS_FUNCTIONS_BY_DIALECT.get(self.dialect, frozenset())
            | {f.lower() for f in self.deny_functions}
        )
        clash = sorted({f.lower() for f in self.allow_functions} & denied)
        if clash:
            raise ValueError(f"allow_functions cannot allow a denied function: {', '.join(clash)}")
        return self


class PathRule(_Strict):
    """The tool takes a filesystem path in ``argument``; it must stay inside ``allowed_dirs``.

    Relative ``allowed_dirs`` and ``relative_to`` resolve against the folder
    containing policies.yaml.
    """

    argument: str = "path"
    allowed_dirs: Annotated[list[Path], Field(min_length=1)]
    relative_to: Path | None = Field(
        None,
        description=(
            "Folder that a relative argument value is resolved against, i.e. the downstream "
            "server's own root. Defaults to the first allowed dir."
        ),
    )

    denied_names: Annotated[list[str], Field(min_length=1)] | None = Field(
        None,
        description=(
            "Glob patterns (*, ?, [..]) for file or folder names that stay off-limits inside "
            "the allowed dirs, e.g. ['.env', '.env.*', '*.pem', '.git']. Matched, ignoring "
            "case, against every name on the way from the allowed dir to the file, after "
            "symlinks are followed."
        ),
    )

    @field_validator("allowed_dirs")
    @classmethod
    def _resolve_dirs(cls, value: list[Path], info: ValidationInfo) -> list[Path]:
        return [_resolve(p, info) for p in value]

    @field_validator("denied_names")
    @classmethod
    def _names_only(cls, value: list[str] | None) -> list[str] | None:
        return _name_patterns(value, "a denied name")

    @field_validator("relative_to")
    @classmethod
    def _resolve_base(cls, value: Path | None, info: ValidationInfo) -> Path | None:
        return None if value is None else _resolve(value, info)

    @property
    def base_dir(self) -> Path:
        return self.relative_to if self.relative_to is not None else self.allowed_dirs[0]


def _name_patterns(value: list[str] | None, what: str) -> list[str] | None:
    for pattern in value or []:
        if not pattern.strip() or "/" in pattern or "\\" in pattern:
            raise ValueError(
                f"{pattern!r}: {what} is one file or folder name pattern, without '/' or '\\'"
            )
    return value


def _resolve(path: Path, info: ValidationInfo) -> Path:
    base = info.context.get("base_dir") if isinstance(info.context, dict) else None
    if path.is_absolute() or not isinstance(base, Path):
        return path
    return (base / path).resolve()


class RateLimit(_Strict):
    max_calls: PositiveInt
    per_seconds: PositiveFloat
    scope: Literal["tool", "session"] = "tool"


class ResultRule(_Strict):
    """What happens to this tool's results. Unset fields use gateway.yaml's ``results:``
    and ``limits.max_result_bytes``."""

    max_bytes: Annotated[int, Field(ge=1024)] | None = Field(
        None, description="Results above this size are cut (default: limits.max_result_bytes)."
    )
    redact: list[RedactKind] | None = Field(
        None, description="secrets and/or pii to mask in results; [] for none."
    )
    injection: InjectionAction | None = Field(
        None, description="flag, strip or block results that look like instructions to the AI."
    )

    @field_validator("redact")
    @classmethod
    def _unique_redact(cls, value: list[RedactKind] | None) -> list[RedactKind] | None:
        if value is not None and len(set(value)) != len(value):
            raise ValueError("redact has duplicates")
        return value


# --------------------------------------------------------------------------- #
# Information-flow labels (docs/design/taint.md)
# --------------------------------------------------------------------------- #
LABEL_NAME_PATTERN = rf"^{_SERVER_PART}$"
LabelName = Annotated[str, Field(pattern=LABEL_NAME_PATTERN)]


class PathSource(_Strict):
    """A path argument whose file or folder names put a label on the session."""

    argument: str = "path"
    names: Annotated[list[str], Field(min_length=1)] = Field(
        description=(
            "Glob patterns (*, ?, [..]) for file or folder names, e.g. ['.env', '.env.*', "
            "'*.pem', 'secrets']. Matched, ignoring case, against every name on the way to "
            "the file: as written, and after symlinks are followed."
        )
    )
    relative_to: Path | None = Field(
        None,
        description=(
            "Folder a relative path is read from (the downstream server's root). Defaults "
            "to the base folder of the tool rule's path check on the same argument."
        ),
    )

    @field_validator("names")
    @classmethod
    def _names_only(cls, value: list[str]) -> list[str]:
        _name_patterns(value, "a label source name")
        return value

    @field_validator("relative_to")
    @classmethod
    def _resolve_base(cls, value: Path | None, info: ValidationInfo) -> Path | None:
        return None if value is None else _resolve(value, info)


class SqlSource(_Strict):
    """A SQL argument whose statement reads one of ``tables``."""

    argument: str | None = Field(
        None, description="Defaults to the tool rule's sql.argument, else 'sql'."
    )
    tables: Annotated[list[str], Field(min_length=1)]
    dialect: SqlDialect | None = Field(
        None, description="Defaults to the server's pinned dialect (servers: {db: ...})."
    )

    @field_validator("tables")
    @classmethod
    def _names(cls, value: list[str]) -> list[str]:
        for table in value:
            if not table.strip():
                raise ValueError("a table name cannot be empty")
        return value


class LabelSource(_Strict):
    """Which calls (or resource reads) put a label on the session."""

    tool: Annotated[str, Field(pattern=TOOL_PATTERN)] | None = Field(
        None, description="<server>.<tool> or <server>.*"
    )
    resource: Annotated[str, Field(pattern=rf"^{_SERVER_PART}$")] | None = Field(
        None, description="A server whose resources/read carries the label."
    )
    uris: Annotated[list[str], Field(min_length=1)] | None = Field(
        None, description="With resource: regular expressions; only URIs one matches in full."
    )
    paths: PathSource | None = None
    sql: SqlSource | None = None

    @field_validator("uris")
    @classmethod
    def _patterns_compile(cls, value: list[str] | None) -> list[str] | None:
        for pattern in value or []:
            problem = pattern_problem(pattern)
            if problem:
                raise ValueError(f"{pattern!r}: {problem}")
        return value

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        if (self.tool is None) == (self.resource is None):
            raise ValueError("a label source names exactly one of tool or resource")
        if self.resource is not None and (self.paths is not None or self.sql is not None):
            raise ValueError("paths and sql apply to tool sources, not resource sources")
        if self.tool is not None and self.uris is not None:
            raise ValueError("uris applies to resource sources, not tool sources")
        if self.paths is not None and self.sql is not None:
            raise ValueError("a label source has paths or sql, not both")
        return self

    @property
    def server(self) -> str:
        return self.resource if self.resource is not None else str(self.tool).split(".", 1)[0]

    def covers(self, tool: str) -> bool:
        """Whether this (tool) source applies to calls of ``tool``."""
        if self.tool is None:
            return False
        if self.tool.endswith(".*"):
            return tool.partition(".")[0] == self.server and "." in tool
        return tool == self.tool


class LabelDefinition(_Strict):
    description: str | None = Field(None, description="What the label means; shown in explain.")
    sources: Annotated[list[LabelSource], Field(min_length=1)]
    expires_after_seconds: PositiveFloat | None = Field(
        None,
        description=(
            "A session drops the label this long after its last matching read. "
            "Default: never (the label lasts as long as the session)."
        ),
    )


PrincipalName = Annotated[str, Field(min_length=1, max_length=256)]


class PrincipalMatch(_Strict):
    """Who a rule applies to: any of ``users``, or anyone in any of ``groups``.

    Names are exact, case-sensitive strings, as the identity provider issues them
    (``users`` match the principal's id: the ``user_claim``; ``groups`` the
    ``groups_claim``). Patterns are not supported, so a name cannot match more
    than meant.
    """

    users: list[PrincipalName] = Field(default_factory=list)
    groups: list[PrincipalName] = Field(default_factory=list)

    @field_validator("users", "groups")
    @classmethod
    def _exact_names(cls, value: list[str], info: ValidationInfo) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError(f"{info.field_name} has duplicates")
        for name in value:
            if any(c in name for c in "*?["):
                raise ValueError(
                    f"{name[:64]!r}: patterns are not supported in principals; list the exact names"
                )
            if any(unicodedata.category(c) == "Cc" for c in name):
                raise ValueError(f"{name[:64]!r} contains control characters")
        return value

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if not self.users and not self.groups:
            raise ValueError(
                "principals needs users or groups (a rule for everyone has no principals:)"
            )
        return self

    def matches(self, principal: Principal | None) -> bool:
        if principal is None:
            return False
        return principal.id in self.users or not principal.groups.isdisjoint(self.groups)

    @property
    def key(self) -> str:
        """The same for two matches naming the same principals, in any order."""
        return json.dumps([sorted(self.users), sorted(self.groups)])

    def describe(self) -> str:
        parts = []
        if self.users:
            parts.append("users: " + ", ".join(self.users))
        if self.groups:
            parts.append("groups: " + ", ".join(self.groups))
        return "; ".join(parts)


class ToolRule(_Strict):
    tool: Annotated[str, Field(pattern=TOOL_PATTERN)]
    principals: PrincipalMatch | None = Field(
        None,
        description=(
            "Only for these users or groups. Rules for one tool are tried in file order; "
            "a rule without principals applies to everyone and comes last."
        ),
    )
    decision: Decision
    reason: str | None = Field(None, description="Shown in denials and the audit log.")
    arguments: dict[str, ArgumentConstraint] = Field(default_factory=dict)
    sql: SqlRule | None = None
    paths: list[PathRule] = Field(default_factory=list)
    blocked_after: list[LabelName] = Field(
        default_factory=list,
        description="Deny the call while the session holds any of these labels.",
    )
    approval_after: list[LabelName] = Field(
        default_factory=list,
        description="Ask a person while the session holds any of these labels.",
    )
    rate_limit: RateLimit | None = None
    result: ResultRule | None = None

    @property
    def server(self) -> str:
        return self.tool.split(".", 1)[0]

    @property
    def is_wildcard(self) -> bool:
        return self.tool.endswith(".*")

    @property
    def label_names(self) -> list[str]:
        """Every label this rule acts on, blocked first."""
        return [*self.blocked_after, *self.approval_after]

    def applies_to(self, principal: Principal | None) -> bool:
        return self.principals is None or self.principals.matches(principal)

    @property
    def limit_key(self) -> str:
        """The rate limiter's key: one bucket per rule, stable across reloads."""
        if self.principals is None:
            return self.tool
        return f"{self.tool}\x00principals={self.principals.key}"

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        has_constraints = bool(
            self.arguments
            or self.sql
            or self.paths
            or self.rate_limit
            or self.blocked_after
            or self.approval_after
        )
        if self.decision == "deny" and (has_constraints or self.result is not None):
            raise ValueError("a deny rule cannot have constraints; they would never be checked")
        checked = [p.argument for p in self.paths] + ([self.sql.argument] if self.sql else [])
        if len(set(checked)) != len(checked):
            raise ValueError("the same argument is used by more than one sql/path rule")
        for field in ("blocked_after", "approval_after"):
            names = getattr(self, field)
            if len(set(names)) != len(names):
                raise ValueError(f"{field} has duplicates")
        both = sorted(set(self.blocked_after) & set(self.approval_after))
        if both:
            raise ValueError(
                f"label {both[0]!r} is in both blocked_after and approval_after; pick one"
            )
        return self


def _shorthand(value: object) -> object:
    """``resources: allow`` means ``resources: {decision: allow}``."""
    return {"decision": value} if isinstance(value, str) else value


class ResourcePolicy(_Strict):
    """Whether the agent may list and read this server's resources (default: deny)."""

    decision: Literal["allow", "deny"] = "deny"
    reason: str | None = Field(None, description="Shown in denials and the audit log.")
    uris: Annotated[list[str], Field(min_length=1)] | None = Field(
        None,
        description=(
            "Regular expressions; with this set, only resources whose own URI (as the "
            "server names it) one of them matches in full are listed and readable."
        ),
    )
    result: ResultRule | None = None

    @field_validator("uris")
    @classmethod
    def _patterns_compile(cls, value: list[str] | None) -> list[str] | None:
        for pattern in value or []:
            problem = pattern_problem(pattern)
            if problem:
                raise ValueError(f"{pattern!r}: {problem}")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.decision == "deny" and (self.uris is not None or self.result is not None):
            raise ValueError("a deny cannot have uris or result; they would never be used")
        return self


class PromptPolicy(_Strict):
    """Whether the agent may list and get this server's prompts (default: deny)."""

    decision: Literal["allow", "deny"] = "deny"
    reason: str | None = Field(None, description="Shown in denials and the audit log.")
    names: Annotated[list[str], Field(min_length=1)] | None = Field(
        None, description="With this set, only these prompts (the server's own names)."
    )
    result: ResultRule | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.decision == "deny" and (self.names is not None or self.result is not None):
            raise ValueError("a deny cannot have names or result; they would never be used")
        return self


class ServerPolicy(_Strict):
    """Facts about one downstream server that every rule for it shares."""

    sql_dialect: SqlDialect | None = Field(
        None, description="The database dialect every SQL rule of this server parses as."
    )
    resources: ResourcePolicy | None = Field(
        None, description="allow or deny (the default) its resources; see docs/policies.md."
    )
    prompts: PromptPolicy | None = Field(
        None, description="allow or deny (the default) its prompts; see docs/policies.md."
    )

    @field_validator("resources", "prompts", mode="before")
    @classmethod
    def _expand(cls, value: object) -> object:
        return _shorthand(value)


class PolicyConfig(_Strict):
    version: Literal[1] = 1
    default: Literal["deny"] = "deny"
    servers: dict[Annotated[str, Field(pattern=rf"^{_SERVER_PART}$")], ServerPolicy] = Field(
        default_factory=dict
    )
    labels: dict[LabelName, LabelDefinition] = Field(
        default_factory=dict,
        description="Information-flow labels; see docs/policies.md#labels.",
    )
    rules: list[ToolRule] = Field(default_factory=list)

    @property
    def server_names(self) -> set[str]:
        """Every server this policy names, in rules, under ``servers:`` or in label sources."""
        return (
            {r.server for r in self.rules}
            | set(self.servers)
            | {s.server for label in self.labels.values() for s in label.sources}
        )

    def rules_for(self, tool: str) -> list[ToolRule]:
        """The rules for ``tool``: its exact rules, else its server's wildcard rules.

        No name checks; see :meth:`PolicyEngine.rules_for` for the engine's lookup.
        """
        exact = [r for r in self.rules if r.tool == tool]
        if exact:
            return exact
        server = tool.partition(".")[0]
        return [r for r in self.rules if r.is_wildcard and r.server == server]

    def rule_for(self, tool: str, principal: Principal | None = None) -> ToolRule | None:
        """The rule that applies when ``principal`` calls ``tool`` (``None``: nobody in
        particular, so only a rule without ``principals``)."""
        return next((r for r in self.rules_for(tool) if r.applies_to(principal)), None)

    @model_validator(mode="after")
    def _pin_sql_dialects(self) -> Self:
        """Give every SQL rule of a server the same dialect, and say so if that is unclear.

        A server's dialect is its ``servers:`` pin, else the one dialect its rules
        state. Rules that state none take it. Two different dialects for one
        server, or SQL rules with no dialect anywhere, are errors: parsing a
        query as the wrong dialect is how a parser differential gets in.
        """
        by_server: dict[str, list[ToolRule]] = {}
        for rule in self.rules:
            if rule.sql is not None:
                by_server.setdefault(rule.server, []).append(rule)
        pinned: dict[str, SqlDialect] = {}
        for server, rules in by_server.items():
            pin = self.servers[server].sql_dialect if server in self.servers else None
            stated = {r.sql.dialect for r in rules if r.sql and "dialect" in r.sql.model_fields_set}
            if pin is not None and stated - {pin}:
                odd = next(r.tool for r in rules if r.sql and r.sql.dialect != pin)
                raise ValueError(
                    f"{odd}: sql dialect {sorted(stated - {pin})[0]} contradicts the "
                    f"{pin} pinned for server {server!r}"
                )
            if pin is None and len(stated) > 1:
                raise ValueError(
                    f"server {server!r}: its SQL rules use different dialects "
                    f"({', '.join(sorted(stated))}); pin one: servers: {{{server}: "
                    "{sql_dialect: ...}}"
                )
            dialect = pin or next(iter(stated), None)
            if dialect is None:
                raise ValueError(
                    f"server {server!r} has SQL rules but no dialect: add servers: "
                    f"{{{server}: {{sql_dialect: sqlite}}}} (or postgres, mysql, ...)"
                )
            pinned[server] = dialect
        if pinned:
            rules = [
                r.model_copy(update={"sql": r.sql.model_copy(update={"dialect": pinned[r.server]})})
                if r.sql is not None
                else r
                for r in self.rules
            ]
            object.__setattr__(self, "rules", rules)
        return self

    @model_validator(mode="after")
    def _labels_consistent(self) -> Self:
        """Every label a rule names is defined, every defined label is used, and every
        source can be matched exactly (runs after the SQL dialects are pinned)."""
        for rule in self.rules:
            for name in rule.label_names:
                if name not in self.labels:
                    raise ValueError(
                        f"{rule.tool}: label {name!r} is not defined under labels: "
                        "(a misspelt label would block nothing)"
                    )
        used = {name for rule in self.rules for name in rule.label_names}
        for name in self.labels:
            if name not in used:
                raise ValueError(
                    f"label {name!r} is not named by any rule's blocked_after or "
                    "approval_after, so it would block nothing: use it or remove it"
                )
        resolved = {
            name: label.model_copy(
                update={"sources": [self._resolved_source(name, s) for s in label.sources]}
            )
            for name, label in self.labels.items()
        }
        object.__setattr__(self, "labels", resolved)
        return self

    def _resolved_source(self, label: str, source: LabelSource) -> LabelSource:
        """Fill in what a source leaves to the rule: the path base, SQL argument, dialect."""
        where = f"label {label!r}, source {source.tool or source.resource}"
        rules = self.rules_for(source.tool) if source.tool is not None else []
        if source.paths is not None:
            paths = source.paths
            base = paths.relative_to
            if base is None:
                # A label is the call's, whoever makes it: the rules for each
                # principal must agree on where a relative path is read from.
                bases = {p.base_dir for r in rules for p in r.paths if p.argument == paths.argument}
                if len(bases) > 1:
                    raise ValueError(
                        f"{where}: paths needs relative_to, because the rules for "
                        f"{source.tool} read argument {paths.argument!r} from different folders"
                    )
                base = next(iter(bases), None)
            if base is None:
                raise ValueError(
                    f"{where}: paths needs relative_to (the folder a relative path is read "
                    f"from), because no rule for it checks argument {paths.argument!r}"
                )
            return source.model_copy(
                update={"paths": paths.model_copy(update={"relative_to": base})}
            )
        if source.sql is not None:
            sql = source.sql
            arguments = {r.sql.argument for r in rules if r.sql}
            if sql.argument is None and len(arguments) > 1:
                raise ValueError(
                    f"{where}: sql needs argument, because the rules for {source.tool} "
                    "check different arguments"
                )
            argument = sql.argument or next(iter(arguments), "sql")
            pinned = (
                self.servers[source.server].sql_dialect if source.server in self.servers else None
            )
            if pinned is None:
                pinned = next(
                    (r.sql.dialect for r in self.rules if r.sql and r.server == source.server),
                    None,
                )
            if pinned is not None and sql.dialect is not None and sql.dialect != pinned:
                raise ValueError(
                    f"{where}: sql dialect {sql.dialect} contradicts the {pinned} of server "
                    f"{source.server!r}"
                )
            dialect = sql.dialect or pinned
            if dialect is None:
                raise ValueError(
                    f"{where}: the SQL dialect is unknown: add servers: {{{source.server}: "
                    "{sql_dialect: sqlite}} (or postgres, mysql, ...)"
                )
            return source.model_copy(
                update={"sql": sql.model_copy(update={"argument": argument, "dialect": dialect})}
            )
        return source

    @field_validator("default", mode="before")
    @classmethod
    def _default_deny_only(cls, value: object) -> object:
        if value != "deny":
            raise ValueError(
                "default must be 'deny': the gateway is default-deny by design; "
                "add an allow rule for each tool instead"
            )
        return value

    @field_validator("rules")
    @classmethod
    def _rule_order(cls, rules: list[ToolRule]) -> list[ToolRule]:
        """Rules may share a tool pattern only if each names different principals, and a
        rule for everyone (no ``principals``) comes last: none after it could apply."""
        by_tool: dict[str, list[ToolRule]] = {}
        for rule in rules:
            by_tool.setdefault(rule.tool, []).append(rule)
        for tool, group in by_tool.items():
            if sum(r.principals is None for r in group) > 1:
                raise ValueError(f"more than one rule for {tool!r} without principals")
            seen: set[str] = set()
            for i, rule in enumerate(group):
                if rule.principals is None:
                    if i != len(group) - 1:
                        raise ValueError(
                            f"the rule for {tool!r} without principals must come last among "
                            f"the rules for {tool!r}: it applies to everyone, so no rule "
                            "after it could ever apply"
                        )
                    continue
                if rule.principals.key in seen:
                    raise ValueError(f"two rules for {tool!r} have the same principals")
                seen.add(rule.principals.key)
        return rules
