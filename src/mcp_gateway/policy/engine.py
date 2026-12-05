"""The firewall: a deterministic, default-deny decision for every tool call.

No LLM is involved and nothing here does I/O: the same policy, tool name and
arguments always give the same decision (rate limits aside, which depend on
the clock, and labels, which depend on what the session read before).

Evaluation order for ``<server>.<tool>``:

1. Find the rule: an exact ``tool`` match, else the server's ``<server>.*``
   wildcard, else **deny** (``rule="default"``).
2. A ``deny`` rule denies.
3. Every constraint must pass, else **deny**: ``arguments``, then ``sql``,
   then ``paths``. The first failure is reported.
4. Labels (:mod:`mcp_gateway.policy.labels`): a session holding a label in
   ``blocked_after`` is **denied**; one holding a label in ``approval_after``
   needs approval.
5. The rate limit is checked last (so denied calls do not use up the budget).
6. The rule's decision (``allow`` or ``require_approval``) applies, unless a
   label asked for approval.

Any exception inside evaluation is itself a **deny** (``rule="internal-error"``).
Each :class:`PolicyDecision` names the rule and the check that decided it;
:meth:`PolicyEngine.explain` also lists every check on the way.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast

from mcp_gateway.policy.arguments import MISSING, check_argument
from mcp_gateway.policy.labels import HeldLabel, LabelStore
from mcp_gateway.policy.models import (
    QUALIFIED_TOOL_NAME,
    ArgumentConstraint,
    Decision,
    PolicyConfig,
    ToolRule,
)
from mcp_gateway.policy.paths import check_path
from mcp_gateway.policy.ratelimit import RateLimiter
from mcp_gateway.policy.sql import check_sql

log = logging.getLogger(__name__)

DEFAULT_RULE = "default"
INTERNAL_ERROR_RULE = "internal-error"


@dataclass(frozen=True)
class PolicyDecision:
    decision: Decision
    rule: str
    """The matched rule's ``tool`` pattern, ``default`` or ``internal-error``."""
    check: str | None
    """What decided it: ``decision``, ``arguments.<name>``, ``sql``, ``paths[i]``,
    ``labels.<label>``, ``rate_limit``."""
    reason: str
    held: HeldLabel | None = None
    """The label behind a ``labels.<label>`` decision: the read that earned it."""

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"

    @property
    def denied(self) -> bool:
        return self.decision == "deny"


@dataclass(frozen=True)
class Step:
    """One check that :meth:`PolicyEngine.explain` saw run."""

    check: str
    passed: bool
    detail: str
    """Why it failed, or what it confirmed."""


@dataclass(frozen=True)
class Explanation:
    tool: str
    decision: PolicyDecision
    match: str
    """How the rule was found: exact, server wildcard, or none (default deny)."""
    rule: ToolRule | None
    steps: tuple[Step, ...]
    """The checks that ran, in order. For a constraint denial, the last one failed."""
    not_reached: tuple[str, ...]
    """Checks on the rule that never ran because an earlier one denied."""


class PolicyEngine:
    """Evaluates calls against one immutable :class:`PolicyConfig`."""

    def __init__(
        self,
        config: PolicyConfig,
        limiter: RateLimiter | None = None,
        labels: LabelStore | None = None,
    ) -> None:
        self.config = config
        self._limiter = limiter or RateLimiter()
        self.labels = labels or LabelStore()
        """Labels per session; kept outside the engine so reloads do not clear them."""
        self._exact: dict[str, ToolRule] = {}
        self._wildcard: dict[str, ToolRule] = {}
        for rule in config.rules:
            if rule.is_wildcard:
                self._wildcard[rule.server] = rule
            else:
                self._exact[rule.tool] = rule

    def rule_for(self, tool: str) -> ToolRule | None:
        """The rule for ``tool``, or None. A malformed name never matches (not even ``x.*``)."""
        if not _well_formed(tool):
            return None
        if tool in self._exact:
            return self._exact[tool]
        server, sep, _ = tool.partition(".")
        return self._wildcard.get(server) if sep else None

    def static_denial(self, tool: str, input_schema: Mapping[str, Any] | None = None) -> str | None:
        """Why *every* call to ``tool`` is denied, whatever its arguments; ``None`` if
        some call could pass.

        Used by ``search_tools`` to hide tools the agent could never use. Besides a
        missing rule and a ``deny`` rule, it catches a rule that needs an argument
        (``required``, the SQL argument, a path argument) which the tool's own input
        schema cannot carry: a closed object schema (``additionalProperties: false``)
        without that property, or a property whose type can never be the string
        a SQL or path check needs. Anything it cannot read for certain (``$ref``,
        combinators, pattern properties) counts as "could pass".
        """
        rule = self.rule_for(tool)
        if rule is None:
            return f"no policy rule allows {tool!r} (default deny)"
        if rule.decision == "deny":
            return rule.reason or f"{tool!r} is denied by policy"
        if not isinstance(input_schema, Mapping):
            return None
        strings = [p.argument for p in rule.paths] + ([rule.sql.argument] if rule.sql else [])
        needed = [n for n, c in rule.arguments.items() if c.required] + strings
        for name in needed:
            problem = _cannot_carry(input_schema, name, needs_string=name in strings)
            if problem:
                return f"the policy needs argument {name!r}, but {problem}"
        return None

    def evaluate(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        session: str = "default",
        count: bool = True,
        label_scope: str | None = None,
    ) -> PolicyDecision:
        """Decide one call. Never raises: an internal error is a deny.

        ``count=False`` skips the rate limit: the call was already counted on
        an earlier round (the retry of an approved call), so it is neither
        checked nor counted again. Labels are always checked.

        ``label_scope`` is whose labels count (the stdio process, or the HTTP
        principal); it defaults to ``session``.
        """
        scope = session if label_scope is None else label_scope
        return self._safe_evaluate(
            tool, arguments, session=session, scope=scope, count=count, trace=None
        )

    def explain(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        session: str = "default",
        label_scope: str | None = None,
    ) -> Explanation:
        """:meth:`evaluate`, plus every check it made on the way (``policy explain``).

        It runs the very same code as :meth:`evaluate`, so an explanation can
        never disagree with the gateway. The call counts against this engine's
        rate limiter: explain on a throwaway engine to leave no trace.
        """
        steps: list[Step] = []
        scope = session if label_scope is None else label_scope
        decision = self._safe_evaluate(
            tool, arguments, session=session, scope=scope, count=True, trace=steps
        )
        rule = self.rule_for(tool)
        ran = {s.check for s in steps}
        return Explanation(
            tool=tool,
            decision=decision,
            match=self._match_kind(tool, rule),
            rule=rule,
            steps=tuple(steps),
            not_reached=tuple(c for c in constraint_checks(rule) if c not in ran) if rule else (),
        )

    @staticmethod
    def _match_kind(tool: str, rule: ToolRule | None) -> str:
        if rule is None:
            if not _well_formed(tool):
                return "malformed tool name (expected <server>.<tool>), so no rule can match"
            server = tool.partition(".")[0]
            return f"no rule for {tool!r} and no {server}.* wildcard, so the default applies"
        if rule.is_wildcard:
            return f"server wildcard {rule.tool!r} (there is no exact rule for {tool!r})"
        return f"exact rule {rule.tool!r}"

    def _safe_evaluate(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        session: str,
        scope: str,
        count: bool,
        trace: list[Step] | None,
    ) -> PolicyDecision:
        try:
            return self._evaluate(
                tool, arguments, session=session, scope=scope, count=count, trace=trace
            )
        except Exception:
            log.exception("policy evaluation failed for %s; denying", tool)
            return PolicyDecision(
                "deny", INTERNAL_ERROR_RULE, None, "internal error while checking the policy"
            )

    def _evaluate(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        session: str,
        scope: str,
        count: bool,
        trace: list[Step] | None,
    ) -> PolicyDecision:
        rule = self.rule_for(tool)
        if rule is None:
            return PolicyDecision(
                "deny", DEFAULT_RULE, None, f"no policy rule allows {tool!r} (default deny)"
            )

        def note(check: str, problem: str | None, confirmed: str) -> None:
            if trace is not None:
                trace.append(Step(check, problem is None, problem or confirmed))

        def deny(check: str, why: str) -> PolicyDecision:
            return PolicyDecision("deny", rule.tool, check, why)

        if rule.decision == "deny":
            return deny("decision", rule.reason or f"{tool!r} is denied by policy")
        if not isinstance(cast("object", arguments), Mapping):
            return deny("arguments", "arguments must be an object")

        for name, constraint in rule.arguments.items():
            value = arguments.get(name, MISSING)
            problem = check_argument(name, constraint, value)
            confirmed = (
                f"{name!r} not given (optional)"
                if value is MISSING
                else describe_argument(name, constraint)
            )
            note(f"arguments.{name}", problem, confirmed)
            if problem:
                return deny(f"arguments.{name}", problem)

        if rule.sql is not None:
            problem = (
                check_sql(rule.sql, arguments[rule.sql.argument])
                if rule.sql.argument in arguments
                else f"argument {rule.sql.argument!r} (SQL) is required"
            )
            kinds = "/".join(s.upper() for s in rule.sql.allowed_statements)
            note("sql", problem, f"{rule.sql.argument!r} is a single {kinds} statement")
            if problem:
                return deny("sql", problem)

        for i, path_rule in enumerate(rule.paths):
            problem = (
                check_path(path_rule, arguments[path_rule.argument])
                if path_rule.argument in arguments
                else f"argument {path_rule.argument!r} (path) is required"
            )
            dirs = ", ".join(str(d) for d in path_rule.allowed_dirs)
            note(f"paths[{i}]", problem, f"{path_rule.argument!r} is inside {dirs}")
            if problem:
                return deny(f"paths[{i}]", problem)

        escalated: HeldLabel | None = None
        if rule.blocked_after or rule.approval_after:
            held = self.labels.held(scope)
            blocked = next((held[n] for n in rule.blocked_after if n in held), None)
            if blocked is not None:
                why = f"this session {blocked.describe()}, so {tool} is blocked {blocked.until()}"
                note("labels", why, "")
                return PolicyDecision("deny", rule.tool, f"labels.{blocked.label}", why, blocked)
            escalated = next((held[n] for n in rule.approval_after if n in held), None)
            if escalated is not None:
                note(
                    "labels",
                    None,
                    f"needs approval: this session {escalated.describe()}",
                )
            else:
                note("labels", None, f"the session holds none of: {', '.join(rule.label_names)}")

        if rule.rate_limit is not None:
            limit = rule.rate_limit
            key = rule.tool if limit.scope == "tool" else f"{rule.tool}\x00{session}"
            per = "per session " if limit.scope == "session" else ""
            budget = f"{limit.max_calls} calls {per}per {limit.per_seconds:g}s"
            if not self._limiter.try_acquire(key, limit.max_calls, limit.per_seconds, record=count):
                note("rate_limit", f"rate limit exceeded: {budget}", "")
                return deny("rate_limit", f"rate limit exceeded: {budget}")
            note("rate_limit", None, f"within {budget}")

        if escalated is not None:
            return PolicyDecision(
                "require_approval",
                rule.tool,
                f"labels.{escalated.label}",
                f"needs approval: this session {escalated.describe()}",
                escalated,
            )
        reason = rule.reason or (
            "allowed by policy" if rule.decision == "allow" else "needs human approval"
        )
        return PolicyDecision(rule.decision, rule.tool, "decision", reason)


_UNREADABLE_KEYWORDS = ("$ref", "$dynamicRef", "allOf", "anyOf", "oneOf", "not", "if")


def _cannot_carry(schema: Mapping[str, Any], name: str, *, needs_string: bool) -> str | None:
    """Why no object valid against ``schema`` can hold argument ``name`` (as a string,
    if ``needs_string``), or ``None`` when it might."""
    if any(k in schema for k in _UNREADABLE_KEYWORDS) or "patternProperties" in schema:
        return None
    properties = schema.get("properties")
    properties = properties if isinstance(properties, Mapping) else {}
    spec = properties.get(name)
    if spec is None:
        closed = schema.get("additionalProperties") is False
        return "the tool's input schema does not allow it" if closed else None
    if not needs_string or not isinstance(spec, Mapping):
        return None
    if any(k in spec for k in _UNREADABLE_KEYWORDS):
        return None
    kind = spec.get("type")
    kinds = {kind} if isinstance(kind, str) else set(kind) if isinstance(kind, list) else None
    if kinds is not None and "string" not in kinds:
        return f"the tool's input schema makes it {'/'.join(sorted(map(str, kinds)))}, not a string"
    return None


def _well_formed(tool: object) -> bool:
    return isinstance(tool, str) and QUALIFIED_TOOL_NAME.fullmatch(tool) is not None


def constraint_checks(rule: ToolRule) -> list[str]:
    """The checks a rule makes, in evaluation order, named as in ``PolicyDecision.check``."""
    if rule.decision == "deny":
        return []
    checks = [f"arguments.{name}" for name in rule.arguments]
    if rule.sql is not None:
        checks.append("sql")
    checks += [f"paths[{i}]" for i in range(len(rule.paths))]
    if rule.blocked_after or rule.approval_after:
        checks.append("labels")
    if rule.rate_limit is not None:
        checks.append("rate_limit")
    return checks


def describe_argument(name: str, c: ArgumentConstraint) -> str:
    """What an argument constraint confirmed, in words."""
    parts = ["present"] if c.required else []
    if c.max_length is not None:
        parts.append(f"at most {c.max_length} characters")
    if c.pattern is not None:
        parts.append(f"matches {c.pattern!r}")
    if c.allowed_values is not None:
        parts.append(f"one of {c.allowed_values!r}")
    if c.minimum is not None:
        parts.append(f">= {c.minimum:g}")
    if c.maximum is not None:
        parts.append(f"<= {c.maximum:g}")
    return f"{name!r}: " + ", ".join(parts)
