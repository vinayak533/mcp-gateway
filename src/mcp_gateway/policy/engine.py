"""The firewall: a deterministic, default-deny decision for every tool call.

No LLM is involved and nothing here does I/O: the same policy, tool name and
arguments always give the same decision (rate limits aside, which depend on
the clock).

Evaluation order for ``<server>.<tool>``:

1. Find the rule: an exact ``tool`` match, else the server's ``<server>.*``
   wildcard, else **deny** (``rule="default"``).
2. A ``deny`` rule denies.
3. Every constraint must pass, else **deny**: ``arguments``, then ``sql``,
   then ``paths``. The first failure is reported.
4. The rate limit is checked last (so denied calls do not use up the budget).
5. The rule's decision (``allow`` or ``require_approval``) applies.

Any exception inside evaluation is itself a **deny** (``rule="internal-error"``).
Each :class:`PolicyDecision` names the rule and the check that decided it.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast

from mcp_gateway.policy.arguments import MISSING, check_argument
from mcp_gateway.policy.models import QUALIFIED_TOOL_NAME, Decision, PolicyConfig, ToolRule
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
    ``rate_limit``."""
    reason: str

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"

    @property
    def denied(self) -> bool:
        return self.decision == "deny"


class PolicyEngine:
    """Evaluates calls against one immutable :class:`PolicyConfig`."""

    def __init__(self, config: PolicyConfig, limiter: RateLimiter | None = None) -> None:
        self.config = config
        self._limiter = limiter or RateLimiter()
        self._exact: dict[str, ToolRule] = {}
        self._wildcard: dict[str, ToolRule] = {}
        for rule in config.rules:
            if rule.is_wildcard:
                self._wildcard[rule.server] = rule
            else:
                self._exact[rule.tool] = rule

    def rule_for(self, tool: str) -> ToolRule | None:
        """The rule for ``tool``, or None. A malformed name never matches (not even ``x.*``)."""
        if not isinstance(cast("object", tool), str) or not QUALIFIED_TOOL_NAME.fullmatch(tool):
            return None
        if tool in self._exact:
            return self._exact[tool]
        server, sep, _ = tool.partition(".")
        return self._wildcard.get(server) if sep else None

    def evaluate(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        session: str = "default",
        count: bool = True,
    ) -> PolicyDecision:
        """Decide one call. Never raises: an internal error is a deny.

        ``count=False`` skips the rate limit: the call was already counted on
        an earlier round (the retry of an approved call), so it is neither
        checked nor counted again.
        """
        try:
            return self._evaluate(tool, arguments, session, count)
        except Exception:
            log.exception("policy evaluation failed for %s; denying", tool)
            return PolicyDecision(
                "deny", INTERNAL_ERROR_RULE, None, "internal error while checking the policy"
            )

    def _evaluate(
        self, tool: str, arguments: Mapping[str, Any], session: str, count: bool
    ) -> PolicyDecision:
        rule = self.rule_for(tool)
        if rule is None:
            return PolicyDecision(
                "deny", DEFAULT_RULE, None, f"no policy rule allows {tool!r} (default deny)"
            )

        def deny(check: str, why: str) -> PolicyDecision:
            return PolicyDecision("deny", rule.tool, check, why)

        if rule.decision == "deny":
            return deny("decision", rule.reason or f"{tool!r} is denied by policy")
        if not isinstance(cast("object", arguments), Mapping):
            return deny("arguments", "arguments must be an object")

        for name, constraint in rule.arguments.items():
            problem = check_argument(name, constraint, arguments.get(name, MISSING))
            if problem:
                return deny(f"arguments.{name}", problem)

        if rule.sql is not None:
            problem = (
                check_sql(rule.sql, arguments[rule.sql.argument])
                if rule.sql.argument in arguments
                else f"argument {rule.sql.argument!r} (SQL) is required"
            )
            if problem:
                return deny("sql", problem)

        for i, path_rule in enumerate(rule.paths):
            problem = (
                check_path(path_rule, arguments[path_rule.argument])
                if path_rule.argument in arguments
                else f"argument {path_rule.argument!r} (path) is required"
            )
            if problem:
                return deny(f"paths[{i}]", problem)

        if rule.rate_limit is not None:
            limit = rule.rate_limit
            key = rule.tool if limit.scope == "tool" else f"{rule.tool}\x00{session}"
            if not self._limiter.try_acquire(key, limit.max_calls, limit.per_seconds, record=count):
                per = "per session " if limit.scope == "session" else ""
                return deny(
                    "rate_limit",
                    f"rate limit exceeded: {limit.max_calls} calls {per}per {limit.per_seconds:g}s",
                )

        reason = rule.reason or (
            "allowed by policy" if rule.decision == "allow" else "needs human approval"
        )
        return PolicyDecision(rule.decision, rule.tool, "decision", reason)
