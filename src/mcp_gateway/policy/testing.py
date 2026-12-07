"""``mcp-gateway-guard policy test`` and ``policy explain``: check a policy without running it.

A test file lists sample calls and the verdict each must get::

    version: 1
    policy: ../config/policies.yaml   # optional, relative to this file
    tests:
      - name: read inside the project
        tool: files.read_file
        arguments: {path: notes.txt}
        expect: allow
      - tool: files.read_file
        arguments: {path: ../secret}
        expect: deny
        check: paths[0]        # optional: the check that must decide it
        rule: files.read_file  # optional: the rule that must decide it

Each case runs on a fresh rate limiter and label store, so cases never affect
each other. ``repeat: N`` makes the same call N times and checks the last
verdict, which is how a rate limit is tested.

Information-flow labels (docs/design/taint.md)::

      - name: no posting after reading .env
        after:                       # calls made first, in the same session
          - {tool: files.read_text_file, arguments: {path: .env}}
        tool: slack.post_message
        expect: deny
        check: labels.secret
      - labels: [secret]             # the session holds these before the call
        tool: slack.post_message
        expect: deny
      - tool: files.read_text_file
        arguments: {path: keys/a.pem}
        expect: allow
        adds: [secret]               # the labels this call adds if it runs

An ``after`` call the policy lets run (allow, or require_approval taken as
approved) counts as forwarded and answered, and adds its labels. One the policy
denies fails the case: a setup step that cannot happen is a broken test.

Who calls (docs/design/identity.md)::

      - tool: db.query
        principal: {user: alice@example.com, groups: [data-team]}
        expect: allow

Without ``principal``, a case calls as ``stdio`` (a local client, no groups).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, TextIO

from pydantic import BaseModel, ConfigDict, Field, PositiveInt, ValidationError

from mcp_gateway.config import ConfigError, _format_problems, _read_yaml
from mcp_gateway.policy.engine import (
    Explanation,
    PolicyDecision,
    PolicyEngine,
    describe_principal,
)
from mcp_gateway.policy.labels import LabelHit, LabelStore, expiries, source_hits
from mcp_gateway.policy.models import Decision, PolicyConfig
from mcp_gateway.policy.ratelimit import RateLimiter
from mcp_gateway.principal import STDIO, Principal

MAX_REPEAT = 10_000
MAX_AFTER = 100


class PriorCall(BaseModel):
    """A call made before the case's call, in the same session (``after:``)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class CasePrincipal(BaseModel):
    """Who makes a case's calls: a user as the identity provider names them."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user: Annotated[str, Field(min_length=1, max_length=256)]
    groups: list[Annotated[str, Field(min_length=1, max_length=256)]] = Field(default_factory=list)

    def principal(self) -> Principal:
        return Principal(self.user, frozenset(self.groups), "oidc")


class PolicyCase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str | None = None
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    expect: Decision
    rule: str | None = Field(None, description="The rule that must decide it.")
    check: str | None = Field(None, description="The check that must decide it.")
    session: str = "default"
    repeat: Annotated[PositiveInt, Field(le=MAX_REPEAT)] = 1
    after: Annotated[list[PriorCall], Field(max_length=MAX_AFTER)] = Field(
        default_factory=list, description="Calls made first, in the same session."
    )
    labels: list[str] = Field(
        default_factory=list, description="Labels the session holds before the call."
    )
    adds: list[str] | None = Field(None, description="The labels this call adds if it runs.")
    principal: CasePrincipal | None = Field(
        None, description="Who calls; without it, stdio (a local client, no groups)."
    )

    @property
    def caller(self) -> Principal:
        return STDIO if self.principal is None else self.principal.principal()

    def label(self, index: int) -> str:
        return self.name or f"#{index + 1} {self.tool}"


class CaseFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    policy: Path | None = None
    tests: Annotated[list[PolicyCase], Field(min_length=1)]


@dataclass(frozen=True)
class CaseResult:
    index: int
    case: PolicyCase
    decision: PolicyDecision
    problems: tuple[str, ...]

    @property
    def passed(self) -> bool:
        return not self.problems


def load_cases(path: Path) -> CaseFile:
    """Read a test file. Raises :class:`ConfigError`."""
    return parse_cases(_read_yaml(path, "policy test", "the path"), path)


def parse_cases(data: Any, source: Path) -> CaseFile:
    try:
        cases = CaseFile.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(source, _format_problems(exc, data)) from None
    if cases.policy is not None and not cases.policy.is_absolute():
        cases = cases.model_copy(update={"policy": (source.parent / cases.policy).resolve()})
    return cases


def run_case(policy: PolicyConfig, case: PolicyCase, index: int = 0) -> CaseResult:
    store = LabelStore()
    engine = PolicyEngine(policy, RateLimiter(), store)
    problems = [
        f"label {name!r} is not defined by the policy"
        for name in [*case.labels, *(case.adds or [])]
        if name not in policy.labels
    ]
    store.assume(case.session, case.labels)
    for i, prior in enumerate(case.after):
        before = engine.evaluate(
            prior.tool, prior.arguments, session=case.session, principal=case.caller
        )
        if before.denied:
            problems.append(
                f"after[{i}] ({prior.tool}) was denied ({_where(before)}: {before.reason}), "
                "so it added no label"
            )
            continue
        hits = source_hits(policy, prior.tool, prior.arguments)
        store.add(
            case.session, hits, tool=prior.tool, correlation_id=None, expires=expiries(policy)
        )
    decision = engine.evaluate(
        case.tool, case.arguments, session=case.session, principal=case.caller
    )
    for _ in range(case.repeat - 1):
        decision = engine.evaluate(
            case.tool, case.arguments, session=case.session, principal=case.caller
        )
    if case.adds is not None:
        added = sorted(h.label for h in call_labels(policy, case.tool, case.arguments, decision))
        if added != sorted(set(case.adds)):
            problems.append(
                f"expected the call to add labels {sorted(set(case.adds))}, got {added}"
            )
    if decision.decision != case.expect:
        problems.append(f"expected {case.expect}, got {decision.decision}")
    if case.rule is not None and decision.rule != case.rule:
        problems.append(f"expected rule {case.rule!r}, got {decision.rule!r}")
    if case.check is not None and decision.check != case.check:
        problems.append(f"expected check {case.check!r}, got {decision.check!r}")
    return CaseResult(index, case, decision, tuple(problems))


def call_labels(
    policy: PolicyConfig, tool: str, arguments: Mapping[str, Any], decision: PolicyDecision
) -> list[LabelHit]:
    """The labels a call adds if it runs (none if the policy denies it)."""
    return [] if decision.denied else source_hits(policy, tool, arguments)


def run_cases(policy: PolicyConfig, cases: Sequence[PolicyCase]) -> list[CaseResult]:
    return [run_case(policy, case, i) for i, case in enumerate(cases)]


def _where(decision: PolicyDecision) -> str:
    return f"rule {decision.rule!r}" + (f", check {decision.check}" if decision.check else "")


def render_results(
    results: Sequence[CaseResult], out: TextIO, *, source: str, verbose: bool = False
) -> None:
    out.write(f"policy: {source}\n")
    for r in results:
        label = r.case.label(r.index)
        if r.passed:
            if verbose:
                out.write(f"  ok    {label}: {r.decision.decision} ({_where(r.decision)})\n")
            continue
        out.write(f"  FAIL  {label}\n")
        for problem in r.problems:
            out.write(f"          {problem}\n")
        out.write(f"          ({_where(r.decision)}: {r.decision.reason})\n")
    failed = sum(not r.passed for r in results)
    passed = len(results) - failed
    out.write(f"{passed} passed, {failed} failed\n")


# --------------------------------------------------------------------------- #
# explain
# --------------------------------------------------------------------------- #
_VERDICT = {
    "allow": "ALLOW",
    "deny": "DENY",
    "require_approval": "REQUIRE APPROVAL (a person must say yes to each call)",
}
_MODE_NOTE = {
    "audit-only": "audit-only: this verdict is only logged; the call would be forwarded anyway",
    "dry-run": "dry-run: this verdict is reported to the agent; nothing would be forwarded",
}


def parse_arguments(raw: Sequence[str]) -> dict[str, Any]:
    """``policy explain`` arguments: one JSON object, or ``key=value`` pairs.

    A ``key=value`` value is read as JSON when it parses (``limit=5``,
    ``flag=true``, ``tags=["a"]``) and as a string otherwise (``path=a b.txt``).
    """
    if not raw:
        return {}
    if len(raw) == 1 and raw[0].lstrip().startswith("{"):
        try:
            data = json.loads(raw[0])
        except json.JSONDecodeError as exc:
            raise ValueError(f"the arguments are not valid JSON: {exc.msg}") from None
        if not isinstance(data, dict):
            raise ValueError("the arguments must be a JSON object")
        return data
    out: dict[str, Any] = {}
    for item in raw:
        key, sep, value = item.partition("=")
        if not sep or not key:
            raise ValueError(f"expected key=value or one JSON object, got {item!r}")
        try:
            out[key] = json.loads(value)
        except json.JSONDecodeError:
            out[key] = value
    return out


def render_explanation(
    explanation: Explanation,
    arguments: Mapping[str, Any],
    out: TextIO,
    *,
    source: str,
    mode: str | None = None,
    adds: Sequence[LabelHit] = (),
    caller: Principal | None = None,
) -> None:
    d = explanation.decision
    rows = [
        ("policy", source),
        *([("caller", describe_principal(caller))] if caller is not None else []),
        ("tool", explanation.tool),
        ("arguments", json.dumps(dict(arguments), ensure_ascii=False, default=str)),
        ("rule", explanation.match),
    ]
    rule = explanation.rule
    if rule is not None and rule.reason:
        rows.append(("", f"its reason: {rule.reason}"))
    width = max(len(k) for k, _ in rows) + 2
    for key, value in rows:
        out.write(f"{key:<{width}}{value}\n")

    out.write("checks\n")
    if rule is None:
        out.write("  (none: no rule matched)\n")
    elif rule.decision == "deny":
        out.write("  (none: the rule itself is deny)\n")
    elif not explanation.steps and not explanation.not_reached:
        out.write(f"  (none: the rule has no constraints, so it is always {rule.decision})\n")
    for step in explanation.steps:
        mark = "ok  " if step.passed else "FAIL"
        out.write(f"  {mark}  {step.check}: {step.detail}\n")
    for check in explanation.not_reached:
        out.write(f"  --    {check}: not checked (an earlier check decided)\n")

    out.write(f"{'verdict':<{width}}{_VERDICT[d.decision]}\n")
    out.write(f"{'decided by':<{width}}{_where(d)}\n")
    out.write(f"{'reason':<{width}}{d.reason}\n")
    if adds:
        gets = ", ".join(f"{h.label} ({h.detail})" for h in adds)
        out.write(f"{'labels':<{width}}if this call runs, the session gets: {gets}\n")
    if mode in _MODE_NOTE:
        out.write(f"{'mode':<{width}}{_MODE_NOTE[mode]}\n")
