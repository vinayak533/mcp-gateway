"""The exact words of every verdict and of `policy explain`.

These texts are what an agent is told when a call is refused and what a person
reads in `mcp-gateway-guard policy explain`. Mutation testing showed that no test held
them: a deny rule could have reported "needs human approval", a rate limit the
wrong budget, an explanation the wrong folder, and every test still passed.
"""

from __future__ import annotations

from typing import Any

import pytest

from mcp_gateway.policy import PolicyConfig, PolicyEngine, RateLimiter
from mcp_gateway.policy import engine as engine_module
from mcp_gateway.policy.engine import DEFAULT_RULE, INTERNAL_ERROR_RULE


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def build(rules: list[dict[str, Any]], **extra: Any) -> PolicyEngine:
    config = PolicyConfig.model_validate({"rules": rules, **extra})
    return PolicyEngine(config, RateLimiter(clock=FakeClock()))


RULES: list[dict[str, Any]] = [
    {"tool": "s.ok", "decision": "allow"},
    {"tool": "s.ask", "decision": "require_approval"},
    {"tool": "s.no", "decision": "deny"},
    {"tool": "s.no_why", "decision": "deny", "reason": "Destroys data."},
    {"tool": "s.ok_why", "decision": "allow", "reason": "Read-only."},
    {"tool": "w.*", "decision": "allow"},
]


@pytest.mark.parametrize(
    ("tool", "decision", "rule", "check", "reason"),
    [
        ("s.ok", "allow", "s.ok", "decision", "allowed by policy"),
        ("s.ask", "require_approval", "s.ask", "decision", "needs human approval"),
        ("s.no", "deny", "s.no", "decision", "'s.no' is denied by policy"),
        ("s.no_why", "deny", "s.no_why", "decision", "Destroys data."),
        ("s.ok_why", "allow", "s.ok_why", "decision", "Read-only."),
        ("q.none", "deny", DEFAULT_RULE, None, "no policy rule allows 'q.none' (default deny)"),
    ],
)
def test_every_verdict_says_why_in_these_words(
    tool: str, decision: str, rule: str, check: str | None, reason: str
) -> None:
    got = build(RULES).evaluate(tool, {})
    assert (got.decision, got.rule, got.check, got.reason) == (decision, rule, check, reason)


def test_a_deny_rule_cannot_carry_constraints() -> None:
    """So the early deny in the engine is the only place a deny rule is decided."""
    with pytest.raises(ValueError, match="a deny rule cannot have constraints"):
        build([{"tool": "s.no", "decision": "deny", "arguments": {"x": {"required": True}}}])


def test_arguments_that_are_not_an_object() -> None:
    got = build(RULES).evaluate("s.ok", ["x"])  # type: ignore[arg-type]
    assert (got.decision, got.check, got.reason) == (
        "deny",
        "arguments",
        "arguments must be an object",
    )


ARGUMENT_RULE = {
    "tool": "s.t",
    "decision": "allow",
    "arguments": {
        "city": {"required": True, "max_length": 5, "pattern": "[A-Za-z]+"},
        "unit": {"allowed_values": ["c", "f"]},
        "n": {"minimum": 1, "maximum": 10},
        "note": {"max_length": 50},
    },
}


@pytest.mark.parametrize(
    ("arguments", "check", "reason"),
    [
        ({}, "arguments.city", "argument 'city' is required"),
        ({"city": None}, "arguments.city", "argument 'city' must not be null"),
        ({"city": "Lisbon"}, "arguments.city", "argument 'city' is longer than 5 characters"),
        ({"city": 12}, "arguments.city", "argument 'city' must be a string"),
        ({"city": "Rio!"}, "arguments.city", "argument 'city' does not match the allowed pattern"),
        (
            {"city": "Rio", "unit": "k"},
            "arguments.unit",
            "argument 'unit' is not one of the allowed values",
        ),
        ({"city": "Rio", "n": 0}, "arguments.n", "argument 'n' is below the minimum 1"),
        ({"city": "Rio", "n": 11}, "arguments.n", "argument 'n' is above the maximum 10"),
        ({"city": "Rio", "n": "5"}, "arguments.n", "argument 'n' must be a finite number"),
    ],
)
def test_argument_denials_say_why_in_these_words(
    arguments: dict[str, Any], check: str, reason: str
) -> None:
    got = build([ARGUMENT_RULE]).evaluate("s.t", arguments)
    assert (got.decision, got.check, got.reason) == ("deny", check, reason)


def test_explain_confirms_each_check_in_words(tmp_path: Any) -> None:
    allowed_a, allowed_b = tmp_path / "a", tmp_path / "b"
    allowed_a.mkdir()
    allowed_b.mkdir()
    e = build(
        [
            {
                **ARGUMENT_RULE,
                "sql": {"argument": "q", "allowed_statements": ["select", "insert"]},
                "paths": [{"argument": "path", "allowed_dirs": [str(allowed_a), str(allowed_b)]}],
                "rate_limit": {"max_calls": 5, "per_seconds": 60, "scope": "session"},
            }
        ],
        servers={"s": {"sql_dialect": "sqlite"}},
    )
    args = {"city": "Rio", "unit": "c", "n": 3, "q": "SELECT 1", "path": str(allowed_a / "x.txt")}
    explained = e.explain("s.t", args)
    assert explained.decision.reason == "allowed by policy"
    assert explained.match == "exact rule 's.t'"
    dirs = ", ".join(str(d) for d in explained.rule.paths[0].allowed_dirs)  # type: ignore[union-attr]
    assert [(s.check, s.passed, s.detail) for s in explained.steps] == [
        ("arguments.city", True, "'city': present, at most 5 characters, matches '[A-Za-z]+'"),
        ("arguments.unit", True, "'unit': one of ['c', 'f']"),
        ("arguments.n", True, "'n': >= 1, <= 10"),
        ("arguments.note", True, "'note' not given (optional)"),
        ("sql", True, "'q' is a single SELECT/INSERT statement"),
        ("paths[0]", True, f"'path' is inside {dirs}"),
        ("rate_limit", True, "within 5 calls per session per 60s"),
    ]
    assert explained.not_reached == ()


def test_explain_names_the_failed_check_and_what_was_not_reached() -> None:
    e = build(
        [
            {
                "tool": "s.t",
                "decision": "allow",
                "arguments": {"city": {"required": True}},
                "rate_limit": {"max_calls": 1, "per_seconds": 30},
            }
        ]
    )
    failed = e.explain("s.t", {})
    assert [(s.check, s.passed, s.detail) for s in failed.steps] == [
        ("arguments.city", False, "argument 'city' is required")
    ]
    assert failed.not_reached == ("rate_limit",)
    assert e.explain("s.t", {"city": "a"}).steps[-1].detail == "within 1 calls per 30s"
    over = e.explain("s.t", {"city": "a"})
    assert (over.decision.check, over.decision.reason) == (
        "rate_limit",
        "rate limit exceeded: 1 calls per 30s",
    )
    assert over.steps[-1] == engine_module.Step(
        "rate_limit", False, "rate limit exceeded: 1 calls per 30s"
    )


@pytest.mark.parametrize(
    ("tool", "match"),
    [
        ("s.ok", "exact rule 's.ok'"),
        ("w.anything", "server wildcard 'w.*' (there is no exact rule for 'w.anything')"),
        ("q.x", "no rule for 'q.x' and no q.* wildcard, so the default applies"),
        ("nodot", "malformed tool name (expected <server>.<tool>), so no rule can match"),
    ],
)
def test_explain_says_how_the_rule_was_found(tool: str, match: str) -> None:
    assert build(RULES).explain(tool, {}).match == match


def test_static_denial_reasons() -> None:
    e = build(
        [*RULES, {"tool": "s.need", "decision": "allow", "arguments": {"x": {"required": True}}}]
    )
    assert e.static_denial("q.none") == "no policy rule allows 'q.none' (default deny)"
    assert e.static_denial("s.no") == "'s.no' is denied by policy"
    assert e.static_denial("s.no_why") == "Destroys data."
    closed = {"type": "object", "properties": {}, "additionalProperties": False}
    assert e.static_denial("s.need", closed) == (
        "the policy needs argument 'x', but the tool's input schema does not allow it"
    )


def test_no_session_means_the_default_session() -> None:
    """A session-scoped budget is shared by calls that name no session and 'default'."""
    e = build(
        [
            {
                "tool": "s.t",
                "decision": "allow",
                "rate_limit": {"max_calls": 1, "per_seconds": 60, "scope": "session"},
            }
        ]
    )
    assert e.evaluate("s.t", {}).allowed
    assert e.evaluate("s.t", {}, session="default").denied
    assert e.explain("s.t", {}, session="other").decision.allowed
    assert e.explain("s.t", {}).decision.denied


def test_an_internal_error_is_a_denial_that_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_: Any) -> str:
        raise RuntimeError("boom")

    monkeypatch.setattr(engine_module, "check_argument", broken)
    got = build([ARGUMENT_RULE]).evaluate("s.t", {"city": "Rio"})
    assert (got.decision, got.rule, got.check, got.reason) == (
        "deny",
        INTERNAL_ERROR_RULE,
        None,
        "internal error while checking the policy",
    )
