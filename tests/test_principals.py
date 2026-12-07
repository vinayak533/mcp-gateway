"""Policy rules that match principals (docs/design/identity.md).

Several rules may share a tool pattern when they name different principals; the
first that matches applies; none matching is a denial, never a fall-through to a
broader rule.
"""

from __future__ import annotations

import textwrap
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from mcp_gateway.policy import PolicyConfig, PolicyEngine, RateLimiter
from mcp_gateway.policy.testing import parse_cases, run_case
from mcp_gateway.principal import STDIO, TOKEN, Principal


def policy(text: str) -> PolicyConfig:
    return PolicyConfig.model_validate(
        yaml.safe_load(textwrap.dedent(text)), context={"base_dir": Path.cwd()}
    )


ALICE = Principal("alice@example.com", frozenset({"data-team"}))
BOB = Principal("bob@example.com", frozenset({"support"}))
CAROL = Principal("carol@example.com", frozenset({"sales"}))
DANA = Principal("dana@example.com", frozenset({"support", "data-team"}))

TEAM = policy(
    """
    rules:
      - tool: db.query
        principals: {groups: [data-team]}
        decision: allow
      - tool: db.query
        principals: {users: [bob@example.com]}
        decision: require_approval
      - tool: db.*
        decision: allow
      - tool: files.*
        principals: {groups: [support]}
        decision: allow
      - tool: files.delete
        principals: {users: [alice@example.com]}
        decision: require_approval
      - tool: files.delete
        decision: deny
        reason: Only alice may delete, with approval.
    """
)


def verdict(engine: PolicyEngine, tool: str, who: Principal | None) -> tuple[str, str, str | None]:
    d = engine.evaluate(tool, {}, session="s", principal=who)
    return d.decision, d.rule, d.check


# --------------------------------------------------------------------------- #
# Matching
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("who", "expected"),
    [
        (ALICE, ("allow", "db.query", "decision")),
        (BOB, ("require_approval", "db.query", "decision")),
        (CAROL, ("deny", "default", "principals")),
        (DANA, ("allow", "db.query", "decision")),  # first matching rule, in file order
        (STDIO, ("deny", "default", "principals")),
        (TOKEN, ("deny", "default", "principals")),
        (None, ("deny", "default", "principals")),
    ],
)
def test_two_users_get_different_verdicts_for_the_same_call(
    who: Principal | None, expected: tuple[str, str, str | None]
) -> None:
    assert verdict(PolicyEngine(TEAM), "db.query", who) == expected


def test_no_match_never_falls_through_to_the_wildcard() -> None:
    """db.* allows everyone, but db.query has rules of its own: carol is denied."""
    engine = PolicyEngine(TEAM)
    assert verdict(engine, "db.list_tables", CAROL) == ("allow", "db.*", "decision")
    decision = engine.evaluate("db.query", {}, principal=CAROL)
    assert decision.denied
    assert "carol@example.com" in decision.reason
    assert "default deny" in decision.reason


def test_a_wildcard_rule_can_match_principals() -> None:
    engine = PolicyEngine(TEAM)
    assert verdict(engine, "files.read", BOB) == ("allow", "files.*", "decision")
    assert verdict(engine, "files.read", ALICE) == ("deny", "default", "principals")


def test_a_rule_without_principals_catches_everyone_else() -> None:
    engine = PolicyEngine(TEAM)
    assert verdict(engine, "files.delete", ALICE) == (
        "require_approval",
        "files.delete",
        "decision",
    )
    assert verdict(engine, "files.delete", BOB) == ("deny", "files.delete", "decision")
    assert verdict(engine, "files.delete", None) == ("deny", "files.delete", "decision")


def test_names_match_exactly() -> None:
    engine = PolicyEngine(TEAM)
    for who in (
        Principal("Alice@example.com", frozenset()),
        Principal("alice@example.com ", frozenset()),
        Principal("x", frozenset({"Data-Team"})),
        Principal("x", frozenset({"data-team-2"})),
        Principal("x", frozenset({"data"})),
        Principal("x", frozenset({"*"})),
    ):
        assert engine.evaluate("db.query", {}, principal=who).denied, who


def test_stdio_and_token_principals_match_only_rules_naming_them() -> None:
    engine = PolicyEngine(
        policy(
            """
            rules:
              - {tool: db.query, principals: {users: [stdio]}, decision: allow}
              - {tool: db.query, principals: {users: [token]}, decision: require_approval}
            """
        )
    )
    assert verdict(engine, "db.query", STDIO)[0] == "allow"
    assert verdict(engine, "db.query", TOKEN)[0] == "require_approval"
    assert verdict(engine, "db.query", ALICE)[0] == "deny"


def test_a_principals_rule_still_runs_its_constraints() -> None:
    engine = PolicyEngine(
        policy(
            """
            rules:
              - tool: db.query
                principals: {groups: [data-team]}
                decision: allow
                arguments: {limit: {maximum: 100}}
            """
        )
    )
    assert engine.evaluate("db.query", {"limit": 10}, principal=ALICE).allowed
    denied = engine.evaluate("db.query", {"limit": 1000}, principal=ALICE)
    assert (denied.decision, denied.check) == ("deny", "arguments.limit")


def test_the_decision_names_the_rule_that_matched() -> None:
    engine = PolicyEngine(TEAM)
    decision = engine.evaluate("db.query", {}, principal=BOB)
    assert decision.matched is not None
    assert decision.matched.principals is not None
    assert decision.matched.principals.users == ["bob@example.com"]
    assert engine.evaluate("db.query", {}, principal=CAROL).matched is None


def test_each_rule_has_its_own_rate_limit_bucket() -> None:
    engine = PolicyEngine(
        policy(
            """
            rules:
              - tool: db.query
                principals: {groups: [data-team]}
                decision: allow
                rate_limit: {max_calls: 3, per_seconds: 60, scope: tool}
              - tool: db.query
                decision: allow
                rate_limit: {max_calls: 1, per_seconds: 60, scope: tool}
            """
        ),
        RateLimiter(),
    )
    assert engine.evaluate("db.query", {}, principal=CAROL).allowed
    assert engine.evaluate("db.query", {}, principal=CAROL).denied  # carol's bucket: 1
    assert all(engine.evaluate("db.query", {}, principal=ALICE).allowed for _ in range(3))
    assert engine.evaluate("db.query", {}, principal=ALICE).denied


@settings(max_examples=300, deadline=None)
@given(
    user=st.text(min_size=1, max_size=20),
    groups=st.frozensets(st.text(min_size=1, max_size=12), max_size=4),
)
def test_a_principal_outside_every_rule_is_always_denied(user: str, groups: frozenset[str]) -> None:
    who = Principal(user, groups)
    named = {"alice@example.com", "bob@example.com"}
    if user in named or groups & {"data-team"}:
        return
    assert PolicyEngine(TEAM).evaluate("db.query", {}, principal=who).denied


# --------------------------------------------------------------------------- #
# Search hides what a principal can never use
# --------------------------------------------------------------------------- #
def test_static_denial_is_per_principal() -> None:
    engine = PolicyEngine(TEAM)
    assert engine.static_denial("db.query", principal=ALICE) is None
    assert engine.static_denial("db.query", principal=BOB) is None
    why = engine.static_denial("db.query", principal=CAROL)
    assert why is not None
    assert "carol@example.com" in why
    assert engine.static_denial("files.delete", principal=BOB) is not None  # a deny rule


def test_rules_for_lists_every_rule_of_the_pattern() -> None:
    engine = PolicyEngine(TEAM)
    assert [r.decision for r in engine.rules_for("db.query")] == ["allow", "require_approval"]
    assert [r.tool for r in engine.rules_for("db.other")] == ["db.*"]
    assert engine.rules_for("nope.x") == ()


# --------------------------------------------------------------------------- #
# explain and policy test
# --------------------------------------------------------------------------- #
def test_explain_names_the_principal_match() -> None:
    engine = PolicyEngine(TEAM)
    alice = engine.explain("db.query", {}, principal=ALICE)
    assert "groups: data-team" in alice.match
    carol = engine.explain("db.query", {}, principal=CAROL)
    assert carol.decision.denied
    assert "none applies to carol@example.com" in carol.match


def test_policy_test_cases_take_a_principal() -> None:
    cases = parse_cases(
        {
            "tests": [
                {
                    "tool": "db.query",
                    "principal": {"user": "alice@example.com", "groups": ["data-team"]},
                    "expect": "allow",
                },
                {
                    "tool": "db.query",
                    "principal": {"user": "carol@example.com"},
                    "expect": "deny",
                    "check": "principals",
                },
                {"tool": "db.query", "expect": "deny"},  # no principal: stdio
            ]
        },
        Path("cases.yaml"),
    )
    results = [run_case(TEAM, case, i) for i, case in enumerate(cases.tests)]
    assert [r.problems for r in results] == [(), (), ()]


def test_a_policy_test_principal_needs_a_user() -> None:
    with pytest.raises(Exception, match="user"):
        parse_cases(
            {"tests": [{"tool": "db.query", "principal": {"groups": ["x"]}, "expect": "deny"}]},
            Path("cases.yaml"),
        )


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #
def _rules(*rules: dict[str, Any]) -> dict[str, Any]:
    return {"rules": list(rules)}


@pytest.mark.parametrize(
    ("rules", "problem"),
    [
        (
            [{"tool": "db.query", "decision": "allow"}, {"tool": "db.query", "decision": "deny"}],
            "more than one rule",
        ),
        (
            [
                {"tool": "db.query", "decision": "allow"},
                {"tool": "db.query", "principals": {"users": ["a"]}, "decision": "deny"},
            ],
            "must come last",
        ),
        (
            [
                {"tool": "db.query", "principals": {"groups": ["g"]}, "decision": "allow"},
                {"tool": "db.query", "principals": {"groups": ["g"]}, "decision": "deny"},
            ],
            "same principals",
        ),
        ([{"tool": "db.query", "principals": {}, "decision": "allow"}], "users or groups"),
        (
            [{"tool": "db.query", "principals": {"users": [], "groups": []}, "decision": "allow"}],
            "users or groups",
        ),
        (
            [{"tool": "db.query", "principals": {"users": ["a", "a"]}, "decision": "allow"}],
            "duplicates",
        ),
        ([{"tool": "db.query", "principals": {"users": [""]}, "decision": "allow"}], "users"),
        (
            [{"tool": "db.query", "principals": {"groups": ["data*"]}, "decision": "allow"}],
            "pattern",
        ),
        (
            [{"tool": "db.query", "principals": {"roles": ["x"]}, "decision": "allow"}],
            "roles",
        ),
    ],
)
def test_bad_principal_rules_do_not_load(rules: list[dict[str, Any]], problem: str) -> None:
    with pytest.raises(ValidationError, match=problem):
        PolicyConfig.model_validate(_rules(*rules), context={"base_dir": Path.cwd()})


def test_rules_that_disagree_on_a_label_source_base_do_not_load(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    data = {
        "labels": {
            "secret": {
                "sources": [
                    {"tool": "files.read", "paths": {"argument": "path", "names": [".env"]}}
                ]
            }
        },
        "rules": [
            {
                "tool": "files.read",
                "principals": {"groups": ["g"]},
                "decision": "allow",
                "paths": [{"argument": "path", "allowed_dirs": ["a"]}],
            },
            {
                "tool": "files.read",
                "decision": "allow",
                "paths": [{"argument": "path", "allowed_dirs": ["b"]}],
            },
            {"tool": "slack.post", "decision": "allow", "blocked_after": ["secret"]},
        ],
    }
    with pytest.raises(ValidationError, match="relative_to"):
        PolicyConfig.model_validate(data, context={"base_dir": tmp_path})
