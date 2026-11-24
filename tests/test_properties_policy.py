"""Property tests for the policy firewall: argument checks, path checks, the engine.

Each test states a rule that must hold for every input; Hypothesis searches for
a counterexample. The bypass corpus (bypass-corpus/) pins known attacks; these
look for the unknown ones.
"""

from __future__ import annotations

import math
import os
import re
from pathlib import Path
from typing import Any

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from mcp_gateway.policy import PolicyConfig, PolicyEngine, RateLimiter
from mcp_gateway.policy.arguments import MISSING, check_argument
from mcp_gateway.policy.models import ArgumentConstraint, PathRule
from mcp_gateway.policy.paths import check_path
from strategies import (
    CONTROLS,
    FULLWIDTH_DOT,
    INVISIBLE,
    JSON_OBJECTS,
    JSON_VALUES,
    SAFE_RELATIVE_PATH,
    SAFE_SEGMENT,
    TWO_DOT_LEADER,
)

FINITE = st.floats(allow_nan=False, allow_infinity=False) | st.integers(-(10**12), 10**12)


# --------------------------------------------------------------------------- #
# Arguments
# --------------------------------------------------------------------------- #
@given(FINITE, FINITE, FINITE)
def test_minimum_and_maximum_are_exact_bounds(low: float, high: float, value: float) -> None:
    low, high = sorted((float(low), float(high)))
    rule = ArgumentConstraint(minimum=low, maximum=high)
    passed = check_argument("n", rule, value) is None
    assert passed == (low <= value <= high)


@given(st.sampled_from([math.nan, math.inf, -math.inf]), FINITE)
def test_non_finite_numbers_never_pass_a_bound(value: float, bound: float) -> None:
    for rule in (
        ArgumentConstraint(minimum=float(bound)),
        ArgumentConstraint(maximum=float(bound)),
    ):
        assert check_argument("n", rule, value) is not None


@given(st.booleans(), FINITE)
def test_booleans_are_not_numbers(value: bool, bound: float) -> None:
    """``True == 1`` in Python; the firewall must not let that through."""
    assert check_argument("n", ArgumentConstraint(minimum=float(bound)), value) is not None
    assert check_argument("n", ArgumentConstraint(allowed_values=[int(value)]), value) is not None
    assert check_argument("n", ArgumentConstraint(allowed_values=[value]), int(value)) is not None


@given(st.integers(-(10**6), 10**6))
def test_an_int_matches_the_equal_float(value: int) -> None:
    assert check_argument("n", ArgumentConstraint(allowed_values=[float(value)]), value) is None


@given(st.text(max_size=40), st.integers(1, 30))
def test_max_length_on_strings(value: str, limit: int) -> None:
    passed = check_argument("s", ArgumentConstraint(max_length=limit), value) is None
    assert passed == (len(value) <= limit)


@given(st.text(min_size=1, max_size=20), st.sampled_from(["\n", "x", " ", "\r\n", "\x00"]))
def test_pattern_must_match_the_whole_string(value: str, extra: str) -> None:
    """A pattern is anchored at both ends: ``$`` would accept a trailing newline."""
    rule = ArgumentConstraint(pattern=re.escape(value))
    assert check_argument("s", rule, value) is None
    assert check_argument("s", rule, value + extra) is not None
    assert check_argument("s", rule, extra + value) is not None


@given(JSON_VALUES.filter(lambda v: not isinstance(v, str)))
def test_a_pattern_never_passes_a_non_string(value: Any) -> None:
    assert check_argument("s", ArgumentConstraint(pattern=".*"), value) is not None


def _has_a_check(kw: dict[str, Any]) -> bool:
    return bool(kw["required"]) or any(v is not None for k, v in kw.items() if k != "required")


CONSTRAINT_KWARGS = st.fixed_dictionaries(
    {
        "required": st.booleans(),
        "max_length": st.none() | st.integers(1, 50),
        "pattern": st.none() | st.sampled_from([r"[a-z]+", r"\d{1,4}", r".*", r"(a|b)*c"]),
        "allowed_values": st.none()
        | st.lists(
            st.one_of(st.text(max_size=5), st.integers(-5, 5), st.booleans()),
            min_size=1,
            max_size=4,
        ),
        "minimum": st.none() | st.integers(-100, 0).map(float),
        "maximum": st.none() | st.integers(0, 100).map(float),
    }
).filter(_has_a_check)


def constraint() -> st.SearchStrategy[ArgumentConstraint]:
    return CONSTRAINT_KWARGS.map(ArgumentConstraint.model_validate)


@given(constraint())
def test_missing_and_null(rule: ArgumentConstraint) -> None:
    assert (check_argument("a", rule, MISSING) is None) == (not rule.required)
    null_ok = not rule.required and all(
        v is None
        for v in (rule.max_length, rule.pattern, rule.allowed_values, rule.minimum, rule.maximum)
    )
    assert (check_argument("a", rule, None) is None) == null_ok


@given(constraint(), JSON_VALUES)
def test_check_argument_never_raises(rule: ArgumentConstraint, value: Any) -> None:
    result = check_argument("a", rule, value)
    assert result is None or isinstance(result, str)


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def sandbox(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    root = tmp_path_factory.mktemp("paths")
    allowed = root / "allowed"
    (allowed / "sub").mkdir(parents=True)
    (allowed / "notes.txt").write_text("x", encoding="utf-8")
    (root / "allowed-evil").mkdir()  # shares a name prefix with the allowed folder
    (root / "secret").mkdir()
    return {"root": root, "allowed": allowed}


def path_rule(sandbox: dict[str, Path]) -> PathRule:
    return PathRule(allowed_dirs=[sandbox["allowed"]])


def inside(target: str, directory: Path) -> bool:
    """Independent containment oracle: resolve both, compare normalised names."""
    t = os.path.normcase(os.path.realpath(target))
    d = os.path.normcase(os.path.realpath(directory))
    try:
        return os.path.commonpath([t, d]) == d
    except ValueError:
        return False


@given(path=SAFE_RELATIVE_PATH)
def test_plain_relative_paths_inside_are_allowed(sandbox: dict[str, Path], path: str) -> None:
    assert check_path(path_rule(sandbox), path) is None


@given(path=SAFE_RELATIVE_PATH)
def test_plain_absolute_paths_inside_are_allowed(sandbox: dict[str, Path], path: str) -> None:
    assert check_path(path_rule(sandbox), str(sandbox["allowed"] / path)) is None


@given(path=SAFE_RELATIVE_PATH, sibling=st.sampled_from(["allowed-evil", "secret", "allowed2"]))
def test_a_sibling_folder_is_never_inside(
    sandbox: dict[str, Path], path: str, sibling: str
) -> None:
    """``/x/allowed-evil`` starts with ``/x/allowed``: a prefix test would let it in."""
    assert check_path(path_rule(sandbox), str(sandbox["root"] / sibling / path)) is not None


@given(
    head=st.lists(SAFE_SEGMENT, max_size=3),
    tail=st.lists(SAFE_SEGMENT, max_size=3),
    dots=st.sampled_from(["..", FULLWIDTH_DOT * 2, TWO_DOT_LEADER]),
    sep=st.sampled_from(["/", "\\"]),
)
def test_a_dotdot_segment_is_always_denied(
    sandbox: dict[str, Path], head: list[str], tail: list[str], dots: str, sep: str
) -> None:
    """Even when it would resolve back inside (``sub/../notes.txt``)."""
    path = sep.join([*head, dots, *tail])
    assert check_path(path_rule(sandbox), path) is not None


@given(
    path=SAFE_RELATIVE_PATH,
    at=st.integers(0, 100),
    hexes=st.from_regex(r"[0-9A-Fa-f]{2}", fullmatch=True),
)
def test_percent_escapes_are_always_denied(
    sandbox: dict[str, Path], path: str, at: int, hexes: str
) -> None:
    at %= len(path) + 1
    assert check_path(path_rule(sandbox), f"{path[:at]}%{hexes}{path[at:]}") is not None


@given(
    path=SAFE_RELATIVE_PATH, at=st.integers(0, 100), ch=st.sampled_from(CONTROLS + INVISIBLE[:9])
)
def test_hidden_characters_are_always_denied(
    sandbox: dict[str, Path], path: str, at: int, ch: str
) -> None:
    at %= len(path) + 1
    assert check_path(path_rule(sandbox), path[:at] + ch + path[at:]) is not None


@given(value=JSON_VALUES)
def test_check_path_never_raises_and_rejects_non_strings(
    sandbox: dict[str, Path], value: Any
) -> None:
    result = check_path(path_rule(sandbox), value)
    if not isinstance(value, str):
        assert result is not None
    assert result is None or isinstance(result, str)


@given(value=st.text(max_size=60))
def test_whatever_passes_resolves_inside(sandbox: dict[str, Path], value: str) -> None:
    rule = path_rule(sandbox)
    if check_path(rule, value) is None:
        target = value if Path(value).is_absolute() else str(rule.base_dir / value)
        assert inside(target, sandbox["allowed"]), value


# --------------------------------------------------------------------------- #
# The engine
# --------------------------------------------------------------------------- #
def engine(rules: list[dict[str, Any]]) -> PolicyEngine:
    return PolicyEngine(PolicyConfig.model_validate({"rules": rules}), RateLimiter())


RICH_CONFIG = PolicyConfig.model_validate(
    {
        "servers": {"db": {"sql_dialect": "sqlite"}},
        "rules": [
            {"tool": "db.*", "decision": "require_approval"},
            {"tool": "db.query", "decision": "allow", "sql": {"argument": "sql"}},
            {"tool": "db.drop", "decision": "deny", "reason": "never"},
            {
                "tool": "w.get",
                "decision": "allow",
                "arguments": {
                    "city": {"required": True, "max_length": 20, "pattern": "[A-Za-z ]+"},
                    "days": {"minimum": 1, "maximum": 7},
                    "units": {"allowed_values": ["c", "f"]},
                },
            },
        ],
    }
)
RICH = PolicyEngine(RICH_CONFIG, RateLimiter())
TOOL_NAMES = st.text(max_size=30) | st.sampled_from(
    [
        "db.query",
        "db.drop",
        "db.other",
        "w.get",
        "w.other",
        "x.y",
        "db.",
        ".query",
        "db.*",
        "DB.query",
    ]
)


@given(TOOL_NAMES, JSON_OBJECTS)
def test_evaluate_never_raises(tool: str, arguments: dict[str, Any]) -> None:
    decision = RICH.evaluate(tool, arguments, count=False)
    assert decision.decision in ("allow", "deny", "require_approval")
    assert decision.reason


@given(st.text(max_size=30), JSON_OBJECTS)
def test_no_rule_means_deny(tool: str, arguments: dict[str, Any]) -> None:
    assume(RICH.rule_for(tool) is None)
    decision = RICH.evaluate(tool, arguments, count=False)
    assert decision.denied
    assert decision.rule == "default"


@given(JSON_OBJECTS)
def test_a_deny_rule_denies_whatever_the_arguments(arguments: dict[str, Any]) -> None:
    assert RICH.evaluate("db.drop", arguments, count=False).denied


@given(JSON_OBJECTS)
def test_an_exact_rule_beats_the_server_wildcard(arguments: dict[str, Any]) -> None:
    assert RICH.evaluate("db.query", arguments, count=False).rule == "db.query"
    assert RICH.evaluate("db.anything_else", arguments, count=False).rule == "db.*"


@given(
    constraint(),
    constraint(),
    st.fixed_dictionaries({}, optional={"a": JSON_VALUES, "b": JSON_VALUES, "c": JSON_VALUES}),
    st.sampled_from(["allow", "require_approval"]),
)
def test_adding_a_constraint_never_widens(
    first: ArgumentConstraint,
    second: ArgumentConstraint,
    arguments: dict[str, Any],
    decision: str,
) -> None:
    """Monotonicity: a rule with one more check allows a subset of what it allowed before."""
    one = {"a": first.model_dump(exclude_none=True)}
    two = {**one, "b": second.model_dump(exclude_none=True)}
    loose = engine([{"tool": "s.t", "decision": decision, "arguments": one}])
    tight = engine([{"tool": "s.t", "decision": decision, "arguments": two}])
    if not tight.evaluate("s.t", arguments, count=False).denied:
        assert not loose.evaluate("s.t", arguments, count=False).denied


@given(TOOL_NAMES, JSON_OBJECTS)
def test_explain_always_agrees_with_evaluate(tool: str, arguments: dict[str, Any]) -> None:
    explained = PolicyEngine(RICH_CONFIG, RateLimiter()).explain(tool, arguments).decision
    assert explained == PolicyEngine(RICH_CONFIG, RateLimiter()).evaluate(tool, arguments)


@given(JSON_OBJECTS)
def test_evaluation_is_deterministic(arguments: dict[str, Any]) -> None:
    for tool in ("db.query", "w.get", "db.other"):
        assert RICH.evaluate(tool, arguments, count=False) == RICH.evaluate(
            tool, arguments, count=False
        )


# --------------------------------------------------------------------------- #
# Rate limits
# --------------------------------------------------------------------------- #
class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@given(
    st.integers(1, 5),
    st.integers(1, 10),
    st.lists(st.tuples(st.sampled_from(["call", "wait"]), st.floats(0, 4)), max_size=60),
)
def test_no_window_ever_holds_more_than_max_calls(
    max_calls: int, per: int, ops: list[tuple[str, float]]
) -> None:
    clock = Clock()
    limiter = RateLimiter(clock)
    allowed: list[float] = []
    for op, amount in ops:
        if op == "wait":
            clock.now += amount
        elif limiter.try_acquire("k", max_calls, per):
            allowed.append(clock.now)
    for i, start in enumerate(allowed):
        in_window = [t for t in allowed[i:] if t - start < per]
        assert len(in_window) <= max_calls


@given(st.integers(1, 5), st.integers(0, 12))
def test_an_unrecorded_call_never_uses_budget(max_calls: int, calls: int) -> None:
    limiter = RateLimiter(Clock())
    for _ in range(calls):
        assert limiter.try_acquire("k", max_calls, 60, record=False)
    assert sum(limiter.try_acquire("k", max_calls, 60) for _ in range(max_calls + 2)) == max_calls
