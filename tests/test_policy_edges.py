"""Edges of the firewall that mutation testing showed no test was holding.

Each test here kills one or more surviving mutants of src/mcp_gateway/policy/
that would have weakened the firewall (see docs/testing.md for the run and
the mutants left alive on purpose).
"""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

import pytest

from mcp_gateway.policy import PolicyConfig, PolicyEngine, RateLimiter
from mcp_gateway.policy.arguments import check_argument
from mcp_gateway.policy.models import ArgumentConstraint, PathRule
from mcp_gateway.policy.paths import MAX_PATH_LENGTH, check_path


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def engine(rules: list[dict[str, object]], limiter: RateLimiter | None = None) -> PolicyEngine:
    return PolicyEngine(PolicyConfig.model_validate({"rules": rules}), limiter or RateLimiter())


# --------------------------------------------------------------------------- #
# Decisions
# --------------------------------------------------------------------------- #
def test_allowed_and_denied_are_booleans() -> None:
    """``if decision.denied:`` must test a bool: a method there would always be true."""
    e = engine([{"tool": "s.ok", "decision": "allow"}, {"tool": "s.no", "decision": "deny"}])
    ok, no = e.evaluate("s.ok", {}), e.evaluate("s.no", {})
    assert ok.allowed is True
    assert ok.denied is False
    assert no.allowed is False
    assert no.denied is True


def test_a_decision_cannot_be_changed_after_the_fact() -> None:
    """The decision that is audited is the decision that is enforced."""
    e = engine(
        [
            {"tool": "s.no", "decision": "deny"},
            {"tool": "s.arg", "decision": "allow", "arguments": {"a": {"required": True}}},
        ]
    )
    decision = e.evaluate("s.no", {})
    with pytest.raises(dataclasses.FrozenInstanceError):
        decision.decision = "allow"  # type: ignore[misc]
    explanation = e.explain("s.arg", {})
    with pytest.raises(dataclasses.FrozenInstanceError):
        explanation.decision = decision  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        explanation.steps[0].passed = True  # type: ignore[misc]


# --------------------------------------------------------------------------- #
# Arguments
# --------------------------------------------------------------------------- #
def test_null_never_passes_a_fully_constrained_argument() -> None:
    every_check = ArgumentConstraint(
        max_length=5, pattern="a+", allowed_values=["a"], minimum=0, maximum=1
    )
    assert check_argument("x", every_check, None) is not None


def test_max_length_of_a_non_string_counts_characters_not_escapes() -> None:
    """A list of accented words is measured as written, not as \\u escapes."""
    value = ["caf" + chr(0xE9)] * 3
    written = len(json.dumps(value, ensure_ascii=False))
    assert check_argument("x", ArgumentConstraint(max_length=written), value) is None
    assert check_argument("x", ArgumentConstraint(max_length=written - 1), value) is not None


# --------------------------------------------------------------------------- #
# explain and the rate limit
# --------------------------------------------------------------------------- #
def test_explain_sees_a_spent_rate_limit() -> None:
    """``policy explain`` must not call allowed what the gateway is refusing."""
    e = engine(
        [{"tool": "s.t", "decision": "allow", "rate_limit": {"max_calls": 1, "per_seconds": 60}}]
    )
    assert e.evaluate("s.t", {}).allowed
    explained = e.explain("s.t", {})
    assert explained.decision.check == "rate_limit"
    assert explained.decision.denied


def test_explain_uses_up_budget_like_a_call() -> None:
    e = engine(
        [{"tool": "s.t", "decision": "allow", "rate_limit": {"max_calls": 1, "per_seconds": 60}}]
    )
    assert e.explain("s.t", {}).decision.allowed
    assert e.evaluate("s.t", {}).denied


# --------------------------------------------------------------------------- #
# The rate limiter's memory pruning never resets a live budget
# --------------------------------------------------------------------------- #
def test_pruning_keeps_every_budget_still_in_its_window() -> None:
    """Every 1000 operations idle keys are dropped. A key that still has calls in its
    window must survive that, or its budget would reset (a rate-limit bypass:
    spread calls over many sessions to trigger pruning)."""
    clock = Clock()
    limiter = RateLimiter(clock)
    assert limiter.try_acquire("victim", 2, 60)
    assert limiter.try_acquire("victim", 2, 60)
    assert not limiter.try_acquire("victim", 2, 60)
    for i in range(2500):  # several prune rounds, all inside the victim's window
        clock.now += 0.01
        limiter.try_acquire(f"other-{i}", 5, 60)
    assert not limiter.try_acquire("victim", 2, 60)


def test_pruning_drops_idle_keys() -> None:
    """Memory stays bounded however many sessions come and go."""
    clock = Clock()
    limiter = RateLimiter(clock)
    for i in range(1500):
        limiter.try_acquire(f"session-{i}", 5, 1)
    clock.now += 10  # every window has passed
    for i in range(1000):
        limiter.try_acquire(f"later-{i}", 5, 1)
    assert len(limiter._hits) < 1500


def test_a_window_ends_exactly_at_per_seconds() -> None:
    clock = Clock()
    limiter = RateLimiter(clock)
    assert limiter.try_acquire("k", 1, 10)
    clock.now += 9.999
    assert not limiter.try_acquire("k", 1, 10)
    clock.now += 0.001
    assert limiter.try_acquire("k", 1, 10)


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #
def test_path_length_limit_is_exact(tmp_path: Path) -> None:
    rule = PathRule(allowed_dirs=[tmp_path])
    at_limit = ("a/" * MAX_PATH_LENGTH)[:MAX_PATH_LENGTH].rstrip("/")
    assert "longer than" not in (check_path(rule, at_limit) or "")
    assert "longer than" in (check_path(rule, "a" * (MAX_PATH_LENGTH + 1)) or "")


def test_a_missing_allowed_folder_still_confines_by_name(tmp_path: Path) -> None:
    """Allowed folders that do not exist yet are compared by name, not file identity:
    inside stays inside, and a sibling with the same prefix stays outside."""
    rule = PathRule(allowed_dirs=[tmp_path / "not-created-yet"])
    assert check_path(rule, str(tmp_path / "not-created-yet" / "a.txt")) is None
    assert check_path(rule, str(tmp_path / "not-created-yet-evil" / "a.txt")) is not None
    assert check_path(rule, str(tmp_path / "elsewhere.txt")) is not None


@pytest.mark.skipif(sys.platform != "win32", reason="drive letters are a Windows thing")
def test_a_missing_allowed_folder_never_admits_another_drive(tmp_path: Path) -> None:
    """Paths on two drives have no common path: that must read as "outside"."""
    rule = PathRule(allowed_dirs=[tmp_path / "not-created-yet"])
    drive = tmp_path.drive.upper()
    other = "C:" if drive != "C:" else "D:"
    assert check_path(rule, f"{other}\\Windows\\win.ini") is not None


def test_a_number_too_big_for_a_float_is_denied_with_its_own_reason() -> None:
    """Found by the end-to-end audit: 10**400 raised OverflowError inside the check,
    which failed closed, but as an internal error with a traceback in the log."""
    e = engine([{"tool": "s.t", "decision": "allow", "arguments": {"n": {"maximum": 10}}}])
    decision = e.evaluate("s.t", {"n": 10**400})
    assert decision.denied
    assert decision.reason == "argument 'n' must be a finite number"


def test_a_value_nested_too_deep_to_measure_is_denied_with_its_own_reason() -> None:
    deep: object = "x"
    for _ in range(100_000):  # deeper than the JSON encoder recurses
        deep = [deep]
    e = engine([{"tool": "s.t", "decision": "allow", "arguments": {"v": {"max_length": 1000}}}])
    decision = e.evaluate("s.t", {"v": deep})
    assert decision.denied
    assert decision.reason == "argument 'v' is nested too deeply to check"


def test_a_sqlglot_crash_while_checking_is_a_denial_not_an_error() -> None:
    """Found by the end-to-end audit: sqlglot's DuckDB generator raises
    AttributeError rendering `datetime(1)`. It escaped check_sql (the engine
    still denied it, as an internal error with a traceback)."""
    from mcp_gateway.policy.models import SqlRule  # noqa: PLC0415
    from mcp_gateway.policy.sql import check_sql  # noqa: PLC0415

    for mode in ("denylist", "allowlist"):
        problem = check_sql(
            SqlRule(argument="q", dialect="duckdb", mode=mode), "SELECT datetime(1)"
        )
        assert problem is not None
        assert problem.startswith("SQL could not be checked")


# --------------------------------------------------------------------------- #
# Each layer of the path and SQL rules on its own (mutation testing showed the
# layers covered for each other: turning `raw or normalised` into `and` was
# caught by no test, because a later check denied the same path anyway).
# --------------------------------------------------------------------------- #
@pytest.fixture
def allowed_dir(tmp_path: Path) -> Path:
    folder = tmp_path / "allowed"
    folder.mkdir()
    return folder


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        # Only the NFKC form has "..": U+2025 TWO DOT LEADER folds to two dots.
        (f"{chr(0x2025)}/x", "'..' is not allowed in paths"),
        # Only the raw form has odd whitespace: NFKC folds U+3000 to a plain space.
        (f"a{chr(0x3000)}b.txt", "path contains Unicode whitespace U+3000 (a server may trim it)"),
        # A paragraph separator (category Zp) inside a name.
        (
            f"notes{chr(0x2029)}.txt",
            "path contains Unicode whitespace U+2029 (a server may trim it)",
        ),
        # Only the NFKC form has %NAME%: fullwidth percent signs.
        (
            f"{chr(0xFF05)}APPDATA{chr(0xFF05)}/x",
            "variable or command syntax ($NAME, %NAME%, backticks) is not allowed in paths",
        ),
    ],
)
def test_each_path_reading_is_checked_on_its_own(allowed_dir: Path, name: str, reason: str) -> None:
    rule = PathRule(argument="p", allowed_dirs=[allowed_dir])
    assert check_path(rule, str(allowed_dir / name)) == reason


def test_the_path_length_limit_is_inclusive(allowed_dir: Path) -> None:
    rule = PathRule(argument="p", allowed_dirs=[allowed_dir])
    base = str(allowed_dir) + "/"
    assert check_path(rule, base + "a" * (MAX_PATH_LENGTH - len(base))) is None
    longer = base + "a" * (MAX_PATH_LENGTH + 1 - len(base))
    assert check_path(rule, longer) == f"path is longer than {MAX_PATH_LENGTH} characters"


@pytest.mark.parametrize(
    ("allowed", "sql", "problem"),
    [
        (["select", "delete"], "DELETE FROM t WHERE id = 1", None),
        (["select", "update"], "UPDATE t SET a = 1", None),
        (["select", "update"], "WITH x AS (UPDATE t SET a = 1 RETURNING a) SELECT * FROM x", None),
        (
            ["select"],
            "WITH x AS (UPDATE t SET a = 1 RETURNING a) SELECT * FROM x",
            "a nested UPDATE is not allowed",
        ),
        (
            ["select"],
            "WITH x AS (DELETE FROM t RETURNING a) SELECT * FROM x",
            "a nested DELETE is not allowed",
        ),
        (
            ["select"],
            "INSERT INTO t VALUES (1)",
            "INSERT statements are not allowed (allowed: select)",
        ),
    ],
)
def test_statement_kinds_are_matched_by_name(
    allowed: list[str], sql: str, problem: str | None
) -> None:
    from mcp_gateway.policy.models import SqlRule  # noqa: PLC0415
    from mcp_gateway.policy.sql import check_sql  # noqa: PLC0415

    rule = SqlRule(argument="q", dialect="postgres", allowed_statements=allowed)  # type: ignore[arg-type]
    assert check_sql(rule, sql) == problem


# --------------------------------------------------------------------------- #
# The policy model: every documented value is accepted, and a loaded policy
# cannot be changed afterwards.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "dialect", ["sqlite", "postgres", "mysql", "duckdb", "tsql", "bigquery", "snowflake"]
)
def test_every_documented_sql_dialect_is_accepted(dialect: str) -> None:
    from mcp_gateway.policy.models import SqlRule  # noqa: PLC0415

    assert SqlRule.model_validate({"dialect": dialect}).dialect == dialect


@pytest.mark.parametrize("kinds", [["select"], ["select", "insert", "update", "delete"]])
def test_every_statement_kind_is_accepted(kinds: list[str]) -> None:
    from mcp_gateway.policy.models import SqlRule  # noqa: PLC0415

    rule = SqlRule.model_validate({"dialect": "sqlite", "allowed_statements": kinds})
    assert rule.allowed_statements == kinds
    assert SqlRule.model_validate({"dialect": "sqlite"}).mode == "denylist"
    assert SqlRule.model_validate({"dialect": "sqlite", "mode": "allowlist"}).mode == "allowlist"


@pytest.mark.parametrize("injection", ["flag", "strip", "block"])
@pytest.mark.parametrize("redact", [[], ["secrets"], ["pii"], ["secrets", "pii"]])
def test_every_result_setting_is_accepted(injection: str, redact: list[str]) -> None:
    from mcp_gateway.policy.models import ResultRule  # noqa: PLC0415

    rule = ResultRule.model_validate({"injection": injection, "redact": redact, "max_bytes": 1024})
    assert (rule.injection, rule.redact, rule.max_bytes) == (injection, redact, 1024)
    with pytest.raises(ValueError, match="greater than or equal to 1024"):
        ResultRule.model_validate({"max_bytes": 1023})


def test_a_loaded_policy_cannot_be_changed() -> None:
    config = PolicyConfig.model_validate({"rules": [{"tool": "s.t", "decision": "deny"}]})
    with pytest.raises(ValueError, match="frozen"):
        config.rules[0].decision = "allow"  # type: ignore[misc]


def test_a_relative_folder_without_a_policy_file_stays_relative() -> None:
    """Relative folders resolve against policies.yaml's folder; with none, they are kept."""
    rule = PathRule(argument="p", allowed_dirs=[Path("data")])
    assert rule.allowed_dirs == [Path("data")]
    assert rule.base_dir == Path("data")
