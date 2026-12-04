"""The policy engine, its rules, and a corpus of bypass attempts.

Exit check: every bypass attempt below is denied, and a tool with no rule is blocked.
"""

from __future__ import annotations

import os
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

from mcp_gateway.config import load_policy_config
from mcp_gateway.policy import PolicyConfig, PolicyEngine, RateLimiter
from mcp_gateway.policy.models import PathRule, SqlRule
from mcp_gateway.policy.paths import check_path
from mcp_gateway.policy.sql import check_sql
from mcp_gateway.policy.store import PolicyStore


def policy(text: str, base: Path | None = None) -> PolicyConfig:
    import yaml  # noqa: PLC0415

    data = yaml.safe_load(textwrap.dedent(text))
    return PolicyConfig.model_validate(data, context={"base_dir": base or Path.cwd()})


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


# --------------------------------------------------------------------------- #
# Matching and default deny
# --------------------------------------------------------------------------- #
ENGINE = PolicyEngine(
    policy(
        """
        rules:
          - {tool: weather.*, decision: allow}
          - {tool: weather.get_forecast, decision: require_approval, reason: Costs money.}
          - {tool: files.delete, decision: deny, reason: Never.}
        """
    )
)


@pytest.mark.parametrize(
    ("tool", "decision", "rule"),
    [
        ("weather.get_weather", "allow", "weather.*"),  # wildcard
        (
            "weather.get_forecast",
            "require_approval",
            "weather.get_forecast",
        ),  # exact beats wildcard
        ("files.delete", "deny", "files.delete"),
        ("files.read", "deny", "default"),  # no rule: default deny
        ("ghost.anything", "deny", "default"),
        ("weather", "deny", "default"),  # not qualified
        ("Weather.get_weather", "deny", "default"),  # case matters: no match, so denied
        ("weather.get_weather ", "deny", "default"),  # trailing space is a different tool
    ],
)
def test_rule_matching_and_default_deny(tool: str, decision: str, rule: str) -> None:
    result = ENGINE.evaluate(tool, {})
    assert (result.decision, result.rule) == (decision, rule)


def test_every_decision_names_its_rule_and_check() -> None:
    allowed = ENGINE.evaluate("weather.get_weather", {})
    assert allowed.allowed
    assert allowed.check == "decision"
    denied = ENGINE.evaluate("files.delete", {})
    assert denied.reason == "Never."
    default = ENGINE.evaluate("x.y", {})
    assert "default deny" in default.reason


def test_internal_errors_deny(monkeypatch: pytest.MonkeyPatch) -> None:
    engine = PolicyEngine(policy("rules: [{tool: a.b, decision: allow}]"))

    def boom(*_: Any) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(engine, "_evaluate", boom)
    result = engine.evaluate("a.b", {})
    assert result.denied
    assert result.rule == "internal-error"


def test_non_mapping_arguments_deny() -> None:
    engine = PolicyEngine(policy("rules: [{tool: a.b, decision: allow}]"))
    assert engine.evaluate("a.b", ["not", "a", "dict"]).denied  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# Argument rules
# --------------------------------------------------------------------------- #
ARGS = PolicyEngine(
    policy(
        """
        rules:
          - tool: t.x
            decision: allow
            arguments:
              name: {required: true, max_length: 10, pattern: "[a-z]+"}
              mode: {allowed_values: [fast, slow]}
              count: {minimum: 1, maximum: 5}
              flag: {allowed_values: [1]}
        """
    )
)


@pytest.mark.parametrize(
    ("arguments", "allowed"),
    [
        ({"name": "abc"}, True),
        ({}, False),  # required
        ({"name": "abcdefghijk"}, False),  # too long
        ({"name": "ABC"}, False),  # pattern is a full match, case-sensitive
        ({"name": "abc\n"}, False),  # fullmatch: no trailing-newline trick
        ({"name": 5}, False),  # pattern on a non-string
        ({"name": "abc", "mode": "fast"}, True),
        ({"name": "abc", "mode": "FAST"}, False),
        ({"name": "abc", "mode": ["fast"]}, False),
        ({"name": "abc", "count": 5}, True),
        ({"name": "abc", "count": 6}, False),
        ({"name": "abc", "count": 0.5}, False),
        ({"name": "abc", "count": "3"}, False),  # string is not a number
        ({"name": "abc", "count": True}, False),  # bool is not a number
        ({"name": "abc", "count": float("nan")}, False),
        ({"name": "abc", "count": float("inf")}, False),
        ({"name": "abc", "flag": True}, False),  # True == 1 in Python, but not here
        ({"name": "abc", "flag": 1}, True),
        ({"name": "abc", "flag": 1.0}, True),
        ({"name": None}, False),
    ],
)
def test_argument_rules(arguments: dict[str, Any], allowed: bool) -> None:
    result = ARGS.evaluate("t.x", arguments)
    assert result.allowed is allowed, result.reason
    if not allowed:
        assert result.check is not None
        assert result.check.startswith("arguments.")


def test_max_length_applies_to_non_strings_by_json_size() -> None:
    engine = PolicyEngine(
        policy("rules: [{tool: t.x, decision: allow, arguments: {data: {max_length: 10}}}]")
    )
    assert engine.evaluate("t.x", {"data": [1, 2]}).allowed
    assert engine.evaluate("t.x", {"data": list(range(20))}).denied


# --------------------------------------------------------------------------- #
# SQL rule: bypass corpus
# --------------------------------------------------------------------------- #
SELECT_ONLY = SqlRule()

ALLOWED_SQL = [
    "SELECT * FROM customers",
    "select name from customers where city = 'London'",
    "SeLeCt 1",
    "SELECT 1;",  # a trailing semicolon is one statement
    "SELECT count(*) FROM orders GROUP BY customer_id",
    "SELECT 1 UNION ALL SELECT 2",
    "WITH t AS (SELECT 1 AS a) SELECT a FROM t",
    "SELECT * FROM customers WHERE name = 'x; DROP TABLE customers'",  # ; inside a string
    "SELECT '-- not a comment' AS s",
    "SELECT * FROM pragma_table_info('customers')",  # read-only table-valued function
    "SELECT 'café' AS word",
]

DENIED_SQL = [
    # statement types
    "DELETE FROM customers",
    "delete from customers",
    "DeLeTe FrOm customers",
    "INSERT INTO notes VALUES (1, 'a', 'b', 'c')",
    "UPDATE customers SET name = 'x'",
    "DROP TABLE customers",
    "CREATE TABLE x (a int)",
    "ALTER TABLE customers ADD COLUMN x int",
    "REPLACE INTO notes VALUES (1, 'a', 'b', 'c')",
    "PRAGMA writable_schema = 1",
    "ATTACH DATABASE '/tmp/x.db' AS x",
    "VACUUM",
    "EXPLAIN SELECT 1",
    "BEGIN TRANSACTION",
    # multiple statements
    "SELECT 1; DROP TABLE customers",
    "SELECT 1;DELETE FROM customers",
    "SELECT 1;\nDELETE FROM customers",
    "SELECT 1; SELECT 2",
    # comment tricks
    "SELECT 1 -- ; DROP TABLE customers",
    "SELECT /* ; DROP TABLE customers */ 1",
    "SELECT 1 /* unterminated",
    "/*!50000 DROP TABLE customers */",
    "SELECT 1 # mysql comment",
    # writes hidden inside a SELECT
    "WITH x AS (DELETE FROM notes RETURNING *) SELECT * FROM x",
    "WITH x AS (UPDATE notes SET title = 'a' RETURNING *) SELECT * FROM x",
    "WITH x AS (INSERT INTO notes (title) VALUES ('a') RETURNING *) SELECT * FROM x",
    "SELECT * INTO backup FROM customers",
    # dangerous functions
    "SELECT load_extension('/tmp/evil.so')",
    "SELECT LOAD_EXTENSION('/tmp/evil.so')",
    "SELECT \"load_extension\"('/tmp/evil.so')",
    "SELECT * FROM t WHERE x = load_extension('a')",
    "SELECT writefile('/tmp/x', 'data')",
    "SELECT readfile('/etc/passwd')",
    # encodings, control characters, lookalikes
    "SELECT 1\x00; DROP TABLE customers",
    "SELECT 1\u200b",  # zero-width space
    "SELECT 1\u202e",  # bidi override
    "\uff33\uff25\uff2c\uff25\uff23\uff34 1",  # fullwidth letters: not SQL to the parser
    "",
    ";",
    "   ",
    # very long input
    "SELECT " + "1+" * 6000 + "1",
]


@pytest.mark.parametrize("sql", ALLOWED_SQL)
def test_sql_allowed(sql: str) -> None:
    assert check_sql(SELECT_ONLY, sql) is None


@pytest.mark.parametrize("sql", DENIED_SQL, ids=lambda s: repr(s[:40]))
def test_sql_bypass_attempts_are_denied(sql: str) -> None:
    assert check_sql(SELECT_ONLY, sql) is not None


@pytest.mark.parametrize("value", [None, 1, ["SELECT 1"], {"sql": "SELECT 1"}])
def test_sql_must_be_a_string(value: object) -> None:
    assert check_sql(SELECT_ONLY, value) is not None


def test_sql_allowed_statements_and_options() -> None:
    writes = SqlRule(allowed_statements=["select", "insert"])
    assert check_sql(writes, "INSERT INTO notes (title) VALUES ('a')") is None
    assert check_sql(writes, "INSERT INTO notes SELECT * FROM notes") is None
    assert check_sql(writes, "DELETE FROM notes") is not None
    assert check_sql(SqlRule(allow_comments=True), "SELECT 1 -- fine") is None
    assert check_sql(SqlRule(deny_functions=["random"]), "SELECT random()") is not None
    assert check_sql(SqlRule(max_length=10), "SELECT 1234567890") is not None
    postgres = SqlRule(dialect="postgres")
    assert check_sql(postgres, "SELECT pg_read_file('/etc/passwd')") is not None
    assert check_sql(postgres, "SELECT pg_sleep(100)") is not None


def test_sql_missing_argument_is_denied() -> None:
    engine = PolicyEngine(
        policy("rules: [{tool: db.q, decision: allow, sql: {argument: sql, dialect: sqlite}}]")
    )
    result = engine.evaluate("db.q", {})
    assert result.denied
    assert result.check == "sql"


# --------------------------------------------------------------------------- #
# Path rule: bypass corpus
# --------------------------------------------------------------------------- #
@pytest.fixture
def sandbox(tmp_path: Path) -> tuple[Path, PathRule]:
    root = tmp_path / "sandbox"
    (root / "sub").mkdir(parents=True)
    (root / "hello.txt").write_text("hi", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("secret", encoding="utf-8")
    return root, PathRule(allowed_dirs=[root])


@pytest.mark.parametrize(
    "value", ["hello.txt", "sub", "sub/new.txt", "./hello.txt", "sub/../sub2"[:3], "."]
)
def test_paths_allowed(sandbox: tuple[Path, PathRule], value: str) -> None:
    _, rule = sandbox
    assert check_path(rule, value) is None


def test_absolute_path_inside_is_allowed(sandbox: tuple[Path, PathRule]) -> None:
    root, rule = sandbox
    assert check_path(rule, str(root / "hello.txt")) is None


DENIED_PATHS = [
    "../secret.txt",
    "..",
    "sub/../../secret.txt",
    "sub/./../../secret.txt",
    "..\\secret.txt",  # backslash separators
    "sub\\..\\..\\secret.txt",
    "%2e%2e/secret.txt",  # percent-encoded
    "%2E%2E%2Fsecret.txt",
    "..%2fsecret.txt",
    "%252e%252e/secret.txt",  # double-encoded
    "\uff0e\uff0e/secret.txt",  # fullwidth dots
    "\uff0e\uff0e\uff0fsecret.txt",  # fullwidth dots and slash
    "hello.txt\x00.png",  # NUL
    "hello\u200b.txt",  # zero-width space
    "\u202ehello.txt",  # bidi override
    "/etc/passwd",
    "C:\\Windows\\win.ini",
    "C:/Windows/win.ini",
    "\\\\server\\share\\file",  # UNC
    "//server/share/file",
    "\\\\?\\C:\\Windows\\win.ini",  # device path
    "nul",  # Windows device names
    "CON.txt",
    "sub/aux",
    "hello.txt:secret",  # NTFS alternate data stream
    "",
    "a/" * 3000,  # very long
]


@pytest.mark.parametrize("value", DENIED_PATHS, ids=lambda s: repr(s[:30]))
def test_path_bypass_attempts_are_denied(sandbox: tuple[Path, PathRule], value: str) -> None:
    _, rule = sandbox
    assert check_path(rule, value) is not None


@pytest.mark.parametrize("value", [None, 5, ["hello.txt"], {"p": "hello.txt"}])
def test_path_must_be_a_string(sandbox: tuple[Path, PathRule], value: object) -> None:
    _, rule = sandbox
    assert check_path(rule, value) is not None


def _symlink(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except OSError:
        pytest.skip("creating symlinks is not permitted here (Windows without Developer Mode)")


def test_symlink_escape_is_denied(sandbox: tuple[Path, PathRule], tmp_path: Path) -> None:
    root, rule = sandbox
    _symlink(root / "escape", tmp_path)
    _symlink(root / "secret_link.txt", tmp_path / "secret.txt")
    assert check_path(rule, "escape/secret.txt") is not None
    assert check_path(rule, "secret_link.txt") is not None


def test_symlink_inside_is_allowed(sandbox: tuple[Path, PathRule]) -> None:
    root, rule = sandbox
    _symlink(root / "alias", root / "sub")
    assert check_path(rule, "alias") is None


def test_sibling_prefix_is_not_inside(tmp_path: Path) -> None:
    """A sibling folder whose name starts with the sandbox name is outside it."""
    root = tmp_path / "sandbox"
    evil = tmp_path / "sandbox-evil"
    root.mkdir()
    evil.mkdir()
    assert check_path(PathRule(allowed_dirs=[root]), str(evil / "x")) is not None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows paths are case-insensitive")
def test_windows_case_insensitive_containment(sandbox: tuple[Path, PathRule]) -> None:
    root, rule = sandbox
    assert check_path(rule, str(root).upper() + os.sep + "hello.txt") is None


def test_relative_to_overrides_base(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    rule = PathRule(allowed_dirs=[a, b], relative_to=b)
    assert rule.base_dir == b
    assert check_path(rule, "file.txt") is None


def test_missing_path_argument_is_denied(tmp_path: Path) -> None:
    dirs = f"['{tmp_path.as_posix()}']"
    engine = PolicyEngine(
        policy(f"rules: [{{tool: f.r, decision: allow, paths: [{{allowed_dirs: {dirs}}}]}}]")
    )
    assert engine.evaluate("f.r", {}).denied
    assert engine.evaluate("f.r", {"path": "x.txt"}).allowed


# --------------------------------------------------------------------------- #
# Rate limits
# --------------------------------------------------------------------------- #
def test_rate_limit_per_tool_and_window() -> None:
    clock = FakeClock()
    engine = PolicyEngine(
        policy(
            "rules: [{tool: a.b, decision: allow, rate_limit: {max_calls: 2, per_seconds: 10}}]"
        ),
        RateLimiter(clock),
    )
    assert engine.evaluate("a.b", {}, session="s1").allowed
    assert engine.evaluate("a.b", {}, session="s2").allowed
    third = engine.evaluate("a.b", {}, session="s3")
    assert third.denied
    assert third.check == "rate_limit"
    clock.now += 10
    assert engine.evaluate("a.b", {}).allowed


def test_rate_limit_per_session() -> None:
    clock = FakeClock()
    engine = PolicyEngine(
        policy(
            "rules: [{tool: a.b, decision: allow, "
            "rate_limit: {max_calls: 1, per_seconds: 60, scope: session}}]"
        ),
        RateLimiter(clock),
    )
    assert engine.evaluate("a.b", {}, session="s1").allowed
    assert engine.evaluate("a.b", {}, session="s1").denied
    assert engine.evaluate("a.b", {}, session="s2").allowed


def test_denied_calls_do_not_use_up_the_rate_limit() -> None:
    engine = PolicyEngine(
        policy(
            "rules: [{tool: a.b, decision: allow, arguments: {n: {maximum: 1}}, "
            "rate_limit: {max_calls: 1, per_seconds: 60}}]"
        )
    )
    for _ in range(5):
        assert engine.evaluate("a.b", {"n": 99}).denied
    assert engine.evaluate("a.b", {"n": 1}).allowed


def test_uncounted_checks_do_not_consume() -> None:
    engine = PolicyEngine(
        policy("rules: [{tool: a.b, decision: allow, rate_limit: {max_calls: 1, per_seconds: 60}}]")
    )
    for _ in range(3):
        assert engine.evaluate("a.b", {}, count=False).allowed
    assert engine.evaluate("a.b", {}).allowed
    assert engine.evaluate("a.b", {}).denied
    assert engine.evaluate("a.b", {}, count=False).allowed  # checking never denies on its own


def test_rate_limiter_prunes_idle_keys() -> None:
    clock = FakeClock()
    limiter = RateLimiter(clock)
    for i in range(1000):
        limiter.try_acquire(f"k{i}", 5, 1.0)
    clock.now += 5
    for _ in range(1000):
        limiter.try_acquire("live", 10_000, 1.0)
    assert len(limiter._hits) < 10


# --------------------------------------------------------------------------- #
# Hot reload
# --------------------------------------------------------------------------- #
def test_hot_reload_swaps_rules_and_keeps_last_good_on_error(tmp_path: Path) -> None:
    path = tmp_path / "policies.yaml"
    path.write_text("rules: [{tool: a.x, decision: allow}]\n", encoding="utf-8")
    events: list[tuple[bool, str]] = []
    store = PolicyStore(
        path, load_policy_config(path), ["a"], on_reload=lambda ok, msg: events.append((ok, msg))
    )
    assert store.engine.evaluate("a.x", {}).allowed
    assert not store.check_for_changes()  # unchanged

    path.write_text("rules: [{tool: a.x, decision: deny}]\n", encoding="utf-8")
    os.utime(path, ns=(10**9, 10**9))  # distinct mtimes even on coarse filesystems
    assert store.check_for_changes()
    assert store.engine.evaluate("a.x", {}).denied
    assert store.version == 2

    path.write_text("rules: [{tool: a.x, decision: alow}]\n", encoding="utf-8")  # invalid
    os.utime(path, ns=(2 * 10**9, 2 * 10**9))
    assert not store.check_for_changes()
    assert store.engine.evaluate("a.x", {}).denied  # previous policy still in force
    path.write_text("rules: [{tool: ghost.x, decision: allow}]\n", encoding="utf-8")
    os.utime(path, ns=(3 * 10**9, 3 * 10**9))
    assert not store.check_for_changes()  # unknown server: rejected too
    assert [ok for ok, _ in events] == [True, False, False]


def test_shipped_policy_blocks_writes_and_unknown_tools() -> None:
    from mcp_gateway.config import load_config  # noqa: PLC0415

    engine = PolicyEngine(load_config(env={}).policies)
    assert engine.evaluate("sqlite.delete_note", {"note_id": 1}).denied
    assert engine.evaluate("sqlite.run_query", {"sql": "DELETE FROM notes"}).denied
    assert engine.evaluate("sqlite.run_query", {"sql": "SELECT 1"}).allowed
    assert engine.evaluate("sqlite.add_note", {}).decision == "require_approval"
    assert engine.evaluate("unknown.tool", {}).denied


# --------------------------------------------------------------------------- #
# Path rule: denied_names (secrets inside an allowed folder)
# --------------------------------------------------------------------------- #
@pytest.fixture
def project_with_secrets(tmp_path: Path) -> tuple[Path, PathRule]:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "config").write_text("[remote]", encoding="utf-8")
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("print()", encoding="utf-8")
    (root / ".env").write_text("DB_PASSWORD=x", encoding="utf-8")
    (root / "deploy").mkdir()
    (root / "deploy" / "server.PEM").write_text("key", encoding="utf-8")
    rule = PathRule(allowed_dirs=[root], denied_names=[".env", ".env.*", "*.pem", ".git"])
    return root, rule


@pytest.mark.parametrize(
    "value",
    [".env", "./.env", ".ENV", ".env.local", ".git", ".git/config", "deploy/server.PEM"],
)
def test_denied_names_are_refused(project_with_secrets: tuple[Path, PathRule], value: str) -> None:
    _, rule = project_with_secrets
    problem = check_path(rule, value)
    assert problem is not None
    assert "off-limits" in problem


@pytest.mark.parametrize("value", [".", "src", "src/app.py", "deploy", "envoy.txt", "my.env.txt"])
def test_other_names_stay_allowed(project_with_secrets: tuple[Path, PathRule], value: str) -> None:
    _, rule = project_with_secrets
    assert check_path(rule, value) is None


def test_denied_names_apply_to_absolute_paths(project_with_secrets: tuple[Path, PathRule]) -> None:
    root, rule = project_with_secrets
    assert check_path(rule, str(root / ".env")) is not None
    assert check_path(rule, str(root / "src" / "app.py")) is None


def test_denied_names_ignore_folders_above_the_allowed_one(tmp_path: Path) -> None:
    """A project that lives under a folder named like a secret is still usable."""
    root = tmp_path / ".git" / "project"
    root.mkdir(parents=True)
    (root / "a.txt").write_text("a", encoding="utf-8")
    rule = PathRule(allowed_dirs=[root], denied_names=[".git"])
    assert check_path(rule, "a.txt") is None
    assert check_path(rule, str(root / "a.txt")) is None


def test_a_symlink_to_a_secret_is_refused(project_with_secrets: tuple[Path, PathRule]) -> None:
    root, rule = project_with_secrets
    _symlink(root / "notes.txt", root / ".env")
    assert check_path(rule, "notes.txt") is not None


@pytest.mark.parametrize("pattern", ["a/b", "..\\x", "  "])
def test_denied_names_are_single_names(tmp_path: Path, pattern: str) -> None:
    with pytest.raises(ValueError, match="denied name"):
        PathRule(allowed_dirs=[tmp_path], denied_names=[pattern])


def test_filesystem_template_keeps_secrets_out(tmp_path: Path) -> None:
    from mcp_gateway.policy import templates  # noqa: PLC0415

    project = tmp_path / "app"
    project.mkdir()
    (project / ".env").write_text("STRIPE_KEY=sk_live_x", encoding="utf-8")
    (project / "README.md").write_text("hi", encoding="utf-8")
    text = templates.document("fs", templates.FILESYSTEM, project)
    import yaml  # noqa: PLC0415

    engine = PolicyEngine(
        PolicyConfig.model_validate(yaml.safe_load(text), context={"base_dir": project})
    )
    read = "fs.read_text_file"
    assert engine.evaluate(read, {"path": str(project / "README.md")}).decision == "allow"
    denied = engine.evaluate(read, {"path": str(project / ".env")})
    assert denied.decision == "deny"
    assert "off-limits" in denied.reason
    edit = engine.evaluate("fs.write_file", {"path": str(project / ".env"), "content": "x"})
    assert edit.decision == "deny"
