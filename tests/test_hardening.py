"""Hardening checks that need no running gateway: what search
may offer, the SQL allowlist and dialect pinning, path edge cases on Windows."""

from __future__ import annotations

import importlib
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError
from sqlglot import exp

from mcp_gateway.policy import PolicyConfig, PolicyEngine
from mcp_gateway.policy.models import PathRule, SqlRule
from mcp_gateway.policy.paths import check_path
from mcp_gateway.policy.sql import check_sql
from mcp_gateway.policy.sql_catalog import SAFE_CLASSES
from test_policy import DENIED_SQL


def policy(text: str) -> PolicyConfig:
    data = yaml.safe_load(textwrap.dedent(text))
    return PolicyConfig.model_validate(data, context={"base_dir": Path.cwd()})


# --------------------------------------------------------------------------- #
# search_tools never offers a tool every call to which is denied
# --------------------------------------------------------------------------- #
STATIC = PolicyEngine(
    policy(
        """
        servers:
          db: {sql_dialect: sqlite}
        rules:
          - {tool: db.open, decision: allow}
          - {tool: db.never, decision: deny}
          - tool: db.query
            decision: allow
            sql: {argument: sql}
          - tool: db.named
            decision: allow
            arguments: {name: {required: true}}
          - tool: files.read
            decision: allow
            paths: [{argument: path, allowed_dirs: ["/data"]}]
        """
    )
)

CLOSED = {"type": "object", "properties": {"q": {"type": "string"}}, "additionalProperties": False}


@pytest.mark.parametrize(
    ("tool", "schema", "hidden"),
    [
        ("db.open", CLOSED, False),
        ("db.never", None, True),  # a deny rule
        ("db.ghost", None, True),  # no rule
        ("nothing.here", None, True),  # no rule, no wildcard
        # The SQL rule needs `sql`, which a closed schema without it can never carry...
        ("db.query", CLOSED, True),
        # ...but an open schema may carry it, and one that has it does.
        ("db.query", {"type": "object", "properties": {}}, False),
        ("db.query", {"type": "object", "properties": {"sql": {"type": "string"}}}, False),
        # A SQL or path argument must be a string; a schema can rule that out.
        ("db.query", {"type": "object", "properties": {"sql": {"type": "integer"}}}, True),
        ("files.read", {"properties": {"path": {"type": ["array", "null"]}}}, True),
        ("files.read", {"properties": {"path": {"type": ["string", "null"]}}}, False),
        # A required plain argument may be any type, but must fit in the schema.
        ("db.named", {"properties": {"name": {"type": "integer"}}}, False),
        ("db.named", CLOSED, True),
        # Schemas it cannot read for certain count as "could pass".
        ("db.query", {**CLOSED, "anyOf": [{"properties": {"sql": {}}}]}, False),
        ("db.query", {**CLOSED, "patternProperties": {"^s": {}}}, False),
        ("db.query", {"properties": {"sql": {"$ref": "#/$defs/s"}}}, False),
    ],
)
def test_static_denial_finds_tools_no_call_could_pass(
    tool: str, schema: dict[str, Any] | None, hidden: bool
) -> None:
    reason = STATIC.static_denial(tool, schema)
    assert (reason is not None) is hidden, reason
    if hidden and schema is not None:
        # Consistent with evaluate: no arguments the schema allows get through.
        assert STATIC.evaluate(tool, {"q": "x"}).denied


# --------------------------------------------------------------------------- #
# SQL: allowlist mode
# --------------------------------------------------------------------------- #
ALLOWLIST = SqlRule(mode="allowlist")

ALLOWLIST_PASSES = [
    "SELECT * FROM customers",
    "SELECT name, city FROM customers WHERE city = 'London' AND age > 30 OR NOT active",
    "SELECT count(*), sum(t), avg(t), min(t), max(t) FROM o GROUP BY c HAVING count(*) > 1",
    "SELECT DISTINCT c FROM t ORDER BY c DESC LIMIT 10 OFFSET 5",
    "SELECT a.x, b.y FROM a JOIN b ON a.id = b.id LEFT JOIN c USING (id)",
    "SELECT 1 UNION ALL SELECT 2 INTERSECT SELECT 3 EXCEPT SELECT 4",
    "WITH t AS (SELECT 1 AS a) SELECT a FROM t",
    "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT n FROM r",
    "SELECT * FROM t WHERE x IN (1, 2) AND y BETWEEN 1 AND 5 AND z LIKE 'a%' AND w IS NULL",
    "SELECT * FROM t WHERE x IN (SELECT id FROM u) AND EXISTS (SELECT 1 FROM v)",
    "SELECT CASE WHEN a > 1 THEN 'big' ELSE 'small' END, coalesce(a, b), ifnull(a, 1) FROM t",
    "SELECT lower(n), upper(n), length(n), substr(n, 1, 3), trim(n), replace(n, 'a', 'b') FROM t",
    "SELECT abs(x), round(x, 2), x % 3, -x, (x * 2) / 4 - 1, x || 'a' FROM t",
    "SELECT CAST(x AS INTEGER), date('now'), datetime(x), strftime('%Y', x) FROM t",
    "SELECT row_number() OVER (PARTITION BY a ORDER BY b), rank() OVER (ORDER BY b) FROM t",
    "SELECT group_concat(name, ',') FROM t WHERE name = ? AND id = :id",
    "SELECT json_extract(data, '$.a'), typeof(a), iif(a, 1, 2), instr(a, 'x') FROM t",
    "SELECT name FROM sqlite_master WHERE type = 'table'",
    "SELECT count(DISTINCT a), TRUE, FALSE, NULL, 1.5 FROM t",
]

# Fine for the denylist (nothing known to be dangerous), but not known to be safe.
ALLOWLIST_REFUSES = [
    "SELECT zeroblob(1000000000)",  # a function nobody vetted
    "SELECT randomblob(1000000000)",
    "SELECT sqlite_version()",
    "SELECT * FROM pragma_table_info('customers')",  # table-valued function
    "VALUES (1, 2)",  # not a SELECT
]


@pytest.mark.parametrize("sql", ALLOWLIST_PASSES)
def test_allowlist_passes_ordinary_read_queries(sql: str) -> None:
    assert check_sql(ALLOWLIST, sql) is None


@pytest.mark.parametrize("sql", ALLOWLIST_REFUSES)
def test_allowlist_refuses_what_it_does_not_know(sql: str) -> None:
    assert check_sql(SqlRule(), sql) is None  # the denylist lets it through
    assert check_sql(ALLOWLIST, sql) is not None


@pytest.mark.parametrize("sql", DENIED_SQL, ids=lambda s: repr(s[:40]))
def test_the_denylist_still_backs_up_the_allowlist(sql: str) -> None:
    assert check_sql(ALLOWLIST, sql) is not None


def test_allowlist_dialects_and_extra_functions() -> None:
    pg = SqlRule(mode="allowlist", dialect="postgres")
    assert check_sql(pg, "SELECT now() - interval '1 day', string_agg(a, ',') FROM t") is None
    assert check_sql(pg, "SELECT x::int, a ILIKE 'b%' FROM t") is None
    # AtTimeZone: written out here, and also what sqlglot >= 30.38 reads sqlite's
    # date('now') as (CURRENT_TIMESTAMP AT TIME ZONE 'UTC').
    assert check_sql(pg, "SELECT t AT TIME ZONE 'UTC', now() AT TIME ZONE 'Europe/London'") is None
    assert check_sql(pg, "SELECT current_setting('data_directory')") is not None
    assert check_sql(pg, "SELECT pg_read_file('/etc/passwd')") is not None
    extra = SqlRule(mode="allowlist", allow_functions=["pragma_table_info", "ZEROBLOB"])
    assert check_sql(extra, "SELECT * FROM pragma_table_info('t')") is None
    assert check_sql(extra, "SELECT zeroblob(4)") is None
    assert check_sql(extra, "SELECT randomblob(4)") is not None


def test_allowlist_is_select_only_and_cannot_allow_danger() -> None:
    with pytest.raises(ValidationError, match="SELECT-only"):
        SqlRule(mode="allowlist", allowed_statements=["select", "insert"])
    with pytest.raises(ValidationError, match="denied function"):
        SqlRule(mode="allowlist", allow_functions=["load_extension"])
    with pytest.raises(ValidationError, match="denied function"):
        SqlRule(mode="allowlist", allow_functions=["f"], deny_functions=["F"])
    with pytest.raises(ValidationError, match="only applies"):
        SqlRule(allow_functions=["zeroblob"])


def test_every_allowlisted_class_exists_in_this_sqlglot() -> None:
    """A misspelt name would silently allow nothing; a renamed class would too."""
    missing = sorted(n for n in SAFE_CLASSES if not isinstance(getattr(exp, n, None), type))
    assert missing == []


# --------------------------------------------------------------------------- #
# SQL: the dialect is pinned per server
# --------------------------------------------------------------------------- #
def test_a_server_pin_gives_every_sql_rule_its_dialect() -> None:
    pinned = policy(
        """
        servers:
          pg: {sql_dialect: postgres}
        rules:
          - {tool: pg.query, decision: allow, sql: {argument: sql}}
          - {tool: pg.other, decision: allow, sql: {argument: q, dialect: postgres}}
        """
    )
    assert [r.sql.dialect for r in pinned.rules if r.sql] == ["postgres", "postgres"]
    # The pinned dialect is the one that parses: pg_sleep is a postgres function.
    engine = PolicyEngine(pinned)
    assert engine.evaluate("pg.query", {"sql": "SELECT 1"}).allowed
    assert engine.evaluate("pg.query", {"sql": "SELECT pg_sleep(10)"}).denied
    assert pinned.server_names == {"pg"}


def test_one_stated_dialect_is_shared_by_the_servers_other_rules() -> None:
    shared = policy(
        """
        rules:
          - {tool: db.a, decision: allow, sql: {argument: sql, dialect: mysql}}
          - {tool: db.b, decision: allow, sql: {argument: sql}}
        """
    )
    assert {r.sql.dialect for r in shared.rules if r.sql} == {"mysql"}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (  # a rule contradicting the pin
            """
            servers: {db: {sql_dialect: postgres}}
            rules: [{tool: db.q, decision: allow, sql: {dialect: mysql}}]
            """,
            "contradicts",
        ),
        (  # two rules of one server disagreeing
            """
            rules:
              - {tool: db.a, decision: allow, sql: {dialect: mysql}}
              - {tool: db.b, decision: allow, sql: {dialect: sqlite}}
            """,
            "different dialects",
        ),
        (  # SQL rules and no dialect anywhere: no silent default
            "rules: [{tool: db.q, decision: allow, sql: {argument: sql}}]",
            "no dialect",
        ),
    ],
)
def test_unclear_dialects_are_errors(text: str, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        policy(text)


# --------------------------------------------------------------------------- #
# Paths: containment by file identity, names Windows rewrites
# --------------------------------------------------------------------------- #
@pytest.fixture
def box(tmp_path: Path) -> tuple[Path, Path, PathRule]:
    root = tmp_path / "Allowed"
    outside = tmp_path / "Outside"
    (root / "sub").mkdir(parents=True)
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    return root, outside, PathRule(argument="path", allowed_dirs=[root])


@pytest.mark.parametrize(
    "value", ["secret.txt.", "secret.txt...", "sub./x", "sub /x", "x.txt ", "sub\\x. "]
)
def test_segments_windows_would_rewrite_are_denied(
    box: tuple[Path, Path, PathRule], value: str
) -> None:
    _, _, rule = box
    reason = check_path(rule, value)
    assert reason is not None
    assert "dot or a space" in reason


@pytest.mark.parametrize("value", [".", "./sub", "sub/./x.txt", ".hidden", "a.b/c"])
def test_ordinary_dots_are_still_fine(box: tuple[Path, Path, PathRule], value: str) -> None:
    _, _, rule = box
    assert check_path(rule, value) is None


def test_a_missing_allowed_folder_falls_back_to_names(tmp_path: Path) -> None:
    rule = PathRule(argument="path", allowed_dirs=[tmp_path / "not-yet"])
    assert check_path(rule, "new.txt") is None
    assert check_path(rule, str(tmp_path / "elsewhere.txt")) is not None


@pytest.mark.skipif(sys.platform != "win32", reason="NTFS junctions")
def test_a_junction_out_of_the_allowed_folder_is_denied(
    box: tuple[Path, Path, PathRule],
) -> None:
    """Junctions need no admin rights or Developer Mode, unlike symlinks."""
    # Not a plain import: type checkers on other systems do not know its attributes.
    winapi: Any = importlib.import_module("_winapi")

    root, outside, rule = box
    winapi.CreateJunction(str(outside), str(root / "jump"))
    winapi.CreateJunction(str(root / "sub"), str(root / "inner"))
    assert check_path(rule, "jump/secret.txt") is not None
    assert check_path(rule, "jump") is not None
    assert check_path(rule, "inner/x.txt") is None  # a junction that stays inside


@pytest.mark.skipif(sys.platform != "win32", reason="Windows names are case-insensitive")
def test_case_variants_name_the_same_folder(box: tuple[Path, Path, PathRule]) -> None:
    root, outside, _ = box
    lower = PathRule(argument="path", allowed_dirs=[Path(str(root).lower())])
    assert check_path(lower, str(root).upper() + "\\SUB\\x.txt") is None
    assert check_path(lower, str(outside / "secret.txt").upper()) is not None


def _short_name(path: Path) -> str | None:
    import ctypes  # noqa: PLC0415

    buf = ctypes.create_unicode_buffer(1024)
    kernel32 = getattr(ctypes, "windll").kernel32  # noqa: B009 - Windows only
    n = kernel32.GetShortPathNameW(str(path), buf, len(buf))
    short = buf.value if n else None
    return short if short and short != str(path) else None


@pytest.mark.skipif(sys.platform != "win32", reason="8.3 short names")
def test_8dot3_short_names_are_the_same_folder(tmp_path: Path) -> None:
    root = tmp_path / "a long allowed folder"
    outside = tmp_path / "a long outside folder"
    root.mkdir()
    outside.mkdir()
    short_root, short_outside = _short_name(root), _short_name(outside)
    if short_root is None or short_outside is None:
        pytest.skip("8.3 short names are disabled on this volume")
    rule = PathRule(argument="path", allowed_dirs=[root])
    assert check_path(rule, short_root + "\\x.txt") is None
    assert check_path(rule, short_outside + "\\x.txt") is not None
    by_short = PathRule(argument="path", allowed_dirs=[Path(short_root)])
    assert check_path(by_short, str(root / "x.txt")) is None
