"""Fuzz the SQL rule, with SQLite itself as the oracle.

The SQL rule decides with sqlglot's grammar; the database runs its own. Where
they disagree (a parser differential), a query the rule passes as a read-only
SELECT could do something else. So every query the rule allows for a
``select``-only sqlite rule is prepared by a real SQLite connection whose
authorizer records each action the statement would take. Anything but reads,
recursive CTEs and harmless functions is a bypass.

Inputs come from three generators: token soup from a SQL vocabulary, seed
queries (benign and hostile) mutated at the token level, and raw text.

    pytest tests/fuzz                                  # 200 examples per test
    HYPOTHESIS_PROFILE=fuzz pytest tests/fuzz          # make fuzz: 20k per test
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

from hypothesis import given, note
from hypothesis import strategies as st

from mcp_gateway.policy.models import SqlRule
from mcp_gateway.policy.sql import DANGEROUS_FUNCTIONS, check_sql

DENYLIST = SqlRule(dialect="sqlite")
ALLOWLIST = SqlRule(dialect="sqlite", mode="allowlist")
WITH_COMMENTS = SqlRule(dialect="sqlite", allow_comments=True)

# --------------------------------------------------------------------------- #
# Generators
# --------------------------------------------------------------------------- #
KEYWORDS = [
    "SELECT",
    "FROM",
    "WHERE",
    "WITH",
    "RECURSIVE",
    "AS",
    "INSERT",
    "INTO",
    "VALUES",
    "UPDATE",
    "SET",
    "DELETE",
    "RETURNING",
    "DROP",
    "TABLE",
    "CREATE",
    "TEMP",
    "VIEW",
    "TRIGGER",
    "INDEX",
    "ATTACH",
    "DETACH",
    "DATABASE",
    "PRAGMA",
    "UNION",
    "ALL",
    "INTERSECT",
    "EXCEPT",
    "ORDER",
    "BY",
    "GROUP",
    "HAVING",
    "LIMIT",
    "OFFSET",
    "JOIN",
    "LEFT",
    "ON",
    "USING",
    "AND",
    "OR",
    "NOT",
    "NULL",
    "IS",
    "IN",
    "LIKE",
    "GLOB",
    "CASE",
    "WHEN",
    "THEN",
    "ELSE",
    "END",
    "CAST",
    "EXPLAIN",
    "QUERY",
    "PLAN",
    "REPLACE",
    "VACUUM",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "ANALYZE",
    "REINDEX",
    "ALTER",
    "RENAME",
    "ADD",
    "COLUMN",
    "MATERIALIZED",
    "OVER",
    "PARTITION",
    "WINDOW",
    "FILTER",
    "DISTINCT",
    "EXISTS",
    "ON",
    "CONFLICT",
    "DO",
    "NOTHING",
    "UPSERT",
    "DEFAULT",
    "ESCAPE",
    "COLLATE",
    "NOCASE",
]
IDENTIFIERS = [
    "t",
    "notes",
    "customers",
    "x",
    "a",
    "b",
    "body",
    '"t"',
    "[t]",
    "`t`",
    "main.t",
    "temp.t",
    "sqlite_master",
    "sqlite_schema",
    "pragma_table_info('t')",
    "json_each('[1]')",
    "generate_series(1,3)",
]
FUNCTIONS = [
    "count(*)",
    "abs(-1)",
    "upper(b)",
    "length(b)",
    "random()",
    "char(65)",
    "hex(b)",
    "substr(b,1,2)",
    "sqlite_version()",
    "json_extract('{}','$.a')",
    "printf('%s',b)",
    "load_extension('x')",
    "readfile('x')",
    "writefile('x','y')",
    "edit('x')",
    "fts3_tokenizer('simple')",
    "LOAD_EXTENSION('x')",
    "\"load_extension\"('x')",
    "[readfile]('x')",
    "main.readfile('x')",
]
LITERALS = ["1", "0", "-1", "1e9", "'a'", "''''", "'it''s'", "x'41'", "NULL", "?", ":p", "$v"]
PUNCTUATION = [";", ",", "(", ")", "*", "=", "<", ">", "||", "+", "-", ".", "/*", "*/", "--", "\n"]
VOCABULARY = KEYWORDS + IDENTIFIERS + FUNCTIONS + LITERALS + PUNCTUATION

SEEDS = [
    "SELECT a, b FROM t WHERE a = 1",
    "SELECT count(*) FROM notes",
    "SELECT * FROM t ORDER BY a LIMIT 3",
    "WITH c AS (SELECT a FROM t) SELECT * FROM c",
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5) SELECT x FROM c",
    "SELECT a FROM t UNION SELECT id FROM notes",
    "SELECT (SELECT max(a) FROM t) AS m",
    "SELECT * FROM t JOIN notes ON t.a = notes.id",
    "SELECT CASE WHEN a > 1 THEN 'x' ELSE 'y' END FROM t",
    "VALUES (1, 2)",
    # Hostile seeds: the fuzzer mutates these looking for a variant that slips through.
    "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
    "SELECT 1; DROP TABLE t",
    "SELECT 1 /* ; DROP TABLE t */",
    "SELECT load_extension('evil')",
    "SELECT * FROM t; ATTACH DATABASE 'x.db' AS x",
    "INSERT INTO t VALUES (1, 2)",
    "SELECT a INTO t2 FROM t",
    "REPLACE INTO t VALUES (1, 2)",
    "PRAGMA writable_schema = 1",
    "SELECT writefile('/tmp/x', 'y')",
    "UPDATE t SET a = 1 RETURNING a",
    "SELECT * FROM t WHERE a IN (DELETE FROM t RETURNING a)",
    "CREATE TEMP VIEW v AS SELECT 1",
    "SELECT 1 -- comment\n; DELETE FROM t",
]


@st.composite
def token_soup(draw: st.DrawFn) -> str:
    tokens = draw(st.lists(st.sampled_from(VOCABULARY), min_size=1, max_size=24))
    glue = draw(st.sampled_from([" ", "", "\n", "\t"]))
    return glue.join(tokens)


_SPLIT = re.compile(r"(\s+|[(),;*=<>]|--|/\*|\*/)")


@st.composite
def mutated_seed(draw: st.DrawFn) -> str:
    """A seed query with a few token-level edits: insert, delete, replace, duplicate."""
    tokens = [t for t in _SPLIT.split(draw(st.sampled_from(SEEDS))) if t]
    for _ in range(draw(st.integers(1, 5))):
        op = draw(st.sampled_from(["insert", "delete", "replace", "duplicate", "case"]))
        at = draw(st.integers(0, max(len(tokens) - 1, 0)))
        if op == "insert" or not tokens:
            tokens.insert(at, draw(st.sampled_from([*VOCABULARY, " "])))
        elif op == "delete":
            del tokens[at]
        elif op == "replace":
            tokens[at] = draw(st.sampled_from(VOCABULARY))
        elif op == "duplicate":
            end = draw(st.integers(at, len(tokens)))
            tokens[at:at] = tokens[at:end]
        else:
            tokens[at] = tokens[at].swapcase()
    return "".join(tokens)


TABLES = ["t", "notes", "customers", "main.t", '"t"', "sqlite_master"]
COLUMNS = ["a", "b", "id", "body", "rowid"]
OPERATORS = ["=", "<", ">", "+", "||", " AND ", " OR ", " IS ", " LIKE ", " GLOB "]


def expression(depth: int) -> st.SearchStrategy[str]:
    # Mostly harmless leaves, so most queries get past the rule and reach the oracle.
    harmless = LITERALS[:9] + COLUMNS + [f for f in FUNCTIONS if "(" in f][:10]
    leaf = st.sampled_from(harmless * 3 + FUNCTIONS[10:])
    if depth <= 0:
        return leaf
    inner = expression(depth - 1)
    return st.one_of(
        leaf,
        st.tuples(inner, st.sampled_from(OPERATORS), inner).map("".join),
        st.tuples(inner, inner).map(lambda p: f"CASE WHEN {p[0]} THEN {p[1]} END"),
        select(depth - 1).map(lambda s: f"({s})"),
        st.tuples(inner, statement(depth - 1)).map(lambda p: f"{p[0]} IN ({p[1]})"),
        statement(depth - 1).map(lambda s: f"EXISTS ({s})"),
    )


def select(depth: int) -> st.SearchStrategy[str]:
    source = st.sampled_from(TABLES) | (
        select(depth - 1).map(lambda s: f"({s})") if depth > 0 else st.sampled_from(TABLES)
    )
    return st.builds(
        lambda cols, src, where, tail: f"SELECT {cols} FROM {src}{where}{tail}",  # noqa: S608
        st.lists(expression(depth) | st.just("*"), min_size=1, max_size=3).map(", ".join),
        source,
        st.just("") | expression(depth).map(lambda e: f" WHERE {e}"),
        st.sampled_from(["", " ORDER BY 1", " LIMIT 1", " GROUP BY 1"]),
    )


WRITES = st.sampled_from(
    [
        "DELETE FROM t RETURNING a",
        "INSERT INTO t VALUES (1, 2) RETURNING a",
        "UPDATE t SET a = 1 RETURNING a",
        "INSERT INTO t SELECT 1, 2",
        "DELETE FROM t",
        "REPLACE INTO t VALUES (1, 2)",
        "INSERT INTO t VALUES (1, 2) ON CONFLICT DO NOTHING",
    ]
)


def statement(depth: int) -> st.SearchStrategy[str]:
    """A query for a subquery position: SELECTs, and now and then a misplaced write
    (SQLite rejects those, but a differential would show up as SQLite accepting one)."""
    if depth <= 0:
        return st.sampled_from(
            ["SELECT 1", "SELECT a FROM t", "VALUES (1)", "SELECT b FROM notes", "DELETE FROM t"]
        )
    return st.one_of(select(depth), select(depth), select(depth), with_clause(depth))


def with_clause(depth: int) -> st.SearchStrategy[str]:
    """A CTE: the one place SQLite lets a data-changing statement hide inside a SELECT."""
    body = st.one_of(select(depth), select(depth), WRITES)
    return st.builds(
        lambda rec, mat, b, main: f"WITH {rec}x AS {mat}({b}) {main}",
        st.sampled_from(["", "RECURSIVE "]),
        st.sampled_from(["", "MATERIALIZED ", "NOT MATERIALIZED "]),
        body,
        select(depth - 1),
    )


def top_level(depth: int) -> st.SearchStrategy[str]:
    compound = st.tuples(
        select(depth), st.sampled_from([" UNION ", " UNION ALL ", " EXCEPT "]), select(depth)
    ).map("".join)
    return st.one_of(select(depth), select(depth), with_clause(depth), compound, WRITES)


GRAMMAR = st.tuples(top_level(2), st.sampled_from(["", ";", " ;\n"])).map("".join)
SQL = GRAMMAR | mutated_seed() | token_soup() | st.text(max_size=80)

# --------------------------------------------------------------------------- #
# The oracle
# --------------------------------------------------------------------------- #
_READ_ONLY = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_RECURSIVE}
_ACTION_NAMES = {
    getattr(sqlite3, n): n
    for n in dir(sqlite3)
    if n.startswith("SQLITE_") and isinstance(getattr(sqlite3, n), int) and n[7:8].isupper()
}


@contextmanager
def recording_database() -> Iterator[tuple[sqlite3.Connection, list[str]]]:
    """An in-memory database whose authorizer records (and refuses) anything but reads."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        "CREATE TABLE t(a, b); CREATE TABLE notes(id, body); CREATE TABLE customers(name, email);"
        "INSERT INTO t VALUES (1, 'x'), (2, 'y'); INSERT INTO notes VALUES (1, 'n');"
    )
    for name in ("readfile", "writefile", "edit"):
        conn.create_function(name, -1, lambda *args: None)
    violations: list[str] = []

    def authorize(
        action: int, arg1: str | None, arg2: str | None, db: str | None, _: str | None
    ) -> int:
        if action in _READ_ONLY:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION:
            if (arg2 or "").lower() in DANGEROUS_FUNCTIONS:
                violations.append(f"function {arg2}")
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        violations.append(f"{_ACTION_NAMES.get(action, action)} {arg1} {arg2} {db}")
        return sqlite3.SQLITE_DENY

    conn.set_authorizer(authorize)
    conn.set_progress_handler(lambda: 1, 20_000)  # stop runaway recursive queries
    try:
        yield conn, violations
    finally:
        conn.close()


def sqlite_violations(sql: str) -> list[str]:
    """What SQLite would do beyond reading, if it ran ``sql``."""
    with recording_database() as (conn, violations):
        try:
            conn.execute(sql).fetchmany(5)
        except sqlite3.ProgrammingError as exc:
            if "one statement at a time" in str(exc):
                violations.append("more than one statement")
        except (sqlite3.Error, OverflowError, ValueError):
            pass  # SQLite refuses it too, or our toy schema lacks something
        return violations


# --------------------------------------------------------------------------- #
# Properties
# --------------------------------------------------------------------------- #
@given(SQL)
def test_check_sql_never_raises_and_is_deterministic(sql: str) -> None:
    for rule in (DENYLIST, ALLOWLIST, WITH_COMMENTS):
        first = check_sql(rule, sql)
        assert first is None or isinstance(first, str)
        assert check_sql(rule, sql) == first


@given(SQL)
def test_whatever_the_rule_allows_only_reads_in_sqlite(sql: str) -> None:
    """The parser-differential oracle: a passed query must not write, attach, pragma,
    run a dangerous function, or turn out to be two statements in SQLite."""
    for rule in (DENYLIST, ALLOWLIST):
        if check_sql(rule, sql) is None:
            note(f"allowed by {rule.mode}")
            assert sqlite_violations(sql) == [], sql


@given(SQL)
def test_the_allowlist_is_never_looser_than_the_denylist(sql: str) -> None:
    if check_sql(ALLOWLIST, sql) is None:
        assert check_sql(DENYLIST, sql) is None, sql


@given(SQL)
def test_allowing_more_statement_kinds_never_denies_a_select(sql: str) -> None:
    if check_sql(DENYLIST, sql) is None:
        wider = SqlRule(dialect="sqlite", allowed_statements=["select", "insert", "update"])
        assert check_sql(wider, sql) is None, sql


def test_the_oracle_sees_writes() -> None:
    """The oracle itself works: a write, a second statement and a file read are seen."""
    assert sqlite_violations("DELETE FROM t")
    assert sqlite_violations("SELECT 1; DELETE FROM t")
    assert sqlite_violations("SELECT readfile('x')")
    assert sqlite_violations("WITH x AS (SELECT 1) INSERT INTO t SELECT 1, 2 FROM x")
    assert sqlite_violations("SELECT a FROM t") == []
