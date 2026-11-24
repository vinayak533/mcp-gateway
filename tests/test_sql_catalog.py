"""Every entry of the SQL catalog does what it is there for.

The catalog (`policy/sql_catalog.py`) is the SQL rule's knowledge: which
functions are dangerous, which are safe, which T-SQL words start a statement.
Mutation testing showed that an entry could be misspelt (and so silently stop
working) with every other test still passing, and that five allowlist entries
were already dead: this sqlglot parses `char()`, `format()`, `hex()`,
`json_type()` and `split_part()` into classes of their own, so their names
never matched and allowlist mode refused them.
"""

from __future__ import annotations

import pytest
import sqlglot.expressions as exp

from mcp_gateway.policy.models import SqlDialect, SqlRule
from mcp_gateway.policy.sql import check_sql
from mcp_gateway.policy.sql_catalog import (
    DANGEROUS_FUNCTIONS,
    DANGEROUS_FUNCTIONS_BY_DIALECT,
    SAFE_ANONYMOUS_FUNCTIONS,
    SAFE_CLASSES,
    TSQL_STATEMENT_WORDS,
)

DIALECTS: tuple[SqlDialect, ...] = ("sqlite", "postgres", "mysql", "tsql", "duckdb")


@pytest.mark.parametrize("dialect", ["postgres", "sqlite"])
@pytest.mark.parametrize("name", sorted(DANGEROUS_FUNCTIONS))
def test_every_dangerous_function_is_denied_by_name(name: str, dialect: SqlDialect) -> None:
    problem = check_sql(SqlRule(argument="q", dialect=dialect), f"SELECT {name}(1)")
    assert problem == f"function {name}() is not allowed"


@pytest.mark.parametrize(
    ("dialect", "name"),
    [(d, n) for d, names in sorted(DANGEROUS_FUNCTIONS_BY_DIALECT.items()) for n in sorted(names)],
)
def test_every_dialect_specific_dangerous_function_is_denied(
    dialect: SqlDialect, name: str
) -> None:
    problem = check_sql(SqlRule(argument="q", dialect=dialect), f"SELECT {name}(1)")
    assert problem == f"function {name}() is not allowed"


@pytest.mark.parametrize("name", sorted(SAFE_ANONYMOUS_FUNCTIONS))
def test_every_allowlisted_function_is_allowed_in_some_dialect(name: str) -> None:
    allowed = [
        dialect
        for dialect in DIALECTS
        for args in ("1", "'a', 1", "'a', 'b', 1")
        if check_sql(
            SqlRule(argument="q", dialect=dialect, mode="allowlist"), f"SELECT {name}({args})"
        )
        is None
    ]
    assert allowed, f"{name}() is in the allowlist but no dialect allows it"


def test_every_safe_class_exists_in_this_sqlglot() -> None:
    missing = sorted(n for n in SAFE_CLASSES if not isinstance(getattr(exp, n, None), type))
    assert missing == []


@pytest.mark.parametrize("word", sorted(TSQL_STATEMENT_WORDS))
def test_every_tsql_statement_word_used_as_a_bare_alias_is_denied(word: str) -> None:
    """`SELECT a DELETE FROM t` is two T-SQL statements; sqlglot reads one with an alias."""
    query = f"SELECT a {word} FROM t"  # noqa: S608 - the query is the test input
    problem = check_sql(SqlRule(argument="q", dialect="tsql"), query)
    assert problem is not None
    if problem != "SQL could not be parsed":  # some words already stop the parser
        assert word in problem.lower()
