"""SQL rule: parse with sqlglot and allow only the configured statement types.

The dialect is pinned per server (``servers: {db: {sql_dialect: postgres}}`` in
policies.yaml), so every SQL rule for one database parses the way that
database does; see :class:`~mcp_gateway.policy.models.PolicyConfig`.

Two modes. Both check the *root* statement against ``allowed_statements`` and
then walk the *whole tree*, because the root alone is not enough: sqlglot parses
``WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x`` as a ``Select``.

``denylist`` (the default)
    Anything not known to be dangerous passes.
``allowlist``
    SELECT only, and every node of the tree must be a construct known to be
    safe: query structure, operators, literals and side-effect-free functions
    (:mod:`~mcp_gateway.policy.sql_catalog`), plus ``allow_functions``. Anything
    else, including whatever a future sqlglot learns to parse, is denied. The
    denylist still runs first as a backstop.

Rejected in both modes, whatever ``allowed_statements`` says:

* anything that does not tokenize or parse, and anything sqlglot only
  understands as an opaque ``Command`` (``VACUUM``, ``REPLACE INTO``, ``EXPLAIN``);
* more than one statement (``SELECT 1; DROP TABLE t``); a trailing ``;`` is fine;
* comments, unless ``allow_comments`` (they are where tricks like
  ``SELECT 1 /* ; DROP TABLE t */`` hide);
* DDL and session/administration statements (DROP, CREATE, ALTER, PRAGMA,
  ATTACH, SET, GRANT, transactions, ...) and ``SELECT ... INTO``;
* known dangerous functions (``load_extension``, ``pg_read_file``, ``sleep``, ...);
* NUL and other control characters;
* Unicode-escaped identifiers and strings (``U&"..."``): PostgreSQL decodes
  them, so the name the database runs is not the name checked here;
* in T-SQL, an unquoted identifier spelled like a statement keyword
  (``SELECT 1 DELETE FROM t``): SQL Server needs no separator between
  statements, and sqlglot reads the second one's first word as an alias;
* in DuckDB, a table name that is a file or a URL (``FROM 'data.csv'``);
* in Snowflake, a staged file (``FROM @stage/x``) and the ``SYSTEM$`` functions.

This is one layer. sqlglot's grammar is not the database's grammar, so a
parser differential can exist; the database should also use a read-only role.
"""

from __future__ import annotations

import logging
import re
import unicodedata

import sqlglot
from sqlglot import exp
from sqlglot.dialects import Dialect
from sqlglot.errors import SqlglotError

from mcp_gateway.policy.models import SqlRule, SqlStatement
from mcp_gateway.policy.sql_catalog import (
    DANGEROUS_FUNCTIONS,
    DANGEROUS_FUNCTIONS_BY_DIALECT,
    SAFE_ANONYMOUS_FUNCTIONS,
    SAFE_CLASSES,
    TSQL_STATEMENT_WORDS,
)

__all__ = ["DANGEROUS_FUNCTIONS", "check_sql"]

# sqlglot logs "falling back to parsing as a Command" warnings; the rule reports those itself.
logging.getLogger("sqlglot").setLevel(logging.ERROR)

_ROOT_TYPES: dict[SqlStatement, tuple[type[exp.Expression], ...]] = {
    "select": (exp.Select, exp.SetOperation, exp.Subquery, exp.Values),
    "insert": (exp.Insert,),
    "update": (exp.Update,),
    "delete": (exp.Delete,),
}
# A bare VALUES list is a SELECT to the denylist, but not a construct the allowlist knows.
_ALLOWLIST_ROOTS: tuple[type[exp.Expression], ...] = (exp.Select, exp.SetOperation, exp.Subquery)

# Statement nodes that may appear *inside* a tree; each needs its kind to be allowed.
_NESTED_STATEMENTS: dict[type[exp.Expression], SqlStatement] = {
    exp.Insert: "insert",
    exp.Update: "update",
    exp.Delete: "delete",
}

# Never allowed anywhere in the tree.
_ALWAYS_DENIED: tuple[type[exp.Expression], ...] = (
    exp.Command,
    exp.Merge,
    exp.Drop,
    exp.Create,
    exp.Alter,
    exp.Pragma,
    exp.Attach,
    exp.Detach,
    exp.Into,
    exp.Copy,
    exp.TruncateTable,
    exp.Transaction,
    exp.Commit,
    exp.Rollback,
    exp.Set,
    exp.Use,
    exp.Grant,
    exp.Revoke,
    exp.LoadData,
    exp.Cache,
    exp.Uncache,
    exp.Refresh,
    exp.Kill,
    exp.Lock,
    exp.Analyze,
    exp.Execute,
)

# The allowlist as classes. Exact types only (see sql_catalog): a name this sqlglot
# does not have is skipped here and reported by the test suite.
_SAFE_TYPES: frozenset[type[exp.Expression]] = frozenset(
    cls for name in SAFE_CLASSES if isinstance(cls := getattr(exp, name, None), type)
)


# U&"d\0061ta" / U&'...': a Unicode-escaped identifier or string.
_UNICODE_ESCAPED = re.compile(r"(?i)(?<![A-Za-z0-9_])U&\s*[\"']")
# What makes DuckDB treat a table name as a file or URL to read (a replacement scan).
_FILE_LIKE = re.compile(r"[/\\.:*?\[]")


def _dialect_trick(node: exp.Expr, dialect: str) -> str | None:
    """A construct one database reads differently from sqlglot, or ``None``."""
    if dialect == "tsql" and isinstance(node, exp.Identifier):
        name = str(node.name)
        if not node.args.get("quoted") and name.lower() in TSQL_STATEMENT_WORDS:
            return (
                f"{name.upper()} where a name belongs: in T-SQL that starts a second "
                "statement (quote it as [name] if it really is a name)"
            )
    if dialect == "duckdb" and isinstance(node, exp.Table):
        name = str(node.name)
        if _FILE_LIKE.search(name):
            return f"table name {name!r} is a file or URL (DuckDB would read it)"
    if dialect == "snowflake":
        if isinstance(node, exp.Table) and isinstance(node.this, exp.Var | exp.Literal):
            return f"{str(node.this.this)!r} is a staged file, not a table"
        if isinstance(node, exp.Anonymous):
            name = str(node.name).lower()
            if name.startswith("system$") and name != "system$typeof":
                return f"function {name}() is not allowed"
    return None


def _bad_characters(sql: str) -> str | None:
    for ch in sql:
        if ch in "\t\n\r":
            continue
        if unicodedata.category(ch) in ("Cc", "Cf"):
            return f"control or format character U+{ord(ch):04X}"
    return None


def _function_names(node: exp.Func, dialect: str) -> set[str]:
    """Every name the function goes by: sqlglot normalises some (``random()`` is ``Rand``),
    so the deny-list is checked against the canonical name *and* the name as written
    in the database's dialect."""
    if isinstance(node, exp.Anonymous):
        return {str(node.name).lower()}
    names = {node.sql_name().lower(), node.key.lower()}
    try:
        rendered = node.sql(dialect=dialect)
    except SqlglotError:
        return names
    head = rendered.split("(", 1)[0].strip().strip('"`[]').lower()
    if head:
        names.add(head)
    return names


def _not_in_allowlist(node: exp.Expr, rule: SqlRule) -> str | None:
    """Why the allowlist refuses ``node``, or ``None`` if it is a known-safe construct."""
    extra = {f.lower() for f in rule.allow_functions}
    if isinstance(node, exp.Anonymous):
        name = str(node.name).lower()
        if name in SAFE_ANONYMOUS_FUNCTIONS or name in extra:
            return None
        return f"function {name}() is not in the SQL allowlist"
    if type(node) in _SAFE_TYPES:
        return None
    if isinstance(node, exp.Func):
        if _function_names(node, rule.dialect) & extra:
            return None
        return f"function {node.sql_name().lower()}() is not in the SQL allowlist"
    return f"{type(node).__name__} is not in the SQL allowlist"


def check_sql(rule: SqlRule, value: object) -> str | None:
    """``None`` if ``value`` passes ``rule``, else the reason it is denied.

    Never raises. sqlglot can fail on odd input with more than ``SqlglotError``
    (its DuckDB generator raises ``AttributeError`` rendering ``datetime(1)``);
    whatever it raises, the SQL is denied with a reason of its own.
    """
    try:
        return _check_sql(rule, value)
    except RecursionError:
        return "SQL is nested too deeply to check"
    except Exception as exc:  # deny, never crash, on any parser failure
        return f"SQL could not be checked ({type(exc).__name__})"


def _check_sql(rule: SqlRule, value: object) -> str | None:
    if not isinstance(value, str):
        return f"argument {rule.argument!r} must be a string of SQL"
    if len(value) > rule.max_length:
        return f"SQL is longer than {rule.max_length} characters"
    bad = _bad_characters(value)
    if bad:
        return f"SQL contains a {bad}"
    if _UNICODE_ESCAPED.search(value):
        return 'Unicode-escaped identifiers and strings (U&"...") are not allowed'

    dialect = Dialect.get_or_raise(rule.dialect)
    try:
        tokens = dialect.tokenize(value)
    except SqlglotError:
        return "SQL could not be tokenized"
    if not rule.allow_comments and any(t.comments for t in tokens):
        return "SQL comments are not allowed"

    try:
        statements = [s for s in sqlglot.parse(value, read=rule.dialect) if s is not None]
    except SqlglotError:
        return "SQL could not be parsed"
    if not statements:
        return "no SQL statement"
    if len(statements) > 1:
        return "only one SQL statement is allowed"

    root = statements[0]
    allowed = set(rule.allowed_statements)
    roots = (
        _ALLOWLIST_ROOTS
        if rule.mode == "allowlist"
        else tuple(t for kind in allowed for t in _ROOT_TYPES[kind])
    )
    if not isinstance(root, roots):
        return (
            f"{type(root).__name__.upper()} statements are not allowed "
            f"(allowed: {', '.join(sorted(allowed))})"
        )

    denied_functions = (
        DANGEROUS_FUNCTIONS
        | DANGEROUS_FUNCTIONS_BY_DIALECT.get(rule.dialect, frozenset())
        | {f.lower() for f in rule.deny_functions}
    )
    for node in root.walk():
        # The denylist, in both modes.
        if isinstance(node, _ALWAYS_DENIED):
            return f"{type(node).__name__.upper()} is not allowed in SQL"
        trick = _dialect_trick(node, rule.dialect)
        if trick:
            return trick
        kind = next((k for t, k in _NESTED_STATEMENTS.items() if isinstance(node, t)), None)
        if kind is not None and kind not in allowed:
            return f"a nested {kind.upper()} is not allowed"
        if isinstance(node, exp.Func):
            hit = sorted(_function_names(node, rule.dialect) & denied_functions)
            if hit:
                return f"function {hit[0]}() is not allowed"
        # Then, in allowlist mode, only what is known to be safe.
        if rule.mode == "allowlist":
            problem = _not_in_allowlist(node, rule)
            if problem:
                return problem
    return None
