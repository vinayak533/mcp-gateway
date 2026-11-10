"""SQL rule: parse with sqlglot and allow only the configured statement types.

The check is an allowlist on the *root* statement plus a denylist walk over
the *whole tree*, because the root alone is not enough: sqlglot parses
``WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x`` as a ``Select``.

Rejected, whatever ``allowed_statements`` says:

* anything that does not tokenize or parse, and anything sqlglot only
  understands as an opaque ``Command`` (``VACUUM``, ``REPLACE INTO``, ``EXPLAIN``);
* more than one statement (``SELECT 1; DROP TABLE t``); a trailing ``;`` is fine;
* comments, unless ``allow_comments`` (they are where tricks like
  ``SELECT 1 /* ; DROP TABLE t */`` hide);
* DDL and session/administration statements (DROP, CREATE, ALTER, PRAGMA,
  ATTACH, SET, GRANT, transactions, ...) and ``SELECT ... INTO``;
* known dangerous functions (``load_extension``, ``pg_read_file``, ``sleep``, ...);
* NUL and other control characters.

This is one layer. sqlglot's grammar is not the database's grammar, so a
parser differential can exist; the database should also use a read-only role.
"""

from __future__ import annotations

import logging
import unicodedata

import sqlglot
from sqlglot import exp
from sqlglot.dialects import Dialect
from sqlglot.errors import SqlglotError

from mcp_gateway.policy.models import SqlRule, SqlStatement

# sqlglot logs "falling back to parsing as a Command" warnings; the rule reports those itself.
logging.getLogger("sqlglot").setLevel(logging.ERROR)

_ROOT_TYPES: dict[SqlStatement, tuple[type[exp.Expression], ...]] = {
    "select": (exp.Select, exp.SetOperation, exp.Subquery, exp.Values),
    "insert": (exp.Insert,),
    "update": (exp.Update,),
    "delete": (exp.Delete,),
}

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

# Functions with side effects outside the query (files, extensions, network, sleeping).
DANGEROUS_FUNCTIONS = frozenset(
    {
        # SQLite
        "load_extension",
        "readfile",
        "writefile",
        "edit",
        "fts3_tokenizer",
        # PostgreSQL
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_stat_file",
        "pg_sleep",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "lo_import",
        "lo_export",
        "dblink",
        "dblink_exec",
        "set_config",
        # MySQL
        "load_file",
        "sleep",
        "benchmark",
        "sys_exec",
        "sys_eval",
        # SQL Server
        "xp_cmdshell",
        "openrowset",
        "opendatasource",
    }
)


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


def check_sql(rule: SqlRule, value: object) -> str | None:
    """``None`` if ``value`` passes ``rule``, else the reason it is denied."""
    if not isinstance(value, str):
        return f"argument {rule.argument!r} must be a string of SQL"
    if len(value) > rule.max_length:
        return f"SQL is longer than {rule.max_length} characters"
    bad = _bad_characters(value)
    if bad:
        return f"SQL contains a {bad}"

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
    if not any(isinstance(root, _ROOT_TYPES[kind]) for kind in allowed):
        return (
            f"{type(root).__name__.upper()} statements are not allowed "
            f"(allowed: {', '.join(sorted(allowed))})"
        )

    denied_functions = DANGEROUS_FUNCTIONS | {f.lower() for f in rule.deny_functions}
    for node in root.walk():
        if isinstance(node, _ALWAYS_DENIED):
            return f"{type(node).__name__.upper()} is not allowed in SQL"
        kind = next((k for t, k in _NESTED_STATEMENTS.items() if isinstance(node, t)), None)
        if kind is not None and kind not in allowed:
            return f"a nested {kind.upper()} is not allowed"
        if isinstance(node, exp.Func):
            hit = sorted(_function_names(node, rule.dialect) & denied_functions)
            if hit:
                return f"function {hit[0]}() is not allowed"
    return None
