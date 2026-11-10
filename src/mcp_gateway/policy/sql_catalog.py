"""What the SQL rule knows about SQL: dangerous functions, and the allowlist.

Pure data (names only), so :mod:`mcp_gateway.policy.models` can validate a
policy against it and :mod:`mcp_gateway.policy.sql` can enforce it without
importing each other.

The allowlist (``sql.mode: allowlist``) names sqlglot expression classes, not
SQL keywords: sqlglot parses each dialect's spelling into one class
(``ifnull``, ``coalesce`` and ``nvl`` are all ``Coalesce``; sqlite ``strftime``,
postgres ``to_char`` and mysql ``date_format`` are all ``TimeToStr``). A node is
allowed only if its class is listed *exactly*, so a subclass a newer sqlglot
adds is denied until someone looks at it. Functions sqlglot does not know at
all parse as ``Anonymous`` and are allowed by name.
"""

from __future__ import annotations

# Functions with side effects outside the query (files, extensions, network,
# sleeping, other sessions). Denied in every mode, and never allowed by
# `allow_functions`.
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

# Query structure, names, literals and operators.
SAFE_STRUCTURE = frozenset(
    {
        "Select",
        "From",
        "Join",
        "Where",
        "Group",
        "Having",
        "Order",
        "Ordered",
        "Limit",
        "Offset",
        "Fetch",
        "Distinct",
        "With",
        "CTE",
        "Union",
        "Intersect",
        "Except",
        "Subquery",
        "Window",
        "WindowSpec",
        "Paren",
        "Tuple",
        "Column",
        "Identifier",
        "Table",
        "TableAlias",
        "Alias",
        "Star",
        "Dot",
        "Literal",
        "Boolean",
        "Null",
        "Placeholder",
        "Parameter",
        "Var",
        "DataType",
        "DataTypeParam",
        "Interval",
        "Escape",
        "And",
        "Or",
        "Not",
        "Xor",
        "EQ",
        "NEQ",
        "NullSafeEQ",
        "NullSafeNEQ",
        "GT",
        "GTE",
        "LT",
        "LTE",
        "Is",
        "In",
        "Between",
        "Like",
        "ILike",
        "Glob",
        "Exists",
        "Any",
        "All",
        "Add",
        "Sub",
        "Mul",
        "Div",
        "IntDiv",
        "Mod",
        "Neg",
        "DPipe",
        "BitwiseAnd",
        "BitwiseOr",
        "BitwiseXor",
        "BitwiseNot",
        "BitwiseLeftShift",
        "BitwiseRightShift",
        "Case",
        "If",
        "Cast",
        "TryCast",
        "Collate",
    }
)

# Side-effect-free functions: aggregates, maths, text, dates, windows, JSON reads.
SAFE_FUNCTION_CLASSES = frozenset(
    {
        # aggregates
        "Count",
        "Sum",
        "Avg",
        "Min",
        "Max",
        "GroupConcat",
        "ArrayAgg",
        "Stddev",
        "StddevPop",
        "StddevSamp",
        "Variance",
        "VariancePop",
        # maths
        "Abs",
        "Round",
        "Floor",
        "Ceil",
        "Sqrt",
        "Pow",
        "Ln",
        "Log",
        "Exp",
        "Sign",
        "Rand",
        # comparison and nulls
        "Coalesce",
        "Nullif",
        "Greatest",
        "Least",
        # text
        "Lower",
        "Upper",
        "Length",
        "Trim",
        "Substring",
        "Replace",
        "Concat",
        "ConcatWs",
        "StrPosition",
        "Left",
        "Right",
        "Pad",
        "Initcap",
        "Reverse",
        # dates and times
        "Date",
        "Time",
        "TimeToStr",
        "StrToTime",
        "StrToDate",
        "TimestampTrunc",
        "DateTrunc",
        "Extract",
        "CurrentDate",
        "CurrentTime",
        "CurrentTimestamp",
        "TsOrDsToTimestamp",
        "TsOrDsToDate",
        "DateAdd",
        "DateSub",
        "DateDiff",
        "UnixToTime",
        "TimeToUnix",
        # types
        "Typeof",
        # windows
        "RowNumber",
        "Rank",
        "DenseRank",
        "PercentRank",
        "CumeDist",
        "Ntile",
        "Lag",
        "Lead",
        "FirstValue",
        "LastValue",
        "NthValue",
        # JSON reads
        "JSONExtract",
        "JSONExtractScalar",
        "JSONPath",
        "JSONPathKey",
        "JSONPathRoot",
        "JSONPathSubscript",
    }
)

# Functions sqlglot parses as `Anonymous` (it has no class for them), by name.
SAFE_ANONYMOUS_FUNCTIONS = frozenset(
    {
        # sqlite
        "datetime",
        "julianday",
        "unixepoch",
        "printf",
        "format",
        "ltrim",
        "rtrim",
        "char",
        "hex",
        "quote",
        "total",
        "likely",
        "unlikely",
        "json_type",
        "json_valid",
        # postgres
        "date_part",
        "char_length",
        "octet_length",
        "split_part",
        "to_date",
        "to_timestamp",
        "age",
        # mysql
        "curdate",
        "curtime",
    }
)

SAFE_CLASSES = SAFE_STRUCTURE | SAFE_FUNCTION_CLASSES
