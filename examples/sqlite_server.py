"""Example downstream MCP server backed by SQLite, used for SQL-policy testing.

``run_query`` deliberately executes **any single SQL statement**, including
writes. That is the point: it gives the gateway's SQL rule something
real to protect. Do not point it at a database you care about. In production the
database should also use a read-only role; the gateway is one layer, not the
only one.

The database lives at ``$SQLITE_DB_PATH`` (default:
``<project>/.cache/examples/example.db``) and is seeded with sample data on
first start.

Run over stdio (default) or Streamable HTTP::

    python examples/sqlite_server.py
    python examples/sqlite_server.py --http --port 8002
"""

from __future__ import annotations

import argparse
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel

DEFAULT_DB = Path(__file__).resolve().parents[1] / ".cache" / "examples" / "example.db"
MAX_ROWS_LIMIT = 1000
MAX_TITLE_LEN = 200
MAX_BODY_LEN = 10_000

mcp = MCPServer(
    name="sqlite",
    instructions="A small sample database with customers, orders and notes.",
)

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True)

SEED_SQL = """
CREATE TABLE customers (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    city  TEXT NOT NULL
);
CREATE TABLE orders (
    id          INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    item        TEXT NOT NULL,
    amount      REAL NOT NULL
);
CREATE TABLE notes (
    id         INTEGER PRIMARY KEY,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
INSERT INTO customers (name, email, city) VALUES
    ('Asha Rao',     'asha@example.com',   'Bengaluru'),
    ('Ben Carter',   'ben@example.com',    'London'),
    ('Chloe Martin', 'chloe@example.com',  'Paris'),
    ('Daichi Sato',  'daichi@example.com', 'Tokyo');
INSERT INTO orders (customer_id, item, amount) VALUES
    (1, 'keyboard', 49.0), (1, 'monitor', 199.0), (2, 'mouse', 19.5),
    (3, 'laptop stand', 35.0), (4, 'headphones', 89.0);
INSERT INTO notes (title, body, created_at) VALUES
    ('welcome', 'This database is sample data for the MCP gateway.', '2026-01-01T00:00:00+00:00');
"""


class Column(BaseModel):
    name: str
    type: str
    not_null: bool
    primary_key: bool


class QueryResult(BaseModel):
    columns: list[str]
    rows: list[list[Any]]
    row_count: int
    truncated: bool
    rows_affected: int | None = None


class Note(BaseModel):
    id: int
    title: str
    body: str
    created_at: str


class DeleteResult(BaseModel):
    deleted: bool


def db_path() -> Path:
    raw = os.environ.get("SQLITE_DB_PATH")
    return Path(raw).resolve() if raw else DEFAULT_DB


def connect() -> sqlite3.Connection:
    """Open a fresh connection per call (tools run in worker threads)."""
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fresh = not path.exists()
    conn = sqlite3.connect(path)
    if fresh:
        conn.executescript(SEED_SQL)
        conn.commit()
    return conn


def _tables(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
        "ORDER BY name"
    ).fetchall()
    return [str(r[0]) for r in rows]


@mcp.tool(annotations=READ_ONLY)
def list_tables() -> list[str]:
    """List the tables in the database."""
    with closing(connect()) as conn:
        return _tables(conn)


@mcp.tool(annotations=READ_ONLY)
def describe_table(table: str) -> list[Column]:
    """Describe a table's columns: name, type, NOT NULL and primary-key flags."""
    with closing(connect()) as conn:
        if table not in _tables(conn):
            raise ToolError(f"unknown table: {table!r}")
        # `table` is checked against the real table list above, so quoting it is safe.
        rows = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    return [Column(name=r[1], type=r[2], not_null=bool(r[3]), primary_key=bool(r[5])) for r in rows]


@mcp.tool(annotations=ToolAnnotations(destructive_hint=True))
def run_query(sql: str, max_rows: int = 100) -> QueryResult:
    """Run one SQL statement against the database and return the result rows.

    Any statement is executed, including INSERT, UPDATE and DELETE; the
    gateway's policy decides which statements are allowed through.
    """
    if not 1 <= max_rows <= MAX_ROWS_LIMIT:
        raise ToolError(f"max_rows must be between 1 and {MAX_ROWS_LIMIT}")
    with closing(connect()) as conn:
        try:
            cur = conn.execute(sql)
        except (sqlite3.Error, sqlite3.Warning) as exc:
            # sqlite3 refuses multiple statements in execute() ("one statement at a time").
            raise ToolError(f"SQL error: {exc}") from exc
        if cur.description is None:
            conn.commit()
            return QueryResult(
                columns=[], rows=[], row_count=0, truncated=False, rows_affected=cur.rowcount
            )
        columns = [d[0] for d in cur.description]
        fetched = cur.fetchmany(max_rows + 1)
    truncated = len(fetched) > max_rows
    rows = [list(r) for r in fetched[:max_rows]]
    return QueryResult(columns=columns, rows=rows, row_count=len(rows), truncated=truncated)


@mcp.tool(annotations=ToolAnnotations(destructive_hint=False))
def add_note(title: str, body: str) -> Note:
    """Add a note to the notes table (a write)."""
    if not title.strip() or len(title) > MAX_TITLE_LEN:
        raise ToolError(f"title must be 1 to {MAX_TITLE_LEN} characters")
    if len(body) > MAX_BODY_LEN:
        raise ToolError(f"body must be at most {MAX_BODY_LEN} characters")
    created = datetime.now(UTC).isoformat(timespec="seconds")
    with closing(connect()) as conn:
        cur = conn.execute(
            "INSERT INTO notes (title, body, created_at) VALUES (?, ?, ?)", (title, body, created)
        )
        conn.commit()
        note_id = cur.lastrowid
    if note_id is None:  # pragma: no cover - sqlite always sets it after INSERT
        raise ToolError("insert failed")
    return Note(id=note_id, title=title, body=body, created_at=created)


@mcp.tool(annotations=ToolAnnotations(destructive_hint=True, idempotent_hint=True))
def delete_note(note_id: int) -> DeleteResult:
    """Delete a note by id (a destructive write)."""
    with closing(connect()) as conn:
        cur = conn.execute("DELETE FROM notes WHERE id = ?", (note_id,))
        conn.commit()
    return DeleteResult(deleted=cur.rowcount > 0)


@mcp.resource(
    "sqlite://schema",
    name="schema",
    description="The CREATE statements of every table in the database.",
    mime_type="text/plain",
)
def schema_resource() -> str:
    with closing(connect()) as conn:
        rows = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name"
        ).fetchall()
    return ";\n\n".join(str(r[0]) for r in rows) + ";\n"


@mcp.prompt(name="explore_table", description="Ask the assistant to explain one table.")
def explore_table(table: str) -> str:
    return (
        f"Describe the {table!r} table of the sample database: its columns, what each "
        "one holds, and five example rows (use a read-only SELECT with LIMIT 5)."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--http", action="store_true", help="serve Streamable HTTP, not stdio")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind address")
    parser.add_argument("--port", type=int, default=8002)
    args = parser.parse_args()
    if args.http:
        mcp.run("streamable-http", host=args.host, port=args.port)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
