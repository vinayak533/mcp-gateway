"""Phase 2: the example downstream servers behave as documented.

These run each server in-process through the SDK client (fast, no
subprocess). tests/test_downstream.py runs them as real stdio subprocesses.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from mcp import Client

import file_server
import sqlite_server
import weather_server


async def call(server: Any, tool: str, **arguments: Any) -> tuple[bool, Any]:
    async with Client(server.mcp) as client:
        result = await client.call_tool(tool, arguments)
    if result.is_error:
        text = " ".join(getattr(c, "text", "") for c in result.content)
        return True, text
    return False, result.structured_content


async def tool_names(server: Any) -> set[str]:
    async with Client(server.mcp) as client:
        return {t.name for t in (await client.list_tools()).tools}


# --------------------------------------------------------------------------- #
# weather
# --------------------------------------------------------------------------- #
async def test_weather_lists_its_tools() -> None:
    assert await tool_names(weather_server) == {"get_weather", "get_forecast"}


async def test_weather_known_city_is_exact() -> None:
    err, data = await call(weather_server, "get_weather", city="  LONDON ")
    assert not err
    assert data == {
        "city": "London",
        "temperature": 12.0,
        "units": "metric",
        "condition": "rain",
        "humidity_percent": 81,
    }


async def test_weather_imperial_conversion() -> None:
    _, data = await call(weather_server, "get_weather", city="tokyo", units="imperial")
    assert data["temperature"] == pytest.approx(69.8)


async def test_weather_unknown_city_is_deterministic() -> None:
    first = await call(weather_server, "get_weather", city="Reykjavik")
    second = await call(weather_server, "get_weather", city="reykjavik")
    assert first == second


async def test_weather_forecast_days() -> None:
    _, data = await call(weather_server, "get_forecast", city="Paris", days=5)
    assert len(data["days"]) == 5


@pytest.mark.parametrize(
    ("tool", "arguments", "message"),
    [
        ("get_weather", {"city": "   "}, "must not be empty"),
        ("get_weather", {"city": "x" * 81}, "at most 80"),
        ("get_forecast", {"city": "Paris", "days": 8}, "between 1 and 7"),
        ("get_weather", {"city": "Paris", "units": "kelvin"}, ""),
    ],
)
async def test_weather_rejects_bad_input(
    tool: str, arguments: dict[str, Any], message: str
) -> None:
    err, text = await call(weather_server, tool, **arguments)
    assert err
    assert message in text


# --------------------------------------------------------------------------- #
# sqlite
# --------------------------------------------------------------------------- #
@pytest.mark.usefixtures("example_data")
async def test_sqlite_lists_its_tools() -> None:
    assert await tool_names(sqlite_server) == {
        "list_tables",
        "describe_table",
        "run_query",
        "add_note",
        "delete_note",
    }


@pytest.mark.usefixtures("example_data")
async def test_sqlite_seeds_and_lists_tables() -> None:
    _, data = await call(sqlite_server, "list_tables")
    assert data == {"result": ["customers", "notes", "orders"]}


async def test_sqlite_db_location_comes_from_env(example_data: dict[str, Path]) -> None:
    await call(sqlite_server, "list_tables")
    assert example_data["SQLITE_DB_PATH"].is_file()


@pytest.mark.usefixtures("example_data")
async def test_sqlite_describe_table() -> None:
    _, data = await call(sqlite_server, "describe_table", table="customers")
    columns = {c["name"]: c for c in data["result"]}
    assert set(columns) == {"id", "name", "email", "city"}
    assert columns["id"]["primary_key"]


@pytest.mark.usefixtures("example_data")
async def test_sqlite_describe_unknown_table_is_refused() -> None:
    err, text = await call(sqlite_server, "describe_table", table='customers"; DROP TABLE x; --')
    assert err
    assert "unknown table" in text


@pytest.mark.usefixtures("example_data")
async def test_sqlite_select() -> None:
    _, data = await call(sqlite_server, "run_query", sql="SELECT name FROM customers ORDER BY id")
    assert data["columns"] == ["name"]
    assert data["rows"][0] == ["Asha Rao"]
    assert data["row_count"] == 4
    assert not data["truncated"]


@pytest.mark.usefixtures("example_data")
async def test_sqlite_max_rows_truncates() -> None:
    _, data = await call(sqlite_server, "run_query", sql="SELECT * FROM orders", max_rows=2)
    assert data["row_count"] == 2
    assert data["truncated"]


@pytest.mark.usefixtures("example_data")
async def test_sqlite_run_query_is_deliberately_permissive() -> None:
    """run_query executes writes too: it is the gateway's policy that restricts it."""
    _, data = await call(sqlite_server, "run_query", sql="DELETE FROM orders WHERE amount < 40")
    assert data["rows_affected"] == 2


@pytest.mark.usefixtures("example_data")
async def test_sqlite_refuses_multiple_statements() -> None:
    err, text = await call(sqlite_server, "run_query", sql="SELECT 1; DELETE FROM customers")
    assert err
    assert "SQL error" in text
    _, data = await call(sqlite_server, "run_query", sql="SELECT count(*) FROM customers")
    assert data["rows"] == [[4]]


@pytest.mark.usefixtures("example_data")
async def test_sqlite_bad_sql_is_a_tool_error() -> None:
    err, text = await call(sqlite_server, "run_query", sql="SELEC nonsense")
    assert err
    assert "SQL error" in text


@pytest.mark.usefixtures("example_data")
async def test_sqlite_add_and_delete_note() -> None:
    _, note = await call(sqlite_server, "add_note", title="todo", body="write tests")
    assert note["title"] == "todo"
    _, deleted = await call(sqlite_server, "delete_note", note_id=note["id"])
    assert deleted == {"deleted": True}
    _, again = await call(sqlite_server, "delete_note", note_id=note["id"])
    assert again == {"deleted": False}


# --------------------------------------------------------------------------- #
# files
# --------------------------------------------------------------------------- #
@pytest.mark.usefixtures("example_data")
async def test_files_lists_its_tools() -> None:
    assert await tool_names(file_server) == {"list_directory", "read_file", "write_file"}


@pytest.mark.usefixtures("example_data")
async def test_files_seeded_root() -> None:
    _, data = await call(file_server, "list_directory")
    assert data == {"result": [{"name": "hello.txt", "kind": "file", "size": 36}]}
    _, content = await call(file_server, "read_file", path="hello.txt")
    assert content["content"] == "Hello from the example file server.\n"


@pytest.mark.usefixtures("example_data")
async def test_files_write_then_read() -> None:
    _, written = await call(file_server, "write_file", path="sub/dir/a.txt", content="héllo")
    assert written == {"path": "sub/dir/a.txt", "bytes_written": 6, "created": True}
    _, content = await call(file_server, "read_file", path="sub/dir/a.txt")
    assert content["content"] == "héllo"


@pytest.mark.usefixtures("example_data")
async def test_files_no_silent_overwrite() -> None:
    err, text = await call(file_server, "write_file", path="hello.txt", content="x")
    assert err
    assert "file exists" in text
    err, _ = await call(file_server, "write_file", path="hello.txt", content="x", overwrite=True)
    assert not err


@pytest.mark.usefixtures("example_data")
async def test_files_read_truncates() -> None:
    _, content = await call(file_server, "read_file", path="hello.txt", max_bytes=5)
    assert content["content"] == "Hello"
    assert content["truncated"]


@pytest.mark.parametrize(
    "path",
    ["../outside.txt", "sub/../../outside.txt", "/etc/passwd", "C:/Windows/win.ini", "a\x00b"],
)
async def test_files_refuses_paths_outside_root(example_data: dict[str, Path], path: str) -> None:
    outside = example_data["FILE_SERVER_ROOT"].parent / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    for tool, args in (("read_file", {}), ("write_file", {"content": "x", "overwrite": True})):
        err, text = await call(file_server, tool, path=path, **args)
        assert err, (tool, path)
        assert "outside the server root" in text or "NUL" in text or "no such file" in text
    assert outside.read_text(encoding="utf-8") == "secret"


async def test_files_refuses_symlink_escape(example_data: dict[str, Path]) -> None:
    root = example_data["FILE_SERVER_ROOT"]
    await call(file_server, "list_directory")  # seeds the root
    secret = root.parent / "secret.txt"
    secret.write_text("secret", encoding="utf-8")
    try:
        (root / "link.txt").symlink_to(secret)
    except OSError:
        pytest.skip("creating symlinks needs extra privileges on this system")
    err, text = await call(file_server, "read_file", path="link.txt")
    assert err
    assert "outside the server root" in text


def test_agent_flow_report_scores_the_two_step_flow() -> None:
    from agent_flow_report import analyse  # noqa: PLC0415

    entries: list[dict[str, Any]] = [
        {"event": "search", "results": ["weather.get_weather"]},
        {"event": "call", "tool": "weather.get_weather", "status": "ok"},
        {"event": "call", "tool": "sqlite.run_query", "status": "denied"},  # no search first
        {"event": "search", "results": ["sqlite.add_note"]},
        {"event": "call", "tool": "sqlite.add_note", "status": "approval_pending"},
        {"event": "call", "tool": "sqlite.add_note", "status": "ok"},
    ]
    report = analyse(entries)
    assert report.calls == 3
    assert report.searched_first == 2
    assert report.off_flow == ["sqlite.run_query"]
