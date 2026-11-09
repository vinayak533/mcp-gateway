"""Shared fixtures."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
TEST_SERVERS = Path(__file__).resolve().parent / "servers"


@pytest.fixture
def example_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """Point the example servers at throwaway data (in-process and subprocess)."""
    paths = {
        "SQLITE_DB_PATH": tmp_path / "data" / "example.db",
        "FILE_SERVER_ROOT": tmp_path / "files",
    }
    for key, value in paths.items():
        monkeypatch.setenv(key, str(value))
    return paths


def stdio_server(name: str, script: Path, *args: str, **fields: Any) -> dict[str, Any]:
    """A gateway.yaml server entry that runs ``script`` with this interpreter."""
    return {
        "name": name,
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(script), *args],
        "cwd": str(ROOT),
        **fields,
    }
