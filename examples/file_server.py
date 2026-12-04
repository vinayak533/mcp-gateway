"""Example downstream MCP server with file tools, used for path-policy testing.

All paths are relative to a root directory, ``$FILE_SERVER_ROOT`` (default:
``<project>/.cache/examples/files``), which is created and seeded with a
sample file on first start.

The same files are offered as resources (``files://index``, ``files://{name}``).

The server confines itself to that root (it resolves every path and refuses
anything outside it). The gateway's path rule is a second,
independent check in front of it: defence in depth, not a replacement.

Run over stdio (default) or Streamable HTTP::

    python examples/file_server.py
    python examples/file_server.py --http --port 8003
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path, PureWindowsPath
from typing import Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel

DEFAULT_ROOT = Path(__file__).resolve().parents[1] / ".cache" / "examples" / "files"
MAX_READ_BYTES = 1_000_000
MAX_WRITE_BYTES = 1_000_000
MAX_ENTRIES = 500

mcp = MCPServer(
    name="files",
    instructions="Read and write text files inside one sandbox directory.",
)

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True)


class Entry(BaseModel):
    name: str
    kind: Literal["file", "directory"]
    size: int | None


class FileContent(BaseModel):
    path: str
    content: str
    size: int
    truncated: bool


class WriteResult(BaseModel):
    path: str
    bytes_written: int
    created: bool


def root() -> Path:
    raw = os.environ.get("FILE_SERVER_ROOT")
    base = Path(raw) if raw else DEFAULT_ROOT
    if not base.exists():
        base.mkdir(parents=True)
        (base / "hello.txt").write_bytes(b"Hello from the example file server.\n")
    return base.resolve()


def resolve_inside(path: str) -> tuple[Path, Path]:
    """Resolve ``path`` against the root; refuse anything that lands outside it.

    ``Path.resolve`` follows symlinks and collapses ``..``, so both are caught.
    Returns ``(root, resolved_path)``.
    """
    if "\x00" in path:
        raise ToolError("path must not contain NUL bytes")
    # A drive or UNC prefix ("C:/x", "\\host\share") leaves the root on Windows; on
    # POSIX it would be a folder named "C:" inside it. Refuse it everywhere, the same way.
    if PureWindowsPath(path).drive:
        raise ToolError(f"path is outside the server root: {path!r}")
    base = root()
    target = (base / path).resolve()
    if not target.is_relative_to(base):
        raise ToolError(f"path is outside the server root: {path!r}")
    return base, target


def _rel(base: Path, target: Path) -> str:
    return target.relative_to(base).as_posix() or "."


@mcp.tool(annotations=READ_ONLY)
def list_directory(path: str = ".") -> list[Entry]:
    """List files and folders in a directory (relative to the server root)."""
    _, target = resolve_inside(path)
    if not target.is_dir():
        raise ToolError(f"not a directory: {path!r}")
    entries: list[Entry] = []
    for child in sorted(target.iterdir())[:MAX_ENTRIES]:
        is_dir = child.is_dir()
        entries.append(
            Entry(
                name=child.name,
                kind="directory" if is_dir else "file",
                size=None if is_dir else child.stat().st_size,
            )
        )
    return entries


@mcp.tool(annotations=READ_ONLY)
def read_file(path: str, max_bytes: int = 65_536) -> FileContent:
    """Read a UTF-8 text file (relative to the server root)."""
    if not 1 <= max_bytes <= MAX_READ_BYTES:
        raise ToolError(f"max_bytes must be between 1 and {MAX_READ_BYTES}")
    base, target = resolve_inside(path)
    if not target.is_file():
        raise ToolError(f"no such file: {path!r}")
    size = target.stat().st_size
    with target.open("rb") as fh:
        data = fh.read(max_bytes)
    return FileContent(
        path=_rel(base, target),
        content=data.decode("utf-8", errors="replace"),
        size=size,
        truncated=size > max_bytes,
    )


@mcp.tool(annotations=ToolAnnotations(destructive_hint=True))
def write_file(path: str, content: str, overwrite: bool = False) -> WriteResult:
    """Write a UTF-8 text file (relative to the server root).

    Parent folders are created as needed. An existing file is only replaced
    when ``overwrite`` is true.
    """
    data = content.encode("utf-8")
    if len(data) > MAX_WRITE_BYTES:
        raise ToolError(f"content must be at most {MAX_WRITE_BYTES} bytes")
    base, target = resolve_inside(path)
    if target == base or target.is_dir():
        raise ToolError(f"is a directory: {path!r}")
    existed = target.exists()
    if existed and not overwrite:
        raise ToolError(f"file exists (pass overwrite=true to replace it): {path!r}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return WriteResult(path=_rel(base, target), bytes_written=len(data), created=not existed)


# Resources: the same files, for clients that attach files as context
# (resources/list, resources/read). Read-only.
@mcp.resource(
    "files://index",
    name="index",
    description="The files at the top of the sandbox, one per line.",
    mime_type="text/plain",
)
def index_resource() -> str:
    return "\n".join(e.name for e in list_directory(".") if e.kind == "file")


@mcp.resource(
    "files://{name}",
    name="file",
    description="A text file at the top of the sandbox, by name.",
    mime_type="text/plain",
)
def file_resource(name: str) -> str:
    _, target = resolve_inside(name)
    if not target.is_file():
        raise ToolError(f"no such file: {name!r}")
    with target.open("rb") as fh:
        return fh.read(MAX_READ_BYTES).decode("utf-8", errors="replace")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--http", action="store_true", help="serve Streamable HTTP, not stdio")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind address")
    parser.add_argument("--port", type=int, default=8003)
    args = parser.parse_args()
    if args.http:
        mcp.run("streamable-http", host=args.host, port=args.port)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
