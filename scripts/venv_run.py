"""Run a tool from the project's .venv, whatever interpreter launched this script.

Git hooks do not activate the virtual environment, so a plain ``ruff`` or
``python -m mypy`` in a pre-commit hook would silently pick up a global copy
(or fail). This shim uses only the standard library, finds ``.venv`` next to
the repo root, and runs the pinned tool from there. If ``.venv`` is missing it
fails loudly instead of falling back to anything global.

Usage: python scripts/venv_run.py <tool> [args...]
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / ".venv" / ("Scripts" if sys.platform == "win32" else "bin")


def main(argv: list[str]) -> int:
    if not argv:
        sys.stderr.write("usage: venv_run.py <tool> [args...]\n")
        return 2
    tool, *args = argv
    exe = BIN / (f"{tool}.exe" if sys.platform == "win32" else tool)
    if not exe.is_file():
        sys.stderr.write(f"{exe} not found. Run `make setup` (or .\\make.ps1 setup) first.\n")
        return 1
    return subprocess.run([str(exe), *args], check=False).returncode  # noqa: S603


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
