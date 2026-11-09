"""Write this process's PID to a file, then run a server script in this same process.

Usage: python pid_wrapper.py <pid_file> <script.py> [args...]

Lets a test kill a real downstream server from outside (the gateway's SDK
client does not expose the subprocess handle).
"""

from __future__ import annotations

import os
import runpy
import sys
from pathlib import Path


def main() -> None:
    pid_file, script, *rest = sys.argv[1:]
    Path(pid_file).write_text(str(os.getpid()), encoding="utf-8")
    sys.argv = [script, *rest]
    runpy.run_path(script, run_name="__main__")


if __name__ == "__main__":
    main()
