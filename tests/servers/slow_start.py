"""Wait, then run a server script in this same process (a server that is slow to start).

Usage: python slow_start.py <seconds> <script.py> [args...]

Stands in for ``npx -y <package>`` on its first run, which downloads the server
before it answers: the gateway must answer its own client meanwhile.
"""

from __future__ import annotations

import runpy
import sys
import time


def main() -> None:
    seconds, script, *rest = sys.argv[1:]
    time.sleep(float(seconds))
    sys.argv = [script, *rest]
    runpy.run_path(script, run_name="__main__")


if __name__ == "__main__":
    main()
