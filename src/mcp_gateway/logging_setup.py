"""Logging configuration.

The gateway speaks MCP over stdio, so **stdout is reserved for protocol
messages**. Anything else written there corrupts the JSON-RPC stream. All
logging therefore goes to stderr (and, later, to a file).
"""

from __future__ import annotations

import logging
import sys
from typing import TextIO

LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"


def configure_logging(level: int | str = logging.INFO, stream: TextIO | None = None) -> None:
    """Send all log records to stderr (or ``stream``), never to stdout.

    ``stream`` exists for tests; production code should leave it as ``None``.
    """
    target = stream if stream is not None else sys.stderr
    if target is sys.stdout:
        raise ValueError("stdout is reserved for MCP protocol messages; log to stderr")

    handler = logging.StreamHandler(target)
    handler.setFormatter(logging.Formatter(LOG_FORMAT))

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)
