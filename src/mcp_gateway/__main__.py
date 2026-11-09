"""Entry point: ``python -m mcp_gateway`` / ``mcp-gateway``."""

from __future__ import annotations

import logging

from mcp_gateway import __version__
from mcp_gateway.logging_setup import configure_logging

log = logging.getLogger("mcp_gateway")


def main() -> int:
    configure_logging()
    log.info("mcp-gateway %s: server not implemented yet (Phase 6)", __version__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
