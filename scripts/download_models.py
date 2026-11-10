"""Download embedding models into the project-local cache (``make models``).

The gateway itself never downloads at runtime (``search.allow_download`` is
off by default), so run this once after cloning, or in the Docker build.

Usage: python scripts/download_models.py [MODEL ...]   (default: the configured model)
"""

from __future__ import annotations

import logging
import sys
import time

from mcp_gateway.config import SearchSettings, model_cache_dir
from mcp_gateway.index import FastEmbedEmbedder
from mcp_gateway.logging_setup import configure_logging

log = logging.getLogger("download_models")


def main(argv: list[str]) -> int:
    configure_logging("INFO")
    models = argv or [SearchSettings().model]
    cache = model_cache_dir()
    for model in models:
        started = time.perf_counter()
        embedder = FastEmbedEmbedder(model, cache, allow_download=True)
        dim = embedder.embed_documents(["warm up"]).shape[1]
        log.info(
            "%s ready in %s (%d dims, %.0fs)", model, cache, dim, time.perf_counter() - started
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
