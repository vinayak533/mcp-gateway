"""Typed settings.

Phase 0 only fixes where model weights are cached. The full pydantic models for
``config/gateway.yaml`` and ``config/policies.yaml`` arrive in Phase 3.
"""

from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL_CACHE = PROJECT_ROOT / ".cache" / "models"


def model_cache_dir() -> Path:
    """Directory FastEmbed must use for model weights (pass as ``cache_dir=``).

    Honours ``FASTEMBED_CACHE_PATH`` when set, otherwise the project-local
    ``.cache/models``. Relative paths resolve against the project root so the
    result does not depend on the current working directory.
    """
    raw = os.environ.get("FASTEMBED_CACHE_PATH")
    if not raw:
        return DEFAULT_MODEL_CACHE
    path = Path(raw)
    return path if path.is_absolute() else (PROJECT_ROOT / path).resolve()
