"""Path rule: a path argument must resolve to somewhere inside ``allowed_dirs``.

Checks, in order (any failure denies):

1. the value is a non-empty string under :data:`MAX_PATH_LENGTH`, with no NUL,
   control or format characters;
2. no percent-encoding (``%2e%2e%2f``): a server that decodes it would see a
   different path than the one checked;
3. no ``..`` segment, on either ``/`` or ``\\``, also after Unicode NFKC
   normalisation (so fullwidth dots and slashes, U+FF0E and U+FF0F, are caught too);
4. no Windows device names, alternate data streams or UNC prefixes;
5. ``os.path.realpath`` (which collapses ``..`` and follows symlinks) of the
   path, resolved against the rule's base dir, is inside the realpath of one
   of ``allowed_dirs``.

Limit: the check runs before the downstream server touches the file, so a
symlink swapped in between (TOCTOU) is not caught here. The downstream server
should confine itself too (``examples/file_server.py`` does).
"""

from __future__ import annotations

import os
import re
import unicodedata
from pathlib import Path

from mcp_gateway.policy.models import PathRule

MAX_PATH_LENGTH = 4096
_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
_SEGMENTS = re.compile(r"[\\/]+")
_WINDOWS_DEVICES = frozenset(
    {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(10)} | {f"lpt{i}" for i in range(10)}
)


def _bad_characters(value: str) -> str | None:
    for ch in value:
        if unicodedata.category(ch) in ("Cc", "Cf"):
            return f"control or format character U+{ord(ch):04X}"
    return None


def _has_dotdot(value: str) -> bool:
    return any(seg == ".." for seg in _SEGMENTS.split(value))


def _windows_trick(value: str) -> str | None:
    if value.startswith(("\\\\", "//")):
        return "UNC and device paths are not allowed"
    for seg in _SEGMENTS.split(value):
        stem = seg.split(".", 1)[0].rstrip(" ").lower()
        if stem in _WINDOWS_DEVICES:
            return f"device name {seg!r} is not allowed"
    # A colon is only legal as a drive letter ("C:\..."); anywhere else it names an
    # NTFS alternate data stream ("file.txt:hidden").
    rest = value[2:] if re.match(r"^[A-Za-z]:", value) else value
    if ":" in rest:
        return "':' is not allowed in paths (alternate data streams)"
    return None


def _norm(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _inside(target: str, directory: str) -> bool:
    try:
        return os.path.commonpath([target, directory]) == directory
    except ValueError:  # different drives on Windows
        return False


def check_path(rule: PathRule, value: object) -> str | None:
    """``None`` if ``value`` passes ``rule``, else the reason it is denied."""
    if not isinstance(value, str):
        return f"argument {rule.argument!r} must be a path string"
    if not value:
        return "empty path"
    if len(value) > MAX_PATH_LENGTH:
        return f"path is longer than {MAX_PATH_LENGTH} characters"
    bad = _bad_characters(value)
    if bad:
        return f"path contains a {bad}"
    if _PERCENT_ESCAPE.search(value):
        return "percent-encoded characters are not allowed in paths"
    normalized = unicodedata.normalize("NFKC", value)
    if _has_dotdot(value) or _has_dotdot(normalized):
        return "'..' is not allowed in paths"
    trick = _windows_trick(normalized)
    if trick:
        return trick

    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = rule.base_dir / candidate
    target = _norm(str(candidate))
    if any(_inside(target, _norm(str(d))) for d in rule.allowed_dirs):
        return None
    return "path is outside the allowed directories"
