"""Path rule: a path argument must resolve to somewhere inside ``allowed_dirs``.

Checks, in order (any failure denies):

1. the value is a non-empty string under :data:`MAX_PATH_LENGTH`, with no NUL,
   control or format characters;
2. no percent-encoding (``%2e%2e%2f``): a server that decodes it would see a
   different path than the one checked;
3. no ``..`` segment, on either ``/`` or ``\\``, also after Unicode NFKC
   normalisation (so fullwidth dots and slashes, U+FF0E and U+FF0F, are caught too);
4. no Windows device names, alternate data streams or UNC prefixes;
5. no leading ``~`` (``~/.ssh``, ``~root``): the check would read it as a folder
   named ``~`` under the base dir, while many servers expand it to a home folder;
6. no segment ending in a dot or a space (``secret.txt.``, ``dir ``) other than
   ``.`` itself: Windows silently strips them, so the name checked is not the
   name opened;
7. ``os.path.realpath`` (which collapses ``..`` and follows symlinks and
   junctions) of the path, resolved against the rule's base dir, is inside one
   of ``allowed_dirs``. Containment is decided by **file identity**: the target,
   or one of its existing parent folders, must be the very same folder (device
   and inode / file ID) as the allowed one. Comparing names would be wrong on
   Windows, where ``normcase`` lowercases (case-sensitive NTFS folders exist)
   and 8.3 short names (``PROGRA~1``) are another spelling of the same folder.
   Only when an allowed folder does not exist is the check by name.

Limit (TOCTOU): the check runs before the downstream server opens the file. A
symlink or junction created or swapped in between (by the downstream server
itself, another tool call running at the same time, or any other process that
can write inside the allowed folder) is not caught here. The downstream server
should confine itself too, opening with ``O_NOFOLLOW`` or re-checking the
opened handle (``examples/file_server.py`` does), and nothing untrusted should
be able to write inside an allowed folder.
"""

from __future__ import annotations

import os
import re
import stat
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


def _stripped_segment(value: str) -> str | None:
    for seg in _SEGMENTS.split(value):
        if seg not in ("", ".") and seg.endswith((".", " ")):
            return f"path segment {seg!r} ends in a dot or a space (Windows would strip it)"
    return None


def _inside_by_name(target: str, directory: str) -> bool:
    try:
        return os.path.commonpath([target, directory]) == directory
    except ValueError:  # different drives on Windows
        return False


def _identity(path: str) -> tuple[int, int] | None:
    """(device, inode / file ID) of an existing folder, else None."""
    try:
        st = Path(path).stat()
    except (OSError, ValueError):
        return None
    if not stat.S_ISDIR(st.st_mode) or (st.st_ino == 0 and st.st_dev == 0):
        return None  # some filesystems report no identity: fall back to names
    return st.st_dev, st.st_ino


def _inside(target: str, directory: str) -> bool:
    """Whether the realpath ``target`` is ``directory`` or inside it."""
    real_dir = os.path.realpath(directory)
    wanted = _identity(real_dir)
    if wanted is None:
        return _inside_by_name(os.path.normcase(target), os.path.normcase(real_dir))
    current = target
    while True:
        if _identity(current) == wanted:
            return True
        parent = str(Path(current).parent)
        if parent == current:
            return False
        current = parent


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
    if normalized.startswith("~"):
        return "'~' (home folder) paths are not allowed"
    stripped = _stripped_segment(normalized)
    if stripped:
        return stripped

    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = rule.base_dir / candidate
    target = os.path.realpath(candidate)
    if any(_inside(target, str(d)) for d in rule.allowed_dirs):
        return None
    return "path is outside the allowed directories"
