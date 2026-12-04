"""``mcp-gateway-guard migrate``: bring gateway.yaml and policies.yaml to the current schema.

Both files carry ``version:`` (:data:`~mcp_gateway.config.CONFIG_VERSION`).
A file without one predates versioning and is version 1 in content; migrating
it only writes the number down. Later schema changes add a step to
:data:`STEPS`, which turns version *n* into *n + 1*.

Comments and layout are kept: a step that only needs to add or bump
``version:`` edits that one line of text. A step that restructures data must
re-write the file, and the original is always kept as ``<name>.bak-<time>``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from mcp_gateway.config import CONFIG_VERSION, INLINE_POLICY_KEY, ConfigError

Step = Callable[[dict[str, Any]], dict[str, Any]]

STEPS: dict[int, Step] = {}
"""``STEPS[n]`` turns a version-``n`` document into version ``n + 1``. None yet."""

UNVERSIONED = 1
"""The version of a file with no ``version:`` key (they were written before it existed)."""

_VERSION_LINE = re.compile(r"^version:[^\n]*$", re.MULTILINE)


@dataclass
class Result:
    path: Path
    before: int | None
    """The version the file declared (``None``: no ``version:`` key)."""
    after: int
    changed: bool
    notes: list[str] = field(default_factory=list)
    backup: Path | None = None


def _load(path: Path) -> tuple[str, dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(path, [f"cannot read it: {exc.strerror or exc}"]) from None
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(path, [f"invalid YAML: {exc}"]) from None
    if not isinstance(data, dict):
        raise ConfigError(path, ["the top level must be a mapping"])
    return text, data


def _declared(path: Path, data: Mapping[str, Any], where: str = "") -> int | None:
    version = data.get("version")
    if version is None:
        return None
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ConfigError(path, [f"{where}version: {version!r} is not a schema version"])
    if version > CONFIG_VERSION:
        raise ConfigError(
            path,
            [
                f"{where}version: {version} is newer than this mcp-gateway-guard understands "
                f"({CONFIG_VERSION}); upgrade mcp-gateway-guard instead"
            ],
        )
    return version


def _set_version_text(text: str, version: int) -> str:
    """``text`` with its top-level ``version:`` line set (or added after the header comments)."""
    line = f"version: {version}"
    if _VERSION_LINE.search(text):
        return _VERSION_LINE.sub(line, text, count=1)
    lines = text.splitlines(keepends=True)
    at = 0
    while at < len(lines) and (lines[at].startswith("#") or not lines[at].strip()):
        at += 1
    head = "".join(lines[:at])
    if head and not head.endswith("\n"):
        head += "\n"
    return (
        head
        + line
        + "\n"
        + ("\n" if at < len(lines) and lines[at].strip() else "")
        + "".join(lines[at:])
    )


def _run_steps(data: dict[str, Any], start: int, notes: list[str]) -> dict[str, Any]:
    version = start
    while version < CONFIG_VERSION:
        step = STEPS.get(version)
        if step is None:  # pragma: no cover - a missing step is a bug in this module
            raise RuntimeError(f"no migration from version {version}")
        data = step(data)
        notes.append(f"migrated version {version} to {version + 1}")
        version += 1
    data["version"] = CONFIG_VERSION
    return data


def migrate_file(path: Path, *, dry_run: bool = False) -> Result:
    """Migrate one file (gateway.yaml, with or without a ``policies:`` section, or a policy)."""
    text, data = _load(path)
    before = _declared(path, data)
    section = data.get(INLINE_POLICY_KEY)
    inner = _declared(path, section, f"{INLINE_POLICY_KEY}.") if isinstance(section, dict) else None
    start = before or UNVERSIONED
    notes: list[str] = []
    if before is None:
        notes.append(f"added `version: {CONFIG_VERSION}` (the file had none)")
    structural = start < CONFIG_VERSION or (
        isinstance(section, dict) and (inner or UNVERSIONED) < CONFIG_VERSION
    )
    if structural:
        data = _run_steps(data, start, notes)
        if isinstance(section, dict):
            data[INLINE_POLICY_KEY] = _run_steps(dict(section), inner or UNVERSIONED, notes)
        new_text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
        notes.append("the file was re-written; comments are only in the backup")
    else:
        new_text = _set_version_text(text, CONFIG_VERSION)
    changed = new_text != text
    result = Result(path, before, CONFIG_VERSION, changed, notes)
    if changed and not dry_run:
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        backup = path.with_name(f"{path.name}.bak-{stamp}")
        backup.write_bytes(path.read_bytes())
        path.write_text(new_text, encoding="utf-8")
        result.backup = backup
    return result
