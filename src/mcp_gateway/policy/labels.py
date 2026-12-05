"""Information-flow labels: what a session has already seen (roadmap 2.1).

The reasoning is in ``docs/design/taint.md``. In short:

* a label's **sources** say which calls (or resource reads) put it on a session:
  a path argument whose file or folder names match, a SQL statement that reads
  a listed table, a resource of a server, or every call to a tool;
* the label is added when downstream output for that call may reach the agent
  (:data:`ANSWERED`), never for a call that was denied or did not run;
* rules with ``blocked_after`` / ``approval_after`` deny or escalate calls in a
  session that holds one of their labels (checked in
  :meth:`~mcp_gateway.policy.engine.PolicyEngine.evaluate`).

When a source cannot decide (an argument of the wrong type, a path it cannot
resolve, SQL it cannot parse), the call carries the label: an extra label is
the safe mistake.

The :class:`LabelStore` lives outside the immutable engine, like the rate
limiter, so policy reloads never clear labels. It never evicts a held label:
dropping one would lift a block.
"""

from __future__ import annotations

import fnmatch
import os
import re
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import sqlglot
from sqlglot import exp

from mcp_gateway.policy.models import LabelSource, PathSource, PolicyConfig, SqlSource
from mcp_gateway.safe_regex import RegexTimeoutError, fullmatch
from mcp_gateway.sanitize import clean_text

Clock = Callable[[], float]

ANSWERED = frozenset({"ok", "tool_error", "result_blocked", "downstream_error"})
"""Call outcomes after which downstream text may have reached the agent (a result,
a tool error, a withheld result, a downstream error message). Only these add labels."""

MAX_SCOPES = 10_000
"""How many sessions the store holds labels for. Held labels are never evicted; a
source call from a session the store does not know yet is denied once it is full."""
MAX_DETAIL_CHARS = 120
MAX_PATH_CHARS = 4096
MAX_PATHS = 1000
MAX_SQL_CHARS = 100_000
URI_PATTERN_SECONDS = 0.1
_WINDOWS = os.name == "nt"
_SEGMENTS = re.compile(r"[\\/]+")


@dataclass(frozen=True)
class LabelHit:
    """One label a call would put on its session, and the read that earns it."""

    label: str
    detail: str
    """What the call did, in words: ``read '.env' with files.read_text_file``."""


@dataclass(frozen=True)
class HeldLabel:
    """A label a session holds: the first read that earned it, and how many since."""

    label: str
    detail: str
    tool: str | None
    correlation_id: str | None
    at: float | None
    """Wall-clock time of the first read (``None``: assumed, in policy test/explain)."""
    count: int = 1
    expires_at: float | None = None
    """Monotonic deadline, or ``None`` for never."""
    expires_wall: float | None = None

    def describe(self) -> str:
        """``read '.env' with files.read_text_file at 10:42:07 UTC (label 'secret')``."""
        if self.at is None:
            return self.detail
        later = self.count - 1
        more = f", and {later} later read{'s' if later != 1 else ''}" if later else ""
        return f"{self.detail} at {format_time(self.at)} (label {self.label!r}{more})"

    def until(self) -> str:
        """How long a block lasts, for messages."""
        if self.expires_wall is None:
            return "for the rest of this session"
        return f"until {format_time(self.expires_wall)}"

    def source_record(self) -> dict[str, Any]:
        """The read behind a denial, for the audit entry (``label_source``)."""
        return {
            "correlation_id": self.correlation_id,
            "tool": self.tool,
            "detail": self.detail,
            "at": None if self.at is None else _iso(self.at),
        }


def assumed(label: str) -> HeldLabel:
    """A label a policy test or ``policy explain --label`` says the session holds."""
    return HeldLabel(label, f"is assumed to hold label {label!r}", None, None, None)


def format_time(wall: float) -> str:
    """``10:42:07 UTC`` today, ``2026-12-05 10:42:07 UTC`` on another day."""
    when = time.gmtime(wall)
    today = time.gmtime()
    if when[:3] == today[:3]:
        return time.strftime("%H:%M:%S UTC", when)
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", when)


def _iso(wall: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(wall))


# --------------------------------------------------------------------------- #
# The store
# --------------------------------------------------------------------------- #
class LabelStore:
    """Labels per scope (a stdio gateway process, or an HTTP principal). Thread-safe."""

    def __init__(
        self,
        *,
        clock: Clock = time.monotonic,
        wall_clock: Clock = time.time,
        max_scopes: int = MAX_SCOPES,
    ) -> None:
        self._clock = clock
        self._wall = wall_clock
        self._max = max_scopes
        self._held: dict[str, dict[str, HeldLabel]] = {}
        self._lock = threading.Lock()

    def held(self, scope: str) -> dict[str, HeldLabel]:
        """The labels ``scope`` holds now (expired ones are dropped)."""
        now = self._clock()
        with self._lock:
            labels = self._held.get(scope)
            if not labels:
                return {}
            for name in [n for n, h in labels.items() if _expired(h, now)]:
                del labels[name]
            return dict(labels)

    def admits(self, scope: str) -> bool:
        """Whether labels can be recorded for ``scope``: it holds some already, or
        the store has room for one more session."""
        with self._lock:
            return scope in self._held or len(self._held) < self._max

    def add(
        self,
        scope: str,
        hits: Sequence[LabelHit],
        *,
        tool: str | None,
        correlation_id: str | None,
        expires: Mapping[str, float | None] | None = None,
    ) -> list[str]:
        """Put ``hits`` on ``scope``; returns the label names, in order, once each.

        Never refuses (the caller checked :meth:`admits` before forwarding, and a
        label for data the agent already has must be kept). A label held already
        keeps its first read and counts this one; one with an expiry is renewed.
        """
        now, wall = self._clock(), self._wall()
        names: list[str] = []
        with self._lock:
            labels = self._held.setdefault(scope, {})
            for hit in hits:
                if hit.label in names:
                    continue
                names.append(hit.label)
                ttl = (expires or {}).get(hit.label)
                deadline = None if ttl is None else now + ttl
                wall_deadline = None if ttl is None else wall + ttl
                old = labels.get(hit.label)
                if old is None or _expired(old, now):
                    labels[hit.label] = HeldLabel(
                        hit.label,
                        hit.detail,
                        tool,
                        correlation_id,
                        wall,
                        1,
                        deadline,
                        wall_deadline,
                    )
                    continue
                keep = old.expires_at is None or deadline is None
                labels[hit.label] = replace(
                    old,
                    count=old.count + 1,
                    expires_at=None if keep else max(old.expires_at or 0.0, deadline or 0.0),
                    expires_wall=None
                    if keep
                    else max(old.expires_wall or 0.0, wall_deadline or 0.0),
                )
        return names

    def assume(self, scope: str, labels: Iterable[str]) -> None:
        """Hold ``labels`` without a read (policy test and ``policy explain --label``)."""
        with self._lock:
            held = self._held.setdefault(scope, {})
            for name in labels:
                held.setdefault(name, assumed(name))

    def names_in_use(self) -> set[str]:
        """Every label some session holds (to report labels a reloaded policy dropped)."""
        now = self._clock()
        with self._lock:
            return {
                name
                for labels in self._held.values()
                for name, held in labels.items()
                if not _expired(held, now)
            }


def _expired(held: HeldLabel, now: float) -> bool:
    return held.expires_at is not None and now >= held.expires_at


# --------------------------------------------------------------------------- #
# Sources
# --------------------------------------------------------------------------- #
def source_hits(config: PolicyConfig, tool: str, arguments: Mapping[str, Any]) -> list[LabelHit]:
    """The labels a call to ``tool`` with ``arguments`` puts on its session if it runs.

    A pure function of the policy and the call, so it is worked out before the call
    is forwarded. It may raise on a bug; callers deny the call then.
    """
    hits: list[LabelHit] = []
    for name, label in config.labels.items():
        for source in label.sources:
            if not source.covers(tool):
                continue
            detail = _tool_source_detail(source, tool, arguments)
            if detail is not None:
                hits.append(LabelHit(name, detail))
                break
    return hits


def resource_hits(config: PolicyConfig, server: str, uri: str) -> list[LabelHit]:
    """The labels a ``resources/read`` of ``uri`` (the server's own URI) puts on the session."""
    hits: list[LabelHit] = []
    for name, label in config.labels.items():
        for source in label.sources:
            if source.resource != server:
                continue
            detail = _resource_detail(source, uri)
            if detail is not None:
                hits.append(LabelHit(name, detail))
                break
    return hits


def expiries(config: PolicyConfig) -> dict[str, float | None]:
    return {name: label.expires_after_seconds for name, label in config.labels.items()}


def shown(value: str) -> str:
    """A value quoted in a message: escapes and hidden characters removed, cut short."""
    text = clean_text(value)
    if len(text) > MAX_DETAIL_CHARS:
        text = text[: MAX_DETAIL_CHARS - 3] + "..."
    return repr(text)


def _undecidable(tool: str, what: str) -> str:
    return f"called {tool} with {what} the gateway could not check (labelled to be safe)"


def _tool_source_detail(source: LabelSource, tool: str, arguments: Mapping[str, Any]) -> str | None:
    if source.paths is not None:
        return _path_detail(source.paths, tool, arguments)
    if source.sql is not None:
        return _sql_detail(source.sql, tool, arguments)
    return f"called {tool}"


def _path_detail(spec: PathSource, tool: str, arguments: Mapping[str, Any]) -> str | None:
    value = arguments.get(spec.argument)
    if isinstance(value, str):
        values = [value]
    elif (
        isinstance(value, list)
        and 0 < len(value) <= MAX_PATHS
        and all(isinstance(v, str) for v in value)
    ):
        values = value
    else:
        return _undecidable(tool, f"a {spec.argument!r} argument")
    assert spec.relative_to is not None  # noqa: S101 - filled in by PolicyConfig
    matched: list[str] = []
    for item in values:
        hit = _path_matches(item, spec.relative_to, spec.names)
        if hit is None:
            return _undecidable(tool, "a path")
        if hit:
            matched.append(item)
    if not matched:
        return None
    more = f" (and {len(matched) - 1} more)" if len(matched) > 1 else ""
    return f"read {shown(matched[0])}{more} with {tool}"


def _path_matches(value: str, base: Path, patterns: Sequence[str]) -> bool | None:
    """Whether a name on the way to ``value`` matches; ``None`` if that cannot be told.

    The names are those written (split on ``/`` and ``\\``, also with trailing dots
    and spaces and alternate data streams removed, as Windows would), the same for
    the NFKC form, and every name of the real path after symlinks and junctions,
    from the root down. More names only ever mean more labels.
    """
    if not value or len(value) > MAX_PATH_CHARS:
        return None
    if any(unicodedata.category(ch) in {"Cc", "Cf"} for ch in value):
        return None  # a server that strips control or format characters opens another name
    readings = dict.fromkeys((value, unicodedata.normalize("NFKC", value)))
    if not _WINDOWS:
        readings |= dict.fromkeys(r.replace("\\", "/") for r in tuple(readings))
    names: list[str] = []
    for reading in readings:
        for segment in _SEGMENTS.split(reading):
            if segment:
                names += [segment, segment.rstrip(". "), segment.split(":", 1)[0]]
        candidate = Path(reading)
        if not candidate.is_absolute():
            candidate = base / candidate
        try:
            real = os.path.realpath(candidate)
        except (OSError, ValueError):
            return None
        names += list(Path(real).parts)
    lowered = [p.lower() for p in patterns]
    return any(
        name and fnmatch.fnmatchcase(name.lower(), pattern) for name in names for pattern in lowered
    )


def _sql_detail(spec: SqlSource, tool: str, arguments: Mapping[str, Any]) -> str | None:
    value = arguments.get(spec.argument or "sql")
    if not isinstance(value, str) or len(value) > MAX_SQL_CHARS:
        return _undecidable(tool, "SQL")
    try:
        statements = sqlglot.parse(value, read=spec.dialect)
        tables = [
            table.name
            for statement in statements
            if statement is not None
            for table in statement.find_all(exp.Table)
        ]
    except RecursionError:
        return _undecidable(tool, "SQL")
    except Exception:  # whatever the parser raises, the label is added
        return _undecidable(tool, "SQL")
    wanted = {t.lower() for t in spec.tables}
    for table in tables:
        if table.lower() in wanted:
            return f"queried table {shown(table)} with {tool}"
    return None


def _resource_detail(source: LabelSource, uri: str) -> str | None:
    if source.uris is None:
        return f"read resource {shown(uri)}"
    try:
        if any(fullmatch(p, uri, URI_PATTERN_SECONDS) for p in source.uris):
            return f"read resource {shown(uri)}"
    except RegexTimeoutError:
        return f"read resource {shown(uri)} (its URI could not be checked; labelled to be safe)"
    return None
