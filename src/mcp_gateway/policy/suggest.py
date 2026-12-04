"""``mcp-gateway-guard policy suggest``: a draft allowlist learned from the audit log.

It reads the ``call`` entries (rotated files included, oldest first), groups
them by tool, and writes one rule per tool that was actually called:

* a tool with nothing risky about it gets ``allow``, with a ``paths`` rule for
  every argument that only ever held paths inside the project and an ``sql``
  rule for every argument that only ever held a single SELECT;
* a **risky** tool gets ``require_approval`` and a ``# REVIEW`` comment saying
  why. Never ``allow``: that is a person's decision. Risky means it runs shell
  commands, it wrote SQL (or is named for it), it touched paths outside the
  project, or its name says it deletes, sends or publishes something;
* what the current policy chose on purpose is never loosened: a tool its
  latest call shows under an explicit ``deny`` rule stays denied, and one under
  a ``require_approval`` rule (not the default) stays at least that.

The draft is a starting point, read by a person before use. Observed calls say
what an agent did, not what it should be allowed to do. Argument values in the
log are redacted and cut to ``audit.max_value_chars``; values that were cut or
redacted are ignored rather than guessed at.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from collections.abc import Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from mcp_gateway.audit import REDACTED
from mcp_gateway.policy.models import QUALIFIED_TOOL_NAME, PolicyConfig, SqlRule
from mcp_gateway.policy.sql import check_sql

# Statuses that say the tool did not exist (or the name was not even a tool).
_NOT_A_TOOL = frozenset({"not_found"})
# Statuses of a call that reached the tool. Anything else was refused first
# (denied, blocked, not approved, invalid, too large) or could not be sent.
_RAN = frozenset({"ok", "tool_error", "result_blocked", "timeout", "downstream_error", "cancelled"})
_TRUNCATED = re.compile(r"\.\.\.\[\+\d+ chars, sha256:[0-9a-f]+\]$")

_SHELL_WORDS = frozenset(
    {
        "shell", "bash", "sh", "zsh", "powershell", "pwsh", "cmd", "terminal", "exec",
        "spawn", "subprocess", "eval", "command", "commands", "script",
    }
)  # fmt: skip
_SHELL_ARGS = frozenset({"command", "cmd", "script", "shell", "commandline", "command_line"})
_SQL_ARGS = frozenset({"sql", "query", "statement", "sql_query"})
_SQL_WORDS = frozenset({"sql", "query", "queries", "db", "database"})
_WRITE_WORDS = frozenset(
    {"write", "insert", "update", "delete", "execute", "exec", "modify", "create", "drop"}
)
_DESTRUCTIVE_WORDS = frozenset(
    {
        "delete", "remove", "rm", "drop", "destroy", "kill", "terminate", "truncate",
        "purge", "wipe", "erase", "merge", "push", "deploy", "publish", "send", "post",
        "transfer", "pay", "revoke", "reset",
    }
)  # fmt: skip
_PATH_ARGS = frozenset(
    {
        "path", "paths", "file", "files", "filename", "filepath", "file_path", "dir",
        "directory", "folder", "source", "destination", "src", "dst", "dest", "target",
        "root", "cwd", "location",
    }
)  # fmt: skip
_PATH_SUFFIXES = ("_path", "_paths", "_file", "_dir", "_directory", "_folder")
_LOOKS_LIKE_SQL = re.compile(
    # `\s*(?:\(\s*)?`, not `\s*\(?\s*`: the second splits leading spaces two ways
    # (quadratic on a value of spaces).
    r"^\s*(?:\(\s*)?(with|select|insert|update|delete|replace|merge|create|drop|alter|truncate|"
    r"pragma|attach|detach|grant|revoke|copy|vacuum|call|exec|execute|begin|set|values)\b",
    re.IGNORECASE,
)
_ABSOLUTE = re.compile(r"^(?:/|\\|[A-Za-z]:[\\/]|~)")
_PARTIAL = (
    "{name!r} was missing, redacted or not text in some calls, so {kind} rule (which "
    "denies those) is left for you to add; require_approval until then"
)


def _words(name: str) -> set[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return {w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w}


# --------------------------------------------------------------------------- #
# Reading the log
# --------------------------------------------------------------------------- #
def read_entries(files: Iterable[Path]) -> Iterator[dict[str, Any]]:
    """Every JSON object in the files. Lines that are not JSON objects are skipped."""
    for file in files:
        with file.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(entry, dict):
                    yield entry


# --------------------------------------------------------------------------- #
# Observing
# --------------------------------------------------------------------------- #
@dataclass
class Observation:
    tool: str
    calls: int = 0
    ran: int = 0
    """Calls that reached the tool (or, in a dry run, would have)."""
    decisions: Counter[str] = field(default_factory=Counter)
    rules: Counter[str] = field(default_factory=Counter)
    values: dict[str, list[Any]] = field(default_factory=dict)
    first: str | None = None
    last: str | None = None
    latest: tuple[str, str, str] | None = None
    """(decision, rule, check) of the most recent call: the policy as it stands now."""

    @property
    def deliberate(self) -> tuple[str, str] | None:
        """(decision, rule) when the current policy chose deny or require_approval on
        purpose: an explicit deny rule, or a non-default rule that asks for approval."""
        if self.latest is None:
            return None
        decision, rule, check = self.latest
        if rule in ("default", "internal-error", ""):
            return None
        if decision == "deny" and check == "decision":
            return decision, rule
        if decision == "require_approval":
            return decision, rule
        return None

    @property
    def server(self) -> str:
        return self.tool.split(".", 1)[0]

    @property
    def short_name(self) -> str:
        return self.tool.split(".", 1)[1]


def _usable(value: Any) -> bool:
    if isinstance(value, str):
        return value != REDACTED and not _TRUNCATED.search(value)
    return True


def observe(entries: Iterable[dict[str, Any]]) -> dict[str, Observation]:
    """Group ``call`` entries by tool."""
    seen: dict[str, Observation] = {}
    for entry in entries:
        tool = entry.get("tool")
        if entry.get("event") != "call" or not isinstance(tool, str):
            continue
        if not QUALIFIED_TOOL_NAME.fullmatch(tool) or entry.get("status") in _NOT_A_TOOL:
            continue
        obs = seen.setdefault(tool, Observation(tool))
        obs.calls += 1
        status = entry.get("status")
        rehearsed = status == "dry_run" and entry.get("decision") != "deny"
        if status is None or status in _RAN or rehearsed:
            obs.ran += 1
        obs.decisions[str(entry.get("decision"))] += 1
        if isinstance(entry.get("rule"), str):
            obs.rules[entry["rule"]] += 1
        obs.latest = (
            str(entry.get("decision") or ""),
            str(entry.get("rule") or ""),
            str(entry.get("check") or ""),
        )
        ts = entry.get("ts")
        if isinstance(ts, str):
            obs.first = obs.first or ts
            obs.last = ts
        arguments = entry.get("arguments")
        if isinstance(arguments, dict):
            for name, value in arguments.items():
                if _usable(value):
                    obs.values.setdefault(str(name), []).append(value)
    return seen


# --------------------------------------------------------------------------- #
# Judging
# --------------------------------------------------------------------------- #
def _is_path_argument(name: str, values: Sequence[Any]) -> bool:
    lowered = name.lower()
    if lowered in _PATH_ARGS or lowered.endswith(_PATH_SUFFIXES):
        return True
    strings = [v for v in values if isinstance(v, str)]
    return bool(strings) and all(_ABSOLUTE.match(v) for v in strings)


def _inside(value: str, project: Path) -> bool:
    if "\x00" in value or value.startswith("~"):
        return False
    if any(seg == ".." for seg in re.split(r"[\\/]+", value)):
        return False
    candidate = Path(value)
    if not (candidate.is_absolute() or _ABSOLUTE.match(value)):
        return True  # relative: resolved against the server's root, assumed to be the project
    if not candidate.is_absolute():  # "/etc/x" on Windows: rooted on the current drive
        candidate = Path(project.anchor) / value.lstrip("/\\")
    target = os.path.normcase(os.path.realpath(candidate))
    root = os.path.normcase(os.path.realpath(project))
    try:
        return os.path.commonpath([target, root]) == root
    except ValueError:
        return False


def _sql_problem(values: Sequence[Any], dialect: str) -> str | None:
    """None if every observed SQL value is one plain SELECT, else what was seen."""
    rule = SqlRule(argument="sql", dialect=dialect, allow_comments=True)  # type: ignore[arg-type]
    for value in values:
        if isinstance(value, str):
            problem = check_sql(rule, value)
            if problem:
                return problem
    return None


def _dialect(obs: Observation) -> str:
    # From the server's name alone: every SQL rule of one server must share one
    # dialect (the policy refuses to load otherwise), so one tool's name must not
    # make it differ from its siblings'.
    words = _words(obs.tool.partition(".")[0])
    if words & {"postgres", "postgresql", "pg"}:
        return "postgres"
    if "mysql" in words:
        return "mysql"
    return "sqlite"


@dataclass
class Draft:
    tool: str
    decision: str
    risks: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    sql: tuple[str, str] | None = None
    """(argument, dialect)"""
    notes: list[str] = field(default_factory=list)


def judge(obs: Observation, project: Path) -> Draft:
    words = _words(obs.short_name)
    draft = Draft(obs.tool, "allow")

    shell_args = sorted(n for n in obs.values if n.lower() in _SHELL_ARGS)
    if words & _SHELL_WORDS or ("run" in words and words & {"command", "script", "code"}):
        draft.risks.append(f"shell: the name {obs.short_name!r} says it runs commands")
    elif shell_args:
        draft.risks.append(f"shell: it takes a command in {shell_args[0]!r}")

    sql_seen = False
    for name, values in sorted(obs.values.items()):
        sql_values = [v for v in values if isinstance(v, str) and _LOOKS_LIKE_SQL.match(v)]
        if not sql_values or (name.lower() not in _SQL_ARGS and len(sql_values) < len(values)):
            continue
        sql_seen = True
        dialect = _dialect(obs)
        problem = _sql_problem(sql_values, dialect)
        if problem:
            draft.risks.append(
                f"sql-write: {name!r} held SQL that is not a plain SELECT ({problem})"
            )
        elif len(values) < obs.calls:
            draft.notes.append(_PARTIAL.format(name=name, kind="an sql"))
            draft.decision = "require_approval"
        elif draft.sql is None:
            draft.sql = (name, dialect)
            draft.notes.append(f"{name!r} only held SELECTs; parsed as {dialect} (check)")
    if not sql_seen and words & _SQL_WORDS and words & _WRITE_WORDS:
        draft.risks.append(f"sql-write: the name {obs.short_name!r} says it writes SQL")

    for name, values in sorted(obs.values.items()):
        if not _is_path_argument(name, values):
            continue
        flat = [x for v in values for x in (v if isinstance(v, list) else [v])]
        outside = sorted({v for v in flat if isinstance(v, str) and not _inside(v, project)})
        if outside:
            shown = ", ".join(repr(v) for v in outside[:3])
            more = f" and {len(outside) - 3} more" if len(outside) > 3 else ""  # noqa: PLR2004
            draft.risks.append(f"filesystem: {name!r} went outside the project: {shown}{more}")
        elif any(isinstance(v, list) for v in values):
            draft.notes.append(f"{name!r} takes a list of paths; a path rule cannot check it")
            draft.decision = "require_approval"
        elif len(values) < obs.calls or not all(isinstance(v, str) for v in values):
            draft.notes.append(_PARTIAL.format(name=name, kind="a path"))
            draft.decision = "require_approval"
        else:
            draft.paths.append(name)

    destructive = sorted(words & _DESTRUCTIVE_WORDS)
    if destructive:
        draft.risks.append(f"changes things: the name {obs.short_name!r} says {destructive[0]}")

    if obs.calls and not obs.ran:
        # Refused every time: these are attempts, not behaviour. Drafting `allow`
        # would turn a blocked (perhaps injected) attempt into a permission.
        draft.risks.append(
            f"never ran: the gateway refused all {obs.calls} call(s) to it, so a rule "
            "would grant access no agent has had"
        )

    if draft.risks:
        draft.decision = "require_approval"
        draft.paths, draft.sql = [], None  # constraints are for the reviewer to choose

    _keep_deliberate(obs, draft)
    return draft


def _keep_deliberate(obs: Observation, draft: Draft) -> None:
    """Never loosen what the current policy decided on purpose."""
    kept = obs.deliberate
    if kept is not None and kept[0] == "deny":
        draft.decision = "deny"
        draft.paths, draft.sql = [], None  # a deny rule has no constraints
        draft.notes.append(f"kept deny: the current policy denies it outright (rule {kept[1]!r})")
    elif kept is not None and draft.decision == "allow":
        draft.decision = "require_approval"
        draft.notes.append(
            f"kept require_approval from rule {kept[1]!r}; switch to allow if you trust it"
        )


# --------------------------------------------------------------------------- #
# Writing the draft
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Suggestion:
    text: str
    tools: int
    flagged: int
    skipped: list[str]


def _current(obs: Observation) -> str:
    if not obs.decisions:
        return ""
    parts = [f"{d} x{n}" for d, n in obs.decisions.most_common()]
    rules = ", ".join(r for r, _ in obs.rules.most_common(2))
    return f"; current policy: {', '.join(parts)}" + (f" (rule {rules})" if rules else "")


def _rule(draft: Draft, project: Path) -> dict[str, Any]:
    rule: dict[str, Any] = {"tool": draft.tool, "decision": draft.decision}
    if draft.decision == "deny":
        rule["reason"] = "Kept from the current policy, which denies it outright."
    elif draft.risks:
        rule["reason"] = f"Flagged by policy suggest ({draft.risks[0].split(':')[0]}); review."
    if draft.sql is not None:
        argument, dialect = draft.sql
        rule["sql"] = {"argument": argument, "allowed_statements": ["select"], "dialect": dialect}
    if draft.paths:
        rule["paths"] = [
            {"argument": name, "allowed_dirs": [project.as_posix()]} for name in draft.paths
        ]
    return rule


def suggest(
    observations: dict[str, Observation],
    project: Path,
    *,
    source: str,
    known_servers: Collection[str] | None = None,
    min_calls: int = 1,
    when: datetime | None = None,
) -> Suggestion:
    when = when or datetime.now(UTC)
    chosen = sorted(
        (o for o in observations.values() if o.calls >= min_calls), key=lambda o: o.tool
    )
    skipped = []
    if known_servers is not None:
        skipped = [o.tool for o in chosen if o.server not in known_servers]
        chosen = [o for o in chosen if o.server in known_servers]
    drafts = [(o, judge(o, project)) for o in chosen]
    flagged = sum(bool(d.risks) for _, d in drafts)
    calls = sum(o.calls for o in chosen)
    span = ""
    stamps = sorted(t for o in chosen for t in (o.first, o.last) if t)
    if stamps:
        span = f" ({stamps[0][:10]} to {stamps[-1][:10]})"

    head = [
        f"Draft policy from `mcp-gateway-guard policy suggest` on {when:%Y-%m-%d}: "
        f"{calls} call(s) to "
        f"{len(chosen)} tool(s) in {source}{span}.",
        f"Project folder (for path rules): {project.as_posix()}",
        "",
        "REVIEW IT BEFORE USE. It allows what agents did, not what they should do.",
        f"{flagged} tool(s) are flagged `# REVIEW` and set to require_approval: they run",
        "commands, write SQL, touch files outside the project, or delete/send things.",
        "Check each allow rule, then `mcp-gateway-guard policy test` it and copy it into place.",
    ]
    text = "".join(f"# {line}".rstrip() + "\n" for line in head)
    text += "version: 1\ndefault: deny\n\n"
    if not drafts:
        text += "rules: []\n"
    else:
        text += "rules:\n"
    for obs, draft in drafts:
        text += f"  # {obs.tool}: {obs.calls} call(s){_current(obs)}\n"
        for risk in draft.risks:
            text += f"  # REVIEW {risk}\n"
        for note in draft.notes:
            text += f"  # note: {note}\n"
        dumped = yaml.safe_dump(
            [_rule(draft, project)], sort_keys=False, allow_unicode=True, width=100
        )
        text += "".join("  " + line for line in dumped.splitlines(True)) + "\n"

    # The draft must load exactly like a hand-written policy.
    PolicyConfig.model_validate(yaml.safe_load(text), context={"base_dir": project})
    return Suggestion(text=text, tools=len(drafts), flagged=flagged, skipped=skipped)
