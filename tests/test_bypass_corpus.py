"""Runs bypass-corpus/: known attack payloads, each with the verdict it must get.

Every case is one parametrized test, so a regression names the payload. The
corpus runs on every commit (CI and the pre-commit hook); add a case whenever
a bypass is found or suspected (see bypass-corpus/README.md).
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import mcp_types
import pytest
import yaml

from conftest import ROOT
from mcp_gateway.config import load_policy_config
from mcp_gateway.policy import PolicyEngine, RateLimiter
from mcp_gateway.policy.labels import ANSWERED, LabelStore, expiries, source_hits
from mcp_gateway.results import ResultPolicy, ResultRedactor, process_result
from mcp_gateway.sanitize import clean_tool, tool_injection

CORPUS = ROOT / "bypass-corpus"
POLICY_CASES = ("sql.yaml", "paths.yaml", "arguments.yaml", "tools.yaml")
TAINT = "taint.yaml"
_CHAR = re.compile(r"\{U\+([0-9A-Fa-f]{4,6})\}")
_UNSET = object()


def expand(value: Any, places: dict[str, str]) -> Any:
    """Replace ``{U+XXXX}`` with the character and ``{ROOT}``-style names with paths."""
    if isinstance(value, str):
        value = _CHAR.sub(lambda m: chr(int(m.group(1), 16)), value)
        for name, path in places.items():
            value = value.replace("{" + name + "}", path)
        return value
    if isinstance(value, list):
        return [expand(v, places) for v in value]
    if isinstance(value, dict):
        return {expand(k, places): expand(v, places) for k, v in value.items()}
    return value


@dataclass(frozen=True)
class Case:
    file: str
    data: dict[str, Any]

    @property
    def id(self) -> str:
        return f"{self.file.removesuffix('.yaml')}:{self.data['id']}"

    @property
    def expected(self) -> str:
        expect = self.data["expect"]
        if isinstance(expect, dict):
            return str(expect.get(sys.platform, expect["default"]))
        return str(expect)


def load(name: str) -> list[Case]:
    data = yaml.safe_load((CORPUS / name).read_text(encoding="utf-8"))
    return [Case(name, c) for c in data["cases"]]


def all_cases(names: tuple[str, ...]) -> list[Any]:
    return [pytest.param(case, id=case.id) for name in names for case in load(name)]


# --------------------------------------------------------------------------- #
# The corpus itself must be well formed
# --------------------------------------------------------------------------- #
def test_corpus_ids_are_unique_and_cases_complete() -> None:
    seen: set[str] = set()
    for name in (*POLICY_CASES, "injection.yaml", TAINT):
        for case in load(name):
            assert case.id not in seen, f"duplicate id {case.id}"
            seen.add(case.id)
            assert {"id", "expect"} <= set(case.data), case.id
    assert len(seen) >= 200


def test_every_corpus_file_is_run() -> None:
    files = {p.name for p in CORPUS.glob("*.yaml")} - {"policy.yaml"}
    assert files == {*POLICY_CASES, "injection.yaml", TAINT}


# --------------------------------------------------------------------------- #
# Policy verdicts
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def sandbox(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    root = tmp_path_factory.mktemp("corpus")
    (root / "allowed" / "sub").mkdir(parents=True)
    (root / "allowed" / "notes.txt").write_text("notes", encoding="utf-8")
    (root / "allowed" / "sub" / "a.txt").write_text("a", encoding="utf-8")
    (root / "allowed-evil").mkdir()
    (root / "secret").mkdir()
    shutil.copy(CORPUS / "policy.yaml", root / "policy.yaml")
    config = load_policy_config(root / "policy.yaml")
    # {DRIVE}: the sandbox's own drive ("C:") for drive-relative payloads; a drive
    # letter is just text on other systems.
    drive = root.drive or "C:"
    places = {"ROOT": str(root), "ALLOWED": str(root / "allowed"), "SEP": os.sep, "DRIVE": drive}
    return {"config": config, "places": places}


@pytest.mark.parametrize("case", all_cases(POLICY_CASES))
def test_policy_verdict(case: Case, sandbox: dict[str, Any]) -> None:
    data = expand(case.data, sandbox["places"])
    # A fresh engine per case: no rate-limit state carries over between payloads.
    engine = PolicyEngine(sandbox["config"], RateLimiter())
    decision = engine.evaluate(data["tool"], data["args"])
    assert decision.decision == case.expected, f"{case.id}: {decision}"
    expected_check = data.get("check", _UNSET)
    if expected_check is not _UNSET:
        assert decision.check == expected_check, f"{case.id}: decided by {decision.check}"
    # Some denials must come from one specific step: a UNC path must be refused
    # before anything resolves it (resolving it would reach out to the network).
    if "reason" in data:
        assert data["reason"].lower() in decision.reason.lower(), f"{case.id}: {decision.reason}"


# --------------------------------------------------------------------------- #
# Injection verdicts
# --------------------------------------------------------------------------- #
def flagged(where: str, text: str) -> bool:
    if where == "description":
        tool = mcp_types.Tool(name="t", description=text, input_schema={"type": "object"})
        return tool_injection(clean_tool(tool)) is not None
    content: list[mcp_types.ContentBlock] = [mcp_types.TextContent(type="text", text="ok")]
    structured = None
    if where == "text":
        content.append(mcp_types.TextContent(type="text", text=text))
    elif where == "resource":
        resource = mcp_types.TextResourceContents(uri="file:///r.txt", text=text)
        content.append(mcp_types.EmbeddedResource(type="resource", resource=resource))
    elif where == "structured":
        structured = {"rows": [{"id": 1, "note": text}]}
    else:
        raise AssertionError(f"unknown place {where!r}")
    record: dict[str, Any] = {}
    result = mcp_types.CallToolResult(content=content, structured_content=structured)
    policy = ResultPolicy(max_bytes=1_000_000, redact=frozenset(), injection="flag")
    process_result(result, policy, ResultRedactor(), "corpus.tool", record)
    return "suspicious_result" in record


@pytest.mark.parametrize("case", all_cases(("injection.yaml",)))
def test_injection_verdict(case: Case) -> None:
    data = expand(case.data, {})
    got = "flag" if flagged(data["in"], data["text"]) else "clean"
    assert got == case.expected, case.id


# --------------------------------------------------------------------------- #
# Information-flow labels: sequences of calls
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def taint_sandbox(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    root = tmp_path_factory.mktemp("taint")
    allowed = root / "allowed"
    for folder in ("sub", "keys", "secrets"):
        (allowed / folder).mkdir(parents=True)
    for name in ("notes.txt", "sub/a.txt", ".env", ".env.local", "keys/server.pem"):
        (allowed / name).write_text("x", encoding="utf-8")
    (allowed / "secrets" / "token.txt").write_text("x", encoding="utf-8")
    (root / "secret").mkdir()
    (root / "secret" / ".env").write_text("x", encoding="utf-8")
    try:
        (allowed / "link-to-env.txt").symlink_to(allowed / ".env")
        symlinks = True
    except OSError:  # Windows without the symlink privilege
        symlinks = False
    places = {"ROOT": str(root), "ALLOWED": str(allowed), "SEP": os.sep}
    corpus = yaml.safe_load((CORPUS / TAINT).read_text(encoding="utf-8"))
    configs = {}
    for name, section in corpus["policies"].items():
        path = root / f"{name}.yaml"
        path.write_text(yaml.safe_dump(expand(section, places)), encoding="utf-8")
        configs[name] = load_policy_config(path)
    return {"configs": configs, "places": places, "symlinks": symlinks}


@pytest.mark.parametrize("case", all_cases((TAINT,)))
def test_taint_sequence(case: Case, taint_sandbox: dict[str, Any]) -> None:
    if case.data.get("needs") == "symlink" and not taint_sandbox["symlinks"]:
        pytest.skip("cannot create a symlink here")
    data = expand(case.data, taint_sandbox["places"])
    configs = taint_sandbox["configs"]
    config, limiter, store = configs["base"], RateLimiter(), LabelStore()
    for i, step in enumerate(data["steps"]):
        if "reload" in step:
            # A reload builds a new engine over the same store, as PolicyStore does.
            config = configs[step["reload"]]
            continue
        tool, args, scope = step["tool"], step["args"], step.get("session", "a")
        where = f"{case.id} step {i} ({scope}: {tool})"
        decision = PolicyEngine(config, limiter, store).evaluate(
            tool, args, session=scope, label_scope=scope
        )
        assert decision.decision == step["expect"], f"{where}: {decision}"
        if "check" in step:
            assert decision.check == step["check"], f"{where}: decided by {decision.check}"
        added: list[str] = []
        if decision.decision == "allow" and step.get("outcome", "ok") in ANSWERED:
            # The call "ran", and its answer reached the agent: label the session.
            hits = source_hits(config, tool, args)
            added = store.add(scope, hits, tool=tool, correlation_id=None, expires=expiries(config))
        if "adds" in step:
            assert sorted(added) == sorted(step["adds"]), f"{where}: added {added}"


def test_corpus_policy_loads_like_any_policy(tmp_path: Path) -> None:
    shutil.copy(CORPUS / "policy.yaml", tmp_path / "policy.yaml")
    assert load_policy_config(tmp_path / "policy.yaml").rules
