"""The policy-test GitHub Action (actions/policy-test): its run step and its metadata.

The install step needs the network and a runner; CI runs the whole action on
Linux, macOS and Windows (.github/workflows/policy-test-action.yml), including a
broken policy that must fail with an annotation naming the case.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
ACTION = REPO / "actions" / "policy-test"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("policy_test_action", ACTION / "policy_test.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


step = _load()

POLICY = "rules:\n  - tool: db.query\n    decision: allow\n  - tool: db.drop\n    decision: deny\n"
PASSING = "policy: policies.yaml\ntests:\n  - {name: q, tool: db.query, expect: allow}\n"
FAILING = "policy: policies.yaml\ntests:\n  - name: drop\n    tool: db.drop\n    expect: allow\n"


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "policies.yaml").write_text(POLICY, encoding="utf-8")
    return tmp_path


def put(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def run(env: dict[str, str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    status = step.run(env)
    return status, capsys.readouterr().out


# --------------------------------------------------------------------------- #
# Which files run
# --------------------------------------------------------------------------- #
def test_expand_globs_keeps_order_and_drops_repeats(work: Path) -> None:
    put(work / "t" / "b.yaml", PASSING)
    put(work / "t" / "a.yaml", PASSING)
    put(work / "t" / "deep" / "c.yaml", PASSING)
    files, unmatched = step.expand("t/b.yaml\n\n  t/*.yaml  \nt/**/c.yaml\nt/b.yaml\n")
    assert [Path(f).as_posix() for f in files] == [
        "t/b.yaml",
        "t/a.yaml",
        "t/policies.yaml",
        "t/deep/c.yaml",
    ]
    assert unmatched == []


def test_expand_reports_patterns_that_match_nothing(work: Path) -> None:
    files, unmatched = step.expand("nope/*.yaml\nt/missing.yaml\nt/\n")
    assert files == []
    assert unmatched == ["nope/*.yaml", "t/missing.yaml", "t/"]  # a folder is not a file


def test_an_existing_name_with_glob_characters_is_taken_as_it_is(work: Path) -> None:
    put(work / "t" / "cases[1].yaml", PASSING)
    put(work / "t" / "cases1.yaml", PASSING)
    files, _ = step.expand("t/cases[1].yaml")
    assert [Path(f).name for f in files] == ["cases[1].yaml"]


# --------------------------------------------------------------------------- #
# The run step
# --------------------------------------------------------------------------- #
def test_passing_files(work: Path, capsys: pytest.CaptureFixture[str]) -> None:
    put(work / "t" / "pass.yaml", PASSING)
    status, out = run({"FILES": "t/pass.yaml"}, capsys)
    assert status == 0
    assert "1 passed, 0 failed" in out
    assert "::error" not in out


def test_a_failing_case_fails_the_step_with_its_annotation(
    work: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(work / "t" / "fail.yaml", FAILING)
    report = work / "report.txt"
    status, out = run({"FILES": "t/f*.yaml", "REPORT": str(report)}, capsys)
    assert status == 1
    annotation = (
        "::error file=t/fail.yaml,line=3,title=policy test failed%3A drop::expected allow, got deny"
    )
    assert annotation in out
    assert annotation in report.read_text(encoding="utf-8")  # the same output, kept


def test_policies_overrides_the_policy_each_file_names(
    work: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(work / "t" / "fail.yaml", FAILING)
    put(work / "lenient.yaml", "rules:\n  - tool: db.*\n    decision: allow\n")
    status, out = run({"FILES": "t/fail.yaml", "POLICIES": "lenient.yaml"}, capsys)
    assert status == 0, out


@pytest.mark.parametrize("files", ["", "\n  \n"])
def test_nothing_to_test_fails(work: Path, capsys: pytest.CaptureFixture[str], files: str) -> None:
    status, out = run({"FILES": files}, capsys)
    assert status == 2
    assert out == "::error title=policy test%3A nothing to test::the files input is empty\n"


def test_a_pattern_that_matches_nothing_fails_even_if_others_pass(
    work: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(work / "t" / "pass.yaml", PASSING)
    status, out = run({"FILES": "t/pass.yaml\npolicy-tset/*.yaml"}, capsys)
    assert status == 2
    assert "no file matches 'policy-tset/*.yaml'" in out
    assert "1 passed, 0 failed" in out  # the others still ran


def test_file_names_reach_the_gateway_as_plain_arguments(
    work: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Names a shell would expand or split: with no shell in the way they are files.
    names = ["$(touch pwned).yaml", "a;touch pwned2.yaml", "`touch pwned3`.yaml", "-v.yaml"]
    for name in names:
        put(work / "t" / name, PASSING)
    status, out = run({"FILES": "\n".join(f"t/{n}" for n in names)}, capsys)
    assert status == 0, out
    assert out.count("1 passed, 0 failed") == len(names)
    assert not list(work.rglob("pwned*"))


def test_a_killed_gateway_is_not_a_pass(
    work: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    put(work / "t" / "pass.yaml", PASSING)

    def killed(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args[0], -9, stdout=b"")

    monkeypatch.setattr(step.subprocess, "run", killed)
    status, _ = run({"FILES": "t/pass.yaml"}, capsys)
    assert status == 2


def test_usage(capsys: pytest.CaptureFixture[str]) -> None:
    assert step.main([]) == 2
    assert step.main(["deploy"]) == 2
    assert "usage" in capsys.readouterr().err


def test_install_uses_the_runners_layout() -> None:
    venv = Path("venv")
    if sys.platform == "win32":
        assert step.executable(venv, "uv") == venv / "Scripts" / "uv.exe"
    else:
        assert step.executable(venv, "uv") == venv / "bin" / "uv"
    assert (step.REPO / "uv.lock").is_file()  # what install syncs from


# --------------------------------------------------------------------------- #
# action.yml
# --------------------------------------------------------------------------- #
def metadata() -> dict[str, Any]:
    data = yaml.safe_load((ACTION / "action.yml").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_inputs_never_reach_a_script_directly() -> None:
    """GitHub's advice against script injection: expressions go through env:."""
    steps = metadata()["runs"]["steps"]
    for s in steps:
        if "run" in s:
            assert "${{" not in s["run"], s["name"]
            assert s["shell"] == "bash"


def test_every_input_is_used_and_documented() -> None:
    data = metadata()
    text = (ACTION / "action.yml").read_text(encoding="utf-8")
    for name, spec in data["inputs"].items():
        assert spec["description"]
        assert f"inputs.{name} }}}}" in text, name
    assert data["inputs"]["files"]["required"] is True


def test_actions_are_pinned_to_full_commits() -> None:
    for s in metadata()["runs"]["steps"]:
        if "uses" in s:
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", s["uses"]), s["uses"]


def test_setup_python_leaves_the_job_environment_alone() -> None:
    python = next(s for s in metadata()["runs"]["steps"] if "uses" in s)
    assert python["with"]["update-environment"] is False


def test_the_workflow_runs_the_action_on_the_examples_and_a_broken_policy() -> None:
    workflow = yaml.safe_load(
        (REPO / ".github" / "workflows" / "policy-test-action.yml").read_text(encoding="utf-8")
    )
    used = [
        s
        for job in workflow["jobs"].values()
        for s in job["steps"]
        if s.get("uses") == "./actions/policy-test"
    ]
    assert any("examples/policy-tests" in s["with"]["files"] for s in used)
    broken = [s for s in used if s.get("continue-on-error")]
    assert broken, "no run that is expected to fail"
    assert all(s.get("id") for s in broken)


def test_the_docs_show_a_pinned_example() -> None:
    docs = (REPO / "docs" / "policies.md").read_text(encoding="utf-8")
    marker = "uses: vinayak533/mcp-gateway/actions/policy-test@"
    assert marker in docs
    pinned = docs.split(marker, 1)[1]
    assert re.match(r"[0-9a-f]{40}\b|<full commit SHA>", pinned)  # never a tag or branch
