"""``policy test --format github``: annotations that name the failing case, on its line.

The format is what GitHub Actions reads from a step's output (workflow commands);
the escaping is @actions/core's. The action that uses it is tested in
test_policy_test_action.py.
"""

from __future__ import annotations

import io
import re
import textwrap
from pathlib import Path

import pytest

from mcp_gateway.__main__ import main
from mcp_gateway.policy.testing import (
    annotation_path,
    case_lines,
    config_error_line,
    github_error,
    write_quoted,
)

REPO = Path(__file__).resolve().parents[1]
EXAMPLES = REPO / "examples" / "policy-tests"

POLICY = """\
rules:
  - tool: db.query
    decision: allow
  - tool: db.drop
    decision: deny
    reason: Destructive.
"""

CASES = """\
policy: policies.yaml
tests:
  - name: a query runs
    tool: db.query
    expect: allow

  - name: dropping is denied
    tool: db.drop
    expect: deny
  - {name: flow style, tool: db.query, expect: allow}
"""


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text), encoding="utf-8", newline="\n")
    return path


def commands(out: str) -> list[str]:
    """The lines GitHub would read as workflow commands: those starting with ``::``
    outside a ``stop-commands`` block."""
    found: list[str] = []
    stopped: str | None = None
    for line in out.splitlines():
        if stopped is not None:
            if line == f"::{stopped}::":
                stopped = None
            continue
        if line.startswith("::stop-commands::"):
            stopped = line.removeprefix("::stop-commands::")
            continue
        if line.startswith("::"):
            found.append(line)
    assert stopped is None, "a stop-commands block was never closed"
    return found


@pytest.fixture
def suite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "checks" / "policies.yaml", POLICY)
    return write(tmp_path / "checks" / "cases.yaml", CASES)


# --------------------------------------------------------------------------- #
# The pieces
# --------------------------------------------------------------------------- #
def test_messages_and_properties_are_escaped_like_actions_core() -> None:
    line = github_error("a,b:c.yaml", "50% done\r\nnext", line=3, title="t: x, y")
    assert line == "::error file=a%2Cb%3Ac.yaml,line=3,title=t%3A x%2C y::50%25 done%0D%0Anext\n"
    assert line.count("\n") == 1  # one command, whatever the text holds


def test_an_annotation_without_a_file_has_no_line() -> None:
    assert github_error(None, "m", line=7) == "::error::m\n"
    assert github_error(None, "m", title="T") == "::error title=T::m\n"


def test_quoted_text_is_never_read_as_commands() -> None:
    out = io.StringIO()
    write_quoted(out, "case\n::error::fake\n::warning::also fake")
    write_quoted(out, "::add-mask::x\n")
    text = out.getvalue()
    assert commands(text) == []
    tokens = re.findall(r"^::stop-commands::(\w+)$", text, flags=re.MULTILINE)
    assert len(tokens) == 2
    assert tokens[0] != tokens[1]  # a fresh, random token each time
    assert all(len(t) >= 32 for t in tokens)


def test_case_lines_are_where_each_case_starts(tmp_path: Path) -> None:
    path = write(tmp_path / "t.yaml", CASES)
    assert case_lines(path) == {0: 3, 1: 7, 2: 10}


@pytest.mark.parametrize(
    "text",
    [
        "- just a list\n",
        "tests: not a list\n",
        "other: 1\n",
        "tests: [unclosed\n",
        "",
    ],
)
def test_case_lines_of_odd_files_are_empty(tmp_path: Path, text: str) -> None:
    assert case_lines(write(tmp_path / "t.yaml", text)) == {}


def test_case_lines_of_a_missing_file_are_empty(tmp_path: Path) -> None:
    assert case_lines(tmp_path / "missing.yaml") == {}


def test_config_error_line() -> None:
    lines = {0: 3, 1: 7}
    assert config_error_line("line 12, column 4: mapping values are not allowed", lines) == 12
    assert config_error_line("tests[1] (db.drop).expect: bad", lines) == 7
    assert config_error_line("tests[9] (x).expect: bad", lines) is None
    assert config_error_line("the top level must be a mapping", lines) is None


def test_annotation_paths_are_relative_to_the_working_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert annotation_path("checks/cases.yaml") == "checks/cases.yaml"
    assert annotation_path(tmp_path / "checks" / "cases.yaml") == "checks/cases.yaml"
    outside = tmp_path.parent / "elsewhere.yaml"
    assert annotation_path(outside) == outside.as_posix()


# --------------------------------------------------------------------------- #
# The command
# --------------------------------------------------------------------------- #
def test_passing_cases_make_no_annotations(suite: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["policy", "test", "--format", "github", str(suite)]) == 0
    out = capsys.readouterr().out
    assert commands(out) == []
    assert "3 passed, 0 failed" in out


def test_a_broken_verdict_is_annotated_on_its_case(
    suite: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = suite.parent / "policies.yaml"
    policy.write_text(policy.read_text().replace("decision: deny", "decision: allow"))
    assert main(["policy", "test", "--format", "github", "checks/cases.yaml"]) == 1
    out = capsys.readouterr().out
    assert commands(out) == [
        "::error file=checks/cases.yaml,line=7,title=policy test failed%3A dropping is denied"
        "::expected deny, got allow (rule 'db.drop', check decision: Destructive.)"
    ]
    assert "FAIL  dropping is denied" in out  # the readable report is still there


def test_a_case_name_cannot_inject_a_workflow_command(
    suite: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(
        suite,
        """\
        policy: policies.yaml
        tests:
          - name: "evil\\n::warning file=x::injected\\n::add-mask::y"
            tool: db.drop
            expect: allow
        """,
    )
    assert main(["policy", "test", "--format", "github", str(suite)]) == 1
    found = commands(capsys.readouterr().out)
    assert len(found) == 1
    assert found[0].startswith("::error file=")
    assert "%0A%3A%3Awarning" in found[0]  # the newline and colons are escaped


def test_every_file_runs_and_the_worst_status_wins(
    suite: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = write(
        suite.parent / "broken.yaml",
        """\
        policy: policies.yaml
        tests:
          - tool: db.query
            expect: allow
          - tool: db.query
            expect: alow
        """,
    )
    status = main(
        ["policy", "test", "--format", "github", "checks/missing.yaml", str(broken), str(suite)]
    )
    assert status == 2
    out = capsys.readouterr().out
    found = commands(out)
    assert found[0].startswith("::error file=checks/missing.yaml,title=policy test%3A cannot")
    assert "policy test file not found" in found[0]
    assert found[1].startswith("::error file=checks/broken.yaml,line=5,")
    assert "tests[1] (db.query).expect" in found[1]
    assert len(found) == 2
    assert "3 passed, 0 failed" in out  # the good file still ran
    assert "3 files: 3 passed, 0 failed, and a file could not be read" in out


def test_a_broken_policy_is_annotated_on_the_policy_file(
    suite: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (suite.parent / "policies.yaml").write_text("rules:\n  - tool: db.query\n    decision: maybe\n")
    assert main(["policy", "test", "--format", "github", str(suite)]) == 2
    found = commands(capsys.readouterr().out)
    assert found
    assert all(f.startswith("::error file=checks/policies.yaml,") for f in found)
    assert all(",line=" not in f for f in found)  # a line only for the test file itself


def test_text_format_reports_errors_on_stderr_and_keeps_going(
    suite: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["policy", "test", "checks/missing.yaml", str(suite)]) == 2
    captured = capsys.readouterr()
    assert "policy test file not found" in captured.err
    assert "3 passed, 0 failed" in captured.out
    assert commands(captured.out) == []
    assert "::" not in captured.out


def test_failures_and_passes_in_several_files(
    suite: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    failing = write(
        suite.parent / "failing.yaml",
        """\
        policy: policies.yaml
        tests:
          - tool: db.drop
            expect: allow
        """,
    )
    assert main(["policy", "test", str(suite), str(failing)]) == 1
    assert "2 files: 3 passed, 1 failed" in capsys.readouterr().out


def test_a_file_named_like_an_option_after_a_double_dash(
    suite: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dashed = suite.parent / "-v.yaml"
    dashed.write_text(suite.read_text())
    assert main(["policy", "test", "--format", "github", "--", "checks/-v.yaml"]) == 0
    assert "3 passed, 0 failed" in capsys.readouterr().out


def test_the_example_policy_tests_pass(capsys: pytest.CaptureFixture[str]) -> None:
    files = sorted(EXAMPLES.glob("*.yaml"))
    assert len(files) >= 2
    assert main(["policy", "test", *map(str, files)]) == 0
    out = capsys.readouterr().out
    assert ", 0 failed" in out.splitlines()[-1]


def test_the_examples_cover_every_verdict() -> None:
    from mcp_gateway.policy.testing import load_cases  # noqa: PLC0415

    expects = {c.expect for f in EXAMPLES.glob("*.yaml") for c in load_cases(f).tests}
    assert expects == {"allow", "deny", "require_approval"}
