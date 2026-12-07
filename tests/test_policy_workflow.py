"""The adoption workflow: policy test / explain / suggest, and the built-in templates."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

import pytest
import yaml

from mcp_gateway.__main__ import main
from mcp_gateway.audit import audit_files
from mcp_gateway.config import ConfigError, load_policy_config
from mcp_gateway.policy import PolicyConfig, PolicyEngine, templates
from mcp_gateway.policy import suggest as sg
from mcp_gateway.policy.models import PathRule
from mcp_gateway.policy.paths import check_path
from mcp_gateway.policy.testing import (
    load_cases,
    parse_arguments,
    parse_cases,
    run_case,
    run_cases,
)


def policy(text: str, base: Path | None = None) -> PolicyConfig:
    data = yaml.safe_load(textwrap.dedent(text))
    return PolicyConfig.model_validate(data, context={"base_dir": base or Path.cwd()})


POLICY = """
rules:
  - tool: files.read_file
    decision: allow
    arguments:
      max_bytes: {maximum: 1000}
    paths: [{argument: path, allowed_dirs: ["%s"]}]
    rate_limit: {max_calls: 2, per_seconds: 60}
  - tool: files.*
    decision: require_approval
    reason: Not reviewed.
  - tool: shell.*
    decision: deny
    reason: Never.
"""


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    return root


@pytest.fixture
def engine(project: Path) -> PolicyEngine:
    return PolicyEngine(policy(POLICY % project.as_posix()))


# --------------------------------------------------------------------------- #
# Modes (the gateway side is in test_server.py)
# --------------------------------------------------------------------------- #
def test_mode_is_set_in_gateway_yaml_or_the_environment(tmp_path: Path) -> None:
    from mcp_gateway.config import load_gateway_config  # noqa: PLC0415

    path = tmp_path / "gateway.yaml"
    path.write_text("servers: []\n", encoding="utf-8")
    assert load_gateway_config(path, {}).policy.mode == "enforce"
    env = {"MCP_GATEWAY__POLICY__MODE": "audit-only"}
    assert load_gateway_config(path, env).policy.mode == "audit-only"
    path.write_text("policy: {mode: dry-run}\n", encoding="utf-8")
    assert load_gateway_config(path, {}).policy.mode == "dry-run"
    path.write_text("policy: {mode: off}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match=r"policy\.mode"):
        load_gateway_config(path, {})


def test_policies_yaml_cannot_switch_enforcement_off(tmp_path: Path) -> None:
    path = tmp_path / "policies.yaml"
    path.write_text("mode: audit-only\nrules: []\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown key"):
        load_policy_config(path)


# --------------------------------------------------------------------------- #
# explain
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("files.read_file", {"path": "a.txt"}),
        ("files.read_file", {"path": "../a.txt"}),
        ("files.read_file", {"path": "a.txt", "max_bytes": 5000}),
        ("files.write_file", {"path": "a.txt"}),
        ("shell.run", {"cmd": "ls"}),
        ("ghost.tool", {}),
        ("not-a-tool", {}),
    ],
)
def test_explain_agrees_with_evaluate(project: Path, tool: str, arguments: dict[str, Any]) -> None:
    config = policy(POLICY % project.as_posix())
    explained = PolicyEngine(config).explain(tool, arguments)
    assert explained.decision == PolicyEngine(config).evaluate(tool, arguments)


def test_explain_lists_each_check_and_what_was_not_reached(engine: PolicyEngine) -> None:
    ok = engine.explain("files.read_file", {"path": "a.txt"})
    assert ok.decision.allowed
    assert [(s.check, s.passed) for s in ok.steps] == [
        ("arguments.max_bytes", True),
        ("paths[0]", True),
        ("rate_limit", True),
    ]
    assert ok.match == "exact rule 'files.read_file'"
    assert "not given" in ok.steps[0].detail

    bad = engine.explain("files.read_file", {"path": "a.txt", "max_bytes": 5000})
    assert bad.decision.check == "arguments.max_bytes"
    assert [(s.check, s.passed) for s in bad.steps] == [("arguments.max_bytes", False)]
    assert bad.not_reached == ("paths[0]", "rate_limit")


def test_explain_says_how_the_rule_was_found(engine: PolicyEngine) -> None:
    assert "wildcard 'files.*'" in engine.explain("files.write_file", {}).match
    assert "default" in engine.explain("ghost.tool", {}).match
    assert "malformed" in engine.explain("ghost", {}).match
    denied = engine.explain("shell.run", {})
    assert denied.decision.denied
    assert denied.steps == ()
    assert denied.not_reached == ()


def test_explain_cli(project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "policies.yaml"
    path.write_text(POLICY % project.as_posix(), encoding="utf-8")
    code = main(["policy", "explain", "files.read_file", "path=../x", "--policies", str(path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "FAIL  paths[0]: '..' is not allowed" in out
    assert "rate_limit: not checked" in out
    assert "verdict    DENY" in out

    assert main(["policy", "explain", "files.x", '{"a": 1', "--policies", str(path)]) == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_parse_arguments() -> None:
    assert parse_arguments([]) == {}
    assert parse_arguments(['{"a": [1, 2]}']) == {"a": [1, 2]}
    assert parse_arguments(["n=5", "flag=true", "name=a b.txt", "tags=[1]", "e="]) == {
        "n": 5,
        "flag": True,
        "name": "a b.txt",
        "tags": [1],
        "e": "",
    }
    with pytest.raises(ValueError, match="key=value"):
        parse_arguments(["oops"])
    with pytest.raises(ValueError, match="key=value"):
        parse_arguments(["[1]"])  # only an object can be the whole argument list


# --------------------------------------------------------------------------- #
# policy test
# --------------------------------------------------------------------------- #
def test_cases_pass_fail_and_check_rule_and_check(engine: PolicyEngine) -> None:
    cases = parse_cases(
        {
            "tests": [
                {"tool": "files.read_file", "arguments": {"path": "a"}, "expect": "allow"},
                {"tool": "files.read_file", "arguments": {"path": "../a"}, "expect": "allow"},
                {
                    "tool": "files.read_file",
                    "arguments": {"path": "../a"},
                    "expect": "deny",
                    "check": "paths[0]",
                    "rule": "files.read_file",
                },
                {"tool": "files.write_file", "expect": "require_approval", "rule": "files.x"},
            ]
        },
        Path("t.yaml"),
    )
    results = run_cases(engine.config, cases.tests)
    assert [r.passed for r in results] == [True, False, True, False]
    assert results[1].problems == ("expected allow, got deny",)
    assert results[3].problems == ("expected rule 'files.x', got 'files.*'",)


def test_repeat_tests_a_rate_limit_and_cases_do_not_share_budgets(engine: PolicyEngine) -> None:
    call = {"tool": "files.read_file", "arguments": {"path": "a"}}
    third = parse_cases({"tests": [{**call, "expect": "deny", "repeat": 3}]}, Path("t")).tests[0]
    assert run_case(engine.config, third).passed
    assert run_case(engine.config, third).decision.check == "rate_limit"
    # Ten single calls in a row: each case starts with a fresh limiter.
    single = parse_cases({"tests": [{**call, "expect": "allow"}] * 10}, Path("t")).tests
    assert all(r.passed for r in run_cases(engine.config, single))


def test_a_bad_test_file_is_a_readable_error(tmp_path: Path) -> None:
    path = tmp_path / "t.yaml"
    path.write_text("tests:\n  - tool: a.b\n    expect: alow\n    extra: 1\n", encoding="utf-8")
    with pytest.raises(ConfigError) as caught:
        load_cases(path)
    text = str(caught.value)
    assert "tests[0] (a.b).expect" in text
    assert "unknown key" in text
    path.write_text("tests: []\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_cases(path)


def test_policy_test_cli(project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "policies.yaml").write_text(POLICY % project.as_posix(), encoding="utf-8")
    tests = tmp_path / "checks" / "policy-tests.yaml"
    tests.parent.mkdir()
    tests.write_text(
        textwrap.dedent(
            """\
            policy: ../policies.yaml
            tests:
              - name: reads inside
                tool: files.read_file
                arguments: {path: notes.txt}
                expect: allow
              - name: shell
                tool: shell.run
                expect: deny
            """
        ),
        encoding="utf-8",
    )
    assert main(["policy", "test", str(tests)]) == 0
    assert "2 passed, 0 failed" in capsys.readouterr().out

    tests.write_text(
        tests.read_text(encoding="utf-8").replace("expect: deny", "expect: allow"),
        encoding="utf-8",
    )
    assert main(["policy", "test", str(tests)]) == 1
    out = capsys.readouterr().out
    assert "FAIL  shell" in out
    assert "expected allow, got deny" in out
    assert "1 passed, 1 failed" in out

    assert main(["policy", "test", str(tmp_path / "missing.yaml")]) == 2


# --------------------------------------------------------------------------- #
# Templates
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", templates.names())
def test_every_template_loads_and_passes_its_own_samples(name: str, project: Path) -> None:
    template = templates.TEMPLATES[name]
    for server in ("srv", "my-db"):
        text = templates.document(server, template, project)
        config = policy(text, base=project)
        assert config.rules[-1].tool == f"{server}.*"  # a deliberate decision for new tools
        cases = parse_cases(
            {"tests": template.sample_cases(server, project)}, project / "t.yaml"
        ).tests
        assert len(cases) >= 4
        failures = [r for r in run_cases(config, cases) if not r.passed]
        assert not failures, [(f.case.label(f.index), f.problems) for f in failures]
        assert len({c.expect for c in cases}) >= 2


@pytest.mark.parametrize("name", templates.names())
def test_a_deny_catch_all_has_a_sample_that_reaches_it(name: str, project: Path) -> None:
    template = templates.TEMPLATES[name]
    config = policy(templates.document("srv", template, project), base=project)
    if config.rules[-1].decision != "deny":
        pytest.skip("this template's catch-all asks a person instead")
    unknown = [c for c in template.sample_cases("srv", project) if c.get("rule") == "srv.*"]
    assert any(c["expect"] == "deny" for c in unknown), "no sample shows an unknown tool denied"


SOURCED = [name for name in templates.names() if templates.TEMPLATES[name].source]


@pytest.mark.parametrize("name", SOURCED)
def test_sourced_templates_say_where_their_tool_names_come_from(name: str, project: Path) -> None:
    template = templates.TEMPLATES[name]
    assert template.source.startswith("https://")
    opening = []
    for line in template.rules.splitlines():
        if not line.lstrip().startswith("#"):
            break
        opening.append(line)
    assert template.source in "\n".join(opening), "the source link opens the rules"
    expects = {c["expect"] for c in template.sample_cases("srv", project)}
    assert expects == {"allow", "deny", "require_approval"}


def test_the_ten_phase_three_templates_are_sourced() -> None:
    # Roadmap 3.2 asked for ten; Linear has no published tool list (docs/policies.md).
    wanted = {
        "atlassian", "aws", "brave-search", "gitlab", "google-drive",
        "memory", "notion", "playwright", "stripe",
    }  # fmt: skip
    assert wanted <= set(SOURCED)


def test_templates_by_alias_and_detection() -> None:
    assert templates.get("FS") is templates.FILESYSTEM
    assert templates.get("web") is templates.FETCH
    assert templates.get("nope") is None
    npx = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/p"]}
    assert templates.detect(npx) is templates.FILESYSTEM
    assert templates.detect({"command": "uvx", "args": ["mcp-server-fetch"]}) is templates.FETCH
    assert templates.detect({"url": "https://api.githubcopilot.com/mcp/"}) is templates.GITHUB
    memory = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]}
    assert templates.detect(memory) is templates.MEMORY
    brave = {"command": "npx", "args": ["-y", "@brave/brave-search-mcp-server"]}
    assert templates.detect(brave) is templates.BRAVE_SEARCH
    playwright = {"command": "npx", "args": ["@playwright/mcp@latest"]}
    assert templates.detect(playwright) is templates.PLAYWRIGHT
    notion = {"command": "npx", "args": ["-y", "mcp-remote", "https://mcp.notion.com/mcp"]}
    assert templates.detect(notion) is templates.NOTION
    assert templates.detect({"url": "https://mcp.stripe.com"}) is templates.STRIPE
    assert templates.detect({"url": "https://gitlab.com/api/v4/mcp"}) is templates.GITLAB
    drive = {"url": "https://drivemcp.googleapis.com/mcp/v1"}
    assert templates.detect(drive) is templates.GOOGLE_DRIVE
    aws = {
        "command": "uvx",
        "args": ["mcp-proxy-for-aws@1.6.3", "https://aws-mcp.us-east-1.api.aws/mcp"],
    }
    assert templates.detect(aws) is templates.AWS
    jira = {"command": "uvx", "args": ["mcp-atlassian"]}
    assert templates.detect(jira) is templates.ATLASSIAN
    assert templates.detect({"command": "python", "args": ["weather.py"]}) is None


def test_templates_cli(project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["policy", "templates"]) == 0
    listing = capsys.readouterr().out
    assert all(name in listing for name in templates.names())

    fs = ["policy", "templates", "fs", "--server", "disk", "--project", str(project)]
    assert main(fs) == 0
    policy_path = tmp_path / "fs.yaml"
    policy_path.write_text(capsys.readouterr().out, encoding="utf-8")
    assert load_policy_config(policy_path).rules[0].tool == "disk.read_text_file"

    assert main([*fs, "--tests"]) == 0
    tests_path = tmp_path / "fs-tests.yaml"
    tests_path.write_text(capsys.readouterr().out, encoding="utf-8")
    assert main(["policy", "test", str(tests_path), "--policies", str(policy_path)]) == 0
    capsys.readouterr()
    assert main(["policy", "templates", "nope"]) == 2


@pytest.mark.parametrize("name", templates.names())
def test_every_template_prints_a_policy_and_a_test_file_that_passes(
    name: str, project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    printed = ["policy", "templates", name, "--server", "srv", "--project", str(project)]
    assert main(printed) == 0
    policy_path = tmp_path / "policies.yaml"
    policy_path.write_text(capsys.readouterr().out, encoding="utf-8")
    assert main([*printed, "--tests"]) == 0
    tests_path = tmp_path / "tests.yaml"
    tests_path.write_text(capsys.readouterr().out, encoding="utf-8")
    assert main(["policy", "test", str(tests_path), "--policies", str(policy_path)]) == 0
    assert " 0 failed" in capsys.readouterr().out


def test_tilde_paths_are_denied(project: Path) -> None:
    rule = PathRule(argument="path", allowed_dirs=[project])
    assert check_path(rule, "~/.ssh/id_rsa") == "'~' (home folder) paths are not allowed"
    assert check_path(rule, "~root/x") is not None
    assert check_path(rule, "notes~.txt") is None  # only a leading ~


# --------------------------------------------------------------------------- #
# suggest
# --------------------------------------------------------------------------- #
def entry(
    tool: str, status: str = "ok", decision: str = "allow", **arguments: Any
) -> dict[str, Any]:
    return {
        "ts": "2026-11-01T10:00:00.000+00:00",
        "event": "call",
        "tool": tool,
        "status": status,
        "decision": decision,
        "rule": "default",
        "arguments": arguments,
    }


def test_suggest_allows_safe_tools_with_constraints_and_flags_risky_ones(project: Path) -> None:
    outside = (project.parent / "elsewhere" / "x.txt").as_posix()
    entries = [
        entry("files.read_file", path="src/a.py"),
        entry("files.read_file", path=(project / "README.md").as_posix()),
        entry("files.write_file", path=outside, content="x"),
        entry("files.list_dir", path="../.."),
        entry("db.run_query", sql="SELECT * FROM t"),
        entry("db.run_query", sql="select 1"),
        entry("db.read_query", query="DELETE FROM t"),
        entry("db.write_query"),
        entry("box.run_command", command="ls"),
        entry("box.exec", argv=["ls"]),
        entry("gh.search_issues", query="is:open bug"),
        entry("gh.delete_branch", branch="x"),
        entry("weather.get_weather", city="Paris"),
        entry("ghost.tool", status="not_found"),
        {"event": "search", "arguments": {"query": "x"}},
    ]
    obs = sg.observe(entries)
    assert "ghost.tool" not in obs  # never existed
    result = sg.suggest(obs, project, source="audit.jsonl")
    rules = {r.tool: r for r in policy(result.text, base=project).rules}

    read = rules["files.read_file"]
    assert read.decision == "allow"
    assert [p.argument for p in read.paths] == ["path"]
    query = rules["db.run_query"]
    assert query.decision == "allow"
    assert query.sql is not None
    assert query.sql.argument == "sql"
    assert rules["gh.search_issues"].decision == "allow"  # "query" that is not SQL
    assert rules["weather.get_weather"].decision == "allow"

    flagged = {
        "files.write_file": "filesystem",
        "files.list_dir": "filesystem",
        "db.read_query": "sql-write",
        "db.write_query": "sql-write",
        "box.run_command": "shell",
        "box.exec": "shell",
        "gh.delete_branch": "changes things",
    }
    for tool, kind in flagged.items():
        assert rules[tool].decision == "require_approval", tool
        assert not rules[tool].paths
        assert rules[tool].sql is None
        comments = result.text.split(f"  - tool: {tool}\n")[0].rsplit("\n\n", 1)[-1]
        assert f"# REVIEW {kind}" in comments, (tool, comments)
    assert result.flagged == len(flagged)
    assert "# REVIEW filesystem: 'path' went outside the project" in result.text
    assert "# REVIEW shell: the name 'run_command'" in result.text


def test_suggest_ignores_cut_or_redacted_values_and_is_careful_with_partial_ones(
    project: Path,
) -> None:
    cut = "SELECT " + "x" * 10 + "...[+500 chars, sha256:0123456789abcdef]"
    obs = sg.observe(
        [
            entry("db.query", sql=cut),
            entry("db.query", sql="SELECT 1"),
            entry("fs.read", path="a.txt"),
            entry("fs.read"),  # path missing once
            entry("fs.read_many", paths=["a", "b"]),
            entry("api.call", token="***"),  # noqa: S106 - the audit log's redaction marker
        ]
    )
    rules = {r.tool: r for r in policy(sg.suggest(obs, project, source="x").text).rules}
    assert rules["db.query"].decision == "require_approval"  # one of two SQL values unusable
    assert rules["fs.read"].decision == "require_approval"
    assert not rules["fs.read"].paths
    assert rules["fs.read_many"].decision == "require_approval"
    assert rules["api.call"].decision == "allow"


def test_suggest_never_loosens_a_deliberate_decision(project: Path) -> None:
    def verdict(tool: str, decision: str, rule: str, check: str) -> dict[str, Any]:
        return {**entry(tool, path="a.txt"), "decision": decision, "rule": rule, "check": check}

    obs = sg.observe(
        [
            verdict("a.approved", "require_approval", "a.approved", "decision"),
            verdict("a.banned", "deny", "a.banned", "decision"),
            # Denied by a constraint, then the policy changed and it now runs: free to allow.
            verdict("a.fixed", "deny", "a.fixed", "paths[0]"),
            verdict("a.fixed", "allow", "a.fixed", "decision"),
            # Asked for approval by the implicit/default path: not a choice someone made.
            verdict("a.new", "deny", "default", ""),
        ]
    )
    result = sg.suggest(obs, project, source="x")
    rules = {r.tool: r for r in policy(result.text, base=project).rules}
    assert rules["a.approved"].decision == "require_approval"
    assert [p.argument for p in rules["a.approved"].paths] == ["path"]  # constraints kept
    assert rules["a.banned"].decision == "deny"
    assert "kept deny" in result.text
    assert rules["a.fixed"].decision == "allow"
    assert rules["a.new"].decision == "allow"


def test_suggest_leaves_out_unknown_servers_and_rare_tools(project: Path) -> None:
    obs = sg.observe([entry("a.x"), entry("a.x"), entry("a.y"), entry("gone.z")])
    result = sg.suggest(obs, project, source="x", known_servers={"a"}, min_calls=2)
    assert [r.tool for r in policy(result.text).rules] == ["a.x"]
    assert result.skipped == []  # a.y and gone.z fall below min_calls first
    result = sg.suggest(obs, project, source="x", known_servers={"a"})
    assert result.skipped == ["gone.z"]
    empty = sg.suggest({}, project, source="x")
    assert policy(empty.text).rules == []


def test_audit_files_reads_rotated_logs_oldest_first(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    logs = {"audit.jsonl.2": "a.old", "audit.jsonl.1": "a.mid", "audit.jsonl": "a.new"}
    for name, tool in logs.items():
        (tmp_path / name).write_text(
            json.dumps(entry(tool)) + "\nnot json\n[1]\n", encoding="utf-8"
        )
    (tmp_path / "audit.jsonl.bak").write_text(json.dumps(entry("a.bak")), encoding="utf-8")
    files = audit_files(log)
    assert [f.name for f in files] == ["audit.jsonl.2", "audit.jsonl.1", "audit.jsonl"]
    assert [e["tool"] for e in sg.read_entries(files)] == ["a.old", "a.mid", "a.new"]


def test_suggest_cli(project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "audit.jsonl"
    calls = [entry("files.read_file", path="a"), entry("sh.run", command="rm -rf /")]
    log.write_text("\n".join(json.dumps(e) for e in calls), encoding="utf-8")
    out = tmp_path / "draft.yaml"
    args = ["policy", "suggest", "--audit-log", str(log), "--project", str(project)]
    assert main([*args, "--config", str(tmp_path / "nope.yaml"), "-o", str(out)]) == 0
    assert "flagged for review" in capsys.readouterr().err
    assert {r.tool for r in load_policy_config(out).rules} == {"files.read_file", "sh.run"}
    assert main([*args, "-o", str(out), "--config", str(tmp_path / "nope.yaml")]) == 2  # exists
    assert main(["policy", "suggest", "--audit-log", str(tmp_path / "none.jsonl")]) == 1
