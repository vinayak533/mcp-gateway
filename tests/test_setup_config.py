"""Running with no config, the 5-line config, the single-file form, versions, migrate."""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

import pytest

from mcp_gateway import migrate, paths
from mcp_gateway.config import (
    IMPLICIT_POLICY_REASON,
    ConfigError,
    load_config,
    load_runtime_settings,
)
from mcp_gateway.policy.engine import PolicyEngine


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


FIVE_LINES = """\
version: 1
servers:
  - name: weather
    command: python
    args: [weather_server.py]
"""


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """An isolated user: MCP_GATEWAY_HOME, and no source checkout to find config/ in."""
    monkeypatch.setattr(paths, "source_root", lambda: None)
    return {"MCP_GATEWAY_HOME": str(tmp_path / "home")}


# --------------------------------------------------------------------------- #
# Where things live
# --------------------------------------------------------------------------- #
def test_user_folders_follow_each_platform(tmp_path: Path) -> None:
    env = {"HOME": "/h", "APPDATA": "C:/Roam", "LOCALAPPDATA": "C:/Local"}
    state = tmp_path / "s"  # absolute on every platform
    assert paths.config_dir(env, "win32") == Path("C:/Roam/mcp-gateway")
    assert paths.cache_dir(env, "win32") == Path("C:/Local/mcp-gateway/Cache")
    assert paths.config_dir(env, "darwin") == Path("/h/Library/Application Support/mcp-gateway")
    assert paths.cache_dir(env, "darwin") == Path("/h/Library/Caches/mcp-gateway")
    assert paths.config_dir(env, "linux") == Path("/h/.config/mcp-gateway")
    assert paths.state_dir({**env, "XDG_STATE_HOME": str(state)}, "linux") == state / "mcp-gateway"
    # A relative XDG variable is ignored (the spec says so), not resolved against the cwd.
    assert paths.config_dir({**env, "XDG_CONFIG_HOME": "rel"}, "linux") == Path(
        "/h/.config/mcp-gateway"
    )


def test_one_home_folder_overrides_all_three(tmp_path: Path) -> None:
    env = {"MCP_GATEWAY_HOME": str(tmp_path)}
    assert paths.config_dir(env) == tmp_path.resolve()
    assert paths.state_dir(env) == tmp_path.resolve() / "state"
    assert paths.cache_dir(env) == tmp_path.resolve() / "cache"


# --------------------------------------------------------------------------- #
# No config at all
# --------------------------------------------------------------------------- #
def test_no_config_anywhere_runs_with_nothing_allowed(home: dict[str, str]) -> None:
    loaded = load_config(load_runtime_settings(), env=home)
    assert loaded.settings.config is None
    assert loaded.gateway.servers == []
    assert loaded.policy_source == "none"
    assert loaded.policies.rules == []
    assert PolicyEngine(loaded.policies).evaluate("anything.at_all", {}).denied
    # The audit log goes to the state folder, not the current directory.
    assert loaded.gateway.audit.path == paths.state_dir(home) / "logs" / "audit.jsonl"


def test_the_users_gateway_yaml_is_found(home: dict[str, str]) -> None:
    write(paths.config_dir(home) / "gateway.yaml", FIVE_LINES)
    loaded = load_config(load_runtime_settings(), env=home)
    assert loaded.settings.config == paths.config_dir(home) / "gateway.yaml"


def test_the_current_directory_is_never_searched(
    home: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cloned repo must not be able to supply the commands the gateway runs."""
    project = tmp_path / "repo"
    write(project / "gateway.yaml", FIVE_LINES)
    write(project / "config" / "gateway.yaml", FIVE_LINES)
    monkeypatch.chdir(project)
    assert load_config(load_runtime_settings(), env=home).settings.config is None


# --------------------------------------------------------------------------- #
# The 5-line gateway.yaml: no policy file means every call needs approval
# --------------------------------------------------------------------------- #
def test_five_line_config_works_and_every_call_needs_approval(tmp_path: Path) -> None:
    path = write(tmp_path / "gateway.yaml", FIVE_LINES)
    assert len(path.read_text(encoding="utf-8").splitlines()) == 5
    loaded = load_config(load_runtime_settings(config=path), env={})
    assert loaded.policy_source == "none"
    assert [(r.tool, r.decision) for r in loaded.policies.rules] == [
        ("weather.*", "require_approval")
    ]
    decision = PolicyEngine(loaded.policies).evaluate("weather.get_weather", {"city": "Oslo"})
    assert decision.decision == "require_approval"
    assert IMPLICIT_POLICY_REASON in (decision.reason or "")
    # Hot reload of "no policy" gives the same implicit policy, never an empty allow.
    assert loaded.load_policy() == loaded.policies


def test_policy_next_to_gateway_yaml_is_used(tmp_path: Path) -> None:
    path = write(tmp_path / "gateway.yaml", FIVE_LINES)
    write(tmp_path / "policies.yaml", "rules:\n  - {tool: weather.*, decision: allow}\n")
    loaded = load_config(load_runtime_settings(config=path), env={})
    assert loaded.policy_source == "file"
    assert loaded.policies.rules[0].decision == "allow"


def test_a_named_policy_file_that_is_missing_is_an_error(tmp_path: Path) -> None:
    path = write(tmp_path / "gateway.yaml", FIVE_LINES)
    settings = load_runtime_settings(config=path, policies=tmp_path / "nope.yaml")
    with pytest.raises(ConfigError, match="policy file not found"):
        load_config(settings, env={})


# --------------------------------------------------------------------------- #
# Single file: the policy as a section of gateway.yaml
# --------------------------------------------------------------------------- #
SINGLE = FIVE_LINES + "policies:\n  rules:\n    - {tool: weather.get_weather, decision: allow}\n"


def test_single_file_config(tmp_path: Path) -> None:
    path = write(tmp_path / "gateway.yaml", SINGLE)
    loaded = load_config(load_runtime_settings(config=path), env={})
    assert loaded.policy_source == "inline"
    assert loaded.settings.policies == path
    assert loaded.policies.rules[0].tool == "weather.get_weather"
    assert loaded.load_policy() == loaded.policies


def test_two_policies_are_an_error_not_a_merge(tmp_path: Path) -> None:
    path = write(tmp_path / "gateway.yaml", SINGLE)
    write(tmp_path / "policies.yaml", "rules: []\n")
    with pytest.raises(ConfigError, match="defined twice"):
        load_config(load_runtime_settings(config=path), env={})


def test_the_inline_policy_ignores_the_environment(tmp_path: Path) -> None:
    text = (
        FIVE_LINES
        + 'policies:\n  rules:\n    - {tool: weather.x, decision: deny, reason: "${R}"}\n'
    )
    path = write(tmp_path / "gateway.yaml", text)
    loaded = load_config(load_runtime_settings(config=path), env={"R": "interpolated"})
    assert loaded.policies.rules[0].reason == "${R}"  # taken literally
    override = {"MCP_GATEWAY__POLICIES__DEFAULT": "allow"}
    with pytest.raises(ConfigError, match="cannot be set from the environment"):
        load_config(load_runtime_settings(config=path), env=override)


def test_inline_policy_problems_name_the_section(tmp_path: Path) -> None:
    text = FIVE_LINES + "policies:\n  rules:\n    - {tool: weather.x, decision: maybe}\n"
    path = write(tmp_path / "gateway.yaml", text)
    with pytest.raises(ConfigError, match=r"policies\.rules\[0\]"):
        load_config(load_runtime_settings(config=path), env={})


# --------------------------------------------------------------------------- #
# Schema versions and `migrate`
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("2", "upgrade mcp-gateway-guard"),
        ("0", "mcp-gateway-guard migrate"),
        ("'1'", "mcp-gateway-guard migrate"),
    ],
)
def test_wrong_versions_say_what_to_do(tmp_path: Path, version: str, expected: str) -> None:
    path = write(tmp_path / "gateway.yaml", FIVE_LINES.replace("version: 1", f"version: {version}"))
    with pytest.raises(ConfigError, match=expected):
        load_config(load_runtime_settings(config=path), env={})


def test_migrate_adds_the_version_and_keeps_comments(tmp_path: Path) -> None:
    original = "# my servers\n# (hand written)\n\nservers: []  # none yet\n"
    path = write(tmp_path / "gateway.yaml", original)
    result = migrate.migrate_file(path, dry_run=True)
    assert result.changed
    assert result.before is None
    assert path.read_text(encoding="utf-8") == original  # dry run writes nothing

    result = migrate.migrate_file(path)
    text = path.read_text(encoding="utf-8")
    assert text == "# my servers\n# (hand written)\n\nversion: 1\n\nservers: []  # none yet\n"
    assert result.backup is not None
    assert result.backup.read_text(encoding="utf-8") == original
    assert not migrate.migrate_file(path).changed  # idempotent


def test_migrate_refuses_files_from_a_newer_version(tmp_path: Path) -> None:
    path = write(tmp_path / "policies.yaml", "version: 9\nrules: []\n")
    with pytest.raises(ConfigError, match="upgrade mcp-gateway-guard"):
        migrate.migrate_file(path)


def test_migrate_command(tmp_path: Path) -> None:
    import subprocess  # noqa: PLC0415

    gateway = write(tmp_path / "gateway.yaml", "servers: []\n")
    write(tmp_path / "policies.yaml", "rules: []\n")
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "mcp_gateway", "migrate", "--config", str(gateway)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.count("migrated to version 1") == 2
    assert (tmp_path / "policies.yaml").read_text(encoding="utf-8").startswith("version: 1\n")


def test_the_npm_launcher_runs_the_same_version() -> None:
    import json  # noqa: PLC0415

    from conftest import ROOT  # noqa: PLC0415
    from mcp_gateway import __version__  # noqa: PLC0415

    package = json.loads(
        (ROOT / "npm" / "mcp-gateway-guard" / "package.json").read_text(encoding="utf-8")
    )
    assert package["version"] == __version__
    assert package["bin"] == {"mcp-gateway-guard": "bin/mcp-gateway-guard.js"}
    launcher = (ROOT / "npm" / "mcp-gateway-guard" / "bin" / "mcp-gateway-guard.js").read_text(
        encoding="utf-8"
    )
    assert "mcp-gateway-guard==${version}" in launcher  # pinned to its own version, not "latest"


def test_the_mcp_registry_entry_names_this_release() -> None:
    # The registry verifies the PyPI package by the `mcp-name:` line in its
    # description (README.md), and refuses a version that PyPI does not have.
    import json  # noqa: PLC0415

    from conftest import ROOT  # noqa: PLC0415
    from mcp_gateway import __version__  # noqa: PLC0415

    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert server["version"] == __version__
    assert len(server["description"]) <= 100  # the registry's limit
    assert [(p["registryType"], p["identifier"], p["version"]) for p in server["packages"]] == [
        ("pypi", "mcp-gateway-guard", __version__)
    ]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"\nmcp-name: {server['name']}\n" in readme
