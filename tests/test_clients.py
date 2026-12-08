"""Reading MCP client configs, `init`, `install` and `undo`."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from mcp_gateway import clients, paths, wizard
from mcp_gateway.clients import CLIENTS, ConfigFile
from mcp_gateway.config import load_config, load_runtime_settings
from mcp_gateway.policy import templates
from mcp_gateway.policy.testing import parse_cases, run_cases


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """A user with an empty home on every platform, and no source checkout."""
    monkeypatch.setattr(paths, "source_root", lambda: None)
    home = tmp_path / "home"
    home.mkdir()
    return {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "APPDATA": str(home / "AppData" / "Roaming"),
        "LOCALAPPDATA": str(home / "AppData" / "Local"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "MCP_GATEWAY_HOME": str(tmp_path / "guard-home"),
    }


@pytest.fixture
def project(tmp_path: Path) -> Path:
    path = tmp_path / "project"
    path.mkdir()
    return path


def place(client: str, env: dict[str, str], project: Path, text: str, scope: Any = None) -> Path:
    path = clients.location_for(client, scope, project, env).path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def config_file(client: str, scope: clients.Scope = "user") -> ConfigFile:
    return ConfigFile(CLIENTS[client], Path("x.json"), scope)


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #
def test_jsonc_comments_and_trailing_commas() -> None:
    text = '// head\n{"a": "//not a comment", /* c */ "b": [1, 2,], "c": "a\\"/*x*/",}\n'
    assert json.loads(clients.strip_jsonc(text)) == {
        "a": "//not a comment",
        "b": [1, 2],
        "c": 'a"/*x*/',
    }


@pytest.mark.parametrize(
    ("dialect", "value", "expected"),
    [
        ("shell", "${TOKEN}", "${TOKEN}"),
        ("shell", "${TOKEN:-x}", "${TOKEN:-x}"),
        ("shell", "$5 and $HOME", "$$5 and $$HOME"),
        ("vscode", "${env:TOKEN}", "${TOKEN}"),
        ("vscode", "${workspaceFolder}/src", "<project>/src"),
        ("vscode", "${input:api-key}", "${API_KEY}"),
        ("literal", "${TOKEN}", "$${TOKEN}"),
        ("literal", "price: $5", "price: $$5"),
    ],
)
def test_values_keep_their_meaning(dialect: Any, value: str, expected: str) -> None:
    project = Path("/p")
    out, _ = clients.translate_value(value, dialect, project, Path("/h"))
    assert out == expected.replace("<project>", str(project))


def test_names_become_valid_and_unique() -> None:
    assert clients.normalise_name("Weather Server") == "weather_server"
    assert clients.normalise_name("123-Go!") == "go"
    assert clients.normalise_name("!!!") == "server"
    assert clients.normalise_name("files", ["files"]) == "files_2"
    assert len(clients.normalise_name("x" * 80)) <= 32


@pytest.mark.parametrize(
    ("name", "entry", "expected"),
    [
        ("mcp-gateway-guard", {"command": "anything"}, True),
        ("g", {"command": "uvx", "args": ["mcp-gateway-guard"]}, True),
        (
            "g",
            {"command": "uvx", "args": ["--from", "mcp-gateway-guard==0.1.0", "mcp-gateway-guard"]},
            True,
        ),
        ("g", {"command": "/venv/bin/python", "args": ["-m", "mcp_gateway"]}, True),
        ("g", {"command": "C:\\tools\\mcp-gateway.exe"}, True),
        # A path that merely contains the name is somebody else's server.
        (
            "w",
            {"command": "/src/mcp-gateway/.venv/bin/python", "args": ["/src/mcp-gateway/w.py"]},
            False,
        ),
        ("w", {"command": "npx", "args": ["-y", "weather"]}, False),
        ("g", {"command": "npx", "args": ["-y", "mcp-gateway-guard"]}, True),
        ("g", {"command": "npx.cmd", "args": ["-y", "mcp-gateway-guard@0.1.0"]}, True),
        # The old name: still the gateway under uvx, but on npm an unrelated package.
        ("g", {"command": "uvx", "args": ["veto-mcp"]}, True),
        ("v", {"command": "npx", "args": ["-y", "veto-mcp"]}, False),
    ],
)
def test_the_gateway_is_recognised(name: str, entry: dict[str, Any], expected: bool) -> None:
    assert clients.is_gateway(name, entry) is expected


def test_entry_shapes_are_converted() -> None:
    home, proj = Path("/h"), Path("/p")
    stdio, _ = clients.convert_entry(
        config_file("claude-desktop"),
        "s",
        {"command": "npx", "args": ["-y", "pkg"], "env": {"K": "v"}, "disabled": True},
        None,
        home,
    )
    assert stdio == {
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "pkg"],
        "env": {"K": "v"},
        "enabled": False,
    }
    http, _ = clients.convert_entry(
        config_file("vscode"),
        "s",
        {"type": "http", "url": "https://x/mcp", "headers": {"A": "${env:T}"}},
        None,
        home,
    )
    assert http == {
        "transport": "streamable_http",
        "url": "https://x/mcp",
        "headers": {"A": "${T}"},
    }
    old_zed, _ = clients.convert_entry(
        config_file("zed"), "s", {"command": {"path": "srv", "args": ["a"]}}, None, home
    )
    assert old_zed == {"transport": "stdio", "command": "srv", "args": ["a"]}
    project, _ = clients.convert_entry(
        config_file("claude-code", "project"), "s", {"command": "srv"}, proj, home
    )
    assert project is not None
    assert project["cwd"] == str(proj)


@pytest.mark.parametrize(
    ("client", "entry", "reason"),
    [
        ("claude-desktop", {"url": "http://localhost:9/sse"}, "SSE"),
        ("vscode", {"type": "sse", "url": "http://localhost:9/events"}, "SSE"),
        ("zed", {"source": "extension", "settings": {}}, "extension"),
        ("cursor", {"args": ["x"]}, "neither a command nor a url"),
        ("cursor", {"command": "x", "env": ["not", "a", "map"]}, "env"),
    ],
)
def test_entries_that_cannot_be_imported_say_why(
    client: str, entry: dict[str, Any], reason: str
) -> None:
    converted, notes = clients.convert_entry(config_file(client), "s", entry, None, Path("/h"))
    assert converted is None
    assert reason in notes[0]


def test_every_client_is_discovered(env: dict[str, str], project: Path) -> None:
    server = {"command": "srv"}
    place("claude-desktop", env, project, json.dumps({"mcpServers": {"a": server}}))
    place("claude-code", env, project, json.dumps({"mcpServers": {"b": server}}))
    place("cursor", env, project, "// c\n" + json.dumps({"mcpServers": {"c": server}}))
    place("vscode", env, project, json.dumps({"servers": {"d": server}}))
    place("windsurf", env, project, json.dumps({"mcpServers": {"e": server}}))
    place("zed", env, project, json.dumps({"context_servers": {"f": server}, "theme": "x"}))
    place("cline", env, project, json.dumps({"mcpServers": {"g": server}}))
    found = clients.discover(project, env)
    assert found.errors == []
    assert sorted(c.client.id for c, _ in found.files) == sorted(CLIENTS)
    imported, skipped = clients.import_servers(found, cwd=project, env=env)
    # The same server in the six user configs is imported once. The project one
    # (Claude Code's .mcp.json) runs in the project folder, so it is a different server.
    assert [s.name for s in imported] == ["a", "b"]
    assert skipped == []
    assert imported[1].entry["cwd"] == str(project)


def test_a_broken_client_file_is_reported_not_fatal(env: dict[str, str], project: Path) -> None:
    place("cursor", env, project, "{not json")
    found = clients.discover(project, env)
    assert found.files == []
    assert "not valid JSON" in found.errors[0]


# --------------------------------------------------------------------------- #
# init
# --------------------------------------------------------------------------- #
DESKTOP = {
    "theme": "dark",
    "mcpServers": {
        "Weather Server": {"command": "python", "args": ["weather.py"]},
        "old": {"url": "http://localhost:9/sse"},
        "mcp-gateway-guard": {"command": "uvx", "args": ["mcp-gateway-guard"]},
    },
}


def run_init(env: dict[str, str], project: Path, **options: Any) -> tuple[int, str]:
    out = io.StringIO()
    code = wizard.init(
        wizard.Console(assume_yes=True, out=out),
        wizard.InitOptions(cwd=project, **options),
        env,
    )
    return code, out.getvalue()


def test_init_imports_writes_a_starter_policy_and_rewrites(
    env: dict[str, str], project: Path
) -> None:
    desktop = place("claude-desktop", env, project, json.dumps(DESKTOP))
    code_mcp = place(
        "claude-code",
        env,
        project,
        json.dumps({"mcpServers": {"gh": {"command": "npx", "env": {"T": "${GH_TOKEN}"}}}}),
    )
    code, out = run_init(env, project)
    assert code == 0, out
    assert "old" in out  # reported, not silently dropped
    assert "SSE" in out

    folder = paths.config_dir(env)
    loaded = load_config(
        load_runtime_settings(config=folder / "gateway.yaml"), env={**env, "GH_TOKEN": "t"}
    )
    assert [s.name for s in loaded.gateway.servers] == ["weather_server", "gh"]
    assert loaded.policy_source == "file"
    assert {(r.tool, r.decision) for r in loaded.policies.rules} == {
        ("weather_server.*", "require_approval"),
        ("gh.*", "require_approval"),
    }
    assert "GH_TOKEN" in out  # unset variables are called out

    # The gateway is now the only server in each client, and starts with this config.
    rewritten = json.loads(desktop.read_text(encoding="utf-8"))
    assert rewritten["theme"] == "dark"  # the rest of the file is kept
    assert list(rewritten["mcpServers"]) == ["mcp-gateway-guard"]
    args = rewritten["mcpServers"]["mcp-gateway-guard"]["args"]
    assert args[-2:] == ["--config", str(folder / "gateway.yaml")]
    assert list(json.loads(code_mcp.read_text(encoding="utf-8"))["mcpServers"]) == [
        "mcp-gateway-guard"
    ]


def test_undo_restores_the_originals_byte_for_byte(env: dict[str, str], project: Path) -> None:
    original = "// keep this comment\n" + json.dumps(DESKTOP, indent=4) + "\n"
    desktop = place("cursor", env, project, original)
    assert run_init(env, project)[0] == 0
    assert desktop.read_text(encoding="utf-8") != original

    out = io.StringIO()
    assert wizard.undo(wizard.Console(out=out), env=env) == 0
    assert desktop.read_text(encoding="utf-8") == original
    assert "restored" in out.getvalue()
    out = io.StringIO()
    wizard.undo(wizard.Console(out=out), env=env)
    assert "Nothing to undo" in out.getvalue()


def test_undo_keeps_edits_made_since(env: dict[str, str], project: Path) -> None:
    desktop = place("claude-desktop", env, project, json.dumps(DESKTOP))
    run_init(env, project)
    edited = json.loads(desktop.read_text(encoding="utf-8"))
    edited["theme"] = "light"  # the user changed something else afterwards
    desktop.write_text(json.dumps(edited), encoding="utf-8")

    wizard.undo(wizard.Console(out=io.StringIO()), env=env)
    restored = json.loads(desktop.read_text(encoding="utf-8"))
    assert restored["theme"] == "light"
    assert restored["mcpServers"] == DESKTOP["mcpServers"]


def test_init_single_file(env: dict[str, str], project: Path) -> None:
    place("claude-desktop", env, project, json.dumps(DESKTOP))
    code, out = run_init(env, project, single_file=True, rewrite=False)
    assert code == 0, out
    folder = paths.config_dir(env)
    assert not (folder / "policies.yaml").exists()
    loaded = load_config(load_runtime_settings(config=folder / "gateway.yaml"), env=env)
    assert loaded.policy_source == "inline"
    assert loaded.policies.rules[0].tool == "weather_server.*"


def test_init_with_no_clients_still_writes_a_working_config(
    env: dict[str, str], project: Path
) -> None:
    code, out = run_init(env, project)
    assert code == 0, out
    loaded = load_config(load_runtime_settings(), env=env)
    assert loaded.settings.config == paths.config_dir(env) / "gateway.yaml"
    assert loaded.gateway.servers == []


def test_init_needs_yes_without_a_terminal(env: dict[str, str], project: Path) -> None:
    place("claude-desktop", env, project, json.dumps(DESKTOP))
    console = wizard.Console(out=io.StringIO(), inp=io.StringIO())
    with pytest.raises(wizard.NotInteractiveError, match="--yes"):
        wizard.init(console, wizard.InitOptions(cwd=project), env)


def test_init_does_not_replace_files_without_asking(env: dict[str, str], project: Path) -> None:
    folder = paths.config_dir(env)
    folder.mkdir(parents=True)
    (folder / "gateway.yaml").write_text("servers: []\n", encoding="utf-8")

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    console = wizard.Console(out=io.StringIO(), inp=Terminal("n\n"))
    assert wizard.init(console, wizard.InitOptions(cwd=project, rewrite=False), env) == 1
    assert (folder / "gateway.yaml").read_text(encoding="utf-8") == "servers: []\n"


def test_starter_policy_lists_discovered_tools_commented_out() -> None:
    server = clients.ImportedServer(
        "files", "files", config_file("claude-desktop"), {"name": "files", "command": "x"}
    )
    text = wizard.policy_yaml(
        [server],
        {"files": [wizard.DiscoveredTool("read", True), wizard.DiscoveredTool("delete", None)]},
    )
    data = yaml.safe_load(text)
    assert data["rules"] == [
        {
            "tool": "files.*",
            "decision": "require_approval",
            "reason": "Imported from Claude Desktop; not reviewed yet.",
        }
    ]
    assert "# - {tool: files.read, decision: allow}  # read-only hint" in text
    assert "# - {tool: files.delete, decision: allow}\n" in text


TEMPLATED = {
    "mcpServers": {
        "disk": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]},
        "notes db": {"command": "uvx", "args": ["mcp-server-sqlite", "--db-path", "n.db"]},
        "web": {"command": "uvx", "args": ["mcp-server-fetch"]},
        "Weather": {"command": "python", "args": ["weather.py"]},
    }
}


def test_init_template_replaces_require_approval_for_matching_servers(
    env: dict[str, str], project: Path
) -> None:
    from mcp_gateway.policy import PolicyEngine  # noqa: PLC0415

    place("claude-desktop", env, project, json.dumps(TEMPLATED))
    code, out = run_init(
        env, project, rewrite=False, templates=["filesystem", "sqlite=notes_db", "web"]
    )
    assert code == 0, out
    assert "disk: filesystem template, project" in out
    loaded = load_config(
        load_runtime_settings(config=paths.config_dir(env) / "gateway.yaml"), env=env
    )
    engine = PolicyEngine(loaded.policies)
    assert engine.evaluate("disk.read_text_file", {"path": "src/a.py"}).allowed
    assert engine.evaluate("disk.read_text_file", {"path": "../x"}).denied
    assert engine.evaluate("notes_db.read_query", {"query": "SELECT 1"}).allowed
    assert engine.evaluate("notes_db.write_query", {"query": "DELETE FROM t"}).denied
    assert engine.evaluate("web.fetch", {"url": "https://example.com/"}).allowed
    assert engine.evaluate("weather.anything", {}).decision == "require_approval"


@pytest.mark.parametrize("name", templates.names())
def test_init_template_loads_every_template_and_its_samples_pass(
    env: dict[str, str], project: Path, name: str
) -> None:
    template = templates.TEMPLATES[name]
    entry = {"command": "npx", "args": ["-y", template.match[0]]}
    place("claude-desktop", env, project, json.dumps({"mcpServers": {"srv": entry}}))
    code, out = run_init(env, project, rewrite=False, templates=[name])
    assert code == 0, out
    assert f"srv: {name} template" in out
    loaded = load_config(
        load_runtime_settings(config=paths.config_dir(env) / "gateway.yaml"), env=env
    )
    cases = parse_cases({"tests": template.sample_cases("srv", project)}, project / "t.yaml")
    failures = [r for r in run_cases(loaded.policies, cases.tests) if not r.passed]
    assert not failures, [(f.case.label(f.index), f.problems) for f in failures]


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ("nope", "no template 'nope'"),
        ("github", "no imported server runs github"),
        ("sqlite=ghost", "no imported server 'ghost'"),
    ],
)
def test_init_template_errors_write_nothing(
    env: dict[str, str], project: Path, spec: str, message: str
) -> None:
    place("claude-desktop", env, project, json.dumps(TEMPLATED))
    code, out = run_init(env, project, rewrite=False, templates=[spec])
    assert code == 2, out
    assert message in out
    assert not (paths.config_dir(env) / "gateway.yaml").exists()


# --------------------------------------------------------------------------- #
# install
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("client", sorted(CLIENTS))
def test_install_print_shows_a_snippet_for_every_client(
    client: str, env: dict[str, str], project: Path
) -> None:
    out = io.StringIO()
    options = wizard.InstallOptions(client=client, print_only=True, cwd=project)
    assert wizard.install(wizard.Console(out=out), options, env) == 0
    body = json.loads(out.getvalue().split("\n", 1)[1])
    entry = body[CLIENTS[client].key][clients.GATEWAY_ENTRY]
    assert entry["args"][:2] == ["-m", "mcp_gateway"]
    assert not clients.location_for(client, None, project, env).path.exists()  # printed only


def test_install_adds_the_entry_and_keeps_the_others(env: dict[str, str], project: Path) -> None:
    path = place("vscode", env, project, json.dumps({"servers": {"x": {"command": "x"}}}))
    out = io.StringIO()
    wizard.install(wizard.Console(out=out), wizard.InstallOptions("vscode", cwd=project), env)
    servers = json.loads(path.read_text(encoding="utf-8"))["servers"]
    assert list(servers) == ["x", "mcp-gateway-guard"]
    assert servers["mcp-gateway-guard"]["type"] == "stdio"
    assert "other server(s) (x)" in out.getvalue()

    wizard.install(
        wizard.Console(out=io.StringIO()),
        wizard.InstallOptions("vscode", only=True, cwd=project),
        env,
    )
    assert list(json.loads(path.read_text(encoding="utf-8"))["servers"]) == ["mcp-gateway-guard"]


def test_install_into_a_missing_file_and_undo_removes_it(
    env: dict[str, str], project: Path
) -> None:
    wizard.install(wizard.Console(out=io.StringIO()), wizard.InstallOptions("windsurf"), env)
    path = clients.location_for("windsurf", None, project, env).path
    assert "mcp-gateway-guard" in json.loads(path.read_text(encoding="utf-8"))["mcpServers"]
    wizard.undo(wizard.Console(out=io.StringIO()), env=env)
    assert not path.exists()


def test_launcher_for_throwaway_environments(tmp_path: Path) -> None:
    uvx = "/home/u/.cache/uv/archive-v0/abc/bin/python"
    assert clients.gateway_command(executable=uvx, prefix=tmp_path) == (
        "uvx",
        ["--compile-bytecode", "mcp-gateway-guard"],
    )
    # A uv cache anywhere (UV_CACHE_DIR): found by its layout, not by a "uv" folder name.
    # Found by the end-to-end audit, where init wrote the cache's temporary interpreter.
    cache = tmp_path / "build-cache"
    env = cache / "archive-v0" / "nm4L5_8ynHkelgTw"
    (env / "Scripts").mkdir(parents=True)
    (cache / "CACHEDIR.TAG").write_text("Signature: 8a477f597d28d172789f06886806bc55\n")
    exe = str(env / "Scripts" / "python.exe")
    assert clients.gateway_command(executable=exe, prefix=env) == (
        "uvx",
        ["--compile-bytecode", "mcp-gateway-guard"],
    )
    # A folder that only happens to be called archive-v0 is not a uv cache.
    odd = tmp_path / "projects" / "archive-v0" / "app"
    odd.mkdir(parents=True)
    assert clients.gateway_command(executable=str(odd / "python"), prefix=odd)[0] != "uvx"
    # pipx run: a venv with pipx metadata directly in <PIPX_HOME>/.cache, wherever that is.
    run = tmp_path / "anywhere" / ".cache" / "c2c5dd78"
    run.mkdir(parents=True)
    (run / "pipx_metadata.json").write_text("{}", encoding="utf-8")
    assert clients.gateway_command(executable=str(run / "python"), prefix=run) == (
        "pipx",
        ["run", "mcp-gateway-guard"],
    )
    # pipx install keeps the same metadata in venvs/<name>: that one lasts.
    kept = tmp_path / "pipx" / "venvs" / "mcp-gateway-guard"
    kept.mkdir(parents=True)
    (kept / "pipx_metadata.json").write_text("{}", encoding="utf-8")
    assert clients.gateway_command(executable="py", prefix=kept)[0] == "py"
    venv = "/home/u/.local/share/uv/tools/mcp-gateway-guard/bin/python"
    assert clients.gateway_command(Path("/c/g.yaml"), executable=venv, prefix=tmp_path) == (
        venv,
        ["-m", "mcp_gateway", "--config", str(Path("/c/g.yaml"))],
    )


def test_claude_code_entry_loads_the_gateway_tools_up_front() -> None:
    """Without alwaysLoad, headless Claude Code answers before the gateway connects.

    Found in the real-agent trial (docs/agent-trial.md): the tools were deferred
    behind Claude Code's own tool search and the agent never saw search_tools.
    Other clients do not know the key, so only Claude Code gets it.
    """
    entry = clients.gateway_entry(CLIENTS["claude-code"], "mcp-gateway-guard", [])
    assert entry["alwaysLoad"] is True
    assert entry["type"] == "stdio"
    for other in ("claude-desktop", "cursor", "vscode", "zed"):
        assert "alwaysLoad" not in clients.gateway_entry(CLIENTS[other], "mcp-gateway-guard", [])
