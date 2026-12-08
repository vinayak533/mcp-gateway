"""Typed, validated configuration with readable errors."""

from __future__ import annotations

import io
import logging
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from mcp_gateway import config
from mcp_gateway.config import (
    ConfigError,
    GatewayConfig,
    HttpServerConfig,
    StdioServerConfig,
    iter_secret_values,
    load_config,
    load_gateway_config,
    load_policy_config,
    load_runtime_settings,
)
from mcp_gateway.logging_setup import configure_logging, install_secret_redaction

SECRET = "sk-test-supersecret-123"  # noqa: S105 - a fake secret to hunt for


def write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


def gateway(tmp_path: Path, text: str, env: dict[str, str] | None = None) -> GatewayConfig:
    return load_gateway_config(write(tmp_path, "gateway.yaml", text), env or {})


def gateway_error(tmp_path: Path, text: str, env: dict[str, str] | None = None) -> str:
    with pytest.raises(ConfigError) as info:
        gateway(tmp_path, text, env)
    return str(info.value)


MINIMAL = """
servers:
  - name: weather
    command: python
    args: [examples/weather_server.py]
"""


# --------------------------------------------------------------------------- #
# Valid configs
# --------------------------------------------------------------------------- #
def test_shipped_config_files_are_valid() -> None:
    loaded = load_config(load_runtime_settings(), env={})
    assert [s.name for s in loaded.gateway.servers] == ["weather", "sqlite", "files"]
    assert loaded.policies.default == "deny"
    assert loaded.policies.rules


def test_minimal_config_gets_defaults(tmp_path: Path) -> None:
    cfg = gateway(tmp_path, MINIMAL)
    (server,) = cfg.servers
    assert isinstance(server, StdioServerConfig)
    assert server.transport == "stdio"  # the default transport
    assert server.timeouts.call_seconds == 60.0
    assert server.restart.max_attempts == 5
    assert server.cwd is None
    assert cfg.enabled_servers == [server]


def test_empty_file_is_an_empty_config(tmp_path: Path) -> None:
    assert gateway(tmp_path, "").servers == []


def test_defaults_merge_into_servers_and_server_values_win(tmp_path: Path) -> None:
    cfg = gateway(
        tmp_path,
        """
        defaults:
          timeouts: {call_seconds: 5, connect_seconds: 7}
          health_check_seconds: 2
        servers:
          - name: a
            command: python
          - name: b
            command: python
            timeouts: {call_seconds: 9}
            health_check_seconds: 3
        """,
    )
    a, b = cfg.servers

    def values(s: StdioServerConfig | HttpServerConfig) -> tuple[float, float, float]:
        return (s.timeouts.call_seconds, s.timeouts.connect_seconds, s.health_check_seconds)

    assert values(a) == (5, 7, 2)
    assert values(b) == (9, 7, 3)  # b overrides one timeout and keeps the other default
    assert b.timeouts.list_tools_seconds == 15.0


def test_relative_cwd_resolves_against_the_config_folder(tmp_path: Path) -> None:
    cfg = gateway(tmp_path, MINIMAL.replace("args:", "cwd: ../work\n    args:"))
    (server,) = cfg.servers
    assert isinstance(server, StdioServerConfig)
    assert server.cwd == (tmp_path.parent / "work").resolve()


def _link(link: Path, target: Path, *, folder: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=folder)
    except OSError:
        pytest.skip("creating symlinks is not permitted here (Windows without Developer Mode)")


def test_relative_paths_start_where_a_configmap_lists_the_file(tmp_path: Path) -> None:
    # Kubernetes mounts a ConfigMap as gateway.yaml -> ..data/gateway.yaml and
    # ..data -> ..<timestamp>/. Following the file's symlink put ../logs inside
    # the read-only mount (the Helm chart's pod crashed on it) and cwd: .. on the
    # mount itself.
    app = tmp_path / "app"
    mount = app / "config"
    stamp = mount / "..2026_12_08_10_00_00.1"
    stamp.mkdir(parents=True)
    write(
        stamp,
        "gateway.yaml",
        MINIMAL.replace("args:", "cwd: ..\n    args:") + "audit:\n  path: ../logs/audit.jsonl\n",
    )
    write(
        stamp,
        "policies.yaml",
        "rules:\n  - tool: files.read\n    decision: allow\n"
        "    paths: [{argument: path, allowed_dirs: [../data]}]\n",
    )
    _link(mount / "..data", Path(stamp.name), folder=True)
    for name in ("gateway.yaml", "policies.yaml"):
        _link(mount / name, Path("..data") / name)

    cfg = load_gateway_config(mount / "gateway.yaml", {})
    (server,) = cfg.servers
    assert isinstance(server, StdioServerConfig)
    assert cfg.audit.path == (app / "logs" / "audit.jsonl").resolve()
    assert server.cwd == app.resolve()
    (rule,) = load_policy_config(mount / "policies.yaml").rules
    assert rule.paths[0].allowed_dirs == [(app / "data").resolve()]


def test_http_server_config(tmp_path: Path) -> None:
    cfg = gateway(
        tmp_path,
        """
        servers:
          - name: remote
            transport: streamable_http
            url: https://mcp.example.com/mcp
          - name: local
            transport: streamable_http
            url: http://127.0.0.1:8001/mcp
        """,
    )
    remote, local = cfg.servers
    assert isinstance(remote, HttpServerConfig)
    assert isinstance(local, HttpServerConfig)
    assert str(local.url) == "http://127.0.0.1:8001/mcp"


def test_restart_backoff_is_exponential_and_capped() -> None:
    policy = config.RestartPolicy(initial_backoff_seconds=0.5, max_backoff_seconds=3)
    assert [policy.backoff(n) for n in range(1, 6)] == [0.5, 1.0, 2.0, 3.0, 3.0]
    assert policy.backoff(10_000) == 3.0


# --------------------------------------------------------------------------- #
# Missing / unreadable / malformed files
# --------------------------------------------------------------------------- #
def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="gateway config file not found"):
        load_gateway_config(tmp_path / "nope.yaml", {})


def test_directory_instead_of_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="found a directory"):
        load_gateway_config(tmp_path, {})


def test_yaml_syntax_error_has_line_and_column(tmp_path: Path) -> None:
    msg = gateway_error(tmp_path, "servers:\n  - name: a\n    command: [unclosed\n")
    assert "line " in msg
    assert "column " in msg


def test_duplicate_yaml_keys_are_rejected(tmp_path: Path) -> None:
    msg = gateway_error(tmp_path, "servers: []\nservers: []\n")
    assert "duplicate key 'servers'" in msg


def test_top_level_must_be_a_mapping(tmp_path: Path) -> None:
    assert "must be a mapping" in gateway_error(tmp_path, "- just\n- a list\n")


# --------------------------------------------------------------------------- #
# Schema errors are readable
# --------------------------------------------------------------------------- #
def test_unknown_key_suggests_the_right_one(tmp_path: Path) -> None:
    msg = gateway_error(tmp_path, "servers:\n  - name: weather\n    comand: python\n")
    assert "servers[0] (weather).comand: unknown key (did you mean 'command'?)" in msg
    assert "servers[0] (weather).command: Field required" in msg
    assert msg.startswith("invalid configuration in")


@pytest.mark.parametrize(
    ("snippet", "expected"),
    [
        ("  - name: Bad.Name\n    command: x\n", "String should match pattern"),
        ("  - name: a\n    command: ''\n", "at least 1 character"),
        ("  - name: a\n    transport: carrier-pigeon\n", "does not match any of the expected"),
        ("  - name: a\n    command: x\n  - name: a\n    command: y\n", "more than one server"),
        ("  - name: a\n    command: x\n    env: {'1BAD': v}\n", "invalid environment variable"),
        ("  - name: a\n    command: x\n    timeouts: {call_seconds: 0}\n", "greater than 0"),
        ("  - name: a\n    command: x\n    timeouts: {call_seconds: soon}\n", "valid number"),
        (
            "  - name: a\n    command: x\n"
            "    restart: {initial_backoff_seconds: 5, max_backoff_seconds: 1}\n",
            "max_backoff_seconds must be >= initial_backoff_seconds",
        ),
    ],
)
def test_invalid_server_entries(tmp_path: Path, snippet: str, expected: str) -> None:
    msg = gateway_error(tmp_path, "servers:\n" + snippet)
    assert expected in msg
    assert "Traceback" not in msg
    assert "pydantic" not in msg.lower()


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://mcp.example.com/mcp", "only allowed to localhost"),
        ("https://user:pw@mcp.example.com/mcp", "credentials in headers"),
        ("ftp://example.com", "URL scheme should be 'http' or 'https'"),
    ],
)
def test_invalid_http_urls(tmp_path: Path, url: str, expected: str) -> None:
    text = f"servers:\n  - name: r\n    transport: streamable_http\n    url: {url}\n"
    assert expected in gateway_error(tmp_path, text)


def test_insecure_http_can_be_allowed_explicitly(tmp_path: Path) -> None:
    text = (
        "servers:\n  - name: r\n    transport: streamable_http\n"
        "    url: http://10.0.0.5/mcp\n    allow_insecure_http: true\n"
    )
    assert gateway(tmp_path, text).servers[0].name == "r"


def test_all_problems_are_reported_at_once(tmp_path: Path) -> None:
    msg = gateway_error(
        tmp_path,
        "servers:\n  - name: a\n  - name: b\n    command: x\n    colour: red\n",
    )
    assert "(2 problems)" in msg


# --------------------------------------------------------------------------- #
# ${VAR} interpolation
# --------------------------------------------------------------------------- #
def test_interpolation_reads_env_with_defaults(tmp_path: Path) -> None:
    cfg = gateway(
        tmp_path,
        """
        servers:
          - name: a
            command: ${PY}
            args: ["--port=${PORT:-8000}", "cost: $$5"]
            env: {TOKEN: "${API_TOKEN}"}
        """,
        env={"PY": "python3", "API_TOKEN": SECRET},
    )
    (server,) = cfg.servers
    assert isinstance(server, StdioServerConfig)
    assert server.command == "python3"
    assert server.args == ["--port=8000", "cost: $5"]
    assert server.env["TOKEN"].get_secret_value() == SECRET


def test_gateway_python_builtin(tmp_path: Path) -> None:
    cfg = gateway(tmp_path, "servers:\n  - name: a\n    command: ${GATEWAY_PYTHON}\n")
    assert cfg.servers[0].command == sys.executable  # type: ignore[union-attr]


def test_missing_variable_names_the_variable_and_location(tmp_path: Path) -> None:
    msg = gateway_error(
        tmp_path, "servers:\n  - name: a\n    command: x\n    env: {TOKEN: '${API_TOKEN}'}\n"
    )
    assert "servers[0] (a).env.TOKEN: environment variable API_TOKEN is not set" in msg


# --------------------------------------------------------------------------- #
# MCP_GATEWAY__ environment overrides
# --------------------------------------------------------------------------- #
def test_env_overrides_defaults_and_servers_by_name(tmp_path: Path) -> None:
    cfg = gateway(
        tmp_path,
        MINIMAL,
        env={
            "MCP_GATEWAY__DEFAULTS__TIMEOUTS__CALL_SECONDS": "5",
            "MCP_GATEWAY__SERVERS__WEATHER__ENABLED": "false",
            "MCP_GATEWAY__SERVERS__WEATHER__ENV__PORT": "8080",
        },
    )
    # A server may itself be called "env"; only the field position is special.
    env_named = gateway(
        tmp_path,
        MINIMAL.replace("name: weather", "name: env"),
        env={"MCP_GATEWAY__SERVERS__ENV__ENABLED": "false"},
    )
    assert env_named.servers[0].enabled is False
    (server,) = cfg.servers
    assert isinstance(server, StdioServerConfig)
    assert server.timeouts.call_seconds == 5.0
    assert server.enabled is False
    assert cfg.enabled_servers == []
    assert server.env["PORT"].get_secret_value() == "8080"  # stays a string


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("MCP_GATEWAY__SERVERS__NOPE__ENABLED", "no server named 'nope'"),
        ("MCP_GATEWAY__SERVERS__WEATHER", "use MCP_GATEWAY__SERVERS__<NAME>__<FIELD>"),
        ("MCP_GATEWAY__DEFAULTS____X", "malformed override name"),
    ],
)
def test_bad_env_overrides(tmp_path: Path, key: str, expected: str) -> None:
    assert expected in gateway_error(tmp_path, MINIMAL, env={key: "1"})


def test_env_override_values_are_validated(tmp_path: Path) -> None:
    msg = gateway_error(tmp_path, MINIMAL, env={"MCP_GATEWAY__SERVERS__WEATHER__ENABLED": "maybe"})
    assert "servers[0] (weather).enabled: Input should be a valid boolean" in msg


def test_runtime_settings_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MCP_GATEWAY_LOG_LEVEL", "debug")
    monkeypatch.setenv("MCP_GATEWAY_CONFIG", str(tmp_path / "g.yaml"))
    settings = load_runtime_settings()
    assert settings.log_level == "DEBUG"
    assert settings.config == tmp_path / "g.yaml"
    assert load_runtime_settings(log_level="ERROR").log_level == "ERROR"  # CLI wins


def test_invalid_runtime_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_GATEWAY_LOG_LEVEL", "LOUD")
    with pytest.raises(ConfigError, match="MCP_GATEWAY_LOG_LEVEL"):
        load_runtime_settings()


# --------------------------------------------------------------------------- #
# Secrets never leak
# --------------------------------------------------------------------------- #
SECRET_CONFIG = f"""
servers:
  - name: a
    command: python
    env: {{TOKEN: "{SECRET}"}}
  - name: r
    transport: streamable_http
    url: https://mcp.example.com/mcp
    headers: {{Authorization: "Bearer {SECRET}"}}
"""


def test_secrets_are_masked_in_repr_and_dumps(tmp_path: Path) -> None:
    cfg = gateway(tmp_path, SECRET_CONFIG)
    for text in (repr(cfg), str(cfg), cfg.model_dump_json(), str(cfg.model_dump())):
        assert SECRET not in text
    descriptions = " ".join(s.describe() for s in cfg.servers)
    assert SECRET not in descriptions
    assert "TOKEN=***" in descriptions
    assert "Authorization=***" in descriptions
    assert sorted(iter_secret_values(cfg)) == sorted([SECRET, f"Bearer {SECRET}"])


def test_secret_values_never_appear_in_errors(tmp_path: Path) -> None:
    # A wrong type next to a secret: the error must say where, not echo the value.
    msg = gateway_error(
        tmp_path,
        f"servers:\n  - name: a\n    command: x\n    env: {{TOKEN: [{SECRET}]}}\n",
    )
    assert "servers[0] (a).env.TOKEN" in msg
    assert SECRET not in msg


def test_log_redaction_masks_known_secrets() -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    install_secret_redaction([SECRET, "abc"])  # too short to redact safely
    try:
        logging.getLogger("t").warning("token is %s and abc stays", SECRET)
        try:
            raise RuntimeError(f"boom {SECRET}")
        except RuntimeError:
            logging.getLogger("t").exception("failed")
    finally:
        install_secret_redaction([])
    out = buf.getvalue()
    assert SECRET not in out
    assert "token is *** and abc stays" in out
    assert "boom ***" in out


# --------------------------------------------------------------------------- #
# policies.yaml
# --------------------------------------------------------------------------- #
def policy_error(tmp_path: Path, text: str) -> str:
    with pytest.raises(ConfigError) as info:
        load_policy_config(write(tmp_path, "policies.yaml", text))
    return str(info.value)


def test_policy_file_valid(tmp_path: Path) -> None:
    pol = load_policy_config(
        write(
            tmp_path,
            "policies.yaml",
            """
            rules:
              - tool: files.read_file
                decision: allow
                paths: [{argument: path, allowed_dirs: [data]}]
              - tool: sqlite.*
                decision: require_approval
                sql: {allowed_statements: [select, insert], dialect: sqlite}
                arguments:
                  max_rows: {minimum: 1, maximum: 100}
                  mode: {allowed_values: [fast, slow]}
                rate_limit: {max_calls: 5, per_seconds: 60, scope: session}
            """,
        )
    )
    read_rule, sql_rule = pol.rules
    assert pol.default == "deny"
    assert read_rule.paths[0].allowed_dirs == [(tmp_path / "data").resolve()]
    assert read_rule.paths[0].base_dir == (tmp_path / "data").resolve()
    assert sql_rule.is_wildcard
    assert sql_rule.server == "sqlite"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("default: allow\n", "default must be 'deny'"),
        ("rules:\n  - {tool: a.b, decision: allow}\n  - {tool: a.b, decision: deny}\n", "more"),
        ("rules:\n  - {tool: a.b, decision: maybe}\n", "'allow', 'deny' or 'require_approval'"),
        ("rules:\n  - {tool: no_dot, decision: allow}\n", "String should match pattern"),
        ("rules:\n  - {tool: a.*b, decision: allow}\n", "String should match pattern"),
        (
            "rules:\n  - {tool: a.b, decision: deny, rate_limit: {max_calls: 1, per_seconds: 1}}\n",
            "a deny rule cannot have constraints",
        ),
        (
            "rules:\n  - tool: a.b\n    decision: allow\n    arguments: {x: {pattern: '(['}}\n",
            "not a valid regular expression",
        ),
        (
            "rules:\n  - tool: a.b\n    decision: allow\n    arguments: {x: {}}\n",
            "at least one check",
        ),
        (
            "rules:\n  - tool: a.b\n    decision: allow\n"
            "    arguments: {x: {minimum: 5, maximum: 1}}\n",
            "minimum must be <= maximum",
        ),
        (
            "rules:\n  - tool: a.b\n    decision: allow\n    paths: [{allowed_dirs: []}]\n",
            "at least 1 item",
        ),
        (
            "rules:\n  - tool: a.b\n    decision: allow\n    sql: {allowed_statements: [drop]}\n",
            "Input should be",
        ),
    ],
)
def test_invalid_policies(tmp_path: Path, text: str, expected: str) -> None:
    assert expected in policy_error(tmp_path, text)


def test_policies_have_no_env_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_GATEWAY__DEFAULT", "allow")
    path = write(tmp_path, "policies.yaml", "rules: []\n")
    assert load_policy_config(path).default == "deny"


def test_policy_rules_must_name_configured_servers(tmp_path: Path) -> None:
    g = write(tmp_path, "gateway.yaml", MINIMAL)
    p = write(tmp_path, "policies.yaml", "rules:\n  - {tool: wether.get_x, decision: allow}\n")
    settings = load_runtime_settings(config=g, policies=p)
    with pytest.raises(ConfigError, match=r"server 'wether' is not defined in gateway\.yaml"):
        load_config(settings, env={})


# --------------------------------------------------------------------------- #
# Startup behaviour: a bad config fails fast and readably
# --------------------------------------------------------------------------- #
def run_gateway(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "mcp_gateway", *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_startup_with_bad_config_is_readable(tmp_path: Path) -> None:
    bad = write(tmp_path, "gateway.yaml", "servers:\n  - name: weather\n    comand: python\n")
    proc = run_gateway("--config", str(bad), "--check")
    assert proc.returncode == 2
    assert proc.stdout == ""
    assert "Traceback" not in proc.stderr
    assert "did you mean 'command'?" in proc.stderr


def test_startup_with_missing_config_is_readable(tmp_path: Path) -> None:
    proc = run_gateway("--config", str(tmp_path / "missing.yaml"), "--check")
    assert proc.returncode == 2
    assert "gateway config file not found" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_check_mode_accepts_the_shipped_config() -> None:
    proc = run_gateway("--check")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""
    assert "config OK (3 of 3 servers enabled" in proc.stderr


def test_example_configs_are_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    import json  # noqa: PLC0415

    examples = config.PROJECT_ROOT / "examples" / "configs"
    monkeypatch.setenv("MCP_GATEWAY_TOKEN", "an-example-token-of-enough-length")
    loaded = load_config(
        load_runtime_settings(
            config=examples / "gateway.http.yaml", policies=examples / "policies.readonly.yaml"
        )
    )
    assert loaded.gateway.serve.transport == "streamable_http"
    assert "web" in loaded.gateway.approval.methods
    for name in ("claude_desktop_config.json", "claude_code.mcp.json"):
        data = json.loads((examples / name).read_text(encoding="utf-8"))
        assert data["mcpServers"]["mcp-gateway"]["args"] == ["-m", "mcp_gateway"]


def test_http_serving_needs_a_token_and_loopback(tmp_path: Path) -> None:
    base = MINIMAL + "serve:\n  transport: streamable_http\n"
    assert "auth_token" in gateway_error(tmp_path, base)
    short = base + "  auth_token: short\n"
    assert "16 characters" in gateway_error(tmp_path, short)
    remote = base + "  auth_token: a-long-enough-token-123\n  host: 0.0.0.0\n"
    assert "allow_remote" in gateway_error(tmp_path, remote)
    ok = gateway(tmp_path, remote + "  allow_remote: true\n")
    assert ok.serve.allow_remote


def test_new_sections_have_safe_defaults(tmp_path: Path) -> None:
    cfg = gateway(tmp_path, MINIMAL)
    # Downloading is on by default; until the model is there, search matches keywords.
    assert cfg.search.allow_download is True
    assert cfg.security.pin_tool_definitions is True
    assert cfg.serve.transport == "stdio"
    assert cfg.audit.path == (tmp_path / "logs" / "audit.jsonl").resolve()
    assert "web" not in cfg.approval.methods
    bad = MINIMAL + "approval:\n  web: {host: 0.0.0.0}\n"
    assert "loopback" in gateway_error(tmp_path, bad)


# --------------------------------------------------------------------------- #
# Servers started through a package runner (npx -y, uvx, ...)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("command", "args", "expected"),
    [
        ("npx", ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"], True),
        (r"C:\Program Files\nodejs\npx.cmd", ["-y", "pkg"], True),
        ("/usr/local/bin/uvx", ["mcp-server-fetch"], True),
        ("pipx", ["run", "some-server"], True),
        ("docker", ["run", "-i", "--rm", "mcp/fetch"], True),
        ("docker", ["--context", "x", "exec", "c", "srv"], False),
        ("pnpm", ["dlx", "pkg"], True),
        ("uv", ["tool", "run", "pkg"], True),
        ("uv", ["run", "server.py"], False),
        ("python", ["-m", "my_server"], False),
        ("node", ["server.js"], False),
        ("npxx", [], False),
    ],
)
def test_package_runners_are_recognised(command: str, args: list[str], expected: bool) -> None:
    assert config.launches_package(command, args) is expected


def test_package_runner_servers_get_time_to_download(tmp_path: Path) -> None:
    """First start of `npx -y` downloads the server; 30 s killed it mid-install once
    (and npm's cache stayed broken afterwards). Own values still win."""
    cfg = gateway(
        tmp_path,
        """
        version: 1
        defaults: {timeouts: {connect_seconds: 30, call_seconds: 9}}
        servers:
          - {name: fs, command: npx, args: [-y, "@modelcontextprotocol/server-filesystem"]}
          - {name: fetch, command: uvx, args: [mcp-server-fetch], timeouts: {connect_seconds: 12}}
          - {name: local, command: python, args: [server.py]}
          - name: slow
            command: npx
            args: [-y, pkg]
            timeouts: {call_seconds: 5}
        """,
    )
    by_name = {s.name: s.timeouts for s in cfg.servers}
    assert by_name["fs"].connect_seconds == config.PACKAGE_RUNNER_CONNECT_SECONDS
    assert by_name["fs"].call_seconds == 9  # the rest of the defaults still apply
    assert by_name["fetch"].connect_seconds == 12  # set on the server itself
    assert by_name["local"].connect_seconds == 30
    assert by_name["slow"].connect_seconds == config.PACKAGE_RUNNER_CONNECT_SECONDS
    assert by_name["slow"].call_seconds == 5


def test_package_runner_floor_never_lowers_a_longer_default(tmp_path: Path) -> None:
    cfg = gateway(
        tmp_path,
        """
        version: 1
        defaults: {timeouts: {connect_seconds: 600}}
        servers:
          - {name: fs, command: npx, args: [-y, pkg]}
        """,
    )
    assert cfg.servers[0].timeouts.connect_seconds == 600
