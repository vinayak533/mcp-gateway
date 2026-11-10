"""Entry point: ``veto-mcp`` / ``python -m mcp_gateway``.

With no command it serves MCP (what an MCP client runs). The commands are for
a person at a terminal::

    veto-mcp init       import servers from your MCP clients, write a starter policy
    veto-mcp install    add the gateway to one client's config (--print: just show it)
    veto-mcp undo       put back the client config files init/install changed
    veto-mcp doctor     check the setup, each server, and ways around the gateway
    veto-mcp migrate    bring gateway.yaml / policies.yaml to the current schema
    veto-mcp models     download the search model, or show whether it is there

When serving, stdout is reserved for MCP protocol messages, so every message,
including configuration errors, goes to stderr. The commands write their
reports to stdout.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

import anyio

from mcp_gateway import __version__
from mcp_gateway.config import (
    ConfigError,
    LoadedConfig,
    iter_secret_values,
    load_config,
    load_runtime_settings,
)
from mcp_gateway.logging_setup import configure_logging, install_secret_redaction

log = logging.getLogger("mcp_gateway")

EXIT_OK = 0
EXIT_UNHEALTHY = 1
EXIT_CONFIG = 2
EXIT_STARTUP = 3

CLIENT_IDS = (
    "claude-desktop",
    "claude-code",
    "cursor",
    "vscode",
    "windsurf",
    "zed",
    "cline",
)


def _config_options(parser: argparse.ArgumentParser, *, sub: bool = False) -> None:
    # On subcommands, SUPPRESS keeps an option given before the command
    # (`veto-mcp --config x doctor`) from being reset to None by the subparser.
    default = argparse.SUPPRESS if sub else None
    parser.add_argument(
        "--config",
        "--gateway-config",
        type=Path,
        default=default,
        help="gateway.yaml (env: MCP_GATEWAY_CONFIG)",
    )
    parser.add_argument(
        "--policies",
        type=Path,
        default=default,
        help="policies.yaml (env: MCP_GATEWAY_POLICIES)",
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        type=str.upper,
        default=default,
        help="env: MCP_GATEWAY_LOG_LEVEL (default INFO)",
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veto-mcp",
        description=(
            "Local MCP security gateway: semantic tool search, a default-deny policy "
            "firewall, human approvals and an audit log. With no command it serves MCP "
            "(stdio by default, or Streamable HTTP per gateway.yaml's serve: section)."
        ),
        epilog="Start here: `veto-mcp init`, then `veto-mcp doctor`.",
    )
    parser.add_argument("--version", action="version", version=f"veto-mcp {__version__}")
    _config_options(parser)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="validate the configuration and exit")
    mode.add_argument(
        "--list-tools",
        action="store_true",
        help="connect to every downstream server, log its tools, and exit",
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    serve = commands.add_parser("serve", help="serve MCP (the default with no command)")
    _config_options(serve, sub=True)

    init = commands.add_parser(
        "init",
        help="import servers from your MCP clients and write gateway.yaml + a starter policy",
        description=(
            "Finds the MCP configs of Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, "
            "Zed and Cline; imports their servers into gateway.yaml; writes a policy in which "
            "every server needs approval; and offers to make the gateway the only MCP server "
            "in each of those clients (backed up; `veto-mcp undo` restores them)."
        ),
    )
    init.add_argument("-y", "--yes", action="store_true", help="answer yes to every question")
    init.add_argument(
        "--config-dir", type=Path, help="where to write the files (default: your config folder)"
    )
    init.add_argument(
        "--single-file", action="store_true", help="put the policy inside gateway.yaml"
    )
    init.add_argument(
        "--client",
        action="append",
        choices=CLIENT_IDS,
        dest="clients",
        help="only look at this client (repeatable)",
    )
    init.add_argument("--no-rewrite", action="store_true", help="do not change any client config")
    init.add_argument(
        "--discover",
        action="store_true",
        help="start each server once to list its tools in the starter policy",
    )
    init.add_argument("--force", action="store_true", help="replace existing files (kept as .bak)")

    install = commands.add_parser("install", help="add the gateway to one MCP client's config")
    install.add_argument("--client", required=True, choices=CLIENT_IDS)
    install.add_argument(
        "--scope",
        choices=["user", "project"],
        help="user-wide or this project's config (default: user; project for claude-code)",
    )
    install.add_argument(
        "--print", dest="print_only", action="store_true", help="only print the snippet"
    )
    install.add_argument(
        "--only",
        action="store_true",
        help="make the gateway the only MCP server in that file (others are backed up)",
    )
    _config_options(install, sub=True)

    undo = commands.add_parser("undo", help="restore client configs changed by init/install")
    undo.add_argument("--list", action="store_true", help="show recorded changes")

    doctor = commands.add_parser(
        "doctor", help="check the setup, each server, and ways around the gateway"
    )
    doctor.add_argument("--json", action="store_true", help="machine-readable output")
    doctor.add_argument(
        "--no-servers", action="store_true", help="do not start the downstream servers"
    )
    doctor.add_argument("--no-model", action="store_true", help="do not load the search model")
    doctor.add_argument(
        "--timeout", type=float, default=20.0, help="seconds each server gets to start"
    )
    _config_options(doctor, sub=True)

    migrate = commands.add_parser(
        "migrate", help="update gateway.yaml / policies.yaml to the current schema version"
    )
    migrate.add_argument("--dry-run", action="store_true", help="show what would change")
    _config_options(migrate, sub=True)

    models = commands.add_parser("models", help="the semantic search model")
    models.add_argument("action", choices=["download", "status"])
    _config_options(models, sub=True)
    return parser


# --------------------------------------------------------------------------- #
# Serving
# --------------------------------------------------------------------------- #
def _load(args: argparse.Namespace) -> LoadedConfig:
    settings = load_runtime_settings(
        config=getattr(args, "config", None),
        policies=getattr(args, "policies", None),
        log_level=getattr(args, "log_level", None),
    )
    configure_logging(settings.log_level)
    return load_config(settings)


async def _list_tools(loaded: LoadedConfig) -> int:
    # Imported here so --check stays fast and does not import the MCP client stack.
    from mcp_gateway.downstream import DownstreamManager  # noqa: PLC0415

    async with DownstreamManager(loaded.gateway) as manager:
        for status in manager.status():
            log.info(
                "server %s: %s, %d tools%s",
                status.name,
                status.state,
                status.tool_count,
                f" (last error: {status.last_error})" if status.last_error else "",
            )
        for tool in manager.tools():
            summary = (tool.tool.description or "").strip().splitlines()
            log.info("  %s  %s", tool.qualified_name, summary[0] if summary else "")
        healthy = all(s.state == "ready" for s in manager.status())
    return EXIT_OK if healthy else EXIT_UNHEALTHY


def _describe_sources(loaded: LoadedConfig) -> None:
    where = loaded.settings
    if where.config is None:
        log.info(
            "no gateway.yaml found: running with no downstream servers. Run `veto-mcp init` "
            "to import the servers your MCP clients use."
        )
    if loaded.policy_source == "none" and loaded.gateway.servers:
        log.warning(
            "no policy file: every tool call needs a person's approval. Write "
            "policies.yaml next to %s to allow the tools you trust.",
            where.config,
        )


def _serve_main(args: argparse.Namespace) -> int:
    try:
        loaded = _load(args)
    except ConfigError as exc:
        # A readable report and a non-zero exit, never a traceback.
        sys.stderr.write(f"veto-mcp: {exc}\n")
        return EXIT_CONFIG

    install_secret_redaction(iter_secret_values(loaded.gateway))
    servers = loaded.gateway.enabled_servers
    log.info(
        "veto-mcp %s: config OK (%d of %d servers enabled, %d policy rules)",
        __version__,
        len(servers),
        len(loaded.gateway.servers),
        len(loaded.policies.rules),
    )
    _describe_sources(loaded)
    if getattr(args, "check", False):
        return EXIT_OK
    if getattr(args, "list_tools", False):
        return anyio.run(_list_tools, loaded)
    return _serve(loaded)


def _serve(loaded: LoadedConfig) -> int:
    from mcp_gateway.server import run  # noqa: PLC0415

    try:
        anyio.run(run, loaded)
    except OSError as exc:
        sys.stderr.write(f"veto-mcp: startup failed: {exc}\n")
        return EXIT_STARTUP
    except KeyboardInterrupt:
        pass
    return EXIT_OK


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def _init_main(args: argparse.Namespace) -> int:
    from mcp_gateway import wizard  # noqa: PLC0415

    console = wizard.Console(assume_yes=args.yes)
    options = wizard.InitOptions(
        config_dir=args.config_dir.resolve() if args.config_dir else None,
        single_file=args.single_file,
        only_clients=args.clients,
        rewrite=not args.no_rewrite,
        discover=args.discover,
        force=args.force,
    )
    try:
        return wizard.init(console, options)
    except wizard.NotInteractiveError as exc:
        sys.stderr.write(f"veto-mcp init: {exc}\n")
        return EXIT_CONFIG


def _install_main(args: argparse.Namespace) -> int:
    from mcp_gateway import clients, wizard  # noqa: PLC0415

    options = wizard.InstallOptions(
        client=args.client,
        scope=args.scope,
        print_only=args.print_only,
        only=args.only,
        config_path=getattr(args, "config", None),
    )
    try:
        return wizard.install(wizard.Console(), options)
    except clients.ClientConfigError as exc:
        sys.stderr.write(f"veto-mcp install: {exc} (nothing was changed)\n")
        return EXIT_CONFIG


def _undo_main(args: argparse.Namespace) -> int:
    from mcp_gateway import clients, wizard  # noqa: PLC0415

    try:
        return wizard.undo(wizard.Console(), list_only=args.list)
    except (clients.ClientConfigError, OSError) as exc:
        sys.stderr.write(f"veto-mcp undo: {exc}\n")
        return EXIT_CONFIG


def _doctor_main(args: argparse.Namespace) -> int:
    from mcp_gateway import doctor  # noqa: PLC0415

    configure_logging(getattr(args, "log_level", None) or "CRITICAL")
    try:
        settings = load_runtime_settings(
            config=getattr(args, "config", None), policies=getattr(args, "policies", None)
        )
    except ConfigError as exc:
        sys.stderr.write(f"veto-mcp doctor: {exc}\n")
        return EXIT_CONFIG
    checks = doctor.run(
        settings, servers=not args.no_servers, model=not args.no_model, timeout=args.timeout
    )
    if args.json:
        doctor.dump_json(checks, sys.stdout)
    else:
        doctor.render(checks, sys.stdout)
    return EXIT_UNHEALTHY if any(c.status == "fail" for c in checks) else EXIT_OK


def _migrate_main(args: argparse.Namespace) -> int:
    from mcp_gateway import migrate  # noqa: PLC0415
    from mcp_gateway.config import POLICY_FILE, find_gateway_file  # noqa: PLC0415

    try:
        settings = load_runtime_settings(
            config=getattr(args, "config", None), policies=getattr(args, "policies", None)
        )
    except ConfigError as exc:
        sys.stderr.write(f"veto-mcp migrate: {exc}\n")
        return EXIT_CONFIG
    gateway = settings.config or find_gateway_file()
    targets = [p for p in (gateway, settings.policies) if p is not None]
    if (
        gateway is not None
        and settings.policies is None
        and (gateway.parent / POLICY_FILE).is_file()
    ):
        targets.append(gateway.parent / POLICY_FILE)
    if not targets:
        sys.stdout.write("Nothing to migrate: no gateway.yaml found (see `veto-mcp init`).\n")
        return EXIT_OK
    status = EXIT_OK
    for path in targets:
        try:
            result = migrate.migrate_file(path, dry_run=args.dry_run)
        except ConfigError as exc:
            sys.stdout.write(f"{exc}\n")
            status = EXIT_CONFIG
            continue
        if not result.changed:
            sys.stdout.write(f"{path}: already version {result.after}\n")
            continue
        verb = "would change" if args.dry_run else "migrated"
        sys.stdout.write(f"{path}: {verb} to version {result.after}\n")
        for note in result.notes:
            sys.stdout.write(f"  - {note}\n")
        if result.backup is not None:
            sys.stdout.write(f"  backup: {result.backup}\n")
    return status


def _models_main(args: argparse.Namespace) -> int:
    from mcp_gateway import model_cache  # noqa: PLC0415
    from mcp_gateway.config import SearchSettings, model_cache_dir  # noqa: PLC0415
    from mcp_gateway.index import ModelUnavailableError  # noqa: PLC0415

    configure_logging("WARNING")
    try:
        search = _load(args).gateway.search
    except ConfigError:
        search = SearchSettings()
    cache = model_cache_dir()
    if args.action == "status":
        cached = model_cache.is_cached(search.model, cache)
        state = "downloaded" if cached else "not downloaded (search matches keywords)"
        sys.stdout.write(f"{search.model}: {state}\ncache: {cache}\n")
        return EXIT_OK if cached else EXIT_UNHEALTHY
    tty = sys.stderr.isatty()

    def show(text: str) -> None:
        if tty:
            sys.stderr.write(f"\rdownloading {search.model}: {text}   ")
            sys.stderr.flush()

    sys.stderr.write(f"downloading {search.model} to {cache} (once; it is cached)\n")
    try:
        embedder = model_cache.download_model(
            search.model, cache, query_prefix=search.query_prefix, show=show
        )
    except ModelUnavailableError as exc:
        sys.stderr.write(f"\nveto-mcp models: {exc}\n")
        return EXIT_STARTUP
    dims = embedder.embed_documents(["warm up"]).shape[1]
    sys.stderr.write(f"\r{search.model} is ready ({dims} dimensions){' ' * 30}\n")
    return EXIT_OK


COMMANDS = {
    None: _serve_main,
    "serve": _serve_main,
    "init": _init_main,
    "install": _install_main,
    "undo": _undo_main,
    "doctor": _doctor_main,
    "migrate": _migrate_main,
    "models": _models_main,
}


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command is not None and (args.check or args.list_tools):
        sys.stderr.write("veto-mcp: --check and --list-tools only apply to serving\n")
        return EXIT_CONFIG
    return COMMANDS[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
