"""Entry point: ``mcp-gateway-guard`` / ``python -m mcp_gateway``.

With no command it serves MCP (what an MCP client runs). The commands are for
a person at a terminal::

    mcp-gateway-guard init       import servers from your MCP clients, write a starter policy
    mcp-gateway-guard install    add the gateway to one client's config (--print: just show it)
    mcp-gateway-guard undo       put back the client config files init/install changed
    mcp-gateway-guard doctor     check the setup, each server, and ways around the gateway
    mcp-gateway-guard migrate    bring gateway.yaml / policies.yaml to the current schema
    mcp-gateway-guard models     download the search model, or show whether it is there
    mcp-gateway-guard policy     test, explain and suggest policies; built-in templates

When serving, stdout is reserved for MCP protocol messages, so every message,
including configuration errors, goes to stderr. The commands write their
reports to stdout.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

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
    # (`mcp-gateway-guard --config x doctor`) from being reset to None by the subparser.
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
    parser.add_argument(
        "--log-format",
        choices=["text", "json"],
        type=str.lower,
        default=default,
        help="stderr log lines as text or one JSON object each (env: MCP_GATEWAY_LOG_FORMAT)",
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-gateway-guard",
        description=(
            "Local MCP security gateway: semantic tool search, a default-deny policy "
            "firewall, human approvals and an audit log. With no command it serves MCP "
            "(stdio by default, or Streamable HTTP per gateway.yaml's serve: section)."
        ),
        epilog="Start here: `mcp-gateway-guard init`, then `mcp-gateway-guard doctor`.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-gateway-guard {__version__}")
    _config_options(parser)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="validate the configuration and exit")
    mode.add_argument(
        "--list-tools",
        action="store_true",
        help="connect to every downstream server, log its tools, and exit",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="serve_json",
        help="with --check or --list-tools: print the result as JSON on stdout",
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
            "in each of those clients (backed up; `mcp-gateway-guard undo` restores them)."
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
    init.add_argument(
        "--template",
        action="append",
        dest="templates",
        metavar="NAME[=SERVER]",
        help=(
            "start a server from a built-in policy template instead of require_approval "
            f"(repeatable; {', '.join(_template_names())}). Without =SERVER, the server "
            "that runs that template's package is picked"
        ),
    )
    init.add_argument(
        "--project",
        type=Path,
        help="the project folder path-scoped templates allow (default: the current folder)",
    )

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

    _audit_parser(commands)
    _policy_parser(commands)
    return parser


def _template_names() -> list[str]:
    from mcp_gateway.policy import templates  # noqa: PLC0415

    return templates.names()


def _audit_parser(commands: Any) -> None:
    audit = commands.add_parser(
        "audit", help="check the audit log's hash chain; signed checkpoints"
    )
    audit_sub = audit.add_subparsers(dest="audit_command", metavar="ACTION", required=True)
    verify = audit_sub.add_parser(
        "verify",
        help="check that no entry was changed, removed or inserted",
        description=(
            "Walks the audit log from the oldest rotated file to the current one and checks "
            "each entry's link to the one before it. Exit status 0 if the chain is intact, "
            "1 if not. A plain chain cannot show that the newest entries were cut off or "
            "that the whole log was rewritten; see docs/threat-model.md."
        ),
    )
    verify.add_argument("--audit-log", type=Path, help="default: audit.path from gateway.yaml")
    verify.add_argument(
        "--expect",
        action="append",
        default=[],
        metavar="HASH",
        help=(
            "a last hash an earlier verify printed (repeatable): fail if that entry is gone, "
            "which shows the newest entries were cut off or the log was rewritten"
        ),
    )
    verify.add_argument(
        "--checkpoints",
        type=Path,
        metavar="DIR",
        help=(
            "a folder of signed checkpoints (audit checkpoint): check every signature, and fail "
            "if a checkpointed entry is gone (the log was cut off or rewritten after it)"
        ),
    )
    verify.add_argument(
        "--public-key",
        type=Path,
        metavar="FILE",
        help=(
            "the checkpoint key's .pub file (default: derived from --key or $MCP_GATEWAY_AUDIT_KEY)"
        ),
    )
    verify.add_argument("--key", type=Path, metavar="FILE", help=argparse.SUPPRESS)
    verify.add_argument("--json", action="store_true", help="machine-readable output")
    _config_options(verify, sub=True)

    keygen = audit_sub.add_parser(
        "keygen",
        help="make an Ed25519 key for signing checkpoints",
        description=(
            "Writes a new private key to FILE and its public key to FILE.pub. Keep the private "
            "key away from the account the gateway runs as, and never in the audit log's folder."
        ),
    )
    keygen.add_argument("--out", type=Path, required=True, metavar="FILE")
    keygen.add_argument("--audit-log", type=Path, help="default: audit.path from gateway.yaml")
    _config_options(keygen, sub=True)

    checkpoint = audit_sub.add_parser(
        "checkpoint",
        help="sign the newest entry's hash, so cutting or rewriting the log is found later",
        description=(
            "Verifies the chain, then signs the hash of its newest entry with an Ed25519 key and "
            "writes the checkpoint to DIR (never the audit log's folder). audit verify "
            "--checkpoints DIR later fails if a checkpointed entry is gone. Key: --key FILE, or "
            "the PEM text in $MCP_GATEWAY_AUDIT_KEY."
        ),
    )
    checkpoint.add_argument("--out", type=Path, required=True, metavar="DIR")
    checkpoint.add_argument("--key", type=Path, metavar="FILE", help="the private key (PEM)")
    checkpoint.add_argument("--audit-log", type=Path, help="default: audit.path from gateway.yaml")
    _config_options(checkpoint, sub=True)


def _policy_parser(commands: Any) -> None:
    policy = commands.add_parser(
        "policy",
        help="test, explain and draft policies; built-in templates",
        description=(
            "Work on a policy without running the gateway. Each command reads the policy "
            "the gateway would use (or --policies FILE)."
        ),
    )
    _config_options(policy, sub=True)
    sub = policy.add_subparsers(dest="policy_command", metavar="ACTION", required=True)

    test = sub.add_parser(
        "test",
        help="run sample calls from a file and check each gets the expected verdict",
        description=(
            "Each FILE lists sample calls (tool, arguments) and the verdict each must get "
            "(expect: allow | deny | require_approval; optional rule: and check:). "
            "Exit status 0 if all pass, 1 if any fails, 2 if a file or its policy cannot "
            "be read. See docs/policies.md."
        ),
    )
    test.add_argument("files", type=Path, nargs="+", metavar="FILE")
    test.add_argument("-v", "--verbose", action="store_true", help="also list passing cases")
    test.add_argument(
        "--format",
        choices=["text", "github"],
        default="text",
        help=(
            "github: also write an ::error annotation for each failing case, on its line "
            "of FILE, for GitHub Actions (default: text)"
        ),
    )
    _config_options(test, sub=True)

    explain = sub.add_parser(
        "explain",
        help="show which rule and check decide one call, and why",
        description=(
            'ARGS is one JSON object (\'{"path": "a.txt"}\') or key=value pairs '
            "(path=a.txt limit=5; values are read as JSON when they parse)."
        ),
    )
    explain.add_argument("tool", help="<server>.<tool>")
    explain.add_argument("args", nargs="*", metavar="ARGS")
    explain.add_argument("--session", default="default", help=argparse.SUPPRESS)
    explain.add_argument(
        "--label",
        action="append",
        default=[],
        metavar="NAME",
        help="assume the session holds this label (repeat for more)",
    )
    explain.add_argument(
        "--user",
        metavar="ID",
        help="call as this user (as the identity provider names them); default: stdio",
    )
    explain.add_argument(
        "--group",
        action="append",
        default=[],
        metavar="NAME",
        help="the user is in this group (repeat for more; needs --user)",
    )
    _config_options(explain, sub=True)

    suggest = sub.add_parser(
        "suggest",
        help="draft an allowlist from the calls in the audit log, flagging risky tools",
        description=(
            "Reads the audit log (rotated files included) and writes a draft policy with one "
            "rule per tool that was called. Risky tools (shell, SQL writes, paths outside the "
            "project, deleting or sending) are set to require_approval and marked # REVIEW. "
            "Tip: run the gateway with policy.mode: audit-only for a while first."
        ),
    )
    suggest.add_argument("--audit-log", type=Path, help="default: audit.path from gateway.yaml")
    suggest.add_argument(
        "--project", type=Path, help="the project folder (default: the current folder)"
    )
    suggest.add_argument(
        "--min-calls", type=int, default=1, help="leave out tools called fewer times"
    )
    suggest.add_argument("-o", "--output", type=Path, help="write here instead of stdout")
    suggest.add_argument("--force", action="store_true", help="overwrite --output")
    _config_options(suggest, sub=True)

    tmpl = sub.add_parser(
        "templates",
        help="list the built-in templates, or print one",
        description="With NAME, prints that template as a policies.yaml (or its sample tests).",
    )
    tmpl.add_argument("name", nargs="?")
    tmpl.add_argument("--server", help="the server name in gateway.yaml (default: NAME)")
    tmpl.add_argument(
        "--project", type=Path, help="the project folder (default: the current folder)"
    )
    tmpl.add_argument(
        "--tests", action="store_true", help="print the template's sample calls (a test file)"
    )


# --------------------------------------------------------------------------- #
# Serving
# --------------------------------------------------------------------------- #
def _load(args: argparse.Namespace) -> LoadedConfig:
    settings = load_runtime_settings(
        config=getattr(args, "config", None),
        policies=getattr(args, "policies", None),
        log_level=getattr(args, "log_level", None),
        log_format=getattr(args, "log_format", None),
    )
    configure_logging(settings.log_level, fmt=settings.log_format)
    return load_config(settings)


def _print_json(document: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(document, indent=2) + "\n")


async def _list_tools(loaded: LoadedConfig, as_json: bool = False) -> int:
    # Imported here so --check stays fast and does not import the MCP client stack.
    from mcp_gateway.downstream import DownstreamManager  # noqa: PLC0415

    async with DownstreamManager(loaded.gateway) as manager:
        healthy = all(s.state == "ready" for s in manager.status())
        if as_json:
            _print_json(
                {
                    "ok": healthy,
                    "version": __version__,
                    "servers": [
                        {
                            "name": s.name,
                            "state": s.state,
                            "tools": s.tool_count,
                            "protocol_version": s.protocol_version,
                            "last_error": s.last_error,
                        }
                        for s in manager.status()
                    ],
                    "tools": [
                        {
                            "name": t.qualified_name,
                            "server": t.server,
                            "description": (t.tool.description or "").strip(),
                        }
                        for t in manager.tools()
                    ],
                }
            )
            return EXIT_OK if healthy else EXIT_UNHEALTHY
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
    return EXIT_OK if healthy else EXIT_UNHEALTHY


def _describe_sources(loaded: LoadedConfig) -> list[str]:
    """Log (and return) what a person should know about where the config came from."""
    warnings: list[str] = []
    where = loaded.settings
    if where.config is None:
        log.info(
            "no gateway.yaml found: running with no downstream servers. "
            "Run `mcp-gateway-guard init` "
            "to import the servers your MCP clients use."
        )
        warnings.append("no gateway.yaml found: no downstream servers")
    if loaded.policy_source == "none" and loaded.gateway.servers:
        log.warning(
            "no policy file: every tool call needs a person's approval. Write "
            "policies.yaml next to %s to allow the tools you trust.",
            where.config,
        )
        warnings.append("no policy file: every tool call needs a person's approval")
    if loaded.gateway.policy.mode != "enforce":
        warnings.append(f"policy.mode is {loaded.gateway.policy.mode}: the policy is not enforced")
    return warnings


def _check_report(loaded: LoadedConfig, warnings: list[str]) -> dict[str, Any]:
    cfg = loaded.gateway
    return {
        "ok": True,
        "version": __version__,
        "config": str(loaded.settings.config) if loaded.settings.config else None,
        "policies": str(loaded.settings.policies) if loaded.settings.policies else None,
        "policy_source": loaded.policy_source,
        "policy_rules": len(loaded.policies.rules),
        "policy_mode": cfg.policy.mode,
        "servers": {
            "enabled": [s.name for s in cfg.enabled_servers],
            "disabled": [s.name for s in cfg.servers if not s.enabled],
        },
        "transport": cfg.serve.transport,
        "telemetry": {
            "otel": cfg.telemetry.otel.enabled,
            "prometheus": cfg.serve.transport == "streamable_http"
            and cfg.telemetry.prometheus.enabled,
        },
        "warnings": warnings,
    }


def _serve_main(args: argparse.Namespace) -> int:
    from mcp_gateway import errors  # noqa: PLC0415

    as_json = getattr(args, "serve_json", False)
    if as_json and not (getattr(args, "check", False) or getattr(args, "list_tools", False)):
        sys.stderr.write("mcp-gateway-guard: --json only applies to --check and --list-tools\n")
        return EXIT_CONFIG
    try:
        loaded = _load(args)
    except ConfigError as exc:
        # A readable report and a non-zero exit, never a traceback.
        if as_json:
            _print_json(errors.config_error(exc))
        else:
            sys.stderr.write(f"mcp-gateway-guard: {exc}\n")
        return EXIT_CONFIG

    install_secret_redaction(iter_secret_values(loaded.gateway))
    servers = loaded.gateway.enabled_servers
    log.info(
        "mcp-gateway-guard %s: config OK (%d of %d servers enabled, %d policy rules)",
        __version__,
        len(servers),
        len(loaded.gateway.servers),
        len(loaded.policies.rules),
    )
    warnings = _describe_sources(loaded)
    if getattr(args, "check", False):
        if as_json:
            _print_json(_check_report(loaded, warnings))
        return EXIT_OK
    if getattr(args, "list_tools", False):
        return anyio.run(_list_tools, loaded, as_json)
    return _serve(loaded)


def _serve(loaded: LoadedConfig) -> int:
    from mcp_gateway.logging_setup import RUN_ID  # noqa: PLC0415
    from mcp_gateway.server import run  # noqa: PLC0415

    try:
        anyio.run(run, loaded)
    except OSError as exc:
        sys.stderr.write(f"mcp-gateway-guard: startup failed: {exc} (run id {RUN_ID})\n")
        return EXIT_STARTUP
    except KeyboardInterrupt:
        pass
    return _exit_without_waiting_for_downloads(EXIT_OK)


def _exit_without_waiting_for_downloads(code: int) -> int:
    """Return ``code``, or end the process now if the model download is unfinished.

    huggingface_hub downloads in a ``ThreadPoolExecutor``, and Python joins its
    workers at exit even when the pool was started from a daemon thread, so a
    normal exit would wait for the rest of the download (minutes, on a first
    run). The gateway has stopped and audited by now; the partial download is
    resumed on the next start.
    """
    from mcp_gateway import model_cache  # noqa: PLC0415

    if not model_cache.download_running():
        return code
    logging.getLogger("mcp_gateway").info(
        "search: leaving the model download unfinished; it resumes on the next start"
    )
    logging.shutdown()
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(OSError, ValueError):  # a closed or broken pipe
            stream.flush()
    os._exit(code)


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
        templates=args.templates or [],
        project=args.project.resolve() if args.project else None,
    )
    try:
        return wizard.init(console, options)
    except wizard.NotInteractiveError as exc:
        sys.stderr.write(f"mcp-gateway-guard init: {exc}\n")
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
        sys.stderr.write(f"mcp-gateway-guard install: {exc} (nothing was changed)\n")
        return EXIT_CONFIG


def _undo_main(args: argparse.Namespace) -> int:
    from mcp_gateway import clients, wizard  # noqa: PLC0415

    try:
        return wizard.undo(wizard.Console(), list_only=args.list)
    except (clients.ClientConfigError, OSError) as exc:
        sys.stderr.write(f"mcp-gateway-guard undo: {exc}\n")
        return EXIT_CONFIG


def _doctor_main(args: argparse.Namespace) -> int:
    from mcp_gateway import doctor  # noqa: PLC0415

    configure_logging(getattr(args, "log_level", None) or "CRITICAL")
    try:
        settings = load_runtime_settings(
            config=getattr(args, "config", None), policies=getattr(args, "policies", None)
        )
    except ConfigError as exc:
        if args.json:
            from mcp_gateway import errors  # noqa: PLC0415

            _print_json(errors.config_error(exc))
        else:
            sys.stderr.write(f"mcp-gateway-guard doctor: {exc}\n")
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
        sys.stderr.write(f"mcp-gateway-guard migrate: {exc}\n")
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
        sys.stdout.write(
            "Nothing to migrate: no gateway.yaml found (see `mcp-gateway-guard init`).\n"
        )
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
        sys.stderr.write(f"\nmcp-gateway-guard models: {exc}\n")
        return EXIT_STARTUP
    dims = embedder.embed_documents(["warm up"]).shape[1]
    sys.stderr.write(f"\r{search.model} is ready ({dims} dimensions){' ' * 30}\n")
    return EXIT_OK


# --------------------------------------------------------------------------- #
# policy test / explain / suggest / templates
# --------------------------------------------------------------------------- #
def _policy_in_use(args: argparse.Namespace, named: Path | None = None) -> tuple[Any, str, Any]:
    """(policy, where it came from, policy mode or None) for the policy commands.

    A policy file named on the command line (or by a test file) is read on its
    own, so it can be tested in CI without a gateway.yaml. Otherwise it is the
    policy the gateway itself would load, cross-checked against gateway.yaml.
    """
    from mcp_gateway.config import (  # noqa: PLC0415
        has_inline_policy,
        load_inline_policy,
        load_policy_config,
    )

    path = getattr(args, "policies", None) or named
    if path is not None:
        policy = load_inline_policy(path) if has_inline_policy(path) else load_policy_config(path)
        return policy, str(path), None
    loaded = load_config(
        load_runtime_settings(
            config=getattr(args, "config", None), policies=getattr(args, "policies", None)
        )
    )
    where = loaded.settings.policies
    source = (
        str(where)
        if where is not None
        else "the implicit policy (no policy file, so every server needs approval)"
    )
    return loaded.policies, source, loaded.gateway.policy.mode


def _policy_test(args: argparse.Namespace) -> int:
    """Every FILE is run, even after one fails, so a CI run reports them all.

    The worst outcome sets the exit status: a file or policy that cannot be read
    (2) over a failing case (1) over all passing (0).
    """
    from mcp_gateway.policy import testing  # noqa: PLC0415

    github = args.format == "github"
    status = EXIT_OK
    totals = [0, 0]  # passed, failed
    for i, path in enumerate(args.files):
        if i:
            sys.stdout.write("\n")
        try:
            cases = testing.load_cases(path)
            policy, source, _ = _policy_in_use(args, cases.policy)
        except ConfigError as exc:
            if not github:
                sys.stderr.write(f"mcp-gateway-guard policy test: {exc}\n")
            else:
                # The message names files as they are spelled; quote it so a file name
                # cannot be read as a workflow command. Then one annotation a problem.
                testing.write_quoted(sys.stdout, f"mcp-gateway-guard policy test: {exc}\n")
                lines = testing.case_lines(path)
                for problem in exc.problems:
                    sys.stdout.write(
                        testing.github_error(
                            testing.annotation_path(exc.source),
                            problem,
                            line=testing.config_error_line(problem, lines)
                            if Path(exc.source) == path
                            else None,
                            title="policy test: cannot read this file",
                        )
                    )
            status = EXIT_CONFIG
            continue
        results = testing.run_cases(policy, cases.tests)
        if github:
            testing.render_github(
                results, sys.stdout, source=source, test_file=path, verbose=args.verbose
            )
        else:
            testing.render_results(results, sys.stdout, source=source, verbose=args.verbose)
        failed = sum(not r.passed for r in results)
        totals[0] += len(results) - failed
        totals[1] += failed
        if failed and status == EXIT_OK:
            status = EXIT_UNHEALTHY
    if len(args.files) > 1:
        sys.stdout.write(
            f"\n{len(args.files)} files: {totals[0]} passed, {totals[1]} failed"
            + (", and a file could not be read" if status == EXIT_CONFIG else "")
            + "\n"
        )
    return status


def _policy_explain(args: argparse.Namespace) -> int:
    from mcp_gateway.policy import PolicyEngine, testing  # noqa: PLC0415
    from mcp_gateway.principal import STDIO, Principal  # noqa: PLC0415

    try:
        arguments = testing.parse_arguments(args.args)
    except ValueError as exc:
        sys.stderr.write(f"mcp-gateway-guard policy explain: {exc}\n")
        return EXIT_CONFIG
    policy, source, mode = _policy_in_use(args)
    unknown = [name for name in args.label if name not in policy.labels]
    if unknown:
        sys.stderr.write(
            f"mcp-gateway-guard policy explain: label {unknown[0]!r} is not defined by the "
            f"policy ({', '.join(sorted(policy.labels)) or 'it defines none'})\n"
        )
        return EXIT_CONFIG
    if args.group and not args.user:
        sys.stderr.write("mcp-gateway-guard policy explain: --group needs --user\n")
        return EXIT_CONFIG
    caller = Principal(args.user, frozenset(args.group), "oidc") if args.user is not None else STDIO
    engine = PolicyEngine(policy)
    engine.labels.assume(args.session, args.label)
    explanation = engine.explain(args.tool, arguments, session=args.session, principal=caller)
    adds = testing.call_labels(policy, args.tool, arguments, explanation.decision)
    testing.render_explanation(
        explanation, arguments, sys.stdout, source=source, mode=mode, adds=adds, caller=caller
    )
    return EXIT_OK


def _policy_suggest(args: argparse.Namespace) -> int:
    from mcp_gateway import audit  # noqa: PLC0415
    from mcp_gateway.policy import suggest  # noqa: PLC0415

    known: set[str] | None = None
    audit_path = args.audit_log
    try:
        loaded = load_config(
            load_runtime_settings(
                config=getattr(args, "config", None), policies=getattr(args, "policies", None)
            )
        )
        known = {s.name for s in loaded.gateway.servers}
        audit_path = audit_path or loaded.gateway.audit.path
    except ConfigError:
        if audit_path is None:
            raise
    files = audit.audit_files(audit_path)
    if not files:
        sys.stderr.write(
            f"mcp-gateway-guard policy suggest: no audit log at {audit_path}. "
            "Run the gateway for a "
            "while first (policy.mode: audit-only lets every call through and logs it).\n"
        )
        return EXIT_UNHEALTHY
    if args.output is not None and args.output.exists() and not args.force:
        sys.stderr.write(
            f"mcp-gateway-guard policy suggest: {args.output} exists (pass --force to overwrite)\n"
        )
        return EXIT_CONFIG
    observations = suggest.observe(suggest.read_entries(files))
    project = (args.project or Path.cwd()).resolve()
    result = suggest.suggest(
        observations,
        project,
        source=str(audit_path),
        known_servers=known,
        min_calls=max(1, args.min_calls),
    )
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(result.text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(result.text)
    where = f" to {args.output}" if args.output is not None else ""
    sys.stderr.write(
        f"Drafted {result.tools} rule(s){where}; {result.flagged} flagged for review.\n"
    )
    if result.skipped:
        sys.stderr.write(
            f"Left out {len(result.skipped)} tool(s) of servers no longer in gateway.yaml: "
            f"{', '.join(result.skipped[:5])}\n"
        )
    return EXIT_OK


def _policy_templates(args: argparse.Namespace) -> int:
    from mcp_gateway.policy import templates  # noqa: PLC0415

    if args.name is None:
        for name in templates.names():
            t = templates.TEMPLATES[name]
            aliases = f" (also: {', '.join(t.aliases)})" if t.aliases else ""
            sys.stdout.write(f"{name}{aliases}\n    {t.description}\n")
        sys.stdout.write(
            "\nUse one: `mcp-gateway-guard init --template NAME[=SERVER]`, or print it with "
            "`mcp-gateway-guard policy templates NAME --server SERVER`.\n"
        )
        return EXIT_OK
    template = templates.get(args.name)
    if template is None:
        sys.stderr.write(
            f"mcp-gateway-guard policy templates: no template {args.name!r} "
            f"(choose from {', '.join(templates.names())})\n"
        )
        return EXIT_CONFIG
    server = args.server or template.name
    project = (args.project or Path.cwd()).resolve()
    if args.tests:
        samples = template.render_samples(server, project)
        sys.stdout.write(
            f"# Sample calls for the {template.name} template: "
            "mcp-gateway-guard policy test <this file>\n"
            "version: 1\ntests:\n" + "".join("  " + line for line in samples.splitlines(True))
        )
    else:
        sys.stdout.write(templates.document(server, template, project))
    return EXIT_OK


POLICY_COMMANDS = {
    "test": _policy_test,
    "explain": _policy_explain,
    "suggest": _policy_suggest,
    "templates": _policy_templates,
}


def _policy_main(args: argparse.Namespace) -> int:
    configure_logging(getattr(args, "log_level", None) or "WARNING")
    try:
        return POLICY_COMMANDS[args.policy_command](args)
    except ConfigError as exc:
        sys.stderr.write(f"mcp-gateway-guard policy {args.policy_command}: {exc}\n")
        return EXIT_CONFIG


def _audit_main(args: argparse.Namespace) -> int:
    from mcp_gateway import checkpoint  # noqa: PLC0415

    configure_logging(getattr(args, "log_level", None) or "WARNING")
    name = f"mcp-gateway-guard audit {args.audit_command}"
    path = args.audit_log
    if path is None:
        try:
            path = _load(args).gateway.audit.path
        except ConfigError as exc:
            sys.stderr.write(f"{name}: {exc}\n")
            return EXIT_CONFIG
    try:
        if args.audit_command == "keygen":
            public = checkpoint.generate_key(args.out, path)
            sys.stdout.write(f"private key: {args.out}\npublic key:  {public}\n")
            return EXIT_OK
        if args.audit_command == "checkpoint":
            return _audit_checkpoint(args, path)
        return _audit_verify(args, path)
    except checkpoint.CheckpointError as exc:
        sys.stderr.write(f"{name}: {exc}\n")
        return EXIT_CONFIG


def _audit_checkpoint(args: argparse.Namespace, path: Path) -> int:
    from mcp_gateway import audit, checkpoint  # noqa: PLC0415

    key = checkpoint.signing_key(args.key, path)
    report = audit.verify_chain(path)
    if not report.files:
        sys.stderr.write(f"mcp-gateway-guard audit checkpoint: no audit log at {path}\n")
        return EXIT_UNHEALTHY
    written = checkpoint.write_checkpoint(report, key, args.out, path)
    sys.stdout.write(
        f"checkpoint written: {written}\n{report.entries} entries, last hash {report.last_hash}\n"
    )
    return EXIT_OK


def _audit_verify(args: argparse.Namespace, path: Path) -> int:  # noqa: PLR0912
    import json  # noqa: PLC0415

    from mcp_gateway import audit, checkpoint  # noqa: PLC0415

    bad = [h for h in args.expect if not audit.is_entry_hash(h.strip().lower())]
    if bad:
        sys.stderr.write(
            "mcp-gateway-guard audit verify: --expect takes an entry hash (64 hex digits), "
            f"not {bad[0]!r}\n"
        )
        return EXIT_CONFIG
    found: checkpoint.CheckpointReport | None = None
    if args.checkpoints is not None:
        public = checkpoint.verify_key(args.public_key, args.key, path)
        found = checkpoint.read_checkpoints(args.checkpoints, public)
        report = checkpoint.check_log(path, found, expect=args.expect)
    else:
        report = audit.verify_chain(path, expect=args.expect)
    if not report.files:
        sys.stderr.write(f"mcp-gateway-guard audit verify: no audit log at {path}\n")
        return EXIT_UNHEALTHY
    signed = [c.hash for c in found.checkpoints] if found is not None else []
    if args.json:
        json.dump(
            {
                "ok": report.ok,
                "checkpoints": len(signed),
                "checkpoints_missing": [h for h in signed if h in report.expected_missing],
                "files": [str(f) for f in report.files],
                "entries": report.entries,
                "unchained": report.unchained,
                "complete_history": report.complete_history,
                "last_hash": report.last_hash,
                "expected_found": report.expected_found,
                "expected_missing": report.expected_missing,
                "problems": report.problems,
                "warnings": report.warnings,
            },
            sys.stdout,
            indent=2,
        )
        sys.stdout.write("\n")
        return EXIT_OK if report.ok else EXIT_UNHEALTHY
    out = sys.stdout
    out.write(f"{len(report.files)} file(s), {report.entries} entries, oldest first:\n")
    for file in report.files:
        out.write(f"  {file}\n")
    if report.unchained:
        out.write(f"{report.unchained} entries predate the hash chain and cannot be verified.\n")
    if not report.complete_history and report.entries > report.unchained:
        out.write("The oldest entries were rotated away; the chain is checked from there on.\n")
    for warning in report.warnings:
        out.write(f"warning: {warning}\n")
    for problem in report.problems:
        out.write(f"FAIL: {problem}\n")
    if report.ok:
        out.write(f"OK: the chain is intact. Last hash: {report.last_hash}\n")
        if found is not None:
            out.write(
                f"{len(found.checkpoints)} signed checkpoint(s) verified; entries newer than "
                "the last one are covered by the chain only.\n"
            )
        elif report.expected_found:
            out.write(f"{len(report.expected_found)} noted hash(es) found.\n")
        else:
            out.write(
                "(The chain alone cannot show that the newest entries were removed: sign "
                "checkpoints with audit checkpoint, or keep the last hash somewhere else and "
                "pass it to --expect later.)\n"
            )
        return EXIT_OK
    return EXIT_UNHEALTHY


COMMANDS = {
    None: _serve_main,
    "audit": _audit_main,
    "policy": _policy_main,
    "serve": _serve_main,
    "init": _init_main,
    "install": _install_main,
    "undo": _undo_main,
    "doctor": _doctor_main,
    "migrate": _migrate_main,
    "models": _models_main,
}


def _never_fail_on_encoding() -> None:
    """Make stdout and stderr escape what the console's code page cannot show.

    A Windows console or pipe defaults to a legacy code page (cp1252), and
    server names, tool names and paths come from other people's files. With
    the default ``strict`` handler one snowman in a server name aborts
    ``init`` half way with a traceback. The encoding itself is left alone
    (the MCP transport opens its own UTF-8 stream over the same descriptor).
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")


def main(argv: list[str] | None = None) -> int:
    _never_fail_on_encoding()
    args = _parser().parse_args(argv)
    if args.command is not None and (args.check or args.list_tools or args.serve_json):
        sys.stderr.write(
            "mcp-gateway-guard: --check, --list-tools and --json only apply to serving\n"
        )
        return EXIT_CONFIG
    return COMMANDS[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
