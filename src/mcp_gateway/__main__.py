"""Entry point: ``python -m mcp_gateway`` / ``mcp-gateway``.

stdout is reserved for MCP protocol messages, so every message here, including
configuration errors, goes to stderr.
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


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-gateway",
        description=(
            "Local MCP security gateway: semantic tool search, a default-deny policy "
            "firewall, human approvals and an audit log. With no mode flag it serves MCP "
            "(stdio by default, or Streamable HTTP per gateway.yaml's serve: section)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"mcp-gateway {__version__}")
    parser.add_argument(
        "--config",
        "--gateway-config",
        type=Path,
        help="gateway.yaml (env: MCP_GATEWAY_CONFIG)",
    )
    parser.add_argument("--policies", type=Path, help="policies.yaml (env: MCP_GATEWAY_POLICIES)")
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        type=str.upper,
        help="env: MCP_GATEWAY_LOG_LEVEL (default INFO)",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="validate the configuration and exit")
    mode.add_argument(
        "--list-tools",
        action="store_true",
        help="connect to every downstream server, log its tools, and exit",
    )
    return parser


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


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        settings = load_runtime_settings(
            config=args.config, policies=args.policies, log_level=args.log_level
        )
        configure_logging(settings.log_level)
        loaded = load_config(settings)
    except ConfigError as exc:
        # A readable report and a non-zero exit, never a traceback.
        sys.stderr.write(f"mcp-gateway: {exc}\n")
        return EXIT_CONFIG

    install_secret_redaction(iter_secret_values(loaded.gateway))
    servers = loaded.gateway.enabled_servers
    log.info(
        "mcp-gateway %s: config OK (%d of %d servers enabled, %d policy rules)",
        __version__,
        len(servers),
        len(loaded.gateway.servers),
        len(loaded.policies.rules),
    )
    if args.check:
        return EXIT_OK
    if args.list_tools:
        return anyio.run(_list_tools, loaded)
    return _serve(loaded)


def _serve(loaded: LoadedConfig) -> int:
    from mcp_gateway.index import ModelUnavailableError  # noqa: PLC0415
    from mcp_gateway.server import run  # noqa: PLC0415

    try:
        anyio.run(run, loaded)
    except ModelUnavailableError as exc:
        sys.stderr.write(f"mcp-gateway: {exc}\n")
        return EXIT_STARTUP
    except OSError as exc:
        sys.stderr.write(f"mcp-gateway: startup failed: {exc}\n")
        return EXIT_STARTUP
    except KeyboardInterrupt:
        pass
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
