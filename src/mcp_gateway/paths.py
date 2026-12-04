"""Where the gateway keeps its files when it is not run from a source checkout.

Three places, following each platform's conventions:

config
    ``gateway.yaml`` and ``policies.yaml``. Windows ``%APPDATA%\\mcp-gateway``, macOS
    ``~/Library/Application Support/mcp-gateway``, else ``$XDG_CONFIG_HOME/mcp-gateway``.
state
    The audit log and backups of client configs. Windows
    ``%LOCALAPPDATA%\\mcp-gateway``, macOS as config, else ``$XDG_STATE_HOME/mcp-gateway``.
cache
    The embedding model (safe to delete). Windows ``%LOCALAPPDATA%\\mcp-gateway\\Cache``,
    macOS ``~/Library/Caches/mcp-gateway``, else ``$XDG_CACHE_HOME/mcp-gateway``.

``MCP_GATEWAY_HOME`` puts all three under one folder (``<home>``,
``<home>/state``, ``<home>/cache``): for containers, tests, and anyone who
wants everything in one place.

The gateway never looks for a configuration in the current directory. MCP
clients start servers with the project as the working directory, so doing that
would let any cloned repository supply the commands the gateway runs and the
policy it enforces.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path, PureWindowsPath

APP_NAME = "mcp-gateway"
HOME_ENV = "MCP_GATEWAY_HOME"

_SOURCE_ROOT = Path(__file__).resolve().parents[2]


def source_root() -> Path | None:
    """The source checkout this code runs from (``pip install -e .``), if it is one."""
    if (_SOURCE_ROOT / "pyproject.toml").is_file() and (_SOURCE_ROOT / "config").is_dir():
        return _SOURCE_ROOT
    return None


def _home(env: Mapping[str, str]) -> Path:
    for name in ("HOME", "USERPROFILE"):
        if env.get(name):
            return Path(env[name])
    return Path.home()


def _override(env: Mapping[str, str]) -> Path | None:
    raw = env.get(HOME_ENV)
    return Path(raw).expanduser().resolve() if raw else None


def _env_dir(env: Mapping[str, str], name: str, fallback: Path, *, windows: bool = False) -> Path:
    """``env[name]`` if it is an absolute path, else ``fallback``.

    ``windows`` judges the value by Windows rules too (``C:/Roam`` is absolute there
    but relative to a POSIX host), so asking for the win32 folders works anywhere.
    """
    raw = env.get(name)
    if not raw:
        return fallback
    absolute = Path(raw).is_absolute() or (windows and PureWindowsPath(raw).is_absolute())
    return Path(raw) if absolute else fallback


def config_dir(env: Mapping[str, str] | None = None, platform: str | None = None) -> Path:
    """The folder ``gateway.yaml`` and ``policies.yaml`` are read from and written to."""
    env = os.environ if env is None else env
    platform = platform or sys.platform
    override = _override(env)
    if override is not None:
        return override
    home = _home(env)
    if platform == "win32":
        return _env_dir(env, "APPDATA", home / "AppData" / "Roaming", windows=True) / APP_NAME
    if platform == "darwin":
        return home / "Library" / "Application Support" / APP_NAME
    return _env_dir(env, "XDG_CONFIG_HOME", home / ".config") / APP_NAME


def state_dir(env: Mapping[str, str] | None = None, platform: str | None = None) -> Path:
    """Files the gateway writes and you may want to keep: the audit log, backups."""
    env = os.environ if env is None else env
    platform = platform or sys.platform
    override = _override(env)
    if override is not None:
        return override / "state"
    home = _home(env)
    if platform == "win32":
        return _env_dir(env, "LOCALAPPDATA", home / "AppData" / "Local", windows=True) / APP_NAME
    if platform == "darwin":
        return home / "Library" / "Application Support" / APP_NAME
    return _env_dir(env, "XDG_STATE_HOME", home / ".local" / "state") / APP_NAME


def cache_dir(env: Mapping[str, str] | None = None, platform: str | None = None) -> Path:
    """Files that can be deleted and fetched again: the embedding model."""
    env = os.environ if env is None else env
    platform = platform or sys.platform
    override = _override(env)
    if override is not None:
        return override / "cache"
    home = _home(env)
    if platform == "win32":
        return (
            _env_dir(env, "LOCALAPPDATA", home / "AppData" / "Local", windows=True)
            / APP_NAME
            / "Cache"
        )
    if platform == "darwin":
        return home / "Library" / "Caches" / APP_NAME
    return _env_dir(env, "XDG_CACHE_HOME", home / ".cache") / APP_NAME
