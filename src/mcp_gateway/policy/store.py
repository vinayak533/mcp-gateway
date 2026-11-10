"""Hot-reloadable policy: watches policies.yaml and swaps the engine atomically.

A changed file is validated exactly like at startup (including that every
rule's server exists in gateway.yaml). If the new file is invalid, the
**last valid policy stays in force** and the error is logged; the gateway
never runs with a half-loaded policy, and never with no policy. Rate-limit
counters survive reloads.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Collection
from pathlib import Path

import anyio

from mcp_gateway.config import ConfigError, load_policy_config
from mcp_gateway.policy.engine import PolicyEngine
from mcp_gateway.policy.models import PolicyConfig
from mcp_gateway.policy.ratelimit import RateLimiter

log = logging.getLogger(__name__)

ReloadCallback = Callable[[bool, str], None]
"""Called after each reload attempt with (succeeded, message)."""


class PolicyStore:
    def __init__(
        self,
        path: Path,
        initial: PolicyConfig,
        known_servers: Collection[str],
        *,
        limiter: RateLimiter | None = None,
        on_reload: ReloadCallback | None = None,
    ) -> None:
        self.path = path
        self._known = frozenset(known_servers)
        self._limiter = limiter or RateLimiter()
        self._engine = PolicyEngine(initial, self._limiter)
        self._on_reload = on_reload
        self._signature = self._stat()
        self.version = 1

    @property
    def engine(self) -> PolicyEngine:
        return self._engine

    def _stat(self) -> tuple[int, int] | None:
        try:
            st = self.path.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def check_for_changes(self) -> bool:
        """Reload if the file changed since the last look. Returns True if a new policy loaded."""
        signature = self._stat()
        if signature == self._signature:
            return False
        self._signature = signature
        return self.reload()

    def reload(self) -> bool:
        try:
            config = load_policy_config(self.path)
            unknown = sorted({r.server for r in config.rules} - self._known)
            if unknown:
                raise ConfigError(self.path, [f"unknown server(s): {', '.join(unknown)}"])
        except ConfigError as exc:
            message = f"policy reload rejected, keeping the previous policy: {exc}"
            log.error("%s", message)
            self._notify(ok=False, message=message)
            return False
        self._engine = PolicyEngine(config, self._limiter)
        self.version += 1
        message = f"policy reloaded from {self.path.name} ({len(config.rules)} rules)"
        log.info("%s", message)
        self._notify(ok=True, message=message)
        return True

    def _notify(self, *, ok: bool, message: str) -> None:
        if self._on_reload is not None:
            try:
                self._on_reload(ok, message)
            except Exception:
                log.exception("policy reload callback failed")

    async def watch(self, interval_seconds: float) -> None:
        """Poll for changes forever (cancel to stop). Polling needs no extra dependency."""
        while True:
            await anyio.sleep(interval_seconds)
            self.check_for_changes()
