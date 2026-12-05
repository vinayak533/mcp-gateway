"""Hot-reloadable policy: watches policies.yaml and swaps the engine atomically.

A changed file is validated exactly like at startup (including that every
rule's server exists in gateway.yaml). If the new file is invalid, the
**last valid policy stays in force** and the error is logged; the gateway
never runs with a half-loaded policy, and never with no policy. Rate-limit
counters and session labels survive reloads.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Collection
from pathlib import Path

import anyio

from mcp_gateway.config import ConfigError, load_policy_config
from mcp_gateway.policy.engine import PolicyEngine
from mcp_gateway.policy.labels import LabelStore
from mcp_gateway.policy.models import PolicyConfig
from mcp_gateway.policy.ratelimit import RateLimiter

log = logging.getLogger(__name__)

ReloadCallback = Callable[[bool, str], None]
"""Called after each reload attempt with (succeeded, message)."""


class PolicyStore:
    def __init__(
        self,
        path: Path | None,
        initial: PolicyConfig,
        known_servers: Collection[str],
        *,
        limiter: RateLimiter | None = None,
        labels: LabelStore | None = None,
        on_reload: ReloadCallback | None = None,
        loader: Callable[[], PolicyConfig] | None = None,
    ) -> None:
        """``path`` is the file to watch: policies.yaml, or gateway.yaml when the
        policy is a section of it (then ``loader`` reads that section). ``None``
        means there is no policy file: every call is denied and nothing reloads."""
        self.path = path
        self._loader = loader
        self._known = frozenset(known_servers)
        self._limiter = limiter or RateLimiter()
        self.labels = labels or LabelStore()
        self._engine = PolicyEngine(initial, self._limiter, self.labels)
        self.orphaned_labels: list[str] = []
        """Labels sessions hold that the last loaded policy does not define."""
        self._on_reload = on_reload
        self._signature = self._stat()
        self._settling: tuple[int, int] | None = None
        self.version = 1

    @property
    def engine(self) -> PolicyEngine:
        return self._engine

    def _stat(self) -> tuple[int, int] | None:
        if self.path is None:
            return None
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

    def poll(self) -> bool:
        """One tick of the watcher: reload a changed file once it has stopped changing.

        Not every editor or sync tool saves atomically. A file read while it is
        being written can be valid YAML with a rule's constraints cut off
        (``decision: allow`` without its ``sql:`` lines), which would open the
        firewall until the rest arrives. So a new signature is only acted on
        when the next tick sees the same one.
        """
        signature = self._stat()
        if signature == self._signature:
            self._settling = None
            return False
        if signature != self._settling:
            self._settling = signature
            return False
        self._settling = None
        self._signature = signature
        return self.reload()

    def reload(self) -> bool:
        if self.path is None:
            return False
        try:
            config = self._loader() if self._loader else load_policy_config(self.path)
            unknown = sorted(config.server_names - self._known)
            if unknown:
                raise ConfigError(self.path, [f"unknown server(s): {', '.join(unknown)}"])
        except ConfigError as exc:
            message = f"policy reload rejected, keeping the previous policy: {exc}"
            log.error("%s", message)
            self._notify(ok=False, message=message)
            return False
        except Exception as exc:
            # Whatever a broken file makes the parser raise, the last good policy stays:
            # an error here would stop the watcher, and the gateway with it.
            message = (
                "policy reload rejected, keeping the previous policy: the file could not be "
                f"read ({type(exc).__name__})"
            )
            log.exception("%s", message)
            self._notify(ok=False, message=message)
            return False
        self._engine = PolicyEngine(config, self._limiter, self.labels)
        self.version += 1
        message = f"policy reloaded from {self.path.name} ({len(config.rules)} rules)"
        # A label records what a session read; the new policy may no longer define it.
        # Held labels are kept (a later policy may define them again), but a renamed
        # label silently lifts its blocks, so say so.
        self.orphaned_labels = sorted(self.labels.names_in_use() - set(config.labels))
        if self.orphaned_labels:
            log.warning(
                "policy reload: sessions hold label(s) the new policy does not define, so "
                "they block nothing now: %s",
                ", ".join(self.orphaned_labels),
            )
        # The single-file form: gateway.yaml changed. Only its policy is re-read here;
        # servers and settings need a restart.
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
            self.poll()
