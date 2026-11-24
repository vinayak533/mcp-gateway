"""Graceful shutdown on SIGTERM / SIGINT (Ctrl+C) / SIGBREAK (Windows Ctrl+Break).

The first signal starts a drain: the gateway refuses new calls (status
``shutting_down``, retryable), reports ``draining`` on ``/readyz``, and gives
the calls already running ``serve.shutdown_grace_seconds`` to finish. Then the
downstream servers are stopped (stdio children terminated), the telemetry is
flushed, and ``gateway.stop`` is audited with the reason. A second signal
skips the rest of the drain.

The handlers are ours, not uvicorn's: uvicorn re-raises the signal it caught
once it has stopped, which would kill the process before the downstream
servers were closed and the stop was audited.
"""

from __future__ import annotations

import asyncio
import logging
import signal
import threading
from types import FrameType, TracebackType
from typing import Any, Self

import anyio

log = logging.getLogger(__name__)

SIGNALS = tuple(
    getattr(signal, name) for name in ("SIGTERM", "SIGINT", "SIGBREAK") if hasattr(signal, name)
)


class Shutdown:
    """Collects the reason to stop: a signal, the client going away, or :meth:`request`."""

    def __init__(self, *, handle_signals: bool = True) -> None:
        self._handle_signals = handle_signals
        self.requested = anyio.Event()
        self.forced = anyio.Event()
        self.reason: str | None = None
        self._previous: dict[int, Any] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def request(self, reason: str) -> None:
        """Ask for a stop (idempotent: the first reason is kept; a second request forces)."""
        if self.requested.is_set():
            if reason.startswith("signal"):
                log.warning("second %s: stopping now", reason)
                self.forced.set()
            return
        self.reason = reason
        self.requested.set()

    def _on_signal(self, signum: int, _frame: FrameType | None) -> None:
        name = signal.Signals(signum).name
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self.request, f"signal {name}")

    async def __aenter__(self) -> Self:
        if self._handle_signals and threading.current_thread() is threading.main_thread():
            try:
                self._loop = asyncio.get_running_loop()
            except RuntimeError:  # not asyncio: keep the defaults
                return self
            for sig in SIGNALS:
                try:
                    self._previous[sig] = signal.signal(sig, self._on_signal)
                except (OSError, ValueError):
                    continue
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        for sig, previous in self._previous.items():
            signal.signal(sig, previous)
        self._previous.clear()
