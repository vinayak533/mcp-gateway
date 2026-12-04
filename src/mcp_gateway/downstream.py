"""MCP client connections to the real downstream servers.

The gateway is an MCP *client* to every server in gateway.yaml.
:class:`DownstreamManager` owns one :class:`DownstreamServer` per enabled
server; each runs a supervisor task that:

1. spawns (stdio) or connects to (Streamable HTTP) the server, runs the
   handshake and fetches its full ``tools/list``, all under
   ``timeouts.connect_seconds``;
2. keeps that one session open and serves every call over it;
3. watches for the connection dying, through three independent signals:
   the transport's read stream reaching EOF (instant for a crashed stdio
   process), the ``subscriptions/listen`` stream being lost (2026-07-28
   connections), and a periodic ``tools/list`` probe (``health_check_seconds``,
   which also catches hung servers and unannounced tool changes);
4. refreshes the tool list when the server announces
   ``notifications/tools/list_changed``;
5. on loss, drops the server's tools and restarts it with exponential backoff
   (``restart`` policy), giving up after ``max_attempts`` consecutive failures.

Every state change (``starting``, ``ready``, ``backoff``, ``failed``,
``stopped``) is reported to ``on_state_change`` with the reason, so the
gateway can audit it and show it: :class:`ServerStatus` says how many attempts
failed in a row and, in ``backoff``, when the next one starts.

Tools are exposed as ``<server>.<tool>``. Server names cannot contain dots, so
splitting on the first dot is unambiguous even when a tool name has dots.
"""

from __future__ import annotations

import logging
import math
import sys
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Literal, Self, TypeVar

import anyio
import anyio.abc
import anyio.lowlevel
import httpx2
import mcp_types
from mcp import Client, MCPError, StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.client.subscriptions import ListenNotSupportedError, SubscriptionLost
from mcp.shared.dispatcher import ProgressFnT
from mcp.shared.message import SessionMessage
from mcp_types.jsonrpc import CONNECTION_CLOSED, REQUEST_TIMEOUT
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from mcp_gateway import __version__
from mcp_gateway.config import (
    GatewayConfig,
    HttpServerConfig,
    StdioServerConfig,
    launches_package,
)

log = logging.getLogger(__name__)

SEPARATOR = "."
MAX_TOOL_PAGES = 100
MAX_LIST_PAGES = 20
"""Pages of resources/list, resources/templates/list or prompts/list read per listing."""
MAX_LISTED = 1000
"""Resources, templates or prompts kept per server per listing."""
T = TypeVar("T")
HTTP_CONNECT_TIMEOUT = 30.0
HTTP_STREAM_READ_TIMEOUT = 300.0

ServerConfig = StdioServerConfig | HttpServerConfig
ServerState = Literal["starting", "ready", "backoff", "failed", "stopped"]
ToolsChangedCallback = Callable[[], None]
StateChangedCallback = Callable[["ServerStatus", "str | None"], None]
"""Called with the new status and the reason (the error, for backoff and failed)."""


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class DownstreamError(Exception):
    """Base class for failures talking to a downstream server."""


class ToolNotFoundError(DownstreamError):
    """No such ``<server>.<tool>`` in the registry."""


class ServerUnavailableError(DownstreamError):
    """The server exists but is not connected (starting, restarting or failed)."""


class DownstreamTimeoutError(DownstreamError):
    """The downstream call did not finish within its timeout."""


class DownstreamProtocolError(DownstreamError):
    """The downstream server answered with an MCP protocol error."""

    def __init__(self, message: str, code: int) -> None:
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- #
# Public data
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class DownstreamTool:
    """A tool as reported by its server, plus the server it lives on."""

    server: str
    tool: mcp_types.Tool

    @property
    def name(self) -> str:
        return self.tool.name

    @property
    def qualified_name(self) -> str:
        return qualify(self.server, self.tool.name)


@dataclass(frozen=True)
class ServerStatus:
    name: str
    state: ServerState
    tool_count: int
    restarts: int
    last_error: str | None
    protocol_version: str | None
    failures: int = 0
    """Connection attempts that failed in a row (0 once a connection is up)."""
    max_attempts: int = 0
    """How many failures in a row are retried before the server is given up (``failed``)."""
    retry_at: float | None = None
    """In ``backoff``: when the next attempt starts (seconds since the epoch)."""
    state_since: float | None = None
    """When the server entered its current state (seconds since the epoch)."""
    last_error_at: float | None = None

    def retry_in(self, now: float | None = None) -> float | None:
        if self.retry_at is None:
            return None
        return max(0.0, self.retry_at - (time.time() if now is None else now))


def qualify(server: str, tool: str) -> str:
    return f"{server}{SEPARATOR}{tool}"


def split_qualified(name: str) -> tuple[str, str]:
    """``"files.read_file"`` -> ``("files", "read_file")``; raises ToolNotFoundError."""
    server, sep, tool = name.partition(SEPARATOR)
    if not sep or not server or not tool:
        raise ToolNotFoundError(f"tool names look like '<server>{SEPARATOR}<tool>', got {name!r}")
    return server, tool


# --------------------------------------------------------------------------- #
# Transport plumbing
# --------------------------------------------------------------------------- #
ReadItem = SessionMessage | Exception


class _EofWatchingReadStream:
    """Wraps a transport's read stream and sets ``closed`` when it ends.

    This is how a crashed stdio server is noticed immediately, without
    polling: its stdout closes, the stream hits EOF, and the supervisor wakes.
    """

    def __init__(self, inner: Any, closed: anyio.Event) -> None:
        self._inner = inner
        self._closed = closed

    @property
    def last_context(self) -> Any:  # the SDK duck-types this attribute
        return getattr(self._inner, "last_context", None)

    async def receive(self) -> ReadItem:
        try:
            item: ReadItem = await self._inner.receive()
        except (anyio.EndOfStream, anyio.ClosedResourceError, anyio.BrokenResourceError):
            self._closed.set()
            raise
        return item

    async def aclose(self) -> None:
        self._closed.set()
        await self._inner.aclose()

    def __aiter__(self) -> Self:
        return self

    async def __anext__(self) -> ReadItem:
        try:
            return await self.receive()
        except anyio.EndOfStream:
            raise StopAsyncIteration from None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.aclose()


@asynccontextmanager
async def _watched(
    transport: AbstractAsyncContextManager[tuple[Any, Any]], closed: anyio.Event
) -> AsyncIterator[tuple[Any, Any]]:
    async with transport as (read_stream, write_stream):
        yield _EofWatchingReadStream(read_stream, closed), write_stream


@asynccontextmanager
async def _http_transport(config: HttpServerConfig) -> AsyncIterator[tuple[Any, Any]]:
    headers = {k: v.get_secret_value() for k, v in config.headers.items()}
    timeout = httpx2.Timeout(HTTP_CONNECT_TIMEOUT, read=HTTP_STREAM_READ_TIMEOUT)
    async with (
        httpx2.AsyncClient(headers=headers, timeout=timeout) as http,
        streamable_http_client(str(config.url), http_client=http) as streams,
    ):
        yield streams


def _transport(config: ServerConfig) -> AbstractAsyncContextManager[tuple[Any, Any]]:
    if isinstance(config, StdioServerConfig):
        params = StdioServerParameters(
            command=config.command,
            args=list(config.args),
            env={k: v.get_secret_value() for k, v in config.env.items()} or None,
            cwd=config.cwd,
        )
        # Downstream stderr is passed through to ours; stdout is the protocol pipe.
        return stdio_client(params, errlog=sys.stderr)
    return _http_transport(config)


def _describe_exc(exc: BaseException) -> str:
    if isinstance(exc, BaseExceptionGroup):
        leaves = [_describe_exc(e) for e in exc.exceptions]
        return "; ".join(leaves) if leaves else type(exc).__name__
    if isinstance(exc, MCPError):
        return f"MCP error {exc.code}: {exc.message}"
    text = str(exc)
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


NPX_CACHE_HINT = (
    " (the launcher exited before the server answered; its own error is in the output "
    "above. If npm said ENOENT for a package.json under _npx, an earlier download was "
    "interrupted and left a broken folder: delete the _npx folder inside npm's cache "
    "(`npm config get cache` shows where; `npm cache clean` does not touch it) and npm "
    "downloads the server again)"
)


def _startup_hint(config: ServerConfig, reason: str) -> str:
    """Add what to do when a package runner (npx, uvx, ...) dies before the handshake."""
    if (
        isinstance(config, StdioServerConfig)
        and "Connection closed" in reason
        and launches_package(config.command, config.args)
    ):
        return reason + NPX_CACHE_HINT
    return reason


def _pass_results_through(client: Client) -> None:
    """Turn off the SDK's check of results against the server's own output schema.

    It raises after the tool has run, so a server whose result does not match its schema
    (a common bug) would look like a call that failed; and it matches the server's
    patterns with ``re`` on the server's text, on the event loop, without a time limit.
    The schema says nothing about safety: the result is cleaned and scanned either way.
    """

    async def unchecked(_name: str, _result: mcp_types.CallToolResult) -> None:
        return None

    client.session.validate_tool_result = unchecked  # type: ignore[method-assign, assignment]


class _ConnectionLostError(Exception):
    """Internal: the open session died (EOF, failed probe, lost subscription, ...)."""


# --------------------------------------------------------------------------- #
# One supervised downstream server
# --------------------------------------------------------------------------- #
class DownstreamServer:
    """A single downstream server: one long-lived session, supervised and restarted."""

    def __init__(
        self,
        config: ServerConfig,
        on_tools_changed: ToolsChangedCallback,
        on_state_change: StateChangedCallback | None = None,
    ) -> None:
        self.config = config
        self._on_tools_changed = on_tools_changed
        self._on_state_change = on_state_change
        self._failures = 0
        self._retry_at: float | None = None
        self._state_since = time.time()
        self._last_error_at: float | None = None
        self._client: Client | None = None
        self._capabilities: mcp_types.ServerCapabilities | None = None
        self._tools: dict[str, mcp_types.Tool] = {}
        self._state: ServerState = "stopped"
        self._restarts = 0
        self._last_error: str | None = None
        self._protocol: str | None = None
        self._stop = anyio.Event()
        self._first_attempt_done = anyio.Event()
        self._state_changed = anyio.Event()
        self._lost: anyio.Event | None = None
        self._lost_reason: str | None = None
        self._refresh_wanted: anyio.Event | None = None

    # -- read-only views ---------------------------------------------------- #
    @property
    def name(self) -> str:
        return self.config.name

    @property
    def state(self) -> ServerState:
        return self._state

    @property
    def tools(self) -> list[DownstreamTool]:
        return [DownstreamTool(self.name, t) for t in self._tools.values()]

    def has_tool(self, tool: str) -> bool:
        return tool in self._tools

    def offers(self, kind: Literal["resources", "prompts"]) -> bool:
        """Whether the connected server announced ``resources`` or ``prompts``."""
        caps = self._capabilities
        if caps is None:
            return False
        return (caps.resources if kind == "resources" else caps.prompts) is not None

    async def recheck_tools(self) -> None:
        """Ask the server for its tools now, instead of waiting for the next probe.

        For a decision that must not rest on a stale list (an approved call about
        to run): a server may change a tool and announce nothing, and on 2026-07-28
        one without ``subscriptions/listen`` cannot announce it at all. Raises
        :class:`ServerUnavailableError` when there is no live connection.
        """
        client = self._client
        if client is None or self._state != "ready":
            raise ServerUnavailableError(f"{self.name} is {self._state}")
        try:
            tools = await self._fetch_tools(client)
        except Exception as exc:
            raise ServerUnavailableError(
                f"{self.name}: tools/list failed ({_describe_exc(exc)})"
            ) from exc
        self._replace_tools(tools)

    def status(self) -> ServerStatus:
        return ServerStatus(
            name=self.name,
            state=self._state,
            tool_count=len(self._tools),
            restarts=self._restarts,
            last_error=self._last_error,
            protocol_version=self._protocol,
            failures=self._failures,
            max_attempts=self.config.restart.max_attempts,
            retry_at=self._retry_at if self._state == "backoff" else None,
            state_since=self._state_since,
            last_error_at=self._last_error_at,
        )

    async def wait_for_state(self, *states: ServerState) -> ServerState:
        """Wait until the server is in one of ``states`` (bound it with ``anyio.fail_after``)."""
        while self._state not in states:
            await self._state_changed.wait()
        return self._state

    async def wait_first_attempt(self) -> None:
        await self._first_attempt_done.wait()

    @property
    def first_attempt_done(self) -> bool:
        return self._first_attempt_done.is_set()

    def stop(self) -> None:
        self._stop.set()

    # -- calls -------------------------------------------------------------- #
    async def call_tool(
        self,
        tool: str,
        arguments: Mapping[str, Any] | None,
        timeout_seconds: float | None = None,
        progress: ProgressFnT | None = None,
    ) -> mcp_types.CallToolResult:
        client = self._client
        if client is None or self._state != "ready":
            raise ServerUnavailableError(f"server {self.name!r} is not available ({self._state})")
        if tool not in self._tools:
            raise ToolNotFoundError(f"unknown tool {qualify(self.name, tool)!r}")
        limit = timeout_seconds or self.config.timeouts.call_seconds
        try:
            with anyio.fail_after(limit):
                return await client.call_tool(
                    tool,
                    dict(arguments or {}),
                    read_timeout_seconds=limit,
                    progress_callback=progress,
                )
        except TimeoutError:
            raise DownstreamTimeoutError(
                f"{qualify(self.name, tool)} did not answer within {limit:g}s"
            ) from None
        except MCPError as exc:
            if exc.code == CONNECTION_CLOSED:
                self._signal_lost("connection closed during a call")
                raise ServerUnavailableError(
                    f"server {self.name!r} disconnected during the call"
                ) from None
            if exc.code == REQUEST_TIMEOUT:
                raise DownstreamTimeoutError(
                    f"{qualify(self.name, tool)} did not answer within {limit:g}s"
                ) from None
            raise DownstreamProtocolError(
                f"{qualify(self.name, tool)} failed: {exc.message}", exc.code
            ) from None

    # -- resources and prompts --------------------------------------------- #
    async def _request(self, what: str, send: Callable[[Client], Awaitable[T]], limit: float) -> T:
        """One request on the live session, with :meth:`call_tool`'s error mapping."""
        client = self._client
        if client is None or self._state != "ready":
            raise ServerUnavailableError(f"server {self.name!r} is not available ({self._state})")
        try:
            with anyio.fail_after(limit):
                return await send(client)
        except TimeoutError:
            raise DownstreamTimeoutError(f"{self.name}: {what} took over {limit:g}s") from None
        except MCPError as exc:
            if exc.code == CONNECTION_CLOSED:
                self._signal_lost(f"connection closed during {what}")
                raise ServerUnavailableError(
                    f"server {self.name!r} disconnected during {what}"
                ) from None
            if exc.code == REQUEST_TIMEOUT:
                raise DownstreamTimeoutError(f"{self.name}: {what} timed out") from None
            raise DownstreamProtocolError(
                f"{self.name}: {what} failed: {exc.message}", exc.code
            ) from None

    async def _pages(
        self,
        what: str,
        fetch: Callable[[Client, str | None], Awaitable[tuple[list[T], str | None]]],
    ) -> list[T]:
        async def send(client: Client) -> list[T]:
            items: list[T] = []
            cursor: str | None = None
            for _ in range(MAX_LIST_PAGES):
                page, cursor = await fetch(client, cursor)
                items.extend(page)
                if not cursor or len(items) >= MAX_LISTED:
                    break
            return items[:MAX_LISTED]

        return await self._request(what, send, self.config.timeouts.list_tools_seconds)

    async def list_resources(self) -> list[mcp_types.Resource]:
        async def fetch(
            c: Client, cursor: str | None
        ) -> tuple[list[mcp_types.Resource], str | None]:
            page = await c.list_resources(cursor=cursor, cache_mode="bypass")
            return list(page.resources), page.next_cursor

        return await self._pages("resources/list", fetch)

    async def list_resource_templates(self) -> list[mcp_types.ResourceTemplate]:
        async def fetch(
            c: Client, cursor: str | None
        ) -> tuple[list[mcp_types.ResourceTemplate], str | None]:
            page = await c.list_resource_templates(cursor=cursor, cache_mode="bypass")
            return list(page.resource_templates), page.next_cursor

        return await self._pages("resources/templates/list", fetch)

    async def list_prompts(self) -> list[mcp_types.Prompt]:
        async def fetch(c: Client, cursor: str | None) -> tuple[list[mcp_types.Prompt], str | None]:
            page = await c.list_prompts(cursor=cursor, cache_mode="bypass")
            return list(page.prompts), page.next_cursor

        return await self._pages("prompts/list", fetch)

    async def read_resource(self, uri: str) -> mcp_types.ReadResourceResult:
        return await self._request(
            "resources/read",
            lambda c: c.read_resource(uri, cache_mode="bypass"),
            self.config.timeouts.call_seconds,
        )

    async def get_prompt(self, name: str, arguments: dict[str, str]) -> mcp_types.GetPromptResult:
        return await self._request(
            "prompts/get",
            lambda c: c.get_prompt(name, arguments or None),
            self.config.timeouts.call_seconds,
        )

    # -- supervisor --------------------------------------------------------- #
    async def run(self) -> None:
        """Connect, serve, and restart with backoff until :meth:`stop` (or give up)."""
        policy = self.config.restart
        attempt = 0
        try:
            while not self._stop.is_set():
                self._set_state("starting")
                started = time.monotonic()
                try:
                    await self._attempt()
                except Exception as exc:
                    reason = _startup_hint(self.config, _describe_exc(exc))
                else:
                    reason = self._lost_reason or "connection closed"
                finally:
                    had_tools = bool(self._tools)
                    self._client, self._tools, self._protocol = None, {}, None
                    self._capabilities = None
                    self._first_attempt_done.set()
                    if had_tools:
                        self._notify_tools_changed()
                if self._stop.is_set():
                    break

                self._last_error, self._last_error_at = reason, time.time()
                if time.monotonic() - started >= policy.reset_after_seconds:
                    attempt = 0
                attempt += 1
                self._failures = attempt
                if attempt > policy.max_attempts:
                    log.error(
                        "%s: %s; giving up after %d consecutive failure(s)",
                        self.name,
                        reason,
                        attempt,
                    )
                    self._set_state("failed", reason)
                    return
                delay = policy.backoff(attempt)
                log.warning(
                    "%s: %s; restarting in %.1fs (attempt %d/%d)",
                    self.name,
                    reason,
                    delay,
                    attempt,
                    policy.max_attempts,
                )
                self._retry_at = time.time() + delay
                self._set_state("backoff", reason)
                with anyio.move_on_after(delay):
                    await self._stop.wait()
                self._retry_at = None
                if not self._stop.is_set():
                    self._restarts += 1
        finally:
            self._first_attempt_done.set()
            if self._state != "failed":
                self._set_state("stopped")

    async def _attempt(self) -> None:
        """One connection attempt; :meth:`stop` cancels it at any point, even mid-connect."""
        async with anyio.create_task_group() as tg:

            async def cancel_on_stop() -> None:
                await self._stop.wait()
                tg.cancel_scope.cancel()

            tg.start_soon(cancel_on_stop)
            await self._connect_and_serve()
            tg.cancel_scope.cancel()

    async def _connect_and_serve(self) -> None:
        cfg = self.config
        eof = anyio.Event()
        self._lost = anyio.Event()
        self._lost_reason = None
        self._refresh_wanted = anyio.Event()
        client = Client(
            _watched(_transport(cfg), eof),
            cache=None,
            message_handler=self._on_message,
            client_info=mcp_types.Implementation(name="mcp-gateway", version=__version__),
            read_timeout_seconds=cfg.timeouts.call_seconds,
        )

        # The deadline covers spawn + handshake + first tools/list, then is lifted.
        # A scope deadline (rather than fail_after around __aenter__) keeps anyio's
        # cancel scopes properly nested with the client's own task groups.
        with anyio.CancelScope() as scope:
            scope.deadline = anyio.current_time() + cfg.timeouts.connect_seconds
            async with AsyncExitStack() as stack:
                await stack.enter_async_context(client)
                _pass_results_through(client)
                tools = await self._fetch_tools(client)
                scope.deadline = math.inf

                self._client, self._tools = client, tools
                self._protocol = client.protocol_version
                self._capabilities = client.server_capabilities
                self._last_error = None
                self._failures = 0
                log.info(
                    "%s: connected (%s, protocol %s, %d tools)",
                    self.name,
                    cfg.describe(),
                    self._protocol,
                    len(tools),
                )
                self._set_state("ready")
                self._first_attempt_done.set()
                self._notify_tools_changed()

                async with anyio.create_task_group() as tg:
                    tg.start_soon(self._watch_eof, eof)
                    tg.start_soon(self._health_loop, client)
                    tg.start_soon(self._refresh_loop, client)
                    if self._protocol in MODERN_PROTOCOL_VERSIONS:
                        tg.start_soon(self._listen_loop, client)
                    await self._lost.wait()
                    tg.cancel_scope.cancel()
        if scope.cancelled_caught:
            raise TimeoutError(f"not ready within {cfg.timeouts.connect_seconds:g}s")

    def _signal_lost(self, reason: str) -> None:
        if self._lost is not None and not self._lost.is_set():
            self._lost_reason = reason
            self._lost.set()

    async def _watch_eof(self, eof: anyio.Event) -> None:
        await eof.wait()
        self._signal_lost("server closed the connection")

    async def _health_loop(self, client: Client) -> None:
        while True:
            await anyio.sleep(self.config.health_check_seconds)
            try:
                tools = await self._fetch_tools(client)
            except Exception as exc:
                self._signal_lost(f"health check failed ({_describe_exc(exc)})")
                return
            self._replace_tools(tools)

    async def _refresh_loop(self, client: Client) -> None:
        while True:
            wanted = self._refresh_wanted
            if wanted is None:
                return
            await wanted.wait()
            self._refresh_wanted = anyio.Event()
            try:
                tools = await self._fetch_tools(client)
            except Exception as exc:
                self._signal_lost(f"tools/list refresh failed ({_describe_exc(exc)})")
                return
            self._replace_tools(tools)

    async def _listen_loop(self, client: Client) -> None:
        """2026-07-28 servers send list_changed only to a ``subscriptions/listen`` stream."""
        try:
            async with client.listen(tools_list_changed=True) as subscription:
                async for _event in subscription:
                    pass  # the teed notification reaches _on_message, which refreshes
        except (ListenNotSupportedError, MCPError) as exc:
            # The server does not offer subscriptions; the health probe still
            # catches tool changes and crashes, just less promptly.
            log.debug("%s: no subscriptions/listen (%s)", self.name, _describe_exc(exc))
            return
        except SubscriptionLost:
            self._signal_lost("change subscription lost")
            return
        self._signal_lost("server ended the change subscription")

    async def _on_message(self, message: Any) -> None:
        if isinstance(message, mcp_types.ToolListChangedNotification):
            log.info("%s: tools/list_changed received; refreshing", self.name)
            if self._refresh_wanted is not None:
                self._refresh_wanted.set()
        elif isinstance(message, Exception):
            log.warning("%s: transport error: %s", self.name, _describe_exc(message))
        await anyio.lowlevel.checkpoint()

    async def _fetch_tools(self, client: Client) -> dict[str, mcp_types.Tool]:
        tools: dict[str, mcp_types.Tool] = {}
        cursor: str | None = None
        with anyio.fail_after(self.config.timeouts.list_tools_seconds):
            for _ in range(MAX_TOOL_PAGES):
                page = await client.list_tools(cursor=cursor)
                for tool in page.tools:
                    if tool.name in tools:
                        log.warning("%s: duplicate tool name %r ignored", self.name, tool.name)
                        continue
                    tools[tool.name] = tool
                cursor = page.next_cursor
                if not cursor:
                    break
            else:
                log.warning("%s: tools/list exceeded %d pages", self.name, MAX_TOOL_PAGES)
        return tools

    def _replace_tools(self, tools: dict[str, mcp_types.Tool]) -> None:
        if tools == self._tools:
            return
        added = sorted(tools.keys() - self._tools.keys())
        removed = sorted(self._tools.keys() - tools.keys())
        self._tools = tools
        log.info(
            "%s: tool list changed (%d tools; added %s; removed %s)",
            self.name,
            len(tools),
            added or "none",
            removed or "none",
        )
        self._notify_tools_changed()

    def _notify_tools_changed(self) -> None:
        try:
            self._on_tools_changed()
        except Exception:
            log.exception("%s: tools-changed callback failed", self.name)

    def _set_state(self, state: ServerState, reason: str | None = None) -> None:
        if state != self._state:
            log.debug("%s: %s -> %s", self.name, self._state, state)
            self._state = state
            self._state_since = time.time()
            self._state_changed.set()
            self._state_changed = anyio.Event()
            if self._on_state_change is not None:
                try:
                    self._on_state_change(self.status(), reason)
                except Exception:
                    log.exception("%s: state-change callback failed", self.name)


# --------------------------------------------------------------------------- #
# The manager
# --------------------------------------------------------------------------- #
class DownstreamManager:
    """Owns every downstream connection. Use as an async context manager::

        async with DownstreamManager(config) as manager:
            for tool in manager.tools():
                ...
            result = await manager.call_tool("weather.get_weather", {"city": "Paris"})

    Entering waits until every server has either connected or failed its
    first attempt (each bounded by its ``connect_seconds``). A server that is
    down does not stop the others; it keeps retrying in the background.
    """

    def __init__(
        self,
        config: GatewayConfig,
        *,
        on_tools_changed: ToolsChangedCallback | None = None,
        on_state_change: StateChangedCallback | None = None,
    ) -> None:
        self._callback = on_tools_changed
        self._servers: dict[str, DownstreamServer] = {
            s.name: DownstreamServer(s, self._tools_changed, on_state_change)
            for s in config.enabled_servers
        }
        self._stack: AsyncExitStack | None = None
        self._tg: anyio.abc.TaskGroup | None = None
        self._settled_logged = False
        self.wait_on_enter = True
        """Entering waits for every server's first attempt. The gateway turns this off
        to answer its MCP client at once while the servers connect."""
        self.generation = 0
        """Incremented whenever any server's tool list changes (cheap staleness check)."""

    async def __aenter__(self) -> Self:
        async with AsyncExitStack() as stack:
            self._tg = await stack.enter_async_context(anyio.create_task_group())
            stack.callback(self._stop_all)  # runs before the task group joins
            for server in self._servers.values():
                self._tg.start_soon(server.run, name=f"downstream:{server.name}")
            if self.wait_on_enter:
                await self.wait_first_attempts()
            self._stack = stack.pop_all()
        return self

    async def wait_first_attempts(self) -> None:
        """Until every server has connected once or failed its first attempt.

        Each first attempt is bounded by that server's ``connect_seconds``. Logs
        the outcome once."""
        for server in self._servers.values():
            await server.wait_first_attempt()
        if self._settled_logged:
            return
        self._settled_logged = True
        ready = [s.name for s in self._servers.values() if s.state == "ready"]
        log.info(
            "downstream: %d/%d servers ready (%s), %d tools",
            len(ready),
            len(self._servers),
            ", ".join(ready) or "none",
            len(self.tools()),
        )

    @property
    def settled(self) -> bool:
        """Whether every server has had its first attempt (see :meth:`wait_first_attempts`)."""
        return all(s.first_attempt_done for s in self._servers.values())

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        stack, self._stack = self._stack, None
        if stack is not None:
            await stack.__aexit__(exc_type, exc_val, exc_tb)

    def _stop_all(self) -> None:
        for server in self._servers.values():
            server.stop()

    def _tools_changed(self) -> None:
        self.generation += 1
        if self._callback is not None:
            self._callback()

    # -- queries ------------------------------------------------------------ #
    @property
    def servers(self) -> Mapping[str, DownstreamServer]:
        return self._servers

    def server(self, name: str) -> DownstreamServer:
        try:
            return self._servers[name]
        except KeyError:
            raise ToolNotFoundError(f"no downstream server named {name!r}") from None

    def tools(self) -> list[DownstreamTool]:
        """Every tool of every connected server, sorted by qualified name."""
        out = [t for s in self._servers.values() for t in s.tools]
        return sorted(out, key=lambda t: t.qualified_name)

    def get_tool(self, qualified_name: str) -> DownstreamTool | None:
        try:
            server_name, tool = split_qualified(qualified_name)
        except ToolNotFoundError:
            return None
        server = self._servers.get(server_name)
        if server is None:
            return None
        return next((t for t in server.tools if t.name == tool), None)

    def status(self) -> list[ServerStatus]:
        return [s.status() for s in self._servers.values()]

    # -- calls -------------------------------------------------------------- #
    async def call_tool(
        self,
        qualified_name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        timeout_seconds: float | None = None,
        progress: ProgressFnT | None = None,
    ) -> mcp_types.CallToolResult:
        """Forward a call to ``<server>.<tool>``; ``progress`` receives the server's
        progress notifications for it.

        Raises :class:`ToolNotFoundError`, :class:`ServerUnavailableError`,
        :class:`DownstreamTimeoutError` or :class:`DownstreamProtocolError`.
        A tool that runs and fails returns a result with ``is_error=True``.
        """
        server_name, tool = split_qualified(qualified_name)
        return await self.server(server_name).call_tool(tool, arguments, timeout_seconds, progress)
