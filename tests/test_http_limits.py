"""Slow HTTP clients: the read deadline uvicorn lacks, and the serve: limits.

Roadmap 2.2. The security audit held 300 half-open (slow-loris) connections
open for its whole run. Now a request must arrive whole within
``serve.read_timeout_seconds``; everything else keeps working meanwhile.
"""

from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from pydantic import ValidationError

from conftest import FakeEmbedder, example_server_entries, write_config
from mcp_gateway.config import ServeSettings
from mcp_gateway.http_limits import protocol_class
from mcp_gateway.server import run, uvicorn_config
from mcp_gateway.shutdown import Shutdown

TOKEN = "test-token-0123456789abcdef"  # noqa: S105 - fake
SLOW_CLIENTS = 120
CRLF = b"\r\n"
END_OF_HEAD = CRLF + CRLF


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


def connect(port: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.setblocking(False)
    return sock


def closed_by_server(sock: socket.socket) -> bool:
    """Whether the server has closed ``sock`` (a non-blocking socket)."""
    try:
        return sock.recv(65536) == b""
    except BlockingIOError:
        return False
    except OSError:  # reset or aborted: closed as well
        return True


async def wait_until_closed(socks: list[socket.socket], limit: float) -> float:
    """Seconds until the server closed every socket; fails after ``limit``."""
    start = time.monotonic()
    pending = list(socks)
    with anyio.fail_after(limit):
        while pending:
            pending = [s for s in pending if not closed_by_server(s)]
            if pending:
                await anyio.sleep(0.05)
    return time.monotonic() - start


# --------------------------------------------------------------------------- #
# The settings
# --------------------------------------------------------------------------- #
def test_serve_limits_have_safe_defaults() -> None:
    serve = ServeSettings()
    assert serve.read_timeout_seconds == 10
    assert serve.keep_alive_seconds == 5
    assert serve.max_incomplete_request_bytes == 16384
    assert serve.max_connections is None


@pytest.mark.parametrize(
    "field",
    [
        {"read_timeout_seconds": 0},
        {"read_timeout_seconds": 301},
        {"keep_alive_seconds": 0},
        {"max_incomplete_request_bytes": 512},
        {"max_incomplete_request_bytes": 2_000_000},
        {"max_connections": 1},
    ],
)
def test_serve_limits_are_bounded(field: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ServeSettings(**field)


def test_uvicorn_gets_the_serve_limits() -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:  # pragma: no cover
        pass

    serve = ServeSettings(
        read_timeout_seconds=3,
        keep_alive_seconds=7,
        max_incomplete_request_bytes=8192,
        max_connections=50,
        shutdown_grace_seconds=4,
    )
    config = uvicorn_config(app, serve)
    assert config.timeout_keep_alive == 7
    assert config.h11_max_incomplete_event_size == 8192
    assert config.limit_concurrency == 50
    assert config.timeout_graceful_shutdown == 4
    assert config.http is protocol_class(3.0)
    assert config.access_log is False
    assert config.log_config is None


# --------------------------------------------------------------------------- #
# The protocol on its own (a tiny ASGI app, no gateway)
# --------------------------------------------------------------------------- #
Handler = Callable[[Any, Any, Any], Awaitable[None]]


@asynccontextmanager
async def serving(app: Handler, read_timeout: float) -> AsyncIterator[int]:
    port = free_port()
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_config=None,
        access_log=False,
        lifespan="off",
        http=protocol_class(read_timeout),
    )
    server = uvicorn.Server(config)
    async with anyio.create_task_group() as tg:
        tg.start_soon(server.serve)
        with anyio.fail_after(10):
            while not server.started:  # noqa: ASYNC110 - uvicorn has no event for it
                await anyio.sleep(0.02)
        yield port
        server.should_exit = True


async def echo_after(delay: float, scope: Any, receive: Any, send: Any) -> None:
    body = b""
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    await asyncio.sleep(delay)
    reply = b"got " + body
    headers = [(b"content-length", str(len(reply)).encode())]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": reply})


def read_reply(sock: socket.socket) -> bytes:
    """One whole response (``echo_after`` always sends a content-length)."""
    data = b""
    while END_OF_HEAD not in data:
        data += sock.recv(4096)
    head, _, body = data.partition(END_OF_HEAD)
    length = int(head.lower().split(b"content-length: ")[1].split(CRLF)[0])
    while len(body) < length:
        body += sock.recv(4096)
    return head + END_OF_HEAD + body


async def test_a_slow_response_is_not_cut_off() -> None:
    """The deadline covers the request arriving, not the answer being made."""

    async def app(scope: Any, receive: Any, send: Any) -> None:
        await echo_after(1.5, scope, receive, send)

    async with serving(app, read_timeout=0.5) as port, httpx2.AsyncClient() as http:
        response = await http.post(f"http://127.0.0.1:{port}/", content=b"hello")
    assert response.status_code == 200
    assert response.text == "got hello"


async def test_a_request_sent_in_pieces_in_time_is_served() -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        await echo_after(0, scope, receive, send)

    async with serving(app, read_timeout=2) as port:
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        with sock:
            head = b"POST / HTTP/1.1\r\nHost: x\r\n"
            for piece in (head, b"Content-Length: 4\r\n\r\n", b"ab", b"cd"):
                sock.sendall(piece)
                await anyio.sleep(0.2)
            reply = await anyio.to_thread.run_sync(read_reply, sock)
    assert reply.startswith(b"HTTP/1.1 200")
    assert reply.endswith(b"got abcd")


async def test_a_trickled_request_is_cut_at_the_deadline_not_extended() -> None:
    """A byte every 0.1 s never completes a head; data does not move the deadline."""

    async def app(scope: Any, receive: Any, send: Any) -> None:  # pragma: no cover
        await echo_after(0, scope, receive, send)

    async with serving(app, read_timeout=0.6) as port:
        sock = connect(port)
        start = time.monotonic()
        with sock, anyio.fail_after(5):
            while True:
                try:
                    sock.send(b"X")
                except OSError:
                    break
                if closed_by_server(sock):
                    break
                await anyio.sleep(0.1)
        elapsed = time.monotonic() - start
    assert 0.5 <= elapsed < 2.5


async def test_each_request_on_a_kept_alive_connection_gets_its_own_deadline() -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        await echo_after(0, scope, receive, send)

    async with serving(app, read_timeout=0.6) as port:
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        with sock:
            for _ in range(3):  # 3 x 0.4 s > 0.6 s: only a per-request deadline lets this pass
                sock.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nok")
                reply = await anyio.to_thread.run_sync(read_reply, sock)
                assert reply.startswith(b"HTTP/1.1 200"), reply
                await anyio.sleep(0.4)
            # Then a head that never ends: closed at its own deadline.
            sock.sendall(b"POST / HTTP/1.1\r\nHost: x\r\n")
            sock.setblocking(False)
            assert await wait_until_closed([sock], limit=3) < 2.5


async def test_an_overlong_incomplete_request_head_is_refused() -> None:
    """h11 refuses a head still incomplete after max_incomplete_request_bytes."""

    async def app(scope: Any, receive: Any, send: Any) -> None:  # pragma: no cover
        await echo_after(0, scope, receive, send)

    port = free_port()
    serve = ServeSettings(max_incomplete_request_bytes=4096)
    server = uvicorn.Server(uvicorn_config(app, serve, host="127.0.0.1", port=port))
    async with anyio.create_task_group() as tg:
        tg.start_soon(server.serve)
        with anyio.fail_after(10):
            while not server.started:  # noqa: ASYNC110
                await anyio.sleep(0.02)
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        with sock:
            sock.sendall(b"GET / HTTP/1.1" + CRLF + b"Host: x" + CRLF + b"X-Big: " + b"a" * 5000)
            reply = await anyio.to_thread.run_sync(sock.recv, 4096)
        async with httpx2.AsyncClient() as http:
            small = await http.get(f"http://127.0.0.1:{port}/", headers={"X-Small": "a"})
        server.should_exit = True
    assert reply.startswith(b"HTTP/1.1 400")
    assert small.status_code == 200


# --------------------------------------------------------------------------- #
# The gateway: slow clients are closed, real calls keep working
# --------------------------------------------------------------------------- #
async def test_half_open_connections_are_closed_while_the_gateway_keeps_serving(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    port = free_port()
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data)[:1],
        "rules: [{tool: weather.*, decision: allow}]",
        serve={
            "transport": "streamable_http",
            "port": port,
            "auth_token": TOKEN,
            "read_timeout_seconds": 1,
        },
        search={"allow_download": False, "min_score": 0.15, "query_prefix": ""},
    )
    stop = Shutdown(handle_signals=False)
    base = f"http://127.0.0.1:{port}"
    auth = {"Authorization": f"Bearer {TOKEN}"}
    head = f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {TOKEN}\r\n"

    async with anyio.create_task_group() as tg:
        tg.start_soon(lambda: run(loaded, shutdown=stop, embedder=FakeEmbedder(), approvers={}))
        async with httpx2.AsyncClient() as http:
            with anyio.fail_after(30):
                while True:
                    try:
                        if (await http.get(f"{base}/readyz")).status_code == 200:
                            break
                    except httpx2.TransportError:
                        pass
                    await anyio.sleep(0.05)
            # Four kinds of slow client: silent, half a head, a head and half a body,
            # and a head that is still arriving when the deadline passes.
            slow: list[socket.socket] = []
            for i in range(SLOW_CLIENTS):
                sock = connect(port)
                kind = i % 4
                if kind == 1:
                    sock.send(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n")
                elif kind == 2:
                    body_start = "Content-Type: application/json\r\nContent-Length: 500\r\n\r\n{"
                    sock.send((head + body_start).encode())
                elif kind == 3:
                    sock.send(b"POS")
                slow.append(sock)
            opened = time.monotonic()
            # Meanwhile the gateway answers probes and real calls.
            assert (await http.get(f"{base}/livez")).status_code == 200
            async with (
                httpx2.AsyncClient(headers=auth) as authed,
                Client(streamable_http_client(f"{base}/mcp", http_client=authed)) as client,
            ):
                result = await client.call_tool(
                    "call_tool", {"tool": "weather.get_weather", "arguments": {"city": "Paris"}}
                )
                assert not result.is_error
            took = await wait_until_closed(slow, limit=10)
            assert time.monotonic() - opened < 1 + 3  # the deadline, plus slack for CI
            assert took < 4
            for sock in slow:
                sock.close()
            # Still healthy afterwards.
            assert (await http.get(f"{base}/livez")).status_code == 200
        stop.request("test")
