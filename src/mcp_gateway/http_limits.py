"""A read deadline for HTTP requests, which uvicorn does not have.

uvicorn closes a connection that stays idle *between* requests
(``timeout_keep_alive``), but sets no timer while a request is arriving: a
client that opens a connection and sends nothing, or sends its headers or its
body a few bytes at a time (slow loris), holds the connection for as long as it
likes. In the gateway's security audit, 300 such connections stayed open for
the whole test.

:func:`protocol_class` returns uvicorn's h11 protocol with a read deadline: a
whole request, headers and body, must arrive within ``read_timeout`` seconds of
the connection opening or of the request's first byte. Data that trickles in
does not extend it. A connection that misses it is closed; a request whose
body was still arriving sees a disconnect, as if the client had left.

Whether a request is still arriving is read from h11's own state machine
(``Connection.their_state``, public h11 API): ``IDLE`` (no complete request
head yet) or ``SEND_BODY`` (head received, body not complete). The h11
protocol is used whether or not httptools is installed, so the deadline and
``h11_max_incomplete_event_size`` (``serve.max_incomplete_request_bytes``) always apply.
"""

from __future__ import annotations

import asyncio
import logging
from functools import cache
from typing import Any

import h11

log = logging.getLogger(__name__)

# The client is still sending a request: no complete head yet, or a body to come.
_ARRIVING = (h11.IDLE, h11.SEND_BODY)


@cache
def protocol_class(read_timeout: float) -> type[asyncio.Protocol]:
    """uvicorn's h11 protocol, closing connections whose request arrives too slowly.

    uvicorn is imported here, on first use, as everywhere in the gateway: a stdio
    gateway never pays for it.
    """
    from uvicorn.protocols.http.h11_impl import H11Protocol  # noqa: PLC0415

    class ReadDeadlineProtocol(H11Protocol):
        _read_timer: asyncio.TimerHandle | None = None

        def connection_made(self, transport: Any) -> None:
            super().connection_made(transport)
            self._arm()

        def data_received(self, data: bytes) -> None:
            # The first byte of a new request starts its deadline; later bytes do not
            # move it.
            if self._read_timer is None and self.conn.their_state in _ARRIVING:
                self._arm()
            super().data_received(data)
            if self.conn.their_state not in _ARRIVING:
                self._disarm()

        def connection_lost(self, exc: Exception | None) -> None:
            self._disarm()
            super().connection_lost(exc)

        def _arm(self) -> None:
            self._disarm()
            self._read_timer = self.loop.call_later(read_timeout, self._expire)

        def _disarm(self) -> None:
            if self._read_timer is not None:
                self._read_timer.cancel()
                self._read_timer = None

        def _expire(self) -> None:
            self._read_timer = None
            if self.conn.their_state in _ARRIVING and not self.transport.is_closing():
                log.debug(
                    "http: closing a connection from %s: no complete request within %ss",
                    self.client,
                    read_timeout,
                )
                self.transport.close()

    return ReadDeadlineProtocol
