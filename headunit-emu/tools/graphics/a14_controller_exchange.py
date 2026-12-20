"""Carry A14's controller connect request over two already-owned streams.

The guest end is QEMU's private guestfwd connection. The other end must
already be associated with this boot's controller. This module cannot
open a listener, choose a destination, or establish an accessory identity.
"""
from __future__ import annotations

import http.client
import io
import socket
import time

_CONNECT = (b"GET /ctrl-int/1/connect HTTP/1.1", b"GET /ctrl-int/1/connect HTTP/1.0")
_HEAD_LIMIT = 16384
_BODY_LIMIT = 65536


class ControllerProtocolError(ValueError):
    """The only supported transaction is a bounded controller GET."""


def _receive(peer, n, deadline, guard):
    guard()
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("controller exchange expired")
    peer.settimeout(remaining)
    chunk = peer.recv(n)
    if not chunk:
        raise ControllerProtocolError("incomplete controller message")
    return chunk


def _request(guest, deadline, guard):
    packet = bytearray()
    while b"\r\n\r\n" not in packet:
        if len(packet) >= _HEAD_LIMIT:
            raise ControllerProtocolError("controller header too long")
        packet += _receive(guest, min(4096, _HEAD_LIMIT - len(packet)), deadline, guard)
    start, _, fields = bytes(packet).partition(b"\r\n")
    if start not in _CONNECT or packet.index(b"\r\n\r\n") + 4 != len(packet):
        raise ControllerProtocolError("expected one controller GET")
    try:
        headers = http.client.parse_headers(io.BytesIO(fields))
    except http.client.HTTPException:
        raise ControllerProtocolError("invalid controller fields") from None
    if (headers.defects or "Transfer-Encoding" in headers or
            headers.get_all("Content-Length", ["0"]) != ["0"]):
        raise ControllerProtocolError("expected a bodyless controller GET")
    return packet


def _send(peer, data, deadline, guard):
    guard()
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("controller exchange expired")
    peer.settimeout(remaining)
    peer.sendall(data)


class _Reply(io.RawIOBase):
    """Copy response bytes unchanged as the standard HTTP reader consumes them.

    A receiver can act on the header before the body or a close arrives.
    The parser only measures the result. It never manufactures a response.
    """
    def __init__(self, peer, guest, deadline, guard):
        self.peer, self.guest = peer, guest
        self.deadline, self.guard = deadline, guard
        self.left = _HEAD_LIMIT + _BODY_LIMIT

    def makefile(self, mode):
        return io.BufferedReader(self)

    def readable(self):
        return True

    def readinto(self, buf):
        self.guard()
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("controller exchange expired")
        if self.left <= 0:
            raise ControllerProtocolError("controller reply exceeded limit")
        self.peer.settimeout(remaining)
        chunk = self.peer.recv(min(len(buf), self.left))
        if chunk:
            _send(self.guest, chunk, self.deadline, self.guard)
            self.left -= len(chunk)
            buf[:len(chunk)] = chunk
        return len(chunk)


def exchange(guest, controller, guard, *, deadline, observed=None):
    """One bounded connect request. Never substitute a success on failure."""
    request = _request(guest, deadline, guard)
    _send(controller, request, deadline, guard)
    if observed:
        observed("request", None)
    stream = _Reply(controller, guest, deadline, guard)
    try:
        with http.client.HTTPResponse(stream, method="GET") as response:
            response.begin()
            if observed:
                observed("header", response.status)
            if response.length is not None and response.length > _BODY_LIMIT:
                raise ControllerProtocolError("controller body exceeded limit")
            if response.length is None and not response.chunked:
                # The header has reached the guest. Completion of a
                # close-delimited response still requires EOF.
                if len(response.read(_BODY_LIMIT + 1)) > _BODY_LIMIT:
                    raise ControllerProtocolError("controller body exceeded limit")
                guard()
                guest.shutdown(socket.SHUT_WR)
            elif len(response.read()) > _BODY_LIMIT:
                raise ControllerProtocolError("controller body exceeded limit")
            guard()
            return response.status
    except http.client.HTTPException:
        raise ControllerProtocolError("invalid controller response") from None
    finally:
        stream.close()
