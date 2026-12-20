"""One authenticated virtual RFCOMM channel per Windows phone attempt.

Only the virtual phone subprocess inherits the other socket end. No host
radio or pairing data travels in the record header. Read and write methods
implement the existing bench's application stream with cancellation local to
this connection. Closing it cannot signal either QEMU process.
"""
from __future__ import annotations

import socket
import threading
import time
from radio_peer.projection_stream import (
    OPEN, FROM_DLC, CLOSED, TO_DLC, ACK, CLOSE, CLOSED_REMOTE_DISC, HEADER, MAX_BODY,
    IO_TIMEOUT, require_private_socket,
)

_DETECT = bytes.fromhex("ff550200ee10")


class ChannelEnded(RuntimeError):
    pass


class Application:
    def __init__(self, pipe, remote):
        self.pipe = pipe
        self.stdin = self.stdout = self
        self._virtual = remote
        self._selected = None
        self._buffer = bytearray()
        self._first = True
        self._syn = False
        self._retiring = self._closed = False
        self._remote_disc = False

    @property
    def remote_disc(self):
        """True only for this still-retiring application's unopposed remote DISC."""
        with self.pipe.changed:
            return (self.pipe.active is self and not self.pipe.dead and self._closed
                    and self._remote_disc and not self._retiring)

    def poll(self):
        with self.pipe.changed:
            return 0 if self._retiring or self._closed or self.pipe.dead else None

    def require_current(self):
        if self.pipe.active is not self or self.poll() is not None:
            raise ChannelEnded("application endpoint disconnected")

    def bind(self, physical):
        with self.pipe.changed:
            self.require_current()
            if self._selected is not None or type(physical) is not int or not 0 < physical < (1 << 48)-1:
                raise ChannelEnded("invalid phone selection")
            self._selected = physical

    def guest_address_for(self, physical):
        with self.pipe.changed:
            self.require_current()
            if self._selected is None or self._selected != physical or self._first or self._syn:
                raise ChannelEnded("no current virtual and physical route pair")
            return self._virtual

    def read(self, size):
        if type(size) is not int or not 0 <= size <= MAX_BODY:
            raise ValueError("bounded application read required")
        if size == 0:
            return b""
        with self.pipe.changed:
            while self.poll() is None:
                # While Windows opens the existing bond, the stock link can
                # retransmit detection. Consume only whole duplicate detects
                # before the SYN. Later traffic is always passed unchanged.
                if self._syn and self._buffer.startswith(_DETECT):
                    del self._buffer[:len(_DETECT)]
                    continue
                if len(self._buffer) >= size:
                    result = bytes(self._buffer[:size])
                    del self._buffer[:size]
                    if self._first:
                        if result != _DETECT:
                            raise ChannelEnded("unexpected first application record")
                        self._first = False
                        self._syn = True
                    elif self._syn:
                        if size != 26 or result[:2] != b"\xff\x5a":
                            raise ChannelEnded("unexpected link setup")
                        self._syn = False
                    return result
                self.pipe.changed.wait()
        return b""

    def write(self, data):
        if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_BODY:
            raise ValueError("bounded application write required")
        with self.pipe.changed:
            self.require_current()
            # The normal owner's private readiness preamble belongs to this
            # adapter, never to the A14 Bluetooth channel.
            if self._selected is None:
                if len(data) != 7 or data[0] != ord("Y") or not self._first:
                    raise ChannelEnded("missing phone readiness")
                self.bind(int.from_bytes(data[1:], "big"))
            else:
                if self._first or (len(data) == 7 and data[0] == ord("Y")):
                    raise ChannelEnded("unexpected application preamble")
                self.pipe.send(TO_DLC, data)
            return len(data)

    def flush(self):
        pass

    def kill(self):
        with self.pipe.changed:
            if self.poll() is not None:
                return
            self._retiring = True
            self._remote_disc = False
            self._buffer.clear()
            self.pipe.changed.notify_all()
            self.pipe.send(CLOSE)


class DlcPipe:
    def __init__(self, stream):
        require_private_socket(stream)
        self.stream = stream
        self.stream.settimeout(IO_TIMEOUT)
        self.changed = threading.Condition()
        self.active = None
        self.dead = False
        self.thread = threading.Thread(target=self._read, daemon=True, name="virtual-iap")

    def start(self):
        self.thread.start()

    def send(self, kind, data=b""):
        # Caller holds changed for all writes, including retirement.
        if self.dead:
            raise ChannelEnded("virtual link ended")
        try:
            self.stream.sendall(HEADER.pack(kind, len(data)) + data)
        except OSError:
            self._abort()
            raise

    def _take(self, size, *, idle=False):
        block = bytearray()
        while len(block) < size:
            try:
                part = self.stream.recv(size - len(block))
            except socket.timeout:
                if idle and not block and not self.dead:
                    continue
                raise
            if not part:
                raise ChannelEnded("virtual link EOF")
            block.extend(part)
        return bytes(block)

    def _read(self):
        try:
            while not self.dead:
                kind, size = HEADER.unpack(self._take(HEADER.size, idle=True))
                if not ((kind == OPEN and size == 6) or
                        (kind == FROM_DLC and 1 <= size <= MAX_BODY) or
                        (kind in (CLOSED, CLOSED_REMOTE_DISC) and size == 0)):
                    break
                data = self._take(size)
                with self.changed:
                    app = self.active
                    if kind == OPEN:
                        if app is not None or not any(data) or data == b"\xff"*6:
                            break
                        self.active = Application(self, data)
                    elif app is None or app._closed:
                        break
                    elif kind in (CLOSED, CLOSED_REMOTE_DISC):
                        # A local retirement wins a crossing remote close. The
                        # producer also reports such a crossing as CLOSED, but
                        # keep this endpoint fail-closed if records race.
                        app._remote_disc = (kind == CLOSED_REMOTE_DISC and
                                            not app._retiring)
                        app._closed = True
                        app._buffer.clear()
                    elif not app._retiring:
                        if len(app._buffer) + size > MAX_BODY * 16:
                            break
                        app._buffer.extend(data)
                    self.changed.notify_all()
        except (OSError, ChannelEnded):
            pass
        finally:
            self._abort()

    def _abort(self):
        with self.changed:
            if self.dead:
                return
            self.dead = True
            if self.active is not None:
                self.active._buffer.clear()
                self.active._selected = None
                self.active._remote_disc = False
            self.changed.notify_all()
        try:
            self.stream.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.stream.close()

    def next(self, deadline):
        with self.changed:
            while self.active is None and not self.dead:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("waiting for virtual phone")
                self.changed.wait(remaining)
            if self.dead:
                raise ChannelEnded("virtual phone ended")
            return self.active

    def finish(self, app):
        # Only after the AP, the Windows helper and both relay workers
        # have drained. Never reopen a partially retired selection.
        with self.changed:
            if self.active is not app or self.dead:
                raise ChannelEnded("stale application")
            app.kill()
            if not self.changed.wait_for(lambda: self.dead or app._closed, IO_TIMEOUT + 1) or self.dead:
                self._abort()
                raise ChannelEnded("application close unconfirmed")
            app._selected = None
            self.send(ACK)
            app._remote_disc = False
            self.active = None
            self.changed.notify_all()

    def close(self):
        self._abort()
        if self.thread.ident is not None and self.thread is not threading.current_thread():
            self.thread.join(timeout=IO_TIMEOUT+1)
            if self.thread.is_alive():
                raise ChannelEnded("virtual link did not drain")
