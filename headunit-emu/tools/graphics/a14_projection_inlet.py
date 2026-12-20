"""One private QEMU Ethernet inlet for an approved A14 projection.

The caller supplies the connected loopback stream, the answer produced by
SelectedController, and replies from TimingSession. No listener, endpoint
selection, frame capture or external input lives here.
"""
from __future__ import annotations

from collections import deque
import inspect
import math
import socket
import struct
import threading
import time

from a14_projection_link import FIXTURE_IP, GUEST_IP, HOST_IP, SOURCE_MAC
from a14_selected_controller import valid_controller_port
from a14_timing_link import RECEIVER_PORT, RESPONSE
from controller_answer import (BRIDGE_MAC, GROUP, MULTICAST_MAC, SERVICE, _checksum,
                               _dns_name, _mdns_frame)


_WRITE_TIMEOUT = 3.0
_STOP_TIMEOUT = 1.0
_QUEUE_LIMIT = 8
_DNS_HEADER = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 3)
_SERVICE = _dns_name(SERVICE)
_REFRESH_TIMEOUT = 0.25
_REFRESH = object()
_BROWSE = _mdns_frame(HOST_IP, struct.pack("!6H", 0, 0, 1, 0, 0, 0)
                      + _dns_name("_airplay._tcp.local") + struct.pack("!HH", 12, 1))
_BROWSE_PACKET = struct.pack("!I", len(_BROWSE)) + _BROWSE


def _udp(frame, destination, ttl):
    """Only the fixed, unfragmented IPv4/UDP format of the two encoders."""
    size = len(frame) - 34
    return (frame[12:24] == struct.pack("!HBBHHHBB", 0x0800, 0x45, 0,
                                       size + 20, 0, 0, ttl, 17)
            and frame[26:34] == HOST_IP + destination and not _checksum(frame[14:34])
            and frame[38:40] == struct.pack("!H", size) and frame[40:42] != bytes(2)
            and not _checksum(frame[26:34] + struct.pack("!BBH", 0, 17, size) + frame[34:]))


def _clock_reply(frame):
    return (type(frame) is bytes and len(frame) == 74 and frame[:6] == SOURCE_MAC
            and not frame[6] & 1 and frame[6:12] not in (bytes(6), SOURCE_MAC)
            and _udp(frame, GUEST_IP, 64) and frame[34:36] != bytes(2)
            and frame[36:38] == struct.pack("!H", RECEIVER_PORT) and frame[42:46] == RESPONSE)


def _controller_answer(frame, *, controller_port=19701):
    # Match encode_answer's uncompressed record layout without decoding the
    # private UTF-8 labels or binary TXT items. The selection and identity
    # checks remain the responsibility of SelectedController.
    if (not valid_controller_port(controller_port)
            or type(frame) is not bytes or not 64 <= len(frame) <= 1500
            or frame[:12] != MULTICAST_MAC + BRIDGE_MAC or not _udp(frame, GROUP.packed, 255)
            or frame[34:38] != struct.pack("!HH", 5353, 5353) or frame[42:54] != _DNS_HEADER):
        return False
    at = 54
    ttl = None

    def record(name, kind):
        nonlocal at, ttl
        if not frame.startswith(name, at):
            raise ValueError
        at += len(name)
        code, klass, life, size = struct.unpack_from("!HHIH", frame, at)
        at += 10
        if (code != kind or klass != (1 if kind == 12 else 0x8001)
                or not 1 <= life <= 5 or ttl not in (None, life) or at + size > len(frame)):
            raise ValueError
        ttl = life
        at += size
        return frame[at - size:at]

    try:
        instance = record(_SERVICE, 12)
        srv = record(instance, 33)
        target = srv[6:]
        txt = record(instance, 16)
        address = record(target, 1)
        return (instance.lower().endswith(_SERVICE) and len(instance) > len(_SERVICE)
                and srv[4:6] == struct.pack("!H", controller_port)
                and target.lower().endswith(b"\x05local\0")
                and 1 <= len(txt) <= 1024 and address == FIXTURE_IP and at == len(frame))
    except (ValueError, struct.error):
        return False


def _loopback(stream):
    ends = stream.getsockname(), stream.getpeername()
    if (getattr(stream, "family", socket.AF_INET) != socket.AF_INET or
            getattr(stream, "type", socket.SOCK_STREAM) != socket.SOCK_STREAM or
            not all(type(end) is tuple and len(end) == 2 and end[0] == "127.0.0.1"
                    and type(end[1]) is int and 0 < end[1] <= 65535 for end in ends)):
        raise ValueError("expected a connected loopback stream")
    return ends


def _send_refresh(stream, ends, still_idle=None):
    previous = stream.gettimeout()
    try:
        stream.settimeout(min(previous or _REFRESH_TIMEOUT, _REFRESH_TIMEOUT))
        if _loopback(stream) != ends:
            raise RuntimeError("projection stream changed")
        if still_idle is not None and not still_idle():
            return
        if stream.sendall(_BROWSE_PACKET) is not None:
            raise RuntimeError("projection browse incomplete")
    finally:
        stream.settimeout(previous)


def refresh_idle(stream):
    """One fixed AirPlay PTR browse while the caller exclusively owns the inlet."""
    _send_refresh(stream, _loopback(stream))


class ProjectionInlet:
    """Consume one stream, including on setup failure. The owner supervises it."""

    def __init__(self, owner, stream, *, controller_port=19701):
        self._owner, self._stream = owner, stream
        self._state = threading.Condition()
        self._pending = deque()
        self._writing = False
        self._claimed = self._closed = self._timed_out = False
        self._disconnected = threading.Event()
        self._disconnect_failed = False
        self._counts = dict(controller_writes=0, clock_writes=0, inlet_errors=0)
        self._worker = threading.Thread(target=self._drain, name="projection-inlet", daemon=True)
        try:
            if not valid_controller_port(controller_port):
                raise ValueError("invalid controller guestfwd port")
            self._controller_port = controller_port
            self._ends = _loopback(stream)
            owner.require_current()
            self._worker.start()
            owner.add_cleanup(self.close)
        except Exception:
            owner.revoke()
            self.close()
            raise RuntimeError("projection inlet unavailable") from None

    def snapshot(self):
        with self._state:
            return self._counts.copy()

    def _stopped(self):
        return self._closed or self._counts["inlet_errors"] or self._owner.stopped.is_set()

    def refresh(self):
        """Offer a single browse without blocking on I/O or reserving a traffic slot."""
        with self._state:
            if self._stopped() or self._writing or self._pending:
                return False
            self._pending.append(_REFRESH)
            self._state.notify_all()
            return True

    def _still_idle(self):
        with self._state:
            return not self._stopped() and not self._pending

    def _drop_refresh(self):
        # A browse is queued only on an empty inlet and yields to either sender.
        if self._pending and self._pending[0] is _REFRESH:
            self._pending.popleft()

    def _fail(self, timed_out=False):
        with self._state:
            if self._closed or self._counts["inlet_errors"]:
                return
            self._counts["inlet_errors"] = 1
            self._timed_out = timed_out
            self._pending.clear()
        # Revoke dispatches registered cleanup on independent threads. In
        # particular a full queue must never do socket I/O on the clock loop.
        self._owner.revoke()
        with self._state:
            self._state.notify_all()

    def send_clock(self, frame):
        """TimingSession.emit callback. Success means queued, never delivered."""
        if _clock_reply(frame):
            with self._state:
                if self._stopped():
                    raise RuntimeError("projection inlet stopped")
                self._drop_refresh()
                if len(self._pending) < _QUEUE_LIMIT:
                    self._pending.append((frame, time.monotonic() + _WRITE_TIMEOUT, None))
                    self._state.notify_all()
                    return
        self._fail()
        raise RuntimeError("projection clock reply rejected")

    def send_controller(self, frame, *, deadline, check):
        """Wait for one complete write within an absolute monotonic deadline.

        The synchronous check runs on the writer after queueing. It must
        finish normally with None or raise to prevent the write.
        """
        start = time.monotonic()
        valid_end = type(deadline) is int or (type(deadline) is float and math.isfinite(deadline))
        if (not valid_end or not callable(check)
                or not _controller_answer(frame, controller_port=self._controller_port)):
            self._fail()
            raise RuntimeError("projection announcement rejected")
        end = min(deadline, start + _WRITE_TIMEOUT)
        with self._state:
            if self._claimed or self._stopped():
                raise RuntimeError("projection announcement unavailable")
            self._claimed = True
            completed = False
            if end > time.monotonic():
                # Reserve a slot for the single controller, even under clock load.
                self._drop_refresh()
                self._pending.append((frame, end, check))
                self._state.notify_all()
                completed = self._state.wait_for(
                    lambda: self._stopped() or self._counts["controller_writes"],
                    max(0.0, end - time.monotonic()))
            if completed and not self._timed_out and time.monotonic() < end:
                if self._stopped() or not self._counts["controller_writes"]:
                    raise RuntimeError("projection announcement incomplete")
                return
        self._fail(timed_out=True)
        raise TimeoutError("projection announcement outcome unknown")

    def _write(self, frame, end, check):
        packet = struct.pack("!I", len(frame)) + frame
        self._owner.require_current()
        if time.monotonic() >= end:
            raise TimeoutError
        if check is not None:
            result = check()
            if inspect.iscoroutine(result):
                result.close()
            if result is not None:
                raise RuntimeError("projection check failed")
        with self._state:
            if self._stopped():
                return
        if _loopback(self._stream) != self._ends:
            raise RuntimeError("projection stream changed")
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self._stream.settimeout(remaining)
        with self._state:
            if self._stopped():
                return
            if time.monotonic() >= end:
                raise TimeoutError
        if self._stream.sendall(packet) is not None:
            raise RuntimeError("projection write incomplete")
        with self._state:
            if self._stopped():
                return
            if time.monotonic() >= end:
                raise TimeoutError
            self._counts["clock_writes" if check is None else "controller_writes"] += 1
            self._state.notify_all()

    def _drain(self):
        while True:
            with self._state:
                self._state.wait_for(lambda: self._stopped() or self._pending)
                if self._stopped():
                    return
                item = self._pending.popleft()
                self._writing = True
            try:
                if item is _REFRESH:
                    self._owner.require_current()
                    _send_refresh(self._stream, self._ends, self._still_idle)
                else:
                    self._write(*item)
            except BaseException as exc:
                self._fail(timed_out=isinstance(exc, TimeoutError))
                return
            finally:
                del item  # Release private data before the next idle wait.
                with self._state:
                    self._writing = False
                    self._state.notify_all()

    def _disconnect(self):
        try:
            try:
                self._stream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            finally:
                self._stream.close()
        except BaseException:
            self._disconnect_failed = True
        finally:
            self._disconnected.set()

    def close(self):
        """Cancel pending work and bound both socket teardown and writer exit."""
        end = time.monotonic() + _STOP_TIMEOUT
        with self._state:
            first = not self._closed
            self._closed = True
            self._pending.clear()
            self._state.notify_all()
        if first:
            # Even a stream configured to linger must not stall owner cleanup.
            try:
                threading.Thread(target=self._disconnect, name="projection-disconnect", daemon=True).start()
            except RuntimeError:
                self._disconnect()
        done = self._disconnected.wait(max(0.0, end - time.monotonic()))
        if self._worker.ident is not None and self._worker is not threading.current_thread():
            self._worker.join(max(0.0, end - time.monotonic()))
            done = done and not self._worker.is_alive()
        if not done or self._disconnect_failed:
            raise RuntimeError("projection inlet shutdown incomplete")
