"""A14 connected-UDP timing socket on the isolated virtual Ethernet link.

The paired receiver sends RTCP time requests to its RTSP peer, at the
port selected by that peer. The virtual link preserves the datagrams,
including the receiver's original transmit timestamp. No socket hooks,
privileged interfaces or changes to carplayd are required.
"""
from __future__ import annotations

import asyncio
import socket
import struct
import threading
import time

from a14_projection_link import GUEST_IP, HOST_IP, SOURCE_MAC
from outbound_timing_relay import PhoneOutboundTimingBridge
from controller_answer import _checksum

LOOPBACK = "127.0.0.1"
RECEIVER_PORT = 6020
REQUEST = b"\x80\xd2\x00\x07"
RESPONSE = b"\x80\xd3\x00\x07"


class TimingLink:
    """One virtual RTSP peer and one clock per receiver lifetime.

    Only guest-originated requests provide the return endpoint. The actual
    receiver uses 6020. An explicitly armed local check uses an ephemeral
    guest port so it can coexist with the unmodified application.
    """
    def __init__(self, *, check_port=None):
        if check_port is not None and (type(check_port) is not int or
                                       not 1024 <= check_port <= 65535):
            raise ValueError("invalid isolated clock port")
        self.check_port = check_port
        self.route = None
        self.outstanding = None

    def request(self, frame):
        # A14 sends an IPv4 datagram with no options. Outgoing checksum
        # offload can be incomplete at the virtio-net mirror.
        if (len(frame) != 74 or frame[6:12] != SOURCE_MAC or
                frame[12:15] != b"\x08\x00\x45" or frame[23] != 17 or
                frame[26:34] != GUEST_IP + HOST_IP or frame[42:46] != REQUEST or
                frame[0] & 1 or frame[:6] in (bytes(6), SOURCE_MAC)):
            return None
        size, _, frag = struct.unpack_from("!3H", frame, 16)
        src, dst, length = struct.unpack_from("!3H", frame, 34)
        if frag & 0xbfff or size != 60 or length != 40 or dst == 0:
            return None
        if self.check_port is None:
            if src != RECEIVER_PORT:
                return None
        elif src < 1024 or src == RECEIVER_PORT or dst != self.check_port:
            return None
        route = frame[:6], src, dst
        if self.route is not None and route != self.route:
            return None
        self.route = route
        self.outstanding = frame[-8:]
        return dst, frame[42:]

    def reply(self, port, payload):
        if self.outstanding is None or self.route is None:
            return None
        mac, local, peer = self.route
        # AirPlay matches the originate timestamp to the latest transmitted
        # request. A stale, duplicate or unsolicited reply has no consumer.
        if (port != peer or len(payload) != 32 or payload[:4] != RESPONSE or
                payload[8:16] != self.outstanding):
            return None
        self.outstanding = None
        addresses = HOST_IP + GUEST_IP
        udp = struct.pack("!4H", peer, local, 40, 0) + payload
        check = _checksum(addresses + struct.pack("!BBH", 0, 17, len(udp)) + udp)
        udp = udp[:6] + struct.pack("!H", check or 65535) + udp[8:]
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 60, 0, 0, 64, 17, 0) + addresses
        ip = ip[:10] + struct.pack("!H", _checksum(ip)) + addresses
        return SOURCE_MAC + mac + b"\x08\x00" + ip + udp


def _ntp():
    sec, ns = divmod(time.time_ns(), 1_000_000_000)
    return struct.pack("!II", (sec + 2208988800) & 0xffffffff, (ns << 32) // 1_000_000_000)


class TimingSession:
    """Keep one TimingLink and its owner-bound bridge on the same loop.

    The QEMU mirror runs on a different thread. Admit only a bounded
    number of candidate datagrams. All route and timestamp changes take
    place on the bridge thread, including during shutdown.
    """
    def __init__(self, bridge, emit, *, check_port=None):
        self.link = TimingLink(check_port=check_port)
        self.bridge, self.emit = bridge, emit
        self.loop = None
        self._slots = threading.BoundedSemaphore(8)
        self._closed = threading.Event()

    async def start(self):
        if self.loop is not None or self._closed.is_set():
            raise RuntimeError("clock session already used")
        self.loop = asyncio.get_running_loop()
        try:
            return await self.bridge.start_local(self._reply)
        except BaseException:
            await self.shutdown()
            raise

    def submit(self, frame):
        """Called by the virtual Ethernet mirror. True means queued only."""
        if (self._closed.is_set() or self.loop is None or self.bridge.closed or
                len(frame) != 74 or frame[42:46] != REQUEST or
                not self._slots.acquire(blocking=False)):
            return False
        try:
            self.loop.call_soon_threadsafe(self._request, bytes(frame))
        except RuntimeError:
            self._slots.release()
            return False
        return True

    def _request(self, frame):
        try:
            if self._closed.is_set() or self.bridge.closed:
                return
            message = self.link.request(frame)
            if message is not None and not self.bridge.send_local(*message):
                self.link.outstanding = None
        finally:
            self._slots.release()

    def _reply(self, port, payload):
        if self._closed.is_set():
            return False
        frame = self.link.reply(port, payload)
        if frame is None:
            # Stale responses do not consume a valid request's credit.
            return False
        self.emit(frame)
        return True

    async def shutdown(self):
        self._closed.set()
        self.link.route = self.link.outstanding = None
        await self.bridge.shutdown()


class _Clock(asyncio.DatagramProtocol):
    """Loopback peer for the opt-in check only. Never used for a phone."""
    def __init__(self, expected, session, stopped):
        self.expected, self.session, self.stopped = expected, session, stopped

    def connection_made(self, transport):
        self.transport = transport

    def connection_lost(self, exc):
        self.stopped.set()

    def datagram_received(self, payload, peer):
        if (peer == self.expected and len(payload) == 32 and payload[:4] == REQUEST
                and payload[24:] == self.session.link.outstanding):
            self.transport.sendto(RESPONSE + bytes(4) + payload[24:] + _ntp() + _ntp(), peer)


class LocalClock:
    """Drive multiple test exchanges via one transport and one local peer."""
    def __init__(self):
        self.session = self.transport = self.stopped = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.sock.bind((LOOPBACK, 0))
            self.sock.setblocking(False)
            self.port = self.sock.getsockname()[1]
        except BaseException:
            self.sock.close()
            raise

    async def start(self, emit, guard):
        if self.session is not None or self.sock is None:
            raise RuntimeError("clock already consumed")
        bridge = PhoneOutboundTimingBridge((LOOPBACK, 0), None, peer_ip=LOOPBACK,
                                           accept_guard=guard, max_datagrams=8)
        self.session = TimingSession(bridge, emit, check_port=self.port)
        self.stopped = asyncio.Event()
        try:
            endpoint = await self.session.start()
            self.transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: _Clock(endpoint, self.session, self.stopped), sock=self.sock)
            self.sock = None  # asyncio owns the bound socket now
        except BaseException:
            await self.shutdown()
            raise

    async def shutdown(self):
        try:
            if self.session is not None:
                await self.session.shutdown()
        finally:
            if self.transport is not None:
                self.transport.abort()
                self.transport = None
                await asyncio.wait_for(self.stopped.wait(), 2)
            self.close()

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None
