"""One owner-bound, bounded guest-initiated AirPlay timing UDP relay.

The guest sends a two-byte destination port followed by its original UDP
datagram to a fixed QEMU host address. The WSL side transports that envelope
over one localhost TCP connection. The Windows side sends only the original
datagram to the selected iPhone on the owned AP; replies traverse back as raw
datagrams. No packet bytes or peer identity are logged.

With no WSL tunnel, a local virtual network supplies the destination port
directly and receives replies on the same event loop. This path accepts only
the fixed 32-byte timing request and response formats.

This is an emulator transport component. It does not start a hotspot, patch
the guest, or authenticate a phone by itself.
"""

from __future__ import annotations

import asyncio
import argparse
import inspect
import ipaddress
import socket
import struct
from typing import Callable


_U16 = struct.Struct("!H")


def _timing_packet(data: bytes, kind: int) -> bool:
    # RTCP v2, no padding or report blocks, eight 32-bit words in total.
    return (type(data) is bytes and len(data) == 32 and data[0] == 0x80
            and data[1] == kind and _U16.unpack_from(data, 2)[0] == 7)


async def _frame(reader: asyncio.StreamReader, max_payload: int) -> bytes:
    size = _U16.unpack(await reader.readexactly(2))[0]
    if not 0 < size <= max_payload:
        raise ValueError("invalid timing frame")
    return await reader.readexactly(size)


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, callback, stopped: asyncio.Event | None = None):
        self.callback = callback
        self.stopped = stopped

    def datagram_received(self, data, address):
        self.callback(data, address)

    def connection_lost(self, exc):
        if self.stopped is not None:
            self.stopped.set()


class GuestOutboundTimingRelay:
    """WSL side: one local QEMU UDP peer and one Windows TCP tunnel."""

    def __init__(self, udp_listen: tuple[str, int], tcp_listen: tuple[str, int],
                 *, max_payload: int = 1500, max_datagrams: int = 1024,
                 lifetime: float = 180):
        if not (1 <= max_payload <= 1500 and 1 <= max_datagrams <= 4096
                and 0 < lifetime <= 420):
            raise ValueError("invalid timing relay bound")
        if not ipaddress.ip_address(udp_listen[0]).is_loopback:
            raise ValueError("QEMU timing listener must use WSL loopback")
        if not ipaddress.ip_address(tcp_listen[0]).is_loopback:
            raise ValueError("timing tunnel must use WSL loopback")
        self.udp_listen, self.tcp_listen = udp_listen, tcp_listen
        self.max_payload = max_payload
        self.max_datagrams = max_datagrams
        self.lifetime = lifetime
        self.server: asyncio.AbstractServer | None = None
        self.udp: asyncio.DatagramTransport | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.guest_peer: tuple[str, int] | None = None
        self.queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=16)
        self.client_task: asyncio.Task | None = None
        self.forward_task: asyncio.Task | None = None
        self.count_guest = 0
        self.count_windows = 0
        self.count_guest_reply = 0
        self.closed = False

    async def start(self) -> tuple[tuple[str, int], tuple[str, int]]:
        if self.server is not None or self.closed:
            raise RuntimeError("timing relay already started or closed")
        self.server = await asyncio.start_server(self._client, *self.tcp_listen,
                                                 family=socket.AF_INET)
        try:
            self.udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: _Udp(self._from_guest), local_addr=self.udp_listen,
                family=socket.AF_INET)
        except BaseException:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
            raise
        return (self.udp.get_extra_info("sockname"),
                self.server.sockets[0].getsockname())

    def _from_guest(self, data: bytes, peer: tuple[str, int] | None) -> None:
        if self.closed or self.writer is None or peer is None:
            return
        if not ipaddress.ip_address(peer[0]).is_loopback:
            return
        if not 3 <= len(data) <= self.max_payload + 2:
            return
        port = _U16.unpack_from(data)[0]
        if not port or self.count_guest >= self.max_datagrams:
            return
        if self.guest_peer is None:
            self.guest_peer = peer
        if peer != self.guest_peer:
            return
        try:
            self.queue.put_nowait(data)
            self.count_guest += 1
        except asyncio.QueueFull:
            self.writer.close()

    async def _forward(self) -> None:
        assert self.writer is not None
        while not self.writer.is_closing():
            data = await self.queue.get()
            self.writer.write(_U16.pack(len(data)) + data)
            await self.writer.drain()

    async def _client(self, reader: asyncio.StreamReader,
                      writer: asyncio.StreamWriter) -> None:
        if self.writer is not None or self.closed:
            writer.close()
            await writer.wait_closed()
            return
        self.writer = writer
        self.client_task = asyncio.current_task()
        self.forward_task = asyncio.create_task(self._forward())
        deadline = asyncio.get_running_loop().time() + self.lifetime
        try:
            while not self.closed and self.count_windows < self.max_datagrams:
                timeout = deadline - asyncio.get_running_loop().time()
                if timeout <= 0:
                    break
                data = await asyncio.wait_for(_frame(reader, self.max_payload), timeout)
                self.count_windows += 1
                if self.guest_peer is not None and self.udp is not None:
                    self.udp.sendto(data, self.guest_peer)
                    self.count_guest_reply += 1
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError,
                ConnectionError, ValueError):
            pass
        finally:
            self.forward_task.cancel()
            await asyncio.gather(self.forward_task, return_exceptions=True)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            self.writer = None
            self.client_task = None
            self.forward_task = None
            self.guest_peer = None

    async def shutdown(self) -> None:
        self.closed = True
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
        if self.writer is not None:
            self.writer.close()
        if self.client_task is not None:
            self.client_task.cancel()
            await asyncio.gather(self.client_task, return_exceptions=True)
        if self.udp is not None:
            self.udp.close()
            self.udp = None


class PhoneOutboundTimingBridge:
    """Windows side: selected iPhone only, using the owned AP source port."""

    def __init__(self, ap_listen: tuple[str, int], wsl_tunnel: tuple[str, int] | None,
                 *, peer_ip: str, accept_guard: Callable[[], None],
                 max_payload: int = 1500, max_datagrams: int = 1024,
                 lifetime: float = 180):
        if not (1 <= max_payload <= 1500 and 1 <= max_datagrams <= 4096
                and 0 < lifetime <= 300):
            raise ValueError("invalid timing bridge bound")
        if wsl_tunnel is None:
            if max_payload < 32:
                raise ValueError("local timing requires 32-byte datagrams")
            for address in (ap_listen[0], peer_ip):
                ip = ipaddress.IPv4Address(address)
                if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
                    raise ValueError("local timing requires explicit unicast addresses")
        elif not ipaddress.ip_address(wsl_tunnel[0]).is_loopback:
            raise ValueError("WSL tunnel must use Windows loopback")
        self.ap_listen, self.wsl_tunnel = ap_listen, wsl_tunnel
        self.peer_ip = str(ipaddress.IPv4Address(peer_ip))
        self.accept_guard = accept_guard
        self.max_payload = max_payload
        self.max_datagrams = max_datagrams
        self.lifetime = lifetime
        self.udp: asyncio.DatagramTransport | None = None
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.peer_port: int | None = None
        self._local_loop: asyncio.AbstractEventLoop | None = None
        self._local_expiry: asyncio.TimerHandle | None = None
        self._local_stopped: asyncio.Event | None = None
        self._reply_sink: Callable[[int, bytes], bool | None] | None = None
        self.queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=16)
        self.tasks: list[asyncio.Task] = []
        self.count_guest = 0
        self.count_phone = 0
        self.count_phone_reply = 0
        self.closed = False

    def _guard(self) -> bool:
        if self.closed:
            return False
        if (self._local_expiry is not None and self._local_loop is not None
                and self._local_loop.time() >= self._local_expiry.when()):
            self._close()
            return False
        try:
            self.accept_guard()
        except BaseException:
            self._close()
            return False
        return True

    async def start(self) -> tuple[str, int]:
        if self.wsl_tunnel is None:
            raise RuntimeError("local timing requires start_local")
        if not self._guard() or self.writer is not None:
            raise RuntimeError("timing bridge owner absent or already started")
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(*self.wsl_tunnel, family=socket.AF_INET), 3)
        try:
            self.udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: _Udp(self._from_phone), local_addr=self.ap_listen,
                family=socket.AF_INET)
        except BaseException:
            await self.shutdown()
            raise
        self.tasks = [asyncio.create_task(self._from_wsl()),
                      asyncio.create_task(self._to_wsl()),
                      asyncio.create_task(self._expire())]
        return self.udp.get_extra_info("sockname")

    async def start_local(self, reply_sink: Callable[[int, bytes], bool | None]) -> tuple[str, int]:
        """Bind the AP socket once and deliver replies synchronously.

        Return False to discard a stale reply and keep the request outstanding.
        True and the original None return count as delivery. Exceptions close
        the bridge without recording a delivery.
        """
        if self.wsl_tunnel is not None or self._local_loop is not None or not self._guard():
            raise RuntimeError("local timing bridge unavailable")
        if (not callable(reply_sink) or inspect.iscoroutinefunction(reply_sink)
                or inspect.iscoroutinefunction(reply_sink.__call__)):
            raise TypeError("local timing requires a synchronous reply sink")
        loop = self._local_loop = asyncio.get_running_loop()
        stopped = self._local_stopped = asyncio.Event()
        try:
            udp, _ = await loop.create_datagram_endpoint(
                lambda: _Udp(self._from_phone, stopped), local_addr=self.ap_listen,
                family=socket.AF_INET)
        except BaseException:
            self._close()
            stopped.set()
            raise
        # The owner or the caller can shut down while the bind is pending.
        if not self._guard():
            udp.abort()
            raise RuntimeError("local timing bridge owner lost")
        self.udp = udp
        self._reply_sink = reply_sink
        self._local_expiry = loop.call_later(self.lifetime, self._close)
        return udp.get_extra_info("sockname")

    def send_local(self, port: int, payload: bytes) -> bool:
        """Submit one timing request on the loop that called start_local."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return False
        if loop is not self._local_loop or self.udp is None or not self._guard():
            return False
        if (type(port) is not int or not 1 <= port <= 65535
                or not _timing_packet(payload, 210)):
            return False
        if self.peer_port is None:
            self.peer_port = port
        if port != self.peer_port or self.count_guest >= self.max_datagrams:
            self._close()
            return False
        try:
            self.udp.sendto(payload, (self.peer_ip, port))
        except (OSError, RuntimeError):
            self._close()
            return False
        self.count_guest += 1
        return True

    def _from_phone(self, data: bytes, peer: tuple[str, int] | None) -> None:
        if not self._guard() or peer != (self.peer_ip, self.peer_port):
            return
        if not 0 < len(data) <= self.max_payload:
            return
        if self.count_phone_reply >= self.max_datagrams:
            self._close()
            return
        if self.wsl_tunnel is None:
            if (self._reply_sink is None or self.peer_port is None
                    or not _timing_packet(data, 211)
                    or self.count_phone_reply >= self.count_guest):
                return
            self.count_phone_reply += 1
            try:
                accepted = self._reply_sink(self.peer_port, data)
            except (Exception, asyncio.CancelledError):
                self._close()
                return
            if accepted is False:
                # The sink checks the originate timestamp. Release this
                # reservation so the matching response can still arrive.
                self.count_phone_reply -= 1
                return
            self.count_phone += 1
            # Allow the final outstanding response through before retiring.
            if self.count_phone >= self.max_datagrams:
                self._close()
            return
        try:
            self.queue.put_nowait(data)
            self.count_phone_reply += 1
        except asyncio.QueueFull:
            self._close()

    async def _from_wsl(self) -> None:
        try:
            assert self.reader is not None and self.udp is not None
            while self._guard() and self.count_guest < self.max_datagrams:
                data = await _frame(self.reader, self.max_payload + 2)
                if len(data) < 3:
                    break
                port = _U16.unpack_from(data)[0]
                if not port:
                    break
                if self.peer_port is None:
                    self.peer_port = port
                if port != self.peer_port:
                    break
                self.udp.sendto(data[2:], (self.peer_ip, port))
                self.count_guest += 1
        except (asyncio.IncompleteReadError, OSError, ConnectionError, ValueError):
            pass
        finally:
            self._close()

    async def _to_wsl(self) -> None:
        try:
            assert self.writer is not None
            while self._guard():
                data = await self.queue.get()
                self.writer.write(_U16.pack(len(data)) + data)
                await self.writer.drain()
                self.count_phone += 1
        except (OSError, ConnectionError):
            self._close()
        except asyncio.CancelledError:
            pass

    async def _expire(self) -> None:
        try:
            await asyncio.sleep(self.lifetime)
            self._close()
        except asyncio.CancelledError:
            pass

    def _close(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self._local_expiry is not None:
            self._local_expiry.cancel()
            self._local_expiry = None
        self._reply_sink = None
        self._local_loop = None
        if self.udp is not None:
            if self.wsl_tunnel is None:
                # Retire any outstanding Windows overlapped write immediately.
                # Queued datagrams must not drain after ownership is lost.
                self.udp.abort()
            else:
                self.udp.close()
        if self.writer is not None:
            self.writer.close()

    async def shutdown(self) -> None:
        self._close()
        if self._local_stopped is not None:
            # Windows releases the bound port at connection_lost, after abort.
            await asyncio.wait_for(self._local_stopped.wait(), 2)
        current = asyncio.current_task()
        for task in self.tasks:
            if task is not current:
                task.cancel()
        await asyncio.gather(*(task for task in self.tasks if task is not current),
                             return_exceptions=True)
        if self.writer is not None:
            await self.writer.wait_closed()
        self.tasks.clear()


async def _serve_guest(tcp_port: int, udp_port: int, seconds: float) -> None:
    relay = GuestOutboundTimingRelay(("127.0.0.1", udp_port),
                                     ("127.0.0.1", tcp_port),
                                     lifetime=min(seconds, 420))
    await relay.start()
    print("READY", flush=True)
    try:
        await asyncio.sleep(seconds)
    finally:
        await relay.shutdown()
        print("STOPPED", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wsl-listen-port", type=int, required=True)
    parser.add_argument("--guest-udp-port", type=int, required=True)
    parser.add_argument("--seconds", type=float, default=180)
    args = parser.parse_args()
    if not (0 < args.seconds <= 420):
        parser.error("seconds must be in (0, 420]")
    asyncio.run(_serve_guest(args.wsl_listen_port, args.guest_udp_port,
                             args.seconds))


if __name__ == "__main__":
    main()
