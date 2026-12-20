"""Explicit IPv4 TCP relay for an opt-in host AP to QEMU receiver path.

This process changes no OS networking settings. It binds only the supplied
address and forwards bytes to the supplied endpoint. No CarPlay parsing or
credentials are handled here.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import math
import socket
import sys
from typing import Callable, Protocol


class FlowLifecycle(Protocol):
    """Synchronous, metadata-free notices for a relay's bidirectional lifetime."""

    def opened(self, token: object) -> None: ...
    def ended(self, token: object) -> None: ...


def endpoint(value: str) -> tuple[str, int]:
    host, separator, raw_port = value.rpartition(":")
    if not separator or not host:
        raise argparse.ArgumentTypeError("expected IPv4:port")
    try:
        ip = ipaddress.IPv4Address(host)
        port = int(raw_port)
    except (ipaddress.AddressValueError, ValueError) as error:
        raise argparse.ArgumentTypeError("expected IPv4:port") from error
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be 0..65535")
    return str(ip), port


class Bridge:
    def __init__(
        self,
        listen: tuple[str, int],
        upstream: tuple[str, int],
        *,
        max_clients: int = 1,
        connect_timeout: float = 5.0,
        accept_guard: Callable[[], None] | None = None,
        traffic_factory: Callable | None = None,
        source_bind: tuple[str, int] | None = None,
        flow_lifecycle: FlowLifecycle | None = None,
    ) -> None:
        if max_clients < 1 or connect_timeout <= 0:
            raise ValueError("max_clients and connect_timeout must be positive")
        if source_bind is not None:
            if (not isinstance(source_bind, tuple) or len(source_bind) != 2 or
                    source_bind[1] != 0):
                raise ValueError("outbound source bind requires one IPv4 and ephemeral port")
            source_ip = ipaddress.IPv4Address(source_bind[0])
            if source_ip.is_unspecified or source_ip.is_multicast:
                raise ValueError("outbound source bind requires concrete IPv4")
            source_bind = (str(source_ip), 0)
        self.listen = listen
        self.upstream = upstream
        self.source_bind = source_bind
        self.max_clients = max_clients
        self.connect_timeout = connect_timeout
        self.accept_guard = accept_guard
        self.traffic_factory = traffic_factory
        self.flow_lifecycle = flow_lifecycle
        self.last_lifecycle_error = "none"
        self.server: asyncio.AbstractServer | None = None
        self.clients: set[asyncio.Task[None]] = set()
        self.connected_count = 0
        self.last_connect_error = "none"

    async def start(self) -> tuple[str, int]:
        if self.server is not None:
            raise RuntimeError("bridge already started")
        self.server = await asyncio.start_server(
            self._accept, *self.listen, family=socket.AF_INET,
            reuse_address=False,
        )
        address = self.server.sockets[0].getsockname()
        return address[0], address[1]

    async def _accept(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        assert task is not None
        if len(self.clients) >= self.max_clients:
            writer.close()
            await writer.wait_closed()
            return
        self.clients.add(task)
        upstream_writer: asyncio.StreamWriter | None = None
        pumps: list[asyncio.Task[None]] = []
        traffic = None
        lifecycle = self.flow_lifecycle
        token = None

        def end_flow() -> None:
            nonlocal token
            if lifecycle is not None and token is not None:
                # Both pumps run on this loop. Consume the token before calling
                # out so a second EOF or cancellation cannot report it again.
                finished, token = token, None
                try:
                    lifecycle.ended(finished)
                except Exception:
                    self.last_lifecycle_error = "ended"

        try:
            if self.accept_guard is not None:
                self.accept_guard()
            if self.traffic_factory is not None:
                traffic = self.traffic_factory(writer.get_extra_info("peername"),
                                               self.upstream)
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(*self.upstream, family=socket.AF_INET,
                                        local_addr=self.source_bind),
                self.connect_timeout,
            )
            if self.source_bind is not None:
                outbound = upstream_writer.get_extra_info("sockname")
                if not outbound or outbound[0] != self.source_bind[0]:
                    raise RuntimeError("outbound socket did not use bound source")
            self.connected_count += 1
            if lifecycle is not None:
                token = object()
                try:
                    lifecycle.opened(token)
                except Exception:
                    self.last_lifecycle_error = "opened"
                    # An untracked flow must never carry owner-protected
                    # traffic. The finally block balances this token once.
                    raise RuntimeError("flow lifecycle rejected") from None
            on_end = end_flow if lifecycle is not None else None
            pumps = [
                asyncio.create_task(self._copy(reader, upstream_writer,
                                               traffic.client if traffic else None, on_end)),
                asyncio.create_task(self._copy(upstream_reader, writer,
                                               traffic.upstream if traffic else None, on_end)),
            ]
            await asyncio.gather(*pumps)
            # Both relay directions reached EOF naturally. A traffic witness
            # may use this to distinguish a completed flow from cancellation.
            if traffic is not None and hasattr(traffic, "closed"):
                traffic.closed()
        except (OSError, asyncio.TimeoutError, RuntimeError, ValueError) as exc:
            # Keep only a bounded error category for the owner's route
            # diagnostic. Endpoint addresses and traffic never enter logs.
            code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
            self.last_connect_error = (type(exc).__name__ + ":" +
                                       (str(code) if isinstance(code, int) else "0"))
        finally:
            # Cancellation before either pump starts also retires an open flow.
            end_flow()
            for pump in pumps:
                pump.cancel()
            if pumps:
                await asyncio.gather(*pumps, return_exceptions=True)
            writer.close()
            if upstream_writer is not None:
                upstream_writer.close()
            await asyncio.gather(
                writer.wait_closed(),
                *([upstream_writer.wait_closed()] if upstream_writer is not None else []),
                return_exceptions=True,
            )
            self.clients.discard(task)

    @staticmethod
    async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                    observe=None, on_end: Callable[[], None] | None = None) -> None:
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
                if observe is not None:
                    observe(data)
        finally:
            # The first EOF ends bidirectional availability. Propagate the FIN
            # normally and let the opposite direction finish independently.
            if on_end is not None:
                on_end()
        if writer.can_write_eof():
            writer.write_eof()
            await writer.drain()

    async def shutdown(self) -> None:
        if self.server is not None:
            self.server.close()
        tasks = list(self.clients)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if self.server is not None:
            await self.server.wait_closed()
            self.server = None


def arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", required=True, type=endpoint, metavar="IPV4:PORT")
    parser.add_argument("--upstream", required=True, type=endpoint, metavar="IPV4:PORT")
    parser.add_argument("--allow-nonloopback", action="store_true")
    parser.add_argument("--duration", type=float, help="automatic shutdown after seconds")
    parser.add_argument("--max-clients", type=int, default=1)
    parser.add_argument("--quiet", action="store_true", help="print readiness without endpoint addresses")
    args = parser.parse_args(argv)
    listen_ip = ipaddress.ip_address(args.listen[0])
    if listen_ip.is_unspecified or listen_ip.is_multicast or listen_ip == ipaddress.IPv4Address("255.255.255.255"):
        parser.error("listen address must name one concrete interface")
    if not listen_ip.is_loopback and not args.allow_nonloopback:
        parser.error("a non-loopback listener requires --allow-nonloopback")
    if args.upstream[1] == 0:
        parser.error("upstream port must be nonzero")
    if args.duration is not None and (not math.isfinite(args.duration) or args.duration <= 0):
        parser.error("duration must be finite and positive")
    if not listen_ip.is_loopback and args.duration is None:
        parser.error("a non-loopback listener requires --duration")
    if args.max_clients < 1:
        parser.error("max-clients must be positive")
    return args


async def run(args: argparse.Namespace) -> None:
    bridge = Bridge(args.listen, args.upstream, max_clients=args.max_clients)
    bound = await bridge.start()
    print("READY" if args.quiet else
          f"READY {bound[0]}:{bound[1]} -> {args.upstream[0]}:{args.upstream[1]}", flush=True)
    try:
        if args.duration is None:
            await asyncio.Event().wait()
        else:
            await asyncio.sleep(args.duration)
    finally:
        await bridge.shutdown()
        print("STOPPED", flush=True)


def main(argv: list[str] | None = None) -> int:
    args = arguments(sys.argv[1:] if argv is None else argv)
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
