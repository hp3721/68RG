"""Private endpoints for the approved integrated A14 test.

Three different QEMU clients share the existing local development service
with the application's authenticated phone worker. Only loopback streams
already owned by this QEMU can enter the service. The service starts on
demand during an approved launch, and never listens on a public or local port.
"""
from contextlib import ExitStack
from select import select
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

from a14_loopback_owner import require_peer
from a14_media_ports import validate_controller_ports
from a14_projection_link import isolated_nic

ROOT = Path(__file__).resolve().parents[2]
WIFI_PORT = 17084
# QEMU names each chardev guestfwd.tcp.<port> regardless of IP address.
_LAN = (("192.0.2.12", 19702), ("192.0.2.13", 19703), ("192.0.2.14", 19704))


def attach_network(cmd, ports):
    expected = isolated_nic()[1] + ",hostfwd="
    indices = [i for i, arg in enumerate(cmd) if isinstance(arg, str) and arg.startswith(expected)]
    if (len(indices) != 1 or cmd.count("-append") != 1 or
            len(ports) != 3 or len(set(ports)) != 3 or
            any(type(p) is not int or not 1024 <= p <= 65535 or
                p in (17081, 17082, 17083, WIFI_PORT) for p in ports)):
        raise RuntimeError("invalid private projection endpoints")
    index = indices[0]
    line = cmd[cmd.index("-append")+1]
    options = line.split()
    if (options.count("gr86.receiver_link=1") != 1 or options.count("gr86.bench_compare=1") != 1 or
            any(x.startswith(("gr86.projection_phone=", "gr86.virtual_capabilities=",
                              "gr86.controller_fixture=")) for x in options)):
        raise RuntimeError("private paired boot required")
    try:
        validate_controller_ports(cmd, index, reserved_ports=(*ports, WIFI_PORT))
    except ValueError as exc:
        raise RuntimeError("receiver forwarding does not match the paired NIC") from exc
    cmd[index] += f",hostfwd=tcp:127.0.0.1:{WIFI_PORT}-192.0.2.1:7083" + "".join(
        f",guestfwd=tcp:{address}:{guest_port}-tcp:127.0.0.1:{port}"
        for (address, guest_port), port in zip(_LAN, ports))
    cmd[cmd.index("-append")+1] += " gr86.projection_phone=1"


def _exact(stream, length):
    data = bytearray()
    while len(data) < length:
        part = stream.recv(length - len(data))
        if not part:
            raise RuntimeError("development service disconnected")
        data.extend(part)
    return bytes(data)


class Devices:
    def __init__(self, run):
        self.run = run
        self.listeners = []
        self.channels = []
        self.linux = self.worker = self.host = None
        self.end = None
        self.transferred = False
        self._closed = False

    def attach(self, cmd):
        if self.listeners or self._closed:
            raise RuntimeError("projection devices already attached")
        try:
            for _ in _LAN:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.listeners.append(s)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                s.bind(("127.0.0.1", 0))
                s.listen(1)
                s.settimeout(0.25)
            attach_network(cmd, tuple(s.getsockname()[1] for s in self.listeners))
        except BaseException:
            self.close()
            raise

    def connect(self, linux, docker, deadline, stop):
        if self.linux is not None or self._closed or len(self.listeners) != len(_LAN):
            raise RuntimeError("unexpected projection device order")
        self.linux = linux
        for listener in self.listeners:
            while (not stop.is_set() and time.monotonic() < deadline and
                   linux.poll() is None and docker.poll() is None):
                try:
                    stream, _ = listener.accept()
                except socket.timeout:
                    continue
                self.channels.append(stream)
                require_peer(stream, linux)
                listener.close()
                break
            else:
                raise TimeoutError("private QEMU endpoints unconfirmed")

    def on_demand(self):
        """An accessory device open can precede the first AirPlay advertisement."""
        if self.worker is not None:
            self.require_active()
            return
        if len(self.channels) != 3:
            raise RuntimeError("missing private channels")
        incoming, _, broken = select(self.channels, (), self.channels, 0)
        if broken:
            raise RuntimeError("private device disconnected")
        if incoming:
            # Socket readability can also be EOF, so distinguish that case
            # without removing any part of the application request.
            if any(not s.recv(1, socket.MSG_PEEK) for s in incoming):
                raise RuntimeError("private device EOF")
            self.start()

    def connect_wifi(self, addr, *, timeout):
        self.require_active()
        if addr != ("127.0.0.1", WIFI_PORT):
            raise RuntimeError("unexpected guest application port")
        s = socket.create_connection(addr, timeout=timeout)
        try:
            require_peer(s, self.linux)
            return s
        except BaseException:
            s.close()
            raise

    def start(self):
        if self.worker is not None:
            self.require_active()
            return
        try:
            self._transfer()
        except BaseException:
            self.close()
            raise

    def _transfer(self):
        if self._closed or len(self.channels) != 3 or self.linux.poll() is not None:
            raise RuntimeError("projection devices unavailable")
        for stream in self.channels:
            require_peer(stream, self.linux)
        # Windows duplicates sockets for the exact new child through an
        # anonymous pipe. No descriptor, path or provisioned data is logged.
        self.host, service = socket.socketpair(socket.AF_INET, socket.SOCK_STREAM)
        self.host.settimeout(10)
        with service:
            self.worker = subprocess.Popen(
                [sys.executable, "-IBS", str(ROOT / "tools/bench/paired_identity_service.py"),
                 "--paired-boot"], cwd=ROOT, close_fds=True, stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
                env=dict(os.environ, TMP=str(self.run), TEMP=str(self.run), TMPDIR=str(self.run),
                         GR86_MERGED_PHONE="paired-iphone", GR86_AIRPLAY_EC="1"))
            self.end = time.monotonic() + 420
            for stream in [*self.channels, service]:
                info = stream.share(self.worker.pid)
                self.worker.stdin.write(len(info).to_bytes(2, "big") + info)
            self.worker.stdin.flush()
        for stream in self.channels:
            stream.close()
        self.channels.clear()
        self.transferred = True

    def require_active(self):
        if (self._closed or not self.transferred or self.worker is None or self.worker.poll() is not None or
                self.linux.poll() is not None or time.monotonic() >= self.end):
            raise RuntimeError("development service unavailable")

    def _request(self, request, maximum):
        self.require_active()
        self.host.sendall(request)
        size = int.from_bytes(_exact(self.host, 2), "big")
        if not 1 <= size <= maximum:
            raise RuntimeError("development service reply unavailable")
        return _exact(self.host, size)

    def certificate(self):
        return self._request(b"C", 0x780)

    def sign(self, digest):
        if type(digest) is not bytes or len(digest) != 32:
            raise ValueError("invalid application request")
        return self._request(b"E" + digest, 64)

    def close(self):
        if self._closed:
            return
        self._closed = True
        with ExitStack() as cleanup:
            for stream in self.listeners + self.channels:
                cleanup.callback(stream.close)
            if self.host is not None:
                try:
                    self.host.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.host.close()
            if self.worker is not None:
                try:
                    self.worker.stdin.close()
                except OSError:
                    pass
                try:
                    self.worker.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    self.worker.kill()
                    self.worker.wait(timeout=3)
