"""In-process owner-bound controller TCP route through WSL and Windows.

The caller must supply the live AA05 owner and OwnedAp object. This module
does not create either, start an AP or log any controller bytes or addresses.
Only a TCP handshake is measured; a later factory HTTP exchange is separate.
"""

from __future__ import annotations

import asyncio
import ipaddress
from pathlib import Path
import secrets
import socket
import subprocess
import threading
import time
from typing import Callable

from bridge import Bridge
from controller_answer import (ControllerRecord, MeasuredGatewayRoute,
                               OwnerBinding, normalize_bt, usable_ipv4)


GATEWAY_PORT = 19703
ROOT = Path(__file__).resolve().parents[2]


class ControllerGatewayProxy:
    """One selected phone route; keep this object inside the live owner process."""

    def __init__(self, owner: OwnerBinding, record: ControllerRecord,
                 windows_bind: tuple[str, int], *, read_owner: Callable[[], OwnerBinding],
                 owned_ap, require_aa05: Callable[[OwnerBinding], None],
                 allow_loopback_fixture: bool = False,
                 clock: Callable[[], float] = time.monotonic,
                 traffic_factory: Callable | None = None):
        if not isinstance(owner, OwnerBinding) or not isinstance(record, ControllerRecord) or \
                owned_ap is None or not callable(require_aa05) or not callable(read_owner):
            raise ValueError("current owner, AP and AA05 guard are required")
        address = ipaddress.IPv4Address(windows_bind[0])
        if (address.is_unspecified or address.is_multicast or address.is_link_local or
                address.is_loopback and not allow_loopback_fixture or
                not 1024 <= windows_bind[1] <= 65535):
            raise ValueError("Windows proxy requires a concrete WSL-reachable bind address")
        if not allow_loopback_fixture:
            usable_ipv4(record.ipv4)
        elif not ipaddress.IPv4Address(record.ipv4).is_loopback:
            usable_ipv4(record.ipv4)
        if not 1 <= record.port <= 65535 or \
                normalize_bt(record.txt_identity) != normalize_bt(owner.selected_bluetooth) or \
                record.interface_index != owner.ap_interface_index or \
                record.ap_generation != owner.ap_generation or \
                record.expires_at <= clock():
            raise ValueError("controller target is not the selected current owner")
        self.owner, self.record = owner, record
        self.windows_bind = (str(address), windows_bind[1])
        self.read_owner, self.owned_ap, self.require_aa05 = read_owner, owned_ap, require_aa05
        self.clock = clock
        self.allow_loopback_fixture = allow_loopback_fixture
        # A completed controller TCP handshake must leave from the exact
        # owned AP address. A route-table prediction alone is insufficient
        # for Wi-Fi Direct's dynamic Windows interface.
        source_bind = None if allow_loopback_fixture else (owner.ap_ipv4, 0)
        self.windows_bridge = Bridge(self.windows_bind, (record.ipv4, record.port),
                                     max_clients=2, connect_timeout=4,
                                     accept_guard=self._guard,
                                     traffic_factory=traffic_factory,
                                     source_bind=source_bind)
        self.wsl_process = None
        self._wsl_reader = None
        self._wsl_ready = threading.Event()
        self.route: MeasuredGatewayRoute | None = None

    def _guard(self) -> None:
        if self.read_owner() != self.owner or self.record.expires_at <= self.clock():
            raise RuntimeError("controller owner or DNS-SD record changed")
        self.owned_ap.require_binding(self.owner)
        self.require_aa05(self.owner)

    async def start_windows(self) -> tuple[str, int]:
        self._guard()
        return await self.windows_bridge.start()

    def start_wsl(self, *, distro: str = "Ubuntu", duration: int = 120) -> None:
        if self.windows_bridge.server is None or self.wsl_process is not None or \
                not 1 <= duration <= 180 or not distro:
            raise RuntimeError("Windows proxy must be active before bounded WSL hop")
        self._guard()
        argv = ["wsl.exe", "-d", distro, "--exec", "python3", "-B",
                "tools/ap_bridge/bridge.py", "--listen", f"127.0.0.1:{GATEWAY_PORT}",
                "--upstream", f"{self.windows_bind[0]}:{self.windows_bind[1]}",
                "--duration", str(duration), "--max-clients", "2", "--quiet"]
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   text=True, bufsize=1, cwd=ROOT)
        self.wsl_process = process

        def read_ready():
            for line in process.stdout:
                if line.strip() == "READY":
                    self._wsl_ready.set()

        self._wsl_reader = threading.Thread(target=read_ready, daemon=True)
        self._wsl_reader.start()
        if not self._wsl_ready.wait(8) or process.poll() is not None:
            self.stop_wsl()
            raise RuntimeError("WSL controller hop did not bind loopback")

    async def measure(self, *, distro: str = "Ubuntu") -> MeasuredGatewayRoute:
        """Measure one WSL→Windows→selected phone TCP handshake; send no data."""
        if self.wsl_process is None or self.wsl_process.poll() is not None:
            raise RuntimeError("WSL controller hop is not active")
        self._guard()
        before = self.windows_bridge.connected_count
        probe = await asyncio.to_thread(
            subprocess.run,
            ["wsl.exe", "-d", distro, "--exec", "python3", "-c",
             "import socket; s=socket.create_connection(('127.0.0.1',19703),3); s.close()"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=6, check=False, cwd=ROOT)
        if probe.returncode:
            raise RuntimeError("WSL gateway could not connect to Windows phone proxy")
        for _ in range(40):
            if self.windows_bridge.connected_count > before:
                break
            await asyncio.sleep(0.1)
        else:
            print("GR86 controller outbound TCP result=" +
                  self.windows_bridge.last_connect_error, flush=True)
            raise RuntimeError("Windows proxy could not connect to selected controller port")
        self._guard()
        self.route = MeasuredGatewayRoute(
            self.record.target, self.record.ipv4, self.record.port,
            self.owner.gateway_ipv4, GATEWAY_PORT, self.owner.ap_generation,
            self.owner.token, self.owner.peer, self.clock(),
            "fixture-" + secrets.token_hex(8) if self.allow_loopback_fixture
            else secrets.token_hex(16))
        return self.route

    def require_route(self, owner: OwnerBinding, route: MeasuredGatewayRoute) -> None:
        self._guard()
        if self.wsl_process is None or self.wsl_process.poll() is not None or \
                owner != self.owner or route is not self.route or \
                self.clock() < route.measured_at:
            raise RuntimeError("measured owner controller route is no longer active")

    def stop_wsl(self) -> None:
        process = self.wsl_process
        self.wsl_process = None
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            if self._wsl_reader is not None:
                self._wsl_reader.join(timeout=3)
            if process.stdout is not None:
                process.stdout.close()
        self._wsl_reader = None
        self._wsl_ready.clear()

    async def close(self) -> None:
        self.route = None
        self.stop_wsl()
        await self.windows_bridge.shutdown()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as check:
            check.settimeout(0.5)
            if check.connect_ex(self.windows_bind) == 0:
                raise RuntimeError("Windows controller proxy listener remained")

