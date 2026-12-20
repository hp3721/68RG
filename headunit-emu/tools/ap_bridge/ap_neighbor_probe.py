"""Read-only IPv4 neighbor snapshot for one owned Windows AP interface.

The IP Helper table contains ARP entries, not DHCP leases. A fresh reachable
entry can corroborate an associated AP client, but cannot identify an iPhone
without an independently known Wi-Fi address. No probes or packets are sent.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import ipaddress
import socket
import time


_PHYSICAL_ADDRESS_CAP = 32
_MAX_ROWS = 16384
_AF_INET = socket.AF_INET
_STATE = {
    0: "unreachable", 1: "incomplete", 2: "probe", 3: "delay",
    4: "stale", 5: "reachable", 6: "permanent",
}


class _SockaddrInet(ctypes.Structure):
    _fields_ = [("family", ctypes.c_ushort), ("port", ctypes.c_ushort),
                ("address", ctypes.c_ubyte * 4), ("unused", ctypes.c_ubyte * 20)]


class _Row(ctypes.Structure):
    _fields_ = [
        ("address", _SockaddrInet),
        ("interface_index", wintypes.DWORD),
        ("interface_luid", ctypes.c_ulonglong),
        ("physical_address", ctypes.c_ubyte * _PHYSICAL_ADDRESS_CAP),
        ("physical_address_length", wintypes.DWORD),
        ("state", wintypes.DWORD),
        ("flags", ctypes.c_ubyte),
        ("reachability_time", wintypes.DWORD),
    ]


class _TableHead(ctypes.Structure):
    _fields_ = [("count", wintypes.DWORD), ("rows", _Row * 1)]


@dataclass(frozen=True)
class Neighbor:
    ipv4: str
    state: str
    # Deliberately omit the station's hardware address from application logs.


def _rows_from_table(pointer):
    head = ctypes.cast(pointer, ctypes.POINTER(_TableHead)).contents
    count = head.count
    if count > _MAX_ROWS:
        raise RuntimeError("IP Helper neighbor table count is unreasonable")
    start = pointer.value + _TableHead.rows.offset
    rows = ctypes.cast(start, ctypes.POINTER(_Row * count)).contents
    return tuple(rows)


def _candidate(row, interface_index: int, ap_ipv4: str):
    if row.interface_index != interface_index or row.address.family != _AF_INET:
        return None
    if row.physical_address_length != 6 or row.state not in (2, 3, 4, 5):
        return None
    mac = bytes(row.physical_address[:6])
    if not any(mac) or mac[0] & 1:
        return None
    address = ipaddress.IPv4Address(bytes(row.address.address))
    if (str(address) == ap_ipv4 or address.is_multicast or
            address.is_unspecified or address.is_loopback or
            address.is_link_local or address.is_reserved):
        return None
    return Neighbor(str(address), _STATE[row.state])


def snapshot(interface_index: int, ap_ipv4: str):
    """Return dynamic unicast IPv4 neighbors on the exact AP interface."""
    if not 0 < interface_index < 2**32:
        raise ValueError("AP interface index is invalid")
    ipaddress.IPv4Address(ap_ipv4)
    api = ctypes.WinDLL("iphlpapi", use_last_error=True)
    api.GetIpNetTable2.argtypes = (ctypes.c_ushort, ctypes.POINTER(ctypes.c_void_p))
    api.GetIpNetTable2.restype = wintypes.DWORD
    api.FreeMibTable.argtypes = (ctypes.c_void_p,)
    api.FreeMibTable.restype = None
    pointer = ctypes.c_void_p()
    code = api.GetIpNetTable2(_AF_INET, ctypes.byref(pointer))
    if code == 1168:  # ERROR_NOT_FOUND: no IPv4 neighbors.
        return ()
    if code:
        raise OSError(code, "GetIpNetTable2 failed")
    if not pointer.value:
        raise RuntimeError("IP Helper returned a null neighbor table")
    try:
        found = (_candidate(row, interface_index, ap_ipv4)
                 for row in _rows_from_table(pointer))
        return tuple(sorted((item for item in found if item is not None),
                            key=lambda item: int(ipaddress.IPv4Address(item.ipv4))))
    finally:
        api.FreeMibTable(pointer)


class ApDiagnostics:
    """Compare read-only association and neighbor snapshots for one AP lease."""

    def __init__(self):
        self._binding = None
        self._baseline = None

    @staticmethod
    def _read(binding, ap):
        from mediatek_go_report import associated_go_clients, query_once

        state = ap.require_binding(binding)
        # Some driver reports omit the client-count line when no station is
        # present. Keep the independent IP Helper observation in that case.
        try:
            count = associated_go_clients(query_once(), ap.credentials.ssid,
                                          state.channel)
        except (OSError, RuntimeError, ValueError, UnicodeError):
            count = None
        try:
            neighbors = snapshot(state.interface_index, state.ipv4)
        except (OSError, RuntimeError, ValueError) as exc:
            raise RuntimeError("AP_NEIGHBOR_QUERY") from exc
        return count, {entry.ipv4: entry.state for entry in neighbors}

    def __call__(self, phase, binding, ap):
        if phase not in ("before_5703", "after_5703", "after_browse"):
            raise ValueError("unknown AP diagnostic phase")
        if phase == "after_5703":
            # This replaces the former ap_client_source two-second dwell.
            time.sleep(2)
        try:
            if phase != "before_5703" and binding != self._binding:
                raise RuntimeError("AP diagnostic owner changed")
            count, neighbors = self._read(binding, ap)
            if phase == "before_5703":
                self._binding = binding
                self._baseline = (count, neighbors)
                clients = "unavailable" if count is None else str(count)
                print(f"GR86 AP baseline clients={clients} neighbors={len(neighbors)}",
                      flush=True)
                return
            if self._baseline is None:
                raise RuntimeError("AP diagnostic baseline missing")
            before_count, before = self._baseline
            client_delta = (str(count-before_count)
                            if count is not None and before_count is not None
                            else "unavailable")
            clients = "unavailable" if count is None else str(count)
            fresh = sum(address not in before for address in neighbors)
            became_reachable = sum(
                state == "reachable" and before.get(address) != "reachable"
                for address, state in neighbors.items())
            print(f"GR86 AP {phase} clients={clients} client_delta={client_delta} "
                  f"neighbors={len(neighbors)} fresh_neighbors={fresh} "
                  f"became_reachable={became_reachable}", flush=True)
        except (OSError, RuntimeError, ValueError, UnicodeError) as exc:
            # Diagnostics cannot stop the already authorized phone attempt.
            reason = (str(exc) if str(exc) == "AP_NEIGHBOR_QUERY" else
                      type(exc).__name__)
            print(f"GR86 AP {phase} diagnostic=unavailable "
                  f"reason={reason}", flush=True)
