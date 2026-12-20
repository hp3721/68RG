"""Current AP-side CarPlay controller candidate for one authenticated owner.

This is network evidence, not an independent 802.11 association event. A
scoped DNS-SD record and a route through the active AP precede the measured
TCP proxy. The stock guest's one factory HTTP exchange follows injection.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import ipaddress
import sys
import time

from browse_controller import browse_once
from controller_answer import ControllerRecord, OwnerBinding, normalize_bt, usable_ipv4


class _SockaddrIn(ctypes.Structure):
    _fields_ = [("family", ctypes.c_ushort), ("port", ctypes.c_ushort),
                ("address", ctypes.c_ubyte * 4), ("zero", ctypes.c_ubyte * 8)]


def best_interface(ipv4: str) -> int:
    """Read Windows' current route to a resolved controller IPv4 address."""
    if sys.platform != "win32":
        raise RuntimeError("Windows AP route measurement required")
    ip = usable_ipv4(ipv4)
    address = _SockaddrIn(2, 0, (ctypes.c_ubyte * 4)(*ip.packed),
                          (ctypes.c_ubyte * 8)())
    api = ctypes.WinDLL("iphlpapi.dll")
    api.GetBestInterfaceEx.argtypes = [ctypes.POINTER(_SockaddrIn),
                                       ctypes.POINTER(ctypes.c_ulong)]
    api.GetBestInterfaceEx.restype = ctypes.c_ulong
    index = ctypes.c_ulong()
    status = api.GetBestInterfaceEx(ctypes.byref(address), ctypes.byref(index))
    if status or not index.value:
        raise RuntimeError("no measured Windows route to controller")
    return int(index.value)


@dataclass(frozen=True, repr=False)
class SelectedApController:
    record: ControllerRecord
    owner_token: int
    ap_generation: int
    interface_index: int
    selected_at: float


def require_selected(selected: SelectedApController, owner: OwnerBinding, ap,
                     *, route_index=None, now=None, require_fresh=True) -> ControllerRecord:
    """Recheck owner/AP/route; require DNS freshness for a new selection."""
    if not isinstance(selected, SelectedApController) or not isinstance(owner, OwnerBinding):
        raise ValueError("missing selected AP controller and owner")
    record = selected.record
    now = time.monotonic() if now is None else now
    def reject(marker: str, message: str):
        # A stage marker is enough to diagnose a live rejection. The resolved
        # instance, phone address, owner token, and TXT stay out of logs.
        print(f"GR86 selected controller reject={marker}", flush=True)
        raise ValueError(message)

    if not isinstance(record, ControllerRecord) or not owner.token or not owner.peer:
        reject("missing_record_or_owner", "selected controller is stale or belongs to another owner")
    if selected.owner_token != owner.token:
        reject("owner_token", "selected controller belongs to another owner")
    if (selected.ap_generation != owner.ap_generation or
            record.ap_generation != owner.ap_generation):
        reject("ap_generation", "selected controller belongs to another owner")
    if (selected.interface_index != owner.ap_interface_index or
            record.interface_index != owner.ap_interface_index):
        reject("interface", "selected controller belongs to another owner")
    if normalize_bt(record.txt_identity) != normalize_bt(owner.selected_bluetooth):
        reject("txt_identity", "selected controller belongs to another owner")
    # The observed PTR TTL, live owner and AP generation bound this selection.
    # A fixed 30-second host processing limit can invalidate a live phone
    # while WSL measures the controller route.
    if now < selected.selected_at:
        reject("selection_age", "selected controller is stale")
    # The resolved PTR TTL is an expiration instant, not a 1-second safety
    # reserve. A short but still-live record can be used immediately, then
    # subsequent owner/AP/route checks guard the actual handoff.
    if require_fresh and now >= record.expires_at:
        reject("ptr_expired", "selected controller is stale")
    if usable_ipv4(record.ipv4) == ipaddress.IPv4Address(owner.ap_ipv4):
        reject("self_address", "controller endpoint does not route through owned AP")
    if route_index is not None:
        try:
            routed_interface = route_index(record.ipv4)
        except (OSError, RuntimeError, ValueError):
            # Keep the original route-query failure and omit its address from logs.
            print("GR86 selected controller reject=route_query_error", flush=True)
            raise
        if routed_interface != owner.ap_interface_index:
            reject("wrong_interface", "controller endpoint does not route through owned AP")
    ap.require_binding(owner)
    return record


def select_current(owner: OwnerBinding, ap, deadline: float, *,
                   browse=browse_once, route_index=None,
                   now=time.monotonic, check_current=None) -> SelectedApController:
    """Select one unique current controller on this AP after a real 5703."""
    if not isinstance(owner, OwnerBinding) or not owner.token or not owner.peer:
        raise ValueError("authenticated owner required")
    ap.require_binding(owner)
    # iOS may associate after receiving 5703 and only then advertise its
    # controller service. Keep the browse inside the existing owner deadline.
    duration = min(60, int(deadline - now()))
    if duration < 1:
        raise TimeoutError("no time for AP controller browse")
    def check():
        if check_current is not None:
            check_current()
        ap.require_binding(owner)

    check()
    record = browse(owner.ap_interface_index, owner.ap_ipv4, duration,
                    owner=owner, check_owned_ap=check)
    check()
    selected = SelectedApController(record, owner.token, owner.ap_generation,
                                    owner.ap_interface_index, now())
    require_selected(selected, owner, ap, route_index=route_index, now=now())
    return selected
