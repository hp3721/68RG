"""One bounded, opt-in Windows controller browse to A14 QEMU inlet.

The live path requires explicit flags and fresh owner/route snapshots from an
external authenticated session owner and measured proxy. This module never
starts an AP, QEMU, phone helper or proxy. Its default fixture mode is offline.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, fields
import json
import math
from pathlib import Path
import subprocess
import sys
import time
from typing import Callable

from browse_controller import browse_once
from controller_answer import (ControllerRecord, MeasuredAlias, MeasuredGatewayRoute,
                               OwnerBinding,
                               encode_answer, normalize_bt, usable_ipv4)
from inlet_writer import SOCKET_PATTERN
from publish_airplay import verify_ap_address


@dataclass(frozen=True, repr=False)
class OwnerLease:
    binding: OwnerBinding
    issued_at: float
    expires_at: float


def _json(path: Path) -> dict:
    if path.stat().st_size > 4096:
        raise ValueError("oversized private snapshot")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("invalid private snapshot")
    return value


def _exact(value: dict, kind: type):
    if not isinstance(value, dict) or set(value) != {f.name for f in fields(kind)}:
        raise ValueError("incomplete private snapshot schema")
    return kind(**value)


def read_owner(path: Path) -> OwnerLease:
    value = _json(path)
    if set(value) != {"binding", "issued_at", "expires_at"}:
        raise ValueError("invalid owner lease schema")
    return OwnerLease(_exact(value["binding"], OwnerBinding),
                      value["issued_at"], value["expires_at"])


def read_alias(path: Path) -> MeasuredAlias | MeasuredGatewayRoute:
    value = _json(path)
    if set(value) == {f.name for f in fields(MeasuredGatewayRoute)}:
        return _exact(value, MeasuredGatewayRoute)
    return _exact(value, MeasuredAlias)


def _valid_lease(lease: OwnerLease, now: float) -> None:
    if not isinstance(lease, OwnerLease) or not all(
            isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
            for v in (lease.issued_at, lease.expires_at)) or \
            not lease.issued_at <= now < lease.expires_at or \
            lease.expires_at - lease.issued_at > 120:
        raise ValueError("missing current owner lease")


def _alias_identity(route: MeasuredAlias | MeasuredGatewayRoute) -> tuple:
    return (type(route),) + tuple(getattr(route, field.name)
                                  for field in fields(type(route)))


def _validate_binding(binding: OwnerBinding,
                      route: MeasuredAlias | MeasuredGatewayRoute,
                      now: float) -> None:
    if not isinstance(binding, OwnerBinding) or not isinstance(route, (MeasuredAlias, MeasuredGatewayRoute)) or \
            any(not isinstance(value, int) or isinstance(value, bool) or value <= 0
                for value in (binding.token, binding.peer,
                              binding.ap_interface_index, binding.ap_generation,
                              binding.guest_interface_index)) or \
            binding.ap_interface_index > 0xFFFFFFFF:
        raise ValueError("incomplete owner binding or route")
    normalize_bt(binding.selected_bluetooth)
    for address in (binding.ap_ipv4, binding.guest_ipv4, binding.gateway_ipv4,
                    route.source_ipv4, route.guest_ipv4):
        usable_ipv4(address)
    if route.ap_generation != binding.ap_generation or \
            not isinstance(route.measured_at, (int, float)) or \
            not math.isfinite(route.measured_at) or \
            not 0 <= now-route.measured_at <= 30:
        raise ValueError("missing current measured route")
    if isinstance(route, MeasuredGatewayRoute) and (route.owner_token != binding.token or
            route.peer != binding.peer or route.guest_ipv4 != binding.gateway_ipv4 or
            route.guest_port != 19703):
        raise ValueError("gateway route is not bound to current AA05 owner")


def run_attempt(read_current_owner: Callable[[], OwnerLease],
                read_current_route: Callable[[], MeasuredAlias | MeasuredGatewayRoute],
                browse: Callable, check_ap: Callable,
                *, duration: int, send: Callable[[bytes], None] | None = None,
                clock: Callable[[], float] = time.monotonic,
                owned_ap=None, require_aa05_proxy: Callable | None = None) -> int:
    """Return frame length after a unique browse; at most one inlet send.

    Re-read owner and measured route after browse and immediately before send.
    The live providers must originate from the serialized authenticated owner
    and a same-attempt route probe; local JSON alone cannot prove either.
    """
    if not 1 <= duration <= 60:
        raise ValueError("bounded browse duration must be 1–60 seconds")
    initial = read_current_owner()
    _valid_lease(initial, clock())
    binding = initial.binding
    route = read_current_route()
    _validate_binding(binding, route, clock())
    if isinstance(route, MeasuredGatewayRoute) and send is not None:
        if owned_ap is None or require_aa05_proxy is None or \
                not isinstance(route.proof_id, str) or \
                route.proof_id.startswith(("synthetic", "fixture", "test")):
            raise ValueError("direct gateway injection requires current AA05 owner, AP and measured proxy")
        require_aa05_proxy(binding, route)
    if owned_ap is not None:
        owned_ap.require_binding(binding)
    check_ap(binding.ap_interface_index, binding.ap_ipv4)
    browse_options = {"owner": binding}
    if owned_ap is not None:
        browse_options["check_owned_ap"] = lambda: owned_ap.require_binding(binding)
    record = browse(binding.ap_interface_index, binding.ap_ipv4, duration,
                    **browse_options)
    if not isinstance(record, ControllerRecord):
        raise ValueError("browse did not return one complete private controller")
    def recheck() -> MeasuredAlias | MeasuredGatewayRoute:
        current = read_current_owner()
        _valid_lease(current, clock())
        if current.binding != binding:
            raise ValueError("selected owner or AP changed during browse")
        current_route = read_current_route()
        if _alias_identity(current_route) != _alias_identity(route) or \
                current_route.measured_at < route.measured_at:
            raise ValueError("controller route changed during browse")
        if owned_ap is not None:
            owned_ap.require_binding(binding)
        if isinstance(current_route, MeasuredGatewayRoute) and send is not None:
            require_aa05_proxy(binding, current_route)
        check_ap(binding.ap_interface_index, binding.ap_ipv4)
        return current_route
    frame = encode_answer(record, binding, recheck(), now=clock())
    if send is not None:
        # A second read blocks a queued owner/AP/route change before I/O.
        encode_answer(record, binding, recheck(), now=clock())
        send(frame)
    return len(frame)


def send_to_wsl(frame: bytes, *, distro: str, writer: str,
                qemu_socket: str) -> None:
    if not distro or not writer.startswith("/mnt/") or \
            not SOCKET_PATTERN.fullmatch(qemu_socket):
        raise ValueError("explicit WSL distro, writer and owned socket required")
    argv = ["wsl.exe", "--distribution", distro, "--exec", "python3", writer,
            "--socket", qemu_socket, "--send"]
    try:
        result = subprocess.run(argv, input=frame, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=7, check=False)
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError("bounded WSL inlet writer timed out") from exc
    if result.returncode:
        raise RuntimeError("WSL inlet writer failed")


def fixture() -> tuple[OwnerLease, MeasuredAlias, ControllerRecord]:
    """Fixed synthetic data for local marshalling only; never a phone claim."""
    now = time.monotonic()
    bt = "02:00:00:00:00:11"
    binding = OwnerBinding(1, 17, 17, 3, "192.168.137.1", 4,
                           "192.0.2.1", "192.0.2.2", bt)
    route = MeasuredAlias("fixture.local", "192.0.2.11", 19701,
                          "192.0.2.11", 19701, 3, now, "synthetic-route")
    record = ControllerRecord("GR86Fixture._carplay-ctrl._tcp.local",
                              "fixture.local", 19701, 2, 4,
                              (b"id=02:00:00:00:00:11", b"srcvers=280.33.12.1",
                               b"extra=kept"), bt, "192.0.2.11", 17, 3, now+5)
    return OwnerLease(binding, now, now+10), route, record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline-fixture", action="store_true")
    parser.add_argument("--allow-live", action="store_true")
    parser.add_argument("--browse", action="store_true")
    parser.add_argument("--inject", action="store_true")
    parser.add_argument("--owner-json", type=Path)
    parser.add_argument("--route-json", type=Path)
    parser.add_argument("--duration", type=int, default=20)
    parser.add_argument("--wsl-distro")
    parser.add_argument("--wsl-writer-path")
    parser.add_argument("--qemu-socket")
    args = parser.parse_args()
    try:
        if args.offline_fixture:
            if args.allow_live or args.browse or args.inject:
                raise ValueError("fixture mode cannot use live operations")
            owner, route, record = fixture()
            size = run_attempt(lambda: owner, lambda: route,
                               lambda *_a, **_k: record, lambda *_a: None,
                               duration=1)
            print(f"synthetic_controller=1 frame_bytes={size} injected=0")
            return 0
        if not (args.allow_live and args.browse and args.inject and
                args.owner_json and args.route_json and args.wsl_distro and
                args.wsl_writer_path and args.qemu_socket):
            raise ValueError("live browse/inlet require all explicit flags and snapshots")
        if sys.platform != "win32":
            raise RuntimeError("live controller browser requires Windows")
        raise RuntimeError("live inlet requires an in-process authenticated owner and OwnedAp; JSON snapshots are not proof")
    except (OSError, ValueError, RuntimeError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"Controller handoff stopped: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
