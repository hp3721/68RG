"""Fixed receiver forwards and pre-connect checks for one paired A14 boot.

This module opens no sockets. Apply the mappings to isolated_args() before
adding hardware options. The caller owns preflight, listener lifetime and
closing established streams on loss of ownership.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
import math
import time

from a14_projection_link import GUEST, HOST, isolated_args
from controller_answer import OwnerBinding, usable_ipv4
from controller_handoff import OwnerLease, _valid_lease
from selected_ap_controller import SelectedApController, require_selected


# Windows loopback port, guest TCP port. Matches ReceiverAdapter.
MEDIA_PORTS = ((17081, 7000), (17082, 5001), (17083, 6030))
_UPSTREAMS = tuple(("127.0.0.1", port) for port, _ in MEDIA_PORTS)
_CONTROLLERS = ((19701, ""), (19705, "_retry"))


def _port_number(text):
    if (not 4 <= len(text) <= 5 or not text.isascii() or not text.isdecimal()
            or not 1024 <= int(text) <= 65535):
        raise ValueError("invalid projection port")
    return int(text)


def _socket_port(args, name, *, optional=False):
    matches = [x for x in args if isinstance(x, str) and x.startswith(f"socket,id={name},")]
    if optional and not matches:
        return None
    if len(matches) != 1:
        raise ValueError("expected one projection socket")
    return _port_number(matches[0].partition(",port=")[2].partition(",")[0])


def _media_args(args, reserved_ports):
    feed = _socket_port(args, "projection_mdns")
    uart = _socket_port(args, "hydra_uart", optional=True)
    base = isolated_args(feed, uart_port=uart)
    attach_media_ports(base, feed_port=feed, uart_port=uart, reserved_ports=reserved_ports)
    return base


def _add_slots(args, pairs):
    # Each input-only redirector has its own packet reassembly state. Both
    # precede the mirror, so replies and observations use the same path.
    redirectors = []
    for (port, suffix), (inlet, controller) in zip(_CONTROLLERS, pairs):
        args[1] += f",guestfwd=tcp:192.0.2.11:{port}-tcp:127.0.0.1:{controller}"
        redirectors += [
            "-chardev", f"socket,id=projection_in{suffix},host=127.0.0.1,port={inlet},server=off",
            "-object", f"filter-redirector,id=projection_ctrl{suffix},netdev=projection,"
                       f"queue=tx,indev=projection_in{suffix}",
        ]
    args[4:4] = redirectors


def add_controller_ports(args, *, inlet, controller, retry=None):
    """Add one controller pair and optionally an independent (inlet, controller) retry."""
    pairs = [(inlet, controller)]
    if retry is not None:
        if type(retry) is not tuple or len(retry) != 2:
            raise ValueError("expected one additional controller pair")
        pairs.append(retry)
    ports = [p for pair in pairs for p in pair]
    if (type(args) is not list or any(type(p) is not int or not 1024 <= p <= 65535 for p in ports)
            or args != _media_args(args, ports)):
        raise ValueError("expected one mirrored A14 media LAN")
    _add_slots(args, pairs)


def validate_controller_ports(cmd, index, *, reserved_ports):
    """Recreate the exact projection block using only its variable port numbers."""
    forwards = cmd[index].split(",guestfwd=")[1:]
    if not 1 <= len(forwards) <= len(_CONTROLLERS):
        raise ValueError("unexpected controller count")
    pairs = [(_socket_port(cmd, "projection_in" + suffix), _port_number(rule.rpartition(":")[2]))
             for (_, suffix), rule in zip(_CONTROLLERS, forwards)]
    expected = _media_args(cmd, [*reserved_ports, *(p for pair in pairs for p in pair)])
    _add_slots(expected, pairs)
    start = index - 1
    end = start + len(expected)
    if start < 0 or cmd[start:end] != expected:
        raise ValueError("unexpected projection network")
    for arg in cmd[:start] + cmd[end:]:
        if isinstance(arg, str) and any(key in arg for key in (
                "guestfwd=", "hostfwd=", "id=projection", "netdev=projection",
                "indev=projection", "outdev=projection")):
            raise ValueError("additional projection mapping")


def attach_media_ports(args: list[str], *, feed_port: int, uart_port: int | None = None,
                       reserved_ports: Iterable[int] = ()) -> None:
    """Extend only the unmodified, mirrored projection NIC, exactly once.

    Pass any other host TCP reservations (e.g. factory link and inlet).
    Actual availability is checked by QEMU when it binds the forwards.
    """
    if (type(args) is not list or type(feed_port) is not int or
            args != isolated_args(feed_port, uart_port=uart_port)):
        raise ValueError("expected the original mirrored projection arguments")
    occupied = {feed_port}
    if uart_port is not None:
        occupied.add(uart_port)
    for port in reserved_ports:
        if type(port) is not int or not 1 <= port <= 65535 or port in occupied:
            raise ValueError("invalid or overlapping local TCP port")
        occupied.add(port)
    if any(port in occupied for port, _ in MEDIA_PORTS):
        raise ValueError("receiver forward overlaps a local TCP port")
    args[1] += "".join(f",hostfwd=tcp:127.0.0.1:{local}-{GUEST}:{guest}"
                       for local, guest in MEDIA_PORTS)


def _endpoint(value) -> bool:
    return (type(value) is tuple and len(value) == 2 and type(value[0]) is str
            and type(value[1]) is int and 1 <= value[1] <= 65535)


def require_media_peer(peer, upstream, *, binding: OwnerBinding, ap,
                       read_owner: Callable[[], OwnerLease], selected: SelectedApController,
                       clock: Callable[[], float] = time.monotonic) -> None:
    """Bind the keyword arguments for use as Bridge.traffic_factory.

    Only the selected peer's IPv4 address is fixed. Its TCP source port is
    independent of the controller service port. No local probe exception.
    A rejection must raise because Bridge treats None as permission to relay.
    """
    def current() -> float:
        lease = read_owner()
        now = clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            raise ValueError
        _valid_lease(lease, now)
        if lease.binding != binding:
            raise ValueError
        return now

    try:
        if (not _endpoint(upstream) or upstream not in _UPSTREAMS or not _endpoint(peer)
                or not isinstance(binding, OwnerBinding)
                or (binding.guest_ipv4, binding.gateway_ipv4) != (GUEST, HOST)
                or not isinstance(selected, SelectedApController)
                or peer[0] != selected.record.ipv4 or peer[0] in (GUEST, HOST)
                or usable_ipv4(peer[0]) == usable_ipv4(binding.ap_ipv4)):
            raise ValueError
        before = current()
        record = require_selected(selected, binding, ap, now=before)
        # The AP check can outlive the selection or the owner's current lease.
        after = current()
        if (record.ipv4 != peer[0] or not math.isfinite(record.expires_at)
                or not math.isfinite(selected.selected_at)
                or not selected.selected_at <= before <= after < record.expires_at):
            raise ValueError
    except Exception:
        raise RuntimeError("receiver TCP peer is not current") from None
