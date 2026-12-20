"""One selected, already-connected controller for the isolated A14 guest.

The caller owns both streams and the fixed QEMU guestfwd. This adapter
neither opens connections nor selects an endpoint from guest input.
"""
from __future__ import annotations

import math
import threading
import time
from typing import Callable
import uuid

from a14_controller_exchange import exchange as _exchange
from a14_projection_link import GUEST, HOST  # sets up the shared bridge imports
from controller_answer import MeasuredAlias, OwnerBinding
from controller_handoff import OwnerLease, _valid_lease, run_attempt
from publish_airplay import verify_ap_address
from selected_ap_controller import SelectedApController, best_interface, require_selected


_GUESTFWD_IP = "192.0.2.11"
HANDOFF_LIFETIME = 30.0


def valid_controller_port(port) -> bool:
    """Only the two fixed guestfwd slots on the isolated controller alias."""
    return type(port) is int and port in (19701, 19705)


def _timestamp(value):
    if type(value) not in (float, int) or not math.isfinite(value):
        raise ValueError("invalid controller timestamp")
    return value


def _endpoint(value):
    if (not isinstance(value, tuple) or len(value) != 2 or
            not isinstance(value[0], str) or type(value[1]) is not int or
            not 1 <= value[1] <= 65535):
        raise ValueError("missing connected IPv4 endpoint")
    return value


class SelectedController:
    """Permit one announcement and one controller GET in the same AP session."""

    def __init__(self, ap, read_lease: Callable[[], OwnerLease],
                 selected: SelectedApController, controller, *, connected_at,
                 check_ap=verify_ap_address, route_index=best_interface,
                 clock=time.monotonic, controller_port=19701):
        if not valid_controller_port(controller_port):
            raise ValueError("invalid controller guestfwd port")
        self._lock = threading.Lock()
        self._phase = "new"
        self._ap, self._read_lease, self._selected = ap, read_lease, selected
        self._check_ap, self._route_index, self._clock = check_ap, route_index, clock
        self._controller = controller
        self._connected_at = _timestamp(connected_at)
        lease = read_lease()
        _valid_lease(lease, _timestamp(clock()))
        self._owner = lease.binding
        if (not isinstance(self._owner, OwnerBinding) or
                not isinstance(selected, SelectedApController) or
                not callable(route_index) or not callable(check_ap) or
                (self._owner.guest_ipv4, self._owner.gateway_ipv4) != (GUEST, HOST) or
                _timestamp(selected.selected_at) > self._connected_at):
            raise ValueError("invalid selected A14 controller context")
        self._local = _endpoint(controller.getsockname())
        self._remote = _endpoint(controller.getpeername())
        self.require_current()
        self._route = MeasuredAlias(selected.record.target, *self._remote,
                                    _GUESTFWD_IP, controller_port,
                                    self._owner.ap_generation, self._connected_at,
                                    uuid.uuid4().hex)

    def _move(self, before, after):
        with self._lock:
            if self._phase != before:
                raise RuntimeError("controller operation out of sequence")
            self._phase = after

    def close(self) -> None:
        """Revoke this adapter. The caller retains ownership of the streams."""
        with self._lock:
            self._phase = "closed"

    def _lease_now(self):
        lease = self._read_lease()
        now = _timestamp(self._clock())
        _valid_lease(lease, now)
        if lease.binding != self._owner:
            raise ValueError("controller owner changed")
        return lease, now

    def _current_lease(self) -> OwnerLease:
        with self._lock:
            if self._phase == "closed":
                raise RuntimeError("selected controller closed")
        try:
            _, now = self._lease_now()
            record = require_selected(self._selected, self._owner, self._ap,
                                      route_index=self._route_index, now=now)
            if (self._local[0] != self._owner.ap_ipv4 or
                    self._remote != (record.ipv4, record.port) or
                    _endpoint(self._controller.getsockname()) != self._local or
                    _endpoint(self._controller.getpeername()) != self._remote):
                raise ValueError
            # Ownership can change during route or endpoint inspection.
            lease, now = self._lease_now()
            if not self._connected_at <= now < _timestamp(record.expires_at):
                raise ValueError
            with self._lock:
                if self._phase == "closed" or (
                        self._phase in ("new", "handoff") and
                        now - self._connected_at > HANDOFF_LIFETIME):
                    raise ValueError
            return lease
        except Exception:
            self.close()
            raise RuntimeError("selected controller no longer current") from None

    def require_current(self) -> None:
        """Check the owner, AP, route and exact connected endpoints before I/O."""
        self._current_lease()

    def handoff(self, send_frame: Callable[[bytes], None]) -> int:
        """Deliver one unframed DNS-SD answer through the caller's guest inlet."""
        self._move("new", "handoff")

        def deliver(frame):
            self.require_current()
            send_frame(frame)
            # The inlet write may have blocked. Check while the connected
            # alias is still subject to the handoff lifetime.
            self.require_current()

        try:
            length = run_attempt(
                self._current_lease, lambda: self._route,
                lambda *_args, **_kwargs: self._selected.record,
                self._check_ap, duration=1, send=deliver, clock=self._clock,
                owned_ap=self._ap)
            self._move("handoff", "ready")
            return length
        except TimeoutError:
            self.close()
            raise TimeoutError("selected controller delivery outcome unknown") from None
        except Exception:
            self.close()
            raise RuntimeError("selected controller handoff failed") from None

    def exchange(self, guest, *, deadline, observed=None) -> int:
        """Consume this handoff in exactly one bounded HTTP exchange."""
        self._move("ready", "exchange")
        try:
            if guest is self._controller:
                raise ValueError("distinct guest stream required")
            lease = self._current_lease()
            end = min(_timestamp(deadline), lease.expires_at, self._selected.record.expires_at)
            return _exchange(guest, self._controller, self.require_current,
                             deadline=end, observed=observed)
        finally:
            self.close()
