"""Connect an approved owner to one browser-selected CarPlay controller.

This is the WHPX side of an existing session. It has no AP startup, pairing,
credential source or standalone entry point. The guest stream must be the
fixed QEMU guestfwd, and send_frame must return only after a complete write.
"""

from __future__ import annotations

import inspect
import math
import socket
import threading
import time

from a14_projection_link import GUEST, HOST
from a14_projection_owner import ProjectionOwner, ReceiverAdmission
from a14_selected_controller import HANDOFF_LIFETIME, SelectedController, valid_controller_port
from a14_timing_link import RECEIVER_PORT
from owner_adapters import ap_client_source
from publish_airplay import verify_ap_address
from selected_ap_controller import best_interface, require_selected


def _endpoint(owner, selected, route_index, now):
    record = require_selected(selected, owner.binding, owner.ap, route_index=route_index, now=now)
    if (record.ipv4 in (GUEST, HOST) or type(record.port) is not int
            or not 1 <= record.port <= 65535
            or type(record.expires_at) not in (int, float) or not math.isfinite(record.expires_at)
            or type(selected.selected_at) not in (int, float) or not math.isfinite(selected.selected_at)):
        raise ValueError("invalid controller endpoint")
    return record


def discover(owner, deadline, *, select=ap_client_source, route_index=best_interface,
             clock=time.monotonic):
    """Browse once before consuming either guest stream. Keep the selection local to this call."""
    end = min(owner.current().expires_at, deadline)
    selected = select(owner.binding, owner.ap, end, check_current=owner.require_current)
    record = _endpoint(owner, selected, route_index, clock())
    end = min(end, owner.current().expires_at, record.expires_at)
    if clock() >= end:
        raise TimeoutError("controller discovery deadline reached")

    def current_selection(binding, ap, until):
        if binding != owner.binding or ap is not owner.ap or until > end:
            raise RuntimeError("controller belongs to a different attempt")
        owner.require_current()
        return selected

    return current_selection, end


def run(owner: ProjectionOwner, receiver, publication, guest, send_frame, start_timing, *,
        deadline, observed=None, select=ap_client_source, stream_factory=socket.socket,
        route_index=best_interface, check_ap=verify_ap_address, clock=time.monotonic,
        controller_port=19701):
    """Consume the loopback guest stream and retire both control sockets.

    Call once after the guest has browsed and the real receiver is published.
    start_timing(selected) must register cleanup with the same owner and return
    its bound AP endpoint. send_frame(frame, deadline=..., check=...) checks
    the route immediately before writing. Media survives HTTP success.
    Exceptions retire the owner. A non-200 controller reply is forwarded intact.
    """
    close_lock = threading.Lock()
    streams = [guest]

    def close_control():
        with close_lock:
            pending = streams[::-1]
            streams.clear()
        failed = False
        for stream in pending:
            try:
                stream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # A peer may already have shut down the connection.
            except Exception:
                failed = True
            try:
                stream.close()
            except Exception:
                failed = True
        if failed:
            raise RuntimeError("controller socket cleanup incomplete") from None

    def completed(value):
        if inspect.isawaitable(value):
            if inspect.iscoroutine(value):
                value.close()
            raise TypeError("controller path needs synchronous callbacks")
        return value

    def current():
        receiver.current()
        publication.current()
        return owner.current()

    def remaining(end):
        seconds = end - clock()
        if not math.isfinite(seconds) or seconds <= 0:
            raise TimeoutError("controller path deadline reached")
        return seconds

    route = None
    try:
        if (not valid_controller_port(controller_port) or not isinstance(owner, ProjectionOwner) or
                not isinstance(receiver.observer, ReceiverAdmission) or
                not receiver.observer.belongs_to(owner) or receiver.timing_tunnel or
                receiver.ap is not owner.ap or receiver.binding != owner.binding or
                publication.ap is not owner.ap or publication.binding != owner.binding or
                type(deadline) not in (float, int) or not math.isfinite(deadline) or
                not callable(send_frame) or not callable(start_timing) or
                guest.getpeername()[0] != "127.0.0.1" or guest.getsockname()[0] != "127.0.0.1"):
            raise ValueError("expected this owner's local WHPX controller path")
        owner.add_cleanup(close_control)
        end = min(deadline, current().expires_at)
        remaining(end)
        selected = select(owner.binding, owner.ap, end)
        lease = current()
        record = _endpoint(owner, selected, route_index, clock())
        end = min(end, lease.expires_at, record.expires_at)
        remaining(end)
        receiver.bind_selected(selected)
        if receiver.observer.selected is not selected:
            raise ValueError("controller selection changed")
        remaining(end)
        endpoint = completed(start_timing(selected))
        if endpoint != (owner.binding.ap_ipv4, RECEIVER_PORT):
            raise RuntimeError("clock endpoint unavailable")
        end = min(end, current().expires_at)
        remaining(end)
        with close_lock:
            if not streams or owner.stopped.is_set():
                raise RuntimeError("controller route cancelled")
            controller = stream_factory(socket.AF_INET, socket.SOCK_STREAM)
            streams.append(controller)
        controller.bind((owner.binding.ap_ipv4, 0))
        check_ap(owner.binding.ap_interface_index, owner.binding.ap_ipv4)
        # Recheck immediately before dialing. The guest never supplies an address.
        require_selected(selected, owner.binding, owner.ap, route_index=route_index, now=clock())
        end = min(end, current().expires_at)
        controller.settimeout(remaining(end))
        controller.connect((record.ipv4, record.port))
        connected = clock()
        remaining(end)
        route = SelectedController(owner.ap, current, selected, controller,
                                   connected_at=connected, check_ap=check_ap,
                                   route_index=route_index, clock=clock,
                                   controller_port=controller_port)

        def deliver(frame):
            until = min(end, connected + HANDOFF_LIFETIME, current().expires_at)
            remaining(until)
            if completed(send_frame(frame, deadline=until, check=route.require_current)) is not None:
                raise RuntimeError("unexpected controller delivery result")
            remaining(until)

        route.handoff(deliver)
        status = route.exchange(guest, deadline=end, observed=observed)
        if status != 200:
            owner.revoke()
        return status
    except TimeoutError:
        owner.revoke()
        raise TimeoutError("controller exchange outcome unknown") from None
    except Exception:
        if isinstance(owner, ProjectionOwner):
            owner.revoke()
        raise RuntimeError("controller route incomplete") from None
    finally:
        if route is not None:
            route.close()
        try:
            close_control()
        except Exception:
            if isinstance(owner, ProjectionOwner):
                owner.revoke()
            raise RuntimeError("controller cleanup incomplete") from None
        if isinstance(owner, ProjectionOwner):
            owner.controller_closed()
