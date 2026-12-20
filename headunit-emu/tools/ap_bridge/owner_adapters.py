"""In-process, owner-checked host adapters for one bounded CarPlay attempt.

Constructing these objects does not start an AP, publish DNS-SD, or contact a
phone. The caller owns the AA05/AP lease and must close the adapters in order.
"""

from __future__ import annotations

from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
import os
import threading
import time
from typing import Callable

from bridge import Bridge
from browse_controller import browse_once
from controller_gateway_proxy import ControllerGatewayProxy
from controller_handoff import OwnerLease as HandoffLease, run_attempt, send_to_wsl
from live_mdns import Feed
from publish_airplay import publish_owned_ap, verify_ap_address, verify_receiver
from selected_ap_controller import require_selected, select_current
from stock_session_observer import StockSessionObserver
from outbound_timing_relay import PhoneOutboundTimingBridge
from adapter_loop import AdapterLoop as _Loop


class SelectedMediaFlows:
    """Live RTSP and event sockets from one already selected AP peer.

    The readiness OPTIONS probe runs before selection and is never counted.
    Bridge invokes opened only after its source check and upstream dial.
    """

    class _Port:
        def __init__(self, group, name):
            self.group, self.name = group, name

        def opened(self, token):
            self.group.opened(self.name, token)

        def ended(self, token):
            self.group.ended(self.name, token)

    def __init__(self, selected):
        self.selected = selected
        self._lock = threading.Lock()
        self._live = {"rtsp": set(), "event": set()}
        self._armed = False
        self._lost = None
        self.rtsp = self._Port(self, "rtsp")
        self.event = self._Port(self, "event")

    def opened(self, name, token):
        if self.selected() is None:
            return  # pre-selection readiness probe
        with self._lock:
            self._live[name].add(token)

    def ended(self, name, token):
        callback = None
        with self._lock:
            self._live[name].discard(token)
            if self._armed and not all(self._live.values()):
                self._armed = False
                callback = self._lost
        if callback is not None:
            callback()

    def arm(self, lost):
        if not callable(lost) or self.selected() is None:
            raise RuntimeError("selected media flow is unavailable")
        with self._lock:
            if self._armed or not all(self._live.values()):
                raise RuntimeError("selected RTSP and event flows are not live")
            self._lost = lost
            self._armed = True

    def current(self):
        with self._lock:
            return self._armed and all(self._live.values())


class ReceiverAdapter(AbstractContextManager):
    """Bind owned AP control and event ports to stock QEMU host forwards."""

    def __init__(self, binding, ap, read_owner: Callable, *,
                 bridge_factory=Bridge, probe=verify_receiver, observer=None,
                 timing_tunnel=False, timing_factory=PhoneOutboundTimingBridge):
        self.binding, self.ap, self.read_owner = binding, ap, read_owner
        self.bridge_factory, self.probe = bridge_factory, probe
        self.observer = observer
        self.media_flows = SelectedMediaFlows(lambda: self.observer.selected) if observer else None
        self.timing_tunnel = timing_tunnel
        self.timing_factory = timing_factory
        self.loop = None
        self.bridge = None
        self.event_bridge = None
        self.screen_bridge = None
        self.timing_bridge = None
        self.event_accepts = 0
        self.screen_accepts = 0

    def _event_traffic(self, _peer, _upstream):
        # The counter records a dial attempt without retaining its peer or bytes.
        self._require_selected_peer(_peer)
        self.event_accepts += 1
        return None

    def _screen_traffic(self, _peer, _upstream):
        self._require_selected_peer(_peer)
        self.screen_accepts += 1
        return None

    def _require_selected_peer(self, peer):
        if self.observer is None:
            return
        selected = self.observer.selected
        if (selected is None or not isinstance(peer, tuple) or len(peer) < 2 or
                peer[0] != selected.record.ipv4):
            raise RuntimeError("receiver side port peer differs from selected phone")

    def _guard(self):
        if self.read_owner().binding != self.binding:
            raise RuntimeError("receiver owner changed")
        self.ap.require_binding(self.binding)

    def __enter__(self):
        self._guard()
        self.loop = _Loop()
        options = {"max_clients": 2, "accept_guard": self._guard}
        if self.observer is not None:
            options["traffic_factory"] = self.observer.receiver_traffic
            options["flow_lifecycle"] = self.media_flows.rtsp
        self.bridge = self.bridge_factory((self.binding.ap_ipv4, 7000),
                                          ("127.0.0.1", 17081), **options)
        try:
            bound = self.loop.call(self.bridge.start())
            if bound != (self.binding.ap_ipv4, 7000):
                raise RuntimeError("receiver bound a different AP endpoint")
            self.event_bridge = self.bridge_factory(
                (self.binding.ap_ipv4, 5001), ("127.0.0.1", 17082),
                max_clients=2, accept_guard=self._guard,
                traffic_factory=self._event_traffic,
                **({"flow_lifecycle": self.media_flows.event} if self.media_flows else {}))
            event_bound = self.loop.call(self.event_bridge.start())
            if event_bound != (self.binding.ap_ipv4, 5001):
                raise RuntimeError("event bridge bound a different AP endpoint")
            self.screen_bridge = self.bridge_factory(
                (self.binding.ap_ipv4, 6030), ("127.0.0.1", 17083),
                max_clients=2, accept_guard=self._guard,
                traffic_factory=self._screen_traffic)
            screen_bound = self.loop.call(self.screen_bridge.start())
            if screen_bound != (self.binding.ap_ipv4, 6030):
                raise RuntimeError("screen bridge bound a different AP endpoint")
            # Stock carplayd startup varies across QEMU boots. The phone is
            # already authenticated here, so allow the same 45-second bound
            # as the guest's receiver readiness probe without delaying the
            # guest's pre-phone serial-owner clock.
            until = time.monotonic() + 45
            while True:
                self._guard()
                try:
                    self.probe(*bound)
                    break
                except (OSError, RuntimeError) as exc:
                    if time.monotonic() >= until:
                        raise RuntimeError("stock receiver did not answer AP bridge") from exc
                    time.sleep(min(0.25, max(0.0, until-time.monotonic())))
            self._guard()
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        try:
            if self.loop is not None:
                shutdown_error = None
                if self.timing_bridge is not None:
                    try:
                        self.loop.call(self.timing_bridge.shutdown())
                    except BaseException as exc:
                        shutdown_error = exc
                for bridge in (self.screen_bridge, self.event_bridge, self.bridge):
                    if bridge is not None:
                        try:
                            self.loop.call(bridge.shutdown())
                        except BaseException as exc:
                            if shutdown_error is None:
                                shutdown_error = exc
                if shutdown_error is not None:
                    raise shutdown_error
        finally:
            if self.event_bridge is not None:
                print(f"GR86 event bridge accepted={self.event_accepts} "
                      f"upstream_connected={self.event_bridge.connected_count}",
                      flush=True)
            if self.screen_bridge is not None:
                print(f"GR86 screen bridge accepted={self.screen_accepts} "
                      f"upstream_connected={self.screen_bridge.connected_count}",
                      flush=True)
            if self.timing_bridge is not None:
                print(f"GR86 timing bridge guest_requests={self.timing_bridge.count_guest} "
                      f"phone_replies={self.timing_bridge.count_phone_reply} "
                      f"guest_replies={self.timing_bridge.count_phone}", flush=True)
            if self.loop is not None:
                self.loop.close()
                self.loop = None
            self.bridge = None
            self.event_bridge = None
            self.screen_bridge = None
            self.timing_bridge = None

    def current(self):
        self._guard()
        if (self.bridge is None or self.bridge.server is None or
                self.event_bridge is None or self.event_bridge.server is None or
                self.screen_bridge is None or self.screen_bridge.server is None or
                self.loop is None):
            raise RuntimeError("receiver bridge is no longer active")

    def bind_selected(self, selected):
        self.current()
        if self.observer is None:
            raise RuntimeError("receiver has no owner-bound session observer")
        self.observer.bind_selected(selected)
        if self.timing_tunnel:
            if self.timing_bridge is not None:
                raise RuntimeError("timing tunnel already selected")
            self.timing_bridge = self.timing_factory(
                (self.binding.ap_ipv4, 6020), ("127.0.0.1", 17086),
                peer_ip=selected.record.ipv4, accept_guard=self._guard)
            bound = self.loop.call(self.timing_bridge.start())
            if bound != (self.binding.ap_ipv4, 6020):
                raise RuntimeError("timing bridge bound a different AP endpoint")


class AirplayAdapter(AbstractContextManager):
    """Publish fresh A14 AirPlay only while the same owner and AP are live."""

    def __init__(self, binding, ap, read_owner: Callable, capture: Path,
                 host_name: str, deadline: float, *, feed_factory=Feed,
                 publisher=publish_owned_ap):
        self.binding, self.ap, self.read_owner = binding, ap, read_owner
        self.capture, self.host_name, self.deadline = capture, host_name, deadline
        self.feed_factory, self.publisher = feed_factory, publisher
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.done = threading.Event()
        self.error = None
        self.thread = None

    def _guard(self):
        if self.read_owner().binding != self.binding:
            raise RuntimeError("AirPlay owner changed")
        self.ap.require_binding(self.binding)

    def __enter__(self):
        self._guard()
        feed = self.feed_factory(self.capture)

        def worker():
            try:
                self.publisher(self.ap, feed, self.host_name, self.deadline,
                               stop_event=self.stop, on_registered=self.ready.set)
            except BaseException as exc:
                self.error = exc
                print(f"GR86 AirPlay publisher error_type={type(exc).__name__}",
                      flush=True)
            finally:
                self.done.set()

        self.thread = threading.Thread(target=worker, daemon=True)
        self.thread.start()
        until = min(self.deadline, time.monotonic() + 20)
        try:
            while not self.ready.is_set():
                self._guard()
                if self.done.is_set() or time.monotonic() >= until:
                    raise RuntimeError("AirPlay registration did not become ready") from self.error
                self.ready.wait(0.1)
            self._guard()
            if self.done.is_set():
                raise RuntimeError("AirPlay registration ended before use") from self.error
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        self.stop.set()
        if self.thread is not None:
            self.thread.join(timeout=8)
            if self.thread.is_alive():
                raise RuntimeError("AirPlay publisher did not stop")
            self.thread = None

    def current(self):
        self._guard()
        if not self.ready.is_set() or self.done.is_set():
            raise RuntimeError("AirPlay publication is no longer active") from self.error


@dataclass(frozen=True)
class ControllerEndpoints:
    windows_bind_ipv4: str
    windows_bind_port: int
    qemu_inlet_socket: str
    wsl_writer_path: str
    wsl_distro: str = "Ubuntu"


class ControllerAdapter(AbstractContextManager):
    """Browse one selected controller, measure its route, then inject once."""

    def __init__(self, binding, ap, read_lease: Callable, endpoints: ControllerEndpoints,
                 *, browse=browse_once, proxy_factory=ControllerGatewayProxy,
                 handoff=run_attempt, inlet=send_to_wsl,
                 check_ap=verify_ap_address, selected_check=require_selected,
                 observer=None):
        self.binding, self.ap, self.read_lease = binding, ap, read_lease
        self.endpoints = endpoints
        self.browse, self.proxy_factory = browse, proxy_factory
        self.handoff, self.inlet, self.check_ap = handoff, inlet, check_ap
        self.selected_check = selected_check
        self.observer = observer
        self.loop = None
        self.proxy = None

    def _lease(self):
        lease = self.read_lease()
        if lease.binding != self.binding:
            raise RuntimeError("controller owner changed")
        self.ap.require_binding(self.binding)
        return lease

    def __enter__(self):
        self._lease()
        return self

    def browse_measure_inject(self, deadline: float, selected=None):
        lease = self._lease()
        duration = max(1, min(20, int(deadline - time.monotonic())))
        if selected is None:
            # Fixture compatibility. Live launch uses the one selected record.
            record = self.browse(self.binding.ap_interface_index,
                                 self.binding.ap_ipv4, duration,
                                 owner=self.binding, check_owned_ap=self._lease)
        else:
            record = self.selected_check(selected, self.binding, self.ap)
        self._lease()
        e = self.endpoints
        proxy_options = {}
        if self.observer is not None:
            proxy_options["traffic_factory"] = self.observer.controller_traffic
        self.proxy = self.proxy_factory(
            self.binding, record, (e.windows_bind_ipv4, e.windows_bind_port),
            read_owner=lambda: self._lease().binding, owned_ap=self.ap,
            require_aa05=lambda _binding: self._lease(), **proxy_options)
        self.loop = _Loop()
        self.loop.call(self.proxy.start_windows())
        try:
            self.proxy.start_wsl(distro=e.wsl_distro,
                                 duration=max(1, min(120, int(deadline-time.monotonic()))))
            route = self.loop.call(self.proxy.measure(distro=e.wsl_distro))
            self._lease()
            if selected is not None:
                self.selected_check(selected, self.binding, self.ap)
            def send_inlet(frame):
                if self.observer is not None:
                    self.proxy.require_route(self.binding, route)
                    self.observer.arm_controller(route)
                self.inlet(frame, distro=e.wsl_distro,
                           writer=e.wsl_writer_path,
                           qemu_socket=e.qemu_inlet_socket)

            self.handoff(
                lambda: HandoffLease(self._lease().binding, lease.issued_at,
                                      lease.expires_at),
                lambda: route,
                lambda *_a, **_kw: (self.selected_check(selected, self.binding, self.ap)
                                    if selected is not None else record),
                self.check_ap, duration=1,
                send=send_inlet,
                owned_ap=self.ap,
                require_aa05_proxy=lambda owner, measured:
                    self.proxy.require_route(owner, measured))
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        try:
            if self.loop is not None and self.proxy is not None:
                self.loop.call(self.proxy.close())
        finally:
            if self.loop is not None:
                self.loop.close()
                self.loop = None
            self.proxy = None


def receiver_factory(binding, ap, session):
    """The session's bind_owner() must retain the one LiveOwner instance."""
    observer = StockSessionObserver(binding, ap, session.owner.current,
                                    capture=Path(session.airplay_capture_path),
                                    guest_console=Path(session.endpoints.directory) / "console")
    session.install_stock_observer(observer)
    return ReceiverAdapter(binding, ap, session.owner.current, observer=observer,
                           timing_tunnel=os.environ.get("GR86_TIMING_TUNNEL") == "1")


def airplay_factory(binding, ap, session):
    owner = session.owner
    return AirplayAdapter(binding, ap, owner.current,
                          Path(session.airplay_capture_path),
                          session.airplay_host_name,
                          owner.current().expires_at,
                          feed_factory=lambda _path: session.airplay_feed)


def controller_factory(binding, ap, session):
    return ControllerAdapter(binding, ap, session.owner.current,
                             session.controller_endpoints,
                             observer=session.stock_observer)


def ap_client_source(binding, ap, deadline, *, check_current=None):
    """Select one AP-scoped controller before measured TCP/injection."""
    return select_current(binding, ap, deadline, check_current=check_current)
