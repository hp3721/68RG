"""The paired guest's receiver ports. No phone, radio or AP startup.

The QEMU pair can boot and wait without a session. Only the caller of
project() can supply an approved AP owner. The opt-in loopback check uses
another entry point and cannot be promoted into a live projection boot.
"""
from __future__ import annotations

from contextlib import ExitStack
import inspect
import math
import os
from pathlib import Path
import re
from select import select
import socket
import threading
import time

from a14_controller_witness import ControllerWitness
from a14_loopback_owner import require_peer
from a14_media_ports import add_controller_ports, attach_media_ports
from a14_projection_inlet import ProjectionInlet, refresh_idle
from a14_projection_link import GUEST, HOST
from a14_projection_owner import ProjectionOwner, ReceiverAdmission
from a14_receiver_feed import ReceiverFeed

_NETWORK = b"GR86_RECEIVER_NETWORK scope=virtual mode=paired"
_SERVICE = re.compile(
    rb"GR86_PHONE_SERVICES t=([0-9]{1,10}) hydra=[01] ptap=[01] aaam_listen=(?:unknown|[0-9]+) "
    rb"control_listen=(?:unknown|[0-9]+) control_accepted=(unknown|[0-9]+) "
    rb"tcp7000_v4=(unknown|[0-9]+) tcp7000_v6=(?:unknown|[0-9]+) owner=unknown client=unknown")
_LINK = re.compile(rb"GR86_PROJECTION t=([0-9]{1,10}) factory=1 projection=1 distinct=1 uart=[01]")
_ROUTE = re.compile(rb"GR86_ROUTE t=([0-9]{1,10}) mdns=1 local=1 default=0")
_INDEX = re.compile(rb"GR86_RECEIVER_IFACE t=([0-9]{1,10}) ifindex=(unknown|[1-9][0-9]{0,9})")
_LIFETIME = re.compile(rb"GR86_IAP_LIFETIME ordinal=([1-9][0-9]{0,19}) state=(matched|drained)")
_CLIENT = re.compile(rb"GR86_IAP_CLIENT t=[0-9]{1,10} state=([a-z_]+)")
_RX_KEYS = ("create", "setup", "start", "teardown", "screen_setup",
            "screen_start", "screen_stop", "disable_bt", "session_start",
            "session_end", "disconnect", "indication", "watchdog")
_RX = re.compile(rb"GR86_RX_ENTRIES ms=([0-9]{1,15})" + b"".join(
    b" " + key.encode("ascii") + rb"=([0-9]{1,10})" for key in _RX_KEYS))
# gr86-state.timer uses OnUnitActiveSec=30s, AccuracySec=1s. Never
# continue a phone session through two missing status reports.
_MAX_SAMPLE_AGE = 2 * (30 + 1)


class GuestReady:
    """Use only complete status lines from this boot. Never persist the serial data."""

    def __init__(self):
        self.network = self.control = self.listener = False
        self._carry = b""
        self._long = False
        self._service_at = self._link_at = self._route_at = None
        self.interface = None
        self.lost = False
        self.drained = 0
        self._matched = self._client_ready = False
        self.rx = None
        self.rx_lost = False

    def _lifetime(self, line):
        # The relay closes independently of the telephone and stock broker.
        # Only a complete pair from this boot can release the next attempt.
        if self.drained is None:
            return
        match = _LIFETIME.fullmatch(line)
        if (not match or int(match[1]) != self.drained + 1 or
                int(match[1]) > 0xffffffffffffffff or
                (match[2] == b"matched") == self._matched):
            self.drained = None
            return
        self._matched = match[2] == b"matched"
        if not self._matched:
            self.drained += 1

    def _interface(self, match):
        # The appended observer closes each snapshot. Mixed rounds, clock
        # reversal or an interface replacement cannot renew the old value.
        at, number = match.groups()
        old = self.interface
        ok = (self.available and at == self._service_at == self._link_at == self._route_at
              and number.isdigit() and 0 < int(number) <= 0xffffffff)
        if ok and old is not None:
            ok = old[0] == int(number) and int(at) > old[1]
        if not ok:
            self.lost |= old is not None
        elif not self.lost:
            self.interface = (int(number), int(at), time.monotonic())
        self._service_at = self._link_at = self._route_at = None

    def update(self, block):
        data = self._carry + block
        lines = data.split(b"\n")
        tail = lines.pop()
        for line in lines:
            if not self._long and len(line) <= 512:
                line = line.rstrip(b"\r")
                if line == _NETWORK:
                    self.network = True
                elif match := _SERVICE.fullmatch(line):
                    self._service_at = match[1]
                    self.control, self.listener = (
                        field.isdigit() and int(field) > 0 for field in match.groups()[1:])
                elif match := _LINK.fullmatch(line):
                    self._link_at = match[1]
                elif match := _ROUTE.fullmatch(line):
                    self._route_at = match[1]
                elif match := _INDEX.fullmatch(line):
                    self._interface(match)
                elif line.startswith(b"GR86_RECEIVER_IFACE ") and self.interface is not None:
                    self.lost = True
                elif line.startswith(b"GR86_IAP_LIFETIME "):
                    self._lifetime(line)
                elif match := _CLIENT.fullmatch(line):
                    if match[1] == b"ready":
                        if self._client_ready or self._matched or self.drained:
                            self.drained = None
                        self._client_ready = True
                    elif match[1].endswith(b"_unknown") or match[1] == b"closed":
                        self.drained = None
                elif match := _RX.fullmatch(line):
                    values = tuple(int(value) for value in match.groups())
                    if (any(value > 0xffffffff for value in values[1:]) or
                            self.rx is not None and
                            (values[0] <= self.rx[0] or
                             any(a < b for a, b in zip(values[1:], self.rx[1:])))):
                        self.rx_lost = True
                    elif not self.rx_lost:
                        self.rx = values
                elif line.startswith(b"GR86_RX_ENTRIES "):
                    self.rx_lost = True
            elif line.startswith(b"GR86_IAP_LIFETIME "):
                self.drained = None
            elif line.startswith(b"GR86_RX_ENTRIES "):
                self.rx_lost = True
            self._long = False
        self._long |= len(tail) > 512
        if self._long and tail.startswith(b"GR86_IAP_LIFETIME "):
            self.drained = None
        if self._long and tail.startswith(b"GR86_RX_ENTRIES "):
            self.rx_lost = True
        self._carry = b"" if self._long else tail

    @property
    def available(self):
        return self.network and self.control and self.listener


def _listener():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.25)
        return listener
    except BaseException:
        listener.close()
        raise


def _retire(stream):
    if stream is not None:
        try:
            stream.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        stream.close()


class PairedReceiver:
    """One stream transfer per boot. A drained pre-transfer attempt can retry."""
    media_check = True  # enable counter-only MediaWitness on BootFeed
    announcement = None

    def __init__(self, run):
        self.witness = ControllerWitness()
        self.receiver_feed = ReceiverFeed()
        self.serial = run / "linux-serial.log"
        self._guard = threading.Lock()
        self._stop = threading.Event()
        self._changed = threading.Event()
        self.ready = threading.Event()
        self._browse = False
        self._sample = None
        self._rx = None
        self._rx_lost = False
        self._drained = 0
        self._drain_changed = threading.Event()
        self._attached = self._claimed = False
        self._linux = self._docker = None
        self._listeners = []
        self._inlet = self._control = self._clock = self._owner = self._worker = None
        self._writer = None
        self._media_trace = None
        self.on_projection_step = None
        try:
            for _ in range(2):
                self._listeners.append(_listener())
        except BaseException:
            self.close()
            raise

    def attach(self, args, *, feed_port, uart_port, factory_port):
        if self._attached or self._stop.is_set():
            raise RuntimeError("receiver already attached")
        inlet, controller = (x.getsockname()[1] for x in self._listeners)
        attach_media_ports(args, feed_port=feed_port, uart_port=uart_port,
                           reserved_ports=(factory_port, inlet, controller))
        add_controller_ports(args, inlet=inlet, controller=controller)
        self._attached = True

    def connect(self, linux, docker, until):
        if not self._attached or self._worker is not None or self._stop.is_set():
            raise RuntimeError("unexpected projection launch order")
        if type(until) not in (float, int) or not math.isfinite(until):
            raise ValueError("bounded boot deadline required")
        self._until = until
        for key, listener in zip(("_inlet", "_control"), self._listeners):
            while (not self._stop.is_set() and linux.poll() is None and
                   docker.poll() is None and time.monotonic() < until):
                try:
                    stream, peer = listener.accept()
                except socket.timeout:
                    continue
                if peer[0] != "127.0.0.1":
                    stream.close()
                    raise RuntimeError("non-local guest connection")
                try:
                    require_peer(stream, linux)
                    stream.settimeout(None)
                except BaseException:
                    stream.close()
                    raise
                with self._guard:
                    if self._stop.is_set():
                        stream.close()
                        raise RuntimeError("paired receiver stopped")
                    setattr(self, key, stream)
                break
            listener.close()
            if getattr(self, key) is None:
                raise RuntimeError("paired media stream unavailable")
        # BootFeed.connect must run before any wait for a browse or advertisement.
        with self._guard:
            if self._stop.is_set():
                raise RuntimeError("paired receiver stopped")
            self._linux, self._docker = linux, docker
            self._worker = threading.Thread(target=self._watch, args=(linux, docker),
                                            name="paired-receiver", daemon=True)
            self._worker.start()

    def observed(self, counts):
        self._browse |= counts["controller_questions"] > 0
        self._changed.set()

    def observe_media_flag(self, event):
        # Exclude the local OPTIONS probes used before controller selection.
        # No I/O, packet logging, or changes to relay lifetime here.
        trace = self._media_trace
        if trace is not None:
            trace.mark(event)

    def connected_udp(self, frame):
        clock, owner = self._clock, self._owner
        if (clock is not None and owner is not None and not owner.stopped.is_set()
                and not self._stop.is_set()):
            clock.submit(frame)

    def _refresh(self):
        # Before handoff the guest inlet belongs to this boot. During media
        # only its single writer may send, to avoid splitting a clock reply.
        with self._guard:
            if self._stop.is_set() or not self.ready.is_set():
                return
            if self._claimed:
                writer = self._writer
                if writer is None or self._owner is None or self._owner.stopped.is_set():
                    return
            else:
                if not self._idle_locked():
                    return
                refresh_idle(self._inlet)
                writer = None
        if writer is not None and not writer.refresh():
            return
        print("GR86_PAIRED_RECEIVER refresh=requested", flush=True)

    def _watch(self, linux, docker):
        signals, offset = GuestReady(), 0
        source = None
        try:
            while (not self._stop.is_set() and time.monotonic() < self._until
                   and linux.poll() is None and docker.poll() is None):
                self._changed.clear()
                try:
                    with self.serial.open("rb") as f:
                        # In-memory test streams have no filesystem identity.
                        if isinstance(self.serial, Path):
                            stat = os.fstat(f.fileno())
                            identity = (stat.st_dev, stat.st_ino)
                            if stat.st_size < offset or source not in (None, identity):
                                break
                            source = identity
                        f.seek(offset)
                        block = f.read(65536)
                        offset = f.tell()
                except FileNotFoundError:
                    if offset:
                        break
                    block = b""
                signals.update(block)
                # A later sample may already revoke the one at the end of
                # this block. Do not signal readiness until caught up.
                if len(block) == 65536:
                    continue
                state = self.receiver_feed.status()
                if (state == "withdrawn" or self._stop.is_set() or signals.lost
                        or time.monotonic() >= self._until):
                    break
                self._sample = signals.interface
                self._rx = signals.rx
                self._rx_lost = signals.rx_lost
                if self._drained != signals.drained:
                    self._drained = signals.drained
                    self._drain_changed.set()
                if self._sample and time.monotonic() - self._sample[2] >= _MAX_SAMPLE_AGE:
                    break
                if signals.available and self._sample is not None and self._browse and state == "ready":
                    with self._guard:
                        if self._stop.is_set():
                            break
                        if not self.ready.is_set():
                            print("GR86_PAIRED_RECEIVER ready=1", flush=True)
                            self.ready.set()
                    if self.receiver_feed.refresh_due() is True:
                        try:
                            self._refresh()
                        except (OSError, RuntimeError, ValueError):
                            print("GR86_PAIRED_RECEIVER refresh=unconfirmed", flush=True)
                            break
                elif self.ready.is_set():
                    break
                wait = self.receiver_feed.refresh_delay(0.2) if self.ready.is_set() else 0.2
                self._changed.wait(wait)
        except OSError:
            print("GR86_PAIRED_RECEIVER serial_unknown=1", flush=True)
        finally:
            self._stop.set()
            self._drain_changed.set()
            with self._guard:
                self.ready.clear()
                owner = self._owner
            if owner is not None:
                owner.revoke()
            self._changed.set()

    def read_guest_network(self):
        """LiveOwner input. This is a Linux ifindex, independent of Windows."""
        sample = self._sample
        if (not self.ready.is_set() or self._stop.is_set() or sample is None or
                self.receiver_feed.status() != "ready" or self._stop.is_set() or
                not 0 <= time.monotonic() - sample[2] < _MAX_SAMPLE_AGE or
                time.monotonic() >= self._until):
            raise RuntimeError("current projection interface unavailable")
        return sample[0], GUEST, HOST

    def receiver_entries(self):
        """Cumulative stock entry counts for diagnosis, never peer authorization."""
        if self._stop.is_set() or self._rx_lost or self._rx is None:
            raise RuntimeError("stock receiver counters unavailable")
        return dict(zip(_RX_KEYS, self._rx[1:]))

    def network_for(self, linux):
        """Only a driver attached to this running Linux process may use its NIC."""
        def require_pair():
            if (linux is None or linux is not self._linux or linux.poll() is not None
                    or self._docker is None or self._docker.poll() is not None
                    or self._stop.is_set() or time.monotonic() >= self._until):
                raise RuntimeError("paired boot no longer current")
        require_pair()
        network = self.read_guest_network()
        require_pair()
        return network

    def _idle_locked(self):
        if (self._claimed or self._stop.is_set() or not self.ready.is_set()
                or self._inlet is None or self._control is None):
            return False
        try:
            # Before selection neither stream should have input. Pending data,
            # EOF or a socket error cannot be carried into another attempt.
            streams = (self._inlet, self._control)
            if any(select(streams, (), streams, 0)):
                return False
            self.network_for(self._linux)
        except (OSError, RuntimeError, ValueError):
            return False
        return True

    def available(self) -> bool:
        """A live unreserved pair, as a snapshot only. Never grants ownership."""
        with self._guard:
            return self._owner is None and self._idle_locked()

    def wait_for_drain(self, ordinal, cancelled):
        """Check guest retirement outside the DLC lock, after its transport ACK."""
        if type(ordinal) is not int or ordinal < 1:
            raise ValueError("missing attempt number")
        while not cancelled() and self.available():
            self._drain_changed.clear()
            observed = self._drained
            if observed is None or observed > ordinal:
                return False
            if observed == ordinal:
                return True
            remaining = self._until - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("guest retirement unknown")
            # The event signals actual progress. Wake for cancellation too.
            self._drain_changed.wait(min(remaining, 0.25))
        return False

    def _reserve(self, owner, deadline):
        if type(deadline) not in (float, int) or not math.isfinite(deadline):
            raise ValueError("bounded projection deadline required")
        while not self._stop.is_set():
            owner.require_current()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("receiver readiness unknown")
            if self.ready.wait(min(0.2, remaining)):
                owner.require_current()
                break
        with self._guard:
            if (self._owner is not None or not self._idle_locked() or owner.stopped.is_set()
                    or time.monotonic() >= deadline):
                raise RuntimeError("no available paired receiver")
            self._owner = owner

    def _transfer(self, owner, deadline):
        owner.require_current()
        with self._guard:
            if (self._owner is not owner or not self._idle_locked() or owner.stopped.is_set()
                    or time.monotonic() >= deadline):
                raise RuntimeError("paired receiver reservation lost")
            self._claimed = True
            inlet, control = self._inlet, self._control
            self._inlet = self._control = None
        try:
            writer = ProjectionInlet(owner, inlet)
            with self._guard:
                if self._stop.is_set() or self._owner is not owner:
                    owner.revoke()
                    raise RuntimeError("paired receiver stopped")
                self._writer = writer
            return writer, control
        except BaseException:
            _retire(control)
            raise

    def claim(self, owner, *, deadline):
        """Immediate single-use transfer for the separate loopback check."""
        self._reserve(owner, deadline)
        return self._transfer(owner, deadline)

    def project(self, owner: ProjectionOwner, *, host_name, deadline, publish_network,
                on_controller_ok=None, trace=None):
        """Run on the approved worker. publish_network must verify the guest ACK.

        The parent serializes attempts through AP teardown. Only a fresh owner
        may retry, and only while the boot's two streams are still unused.
        """
        from a14_controller_route import discover, run
        from a14_owner_clock import OwnerClock
        from owner_adapters import AirplayAdapter, ReceiverAdapter

        if (not isinstance(owner, ProjectionOwner) or not callable(publish_network) or
                (on_controller_ok is not None and not callable(on_controller_ok))):
            raise ValueError("an approved owner and phone handoff are required")
        control = clock = inlet = None
        reserved = False
        rollback_clean = True

        def mark(event):
            if trace is not None:
                trace.mark(event)

        def enter(adapter, worker):
            nonlocal rollback_clean
            try:
                adapter.__enter__()
            except BaseException:
                # A failed enter normally unwinds itself. Refuse another
                # attempt if it left an unregistered loop or thread behind.
                rollback_clean = getattr(adapter, worker, adapter) is None
                raise
            try:
                owner.add_cleanup(lambda: adapter.__exit__(None, None, None))
            except BaseException:
                rollback_clean = False
                adapter.__exit__(None, None, None)
                rollback_clean = True
                raise
            return adapter

        try:
            if type(deadline) not in (float, int) or not math.isfinite(deadline):
                raise ValueError("invalid session deadline")
            end = min(deadline, owner.current().expires_at)
            self._reserve(owner, end)
            reserved = True
            # Receiver probes use the owner reader even before publication.
            # Arm the earlier boot/request cutoff for that entire interval.
            end = owner.current(deadline=min(end, self._until)).expires_at
            binding = owner.binding
            if self.read_guest_network() != (binding.guest_interface_index, binding.guest_ipv4,
                                              binding.gateway_ipv4):
                raise RuntimeError("scope differs from current projection NIC")
            receiver = enter(ReceiverAdapter(owner.binding, owner.ap, owner.current,
                                              observer=ReceiverAdmission(owner), timing_tunnel=False),
                             "loop")
            publisher = enter(AirplayAdapter(owner.binding, owner.ap, owner.current, None,
                                             host_name, end, feed_factory=self.receiver_feed.factory),
                              "thread")
            # Offer the network to the phone only after publication. Never
            # select a controller until this particular handoff completes.
            receiver.current()
            publisher.current()
            owner.require_current()
            if time.monotonic() >= end:
                raise TimeoutError("wireless session deadline reached")
            print("GR86_PAIRED_RECEIVER published=1", flush=True)
            if self.on_projection_step is not None:
                self.on_projection_step("published")
            completed = publish_network(owner.binding, end)
            if completed is not None:
                if inspect.iscoroutine(completed):
                    completed.close()
                raise RuntimeError("expected a synchronous phone handoff")
            receiver.current()
            publisher.current()
            owner.require_current()
            if time.monotonic() >= end:
                raise TimeoutError("phone handoff result unknown")
            print("GR86_PAIRED_RECEIVER guest_wifi_ack=1", flush=True)
            # The guest ACK proves local delivery only. The iPhone may still
            # be joining. Keep both streams untouched until discovery succeeds.
            print("GR86_PAIRED_RECEIVER controller_browse=started", flush=True)
            if self.on_projection_step is not None:
                self.on_projection_step("controller_browse")
            try:
                selector, route_end = discover(owner, end)
                receiver.current()
                publisher.current()
                route_end = min(route_end, owner.current().expires_at, end)
                if time.monotonic() >= route_end:
                    raise TimeoutError("controller selection expired")
            except TimeoutError:
                print("GR86_PAIRED_RECEIVER controller_browse=timeout_unknown", flush=True)
                raise
            except Exception:
                print("GR86_PAIRED_RECEIVER controller_browse=unconfirmed", flush=True)
                raise
            print("GR86_PAIRED_RECEIVER controller_browse=selected", flush=True)
            if self.on_projection_step is not None:
                self.on_projection_step("controller_selected")
            inlet, control = self._transfer(owner, route_end)
            baseline = self.receiver_entries() if on_controller_ok is not None else None
            self._media_trace = trace
            clock = self._clock = OwnerClock(owner, receiver, inlet.send_clock)
            self.witness.arm()
            guest, control = control, None  # run consumes the control stream even on error.
            result = None
            try:
                result = run(owner, receiver, publisher, guest, inlet.send_controller,
                             clock.start, deadline=route_end, select=selector)
            finally:
                status = result if type(result) is int and 100 <= result <= 599 else "unknown"
                print(f"GR86_PAIRED_RECEIVER controller_http={status}", flush=True)
            if status == 200:
                mark("controller_ok")
                receiver.observer.controller_accepted()
                if on_controller_ok is not None:
                    on_controller_ok(receiver, baseline)
                if self.on_projection_step is not None:
                    # The HTTP reply precedes the media wait. A 200 is not a video frame.
                    self.on_projection_step("controller_accepted")
            while result == 200 and not owner.stopped.is_set() and time.monotonic() < end:
                check = "receiver_check"
                try:
                    receiver.current()
                    check = "publisher_check"
                    publisher.current()
                    if self._stop.is_set() or self.receiver_feed.status() != "ready":
                        break
                    check = "selection_check"
                    if receiver.observer.selected is None:
                        mark(check)
                        break
                except Exception:
                    mark(check)
                    raise
                if time.monotonic() >= end:
                    break
                owner.stopped.wait(min(0.2, max(0.0, end - time.monotonic())))
            if result == 200:
                mark("media_wait_ended")
            return result
        finally:
            if reserved:
                self._clock = None
                if trace is not None:
                    if self._stop.is_set():
                        mark("receiver_stopped")
                    try:
                        if self.receiver_feed.status() != "ready":
                            mark("advertisement_lost")
                    except Exception:
                        pass  # Keep the original error and finish cleanup.
                    if time.monotonic() >= end:
                        mark("deadline")
                    mark("cleanup_started")
            owner.revoke()
            try:
                _retire(control)
            finally:
                if reserved:
                    # Never hold the receiver lock while adapters drain. The
                    # boot feed is borrowed and stays subject to its original
                    # identity, withdrawal and expiry checks across retries.
                    clean = owner.close()
                    self._media_trace = None
                    if trace is not None:
                        trace.counters(clock, inlet)
                    with self._guard:
                        retry = (clean and rollback_clean and self._owner is owner
                                 and self._idle_locked())
                        if retry:
                            self._owner = None
                    print(f"GR86_PAIRED_RECEIVER ended=1 retryable={int(retry)}", flush=True)
                    if not clean:
                        raise RuntimeError("receiver cleanup incomplete")

    def close(self):
        self._stop.set()
        self._drain_changed.set()
        self._changed.set()
        with self._guard:
            self.ready.clear()
            inlet, control, owner = self._inlet, self._control, self._owner
            self._inlet = self._control = self._owner = None
            self._writer = None

        def drain_owner():
            if not owner.close():
                raise RuntimeError("receiver cleanup incomplete")

        # A single failed close must not strand other streams or their owner.
        with ExitStack() as closing:
            if owner is not None:
                closing.callback(drain_owner)
            if (self._worker is not None and self._worker is not threading.current_thread()
                    and self._worker.is_alive()):
                closing.callback(self._worker.join, 2)
            closing.callback(_retire, inlet)
            closing.callback(_retire, control)
            for listener in self._listeners:
                closing.callback(listener.close)
            closing.callback(self.receiver_feed.close)
            if owner is not None:
                owner.revoke()
