"""One synchronous A14 timing adapter for an already selected AP receiver."""
from __future__ import annotations

import asyncio
import inspect
import threading

from a14_projection_link import GUEST, HOST
from a14_projection_owner import ProjectionOwner, ReceiverAdmission
from a14_timing_link import RECEIVER_PORT, TimingLink, TimingSession
from adapter_loop import AdapterLoop
from controller_answer import usable_ipv4
from outbound_timing_relay import PhoneOutboundTimingBridge


class OwnerClock:
    """Own only the timing loop and AP socket. The receiver loop is borrowed.

    emit(frame) must enqueue synchronously without waiting. The bridge checks
    admission on its own thread before each send and reply. The mirror never
    waits for a lease reader, routing check, bind or shutdown.
    """

    def __init__(self, owner: ProjectionOwner, receiver, emit):
        if (not isinstance(owner, ProjectionOwner) or not callable(emit) or
                inspect.iscoroutinefunction(emit) or inspect.iscoroutinefunction(emit.__call__)):
            raise TypeError("expected a projection owner and synchronous clock sink")
        self._owner, self._receiver, self._emit = owner, receiver, emit
        self._gate = threading.Lock()
        self._stopping = threading.Event()
        self._cleanup_failed = False
        self._loop = self._session = self._selected = None
        self._ingress = TimingLink()
        # Never hold the lifecycle gate while taking a snapshot. Shutdown can
        # join the timing loop, whose final callback may still update counts.
        self._stats = threading.Lock()
        self._sealed = False
        self._counts = dict(clock_requests=0, clock_submitted=0, clock_sent=0,
                            clock_replies=0, clock_queued=0, clock_errors=0, clock_timeouts=0)

    def _sample_locked(self):
        session = self._session
        if not self._sealed and session is not None:
            # The bridge increments this single counter only after sendto
            # succeeds. No endpoint, payload or timestamp leaves the loop.
            self._counts["clock_sent"] = session.bridge.count_guest

    def snapshot(self) -> dict[str, int]:
        """Copy one owner's counters, frozen when clock cleanup finishes.

        Requests passed ingress validation. Submitted requests entered the
        worker queue and sent requests reached UDP sendto. Replies matched
        the active request's timestamp. Queued replies still need an inlet
        write. Errors and timeouts describe observed failures only.
        """
        with self._stats:
            self._sample_locked()
            return self._counts.copy()

    def _count(self, key):
        with self._stats:
            if not self._sealed:
                self._counts[key] += 1

    def _error(self, exc=None):
        # Only explicit timeout exceptions count. Silence or teardown alone
        # does not establish a timeout, media failure or a missing phone.
        self._count("clock_timeouts" if isinstance(exc, TimeoutError) else "clock_errors")

    def _loop_error(self, _loop, context):
        if not self._stopping.is_set():
            self._error(context.get("exception"))
        self._owner.revoke()

    def _guard(self):
        owner, receiver = self._owner, self._receiver
        try:
            if (self._stopping.is_set() or owner.stopped.is_set() or
                    receiver.ap is not owner.ap or receiver.binding != owner.binding or
                    receiver.timing_tunnel or receiver.timing_bridge is not None or
                    not isinstance(receiver.observer, ReceiverAdmission) or
                    not receiver.observer.belongs_to(owner) or self._selected is None):
                raise ValueError
            receiver.current()
            # ReceiverAdmission rechecks the lease, AP, route and record TTL.
            if receiver.observer.selected is not self._selected or self._stopping.is_set():
                raise ValueError
        except Exception as exc:
            if not self._stopping.is_set():
                if self._session is not None and not owner.stopped.is_set():
                    self._error(exc)
                owner.revoke()
            raise RuntimeError("clock admission ended") from None

    def _deliver(self, frame):
        # TimingSession has matched the most recent request and rebuilt the
        # complete Ethernet frame with IP and UDP checksums.
        if self._stopping.is_set() or self._owner.stopped.is_set():
            raise RuntimeError("clock delivery ended")
        self._count("clock_replies")
        try:
            result = self._emit(frame)
            if inspect.iscoroutine(result):
                result.close()
            if result is False or inspect.isawaitable(result):
                raise ValueError
            self._count("clock_queued")
        except (Exception, asyncio.CancelledError) as exc:
            self._error(exc)
            self._owner.revoke()
            raise RuntimeError("clock delivery failed") from None

    def _watch(self):
        # The bridge can retire internally on send error or datagram limit
        # without raising to TimingSession. Stop even if no more frames arrive.
        if self._stopping.is_set() or self._owner.stopped.is_set():
            return
        bridge = self._session.bridge
        if bridge.closed or bridge.udp.is_closing():
            self._error()
            self._owner.revoke()
            return
        asyncio.get_running_loop().call_later(0.25, self._watch)

    async def _bind(self, endpoint):
        asyncio.get_running_loop().set_exception_handler(self._loop_error)
        bridge = PhoneOutboundTimingBridge(endpoint, None, peer_ip=self._selected.record.ipv4,
                                           accept_guard=self._guard, max_payload=32)
        session = TimingSession(bridge, self._deliver)
        bound = await session.start()  # TimingSession rolls back a failed bind.
        self._session = session
        self._watch()
        return bound

    def start(self, selected):
        """Register one synchronous stop before acquiring any child resources."""
        with self._gate:
            if self._stopping.is_set() or self._loop is not None:
                raise RuntimeError("clock already used")
            try:
                self._selected = selected
                self._guard()
                ap = self._owner.binding.ap_ipv4
                usable_ipv4(ap)
                if ap in (GUEST, HOST) or selected.record.ipv4 in (GUEST, HOST):
                    raise ValueError
                self._owner.add_cleanup(self.close)
                self._loop = AdapterLoop()
                endpoint = ap, RECEIVER_PORT
                if self._loop.call(self._bind(endpoint), timeout=3) != endpoint:
                    raise RuntimeError
                self._guard()
                if self._owner.stopped.is_set() or self._session.bridge.closed:
                    raise RuntimeError
                return endpoint
            except BaseException as exc:
                self._error(exc)
                self._owner.revoke()
                self._stop_locked()
                if not isinstance(exc, Exception):
                    raise
                raise RuntimeError("clock startup failed") from None

    def submit(self, frame):
        """Return True only for a queued request. The loop owns delivery."""
        if type(frame) is not bytes or len(frame) != 74 or not self._gate.acquire(False):
            return False
        try:
            if (self._session is None or self._stopping.is_set() or
                    self._owner.stopped.is_set() or self._ingress.request(frame) is None):
                return False
            # Pin the mirror route without reading the loop's mutable state.
            self._ingress.outstanding = None
            # submit only enqueues. An immediate worker wakeup must not make a
            # snapshot claim more sends than submitted requests.
            with self._stats:
                self._counts["clock_requests"] += 1
                queued = self._session.submit(frame)
                if queued:
                    self._counts["clock_submitted"] += 1
                return queued
        finally:
            self._gate.release()

    def close(self):
        self._stopping.set()
        with self._gate:
            self._stop_locked()

    def _stop_locked(self):
        self._stopping.set()
        try:
            if self._loop is not None:
                try:
                    if self._session is not None:
                        self._loop.call(self._session.shutdown(), timeout=3)
                finally:
                    self._loop.close()
        except Exception as exc:
            self._error(exc)
            self._cleanup_failed = True
            self._owner.revoke()
        finally:
            with self._stats:
                self._sample_locked()
                self._sealed = True
                self._loop = self._session = None
            self._selected = self._ingress = None
        if self._cleanup_failed:
            raise RuntimeError("clock shutdown incomplete") from None
