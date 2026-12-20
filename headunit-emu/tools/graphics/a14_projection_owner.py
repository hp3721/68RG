"""One approved A14 projection attempt. No discovery, dialing or packet capture.

The caller supplies a live approval/lease reader and calls revoke() on loss of
approval, AP, publication, guest or selection. A one-shot deadline also covers
idle streams. Controller completion never owns the media lifetime.
"""
from __future__ import annotations

from dataclasses import replace
import inspect
import math
import threading
import time

from a14_projection_link import GUEST, HOST  # shared bridge imports
from controller_answer import OwnerBinding
from controller_handoff import OwnerLease, _valid_lease
from selected_ap_controller import SelectedApController, best_interface, require_selected


def _stamp(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError("invalid projection time")
    return value


class ProjectionOwner:
    """Borrow an approved AP session and supervise explicitly registered children.

    read_approved() must raise whenever the approved encrypted session is lost.
    Event callbacks must be nonblocking. Register independent, synchronous stop
    callbacks in startup order. They are dispatched in reverse registration
    order and can run concurrently. Combine dependent steps in a single callback.
    The AP, parent session and unregistered streams stay borrowed.
    """

    def __init__(self, ap, read_approved, *, on_event=None, clock=time.monotonic,
                 timer_factory=threading.Timer, cleanup_timeout=10.0):
        if not 0 < _stamp(cleanup_timeout) <= 30:
            raise ValueError("invalid projection cleanup budget")
        self.ap = ap
        self._read, self._event = read_approved, on_event
        self._clock, self._timer_factory = clock, timer_factory
        self._lock = threading.Lock()
        self._timer = None
        self._deadline = math.inf
        self._controller_done = False
        self.stopped = threading.Event()
        self._cleaned = threading.Event()
        self._failed = threading.Event()
        self._cleanup = []
        self._budget = cleanup_timeout
        self._stop_deadline = None
        self._timed_out = False
        try:
            lease = self._lease()
            self.binding = lease.binding
            if (not isinstance(self.binding, OwnerBinding) or
                    not self.binding.token or not self.binding.peer or
                    (self.binding.guest_ipv4, self.binding.gateway_ipv4) != (GUEST, HOST)):
                raise ValueError
            self._deadline = lease.expires_at
            self.current()
        except Exception:
            self.revoke()
            raise RuntimeError("projection owner unavailable") from None
        self._emit("owner_ready")

    def _emit(self, event):
        if self._event is not None:
            try:
                self._event(event)
            except Exception:
                pass

    def _lease(self):
        lease = self._read()
        _valid_lease(lease, _stamp(self._clock()))
        return lease

    def _limit(self, deadline):
        with self._lock:
            end = min(_stamp(deadline), self._deadline)
            now = _stamp(self._clock())
            if self.stopped.is_set() or now >= end:
                raise RuntimeError("projection owner expired")
            if self._timer is None or end < self._deadline:
                if self._timer is not None:
                    self._timer.cancel()
                self._deadline = end
                self._timer = self._timer_factory(end - now, self._expire)
                self._timer.daemon = True
                self._timer.start()
            return end

    def current(self, *, deadline=None) -> OwnerLease:
        """Check the lease and optionally shorten the shared lifetime permanently."""
        if self.stopped.is_set():
            raise RuntimeError("projection owner stopped")
        try:
            first = self._lease()
            if first.binding != self.binding:
                raise ValueError
            self.ap.require_binding(self.binding)
            lease = self._lease()
            if lease.binding != self.binding:
                raise ValueError
            end = min(first.expires_at, lease.expires_at)
            if deadline is not None:
                end = min(end, _stamp(deadline))
            end = self._limit(end)
            return replace(lease, expires_at=end)
        except Exception:
            self.revoke()
            raise RuntimeError("projection owner no longer current") from None

    def require_current(self) -> None:
        self.current()

    def controller_closed(self) -> None:
        """The one-shot control exchange ended. Media remains independently owned."""
        with self._lock:
            if self.stopped.is_set() or self._controller_done:
                return
            self._controller_done = True
        self._emit("controller_closed")

    def add_cleanup(self, close) -> None:
        """Register a synchronous stop. On rejection the caller still owns cleanup."""
        with self._lock:
            if self.stopped.is_set() or not callable(close) or len(self._cleanup) >= 16:
                raise RuntimeError("projection cleanup registration rejected")
            self._cleanup.append(close)

    def _cleanup_error(self):
        self._failed.set()
        self._emit("cleanup_error")

    def _cleanup_timeout(self):
        with self._lock:
            if self._timed_out:
                return
            self._timed_out = True
            self._failed.set()
        self._emit("cleanup_timeout")

    def _drain(self, callbacks):
        def attempt(close):
            try:
                result = close()
                if inspect.isawaitable(result):
                    # A coroutine created here has never run. The caller must
                    # schedule async cleanup on the child's own event loop.
                    if inspect.iscoroutine(result):
                        result.close()
                    self._cleanup_error()
            except BaseException:
                self._cleanup_error()

        # Never wait on the accept thread. Signal every independent child before
        # joining any, so a stalled publisher cannot leave receiver relays open.
        workers = []
        try:
            for close in reversed(callbacks):
                worker = threading.Thread(target=attempt, args=(close,), daemon=True)
                try:
                    worker.start()
                except RuntimeError:
                    self._cleanup_error()
                    continue
                workers.append(worker)
            for worker in workers:
                worker.join(max(0.0, self._stop_deadline - time.monotonic()))
                if worker.is_alive():
                    self._cleanup_timeout()
                    break
        finally:
            self._cleaned.set()

    def _stop(self, event):
        with self._lock:
            if self.stopped.is_set():
                return
            self._stop_deadline = time.monotonic() + self._budget
            self.stopped.set()
            if self._timer is not None:
                self._timer.cancel()
            callbacks, self._cleanup = self._cleanup, []
        self._emit(event)
        if callbacks:
            try:
                threading.Thread(target=self._drain, args=(callbacks,), daemon=True).start()
            except RuntimeError:
                self._cleanup_error()
                self._cleaned.set()
        else:
            self._cleaned.set()

    def _expire(self):
        self._stop("owner_expired")

    def revoke(self) -> None:
        """Immediate, idempotent cancellation from a parent lifecycle callback."""
        self._stop("owner_revoked")

    def close(self) -> bool:
        """Wait only for the remaining shared budget, measured from the first stop."""
        self._stop("owner_closed")
        if not self._cleaned.wait(max(0.0, self._stop_deadline - time.monotonic())):
            self._cleanup_timeout()
        return not self._failed.is_set()


class ReceiverAdmission:
    """Strict ReceiverAdapter observer. It never consumes or logs payload bytes."""

    def __init__(self, owner: ProjectionOwner, *, route_index=best_interface):
        if not callable(route_index):
            raise ValueError("missing projection route check")
        self._owner, self._route_index = owner, route_index
        self._lock = threading.Lock()
        self._selected = None
        self._controller_accepted = False

    def belongs_to(self, owner) -> bool:
        return self._owner is owner

    def _check(self, selected):
        owner = self._owner
        try:
            owner.require_current()
            _stamp(selected.selected_at)
            record = require_selected(selected, owner.binding, owner.ap,
                                      route_index=self._route_index, now=owner._clock(),
                                      require_fresh=not self._controller_accepted)
            if not self._controller_accepted and owner._clock() >= record.expires_at:
                raise RuntimeError("controller record expired during route check")
            owner.require_current()
        except Exception:
            owner.revoke()
            raise RuntimeError("projection selection unavailable") from None

    def bind_selected(self, selected: SelectedApController) -> None:
        """Called once via ReceiverAdapter.bind_selected after readiness probes."""
        with self._lock:
            if self._selected is not None:
                raise RuntimeError("projection peer already selected")
            self._check(selected)
            self._selected = selected

    def controller_accepted(self) -> None:
        """After HTTP 200, keep the selected AP peer tied to the live owner.

        DNS record expiry prevents a new selection. It does not terminate the
        already established session or stop later media sockets from that peer.
        """
        with self._lock:
            if self._selected is None or self._controller_accepted:
                raise RuntimeError("projection controller was not newly selected")
            self._check(self._selected)
            self._controller_accepted = True

    @property
    def selected(self):
        # ReceiverAdapter checks this property before connecting 5001 and 6030.
        with self._lock:
            if self._selected is not None:
                self._check(self._selected)
            else:
                self._owner.require_current()
            return self._selected

    def receiver_traffic(self, peer, upstream):
        # Bridge connects on a None result. Reject by raising before the dial.
        if (upstream != ("127.0.0.1", 17081) or not isinstance(peer, tuple) or
                len(peer) != 2 or type(peer[1]) is not int or not 1 <= peer[1] <= 65535):
            raise RuntimeError("projection receiver endpoint denied")
        selected = self.selected
        allowed = self._owner.binding.ap_ipv4 if selected is None else selected.record.ipv4
        if peer[0] != allowed:
            raise RuntimeError("projection receiver peer denied")
        return None
