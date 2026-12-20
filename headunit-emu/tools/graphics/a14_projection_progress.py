"""One small progress snapshot per operator-approved run, without device data."""
from __future__ import annotations

import json
import math
from pathlib import Path
import re
import tempfile
import threading
import time


STEPS = frozenset("""
    boot connecting_endpoints waiting_receiver waiting_virtual_channel virtual_channel
    development_service phone_link phone_exchange phone_accepted
    SERIAL_DETECTION GUEST_SYN PHONE_SYN_REPLY GUEST_LINK_ACK PHONE_FIRST_REQUEST
    GUEST_CERTIFICATE PHONE_CERT_ACK PHONE_AA02 GUEST_AA03 PHONE_AA05
    ap_start ap_pending channel ap_ready published waiting_5702 guest_5703
    controller_browse controller_selected controller_accepted controller_returned controller_unconfirmed
    ap_stopped ap_cleanup_unknown closing_channel checking_service checking_receiver
    receiver_retired waiting_guest_drain guest_drain_unknown wifi_unavailable
    retry_available cleanup_unknown worker_done
""".split())

# This wire format is also used by an offline reader packaged without the
# Windows AP publisher. Keep the allowlists in sync via the integration test.
AP_REASONS = frozenset("""
    NO_GROUP NO_GUID CHANNEL_ZERO GROUP_UNSTABLE PUBLISHER_NOT_STARTED
    BSS_ABSENT BSS_DENIED BSS_LAYOUT BSS_FREQUENCY BSS_AMBIGUOUS
    CHANNEL_API_ERROR BSS_API_ERROR PUBLISHER_EXIT MULTIPLE_GROUPS
    STARTUP_TIMEOUT INVALID_EVENT ADDRESS_UNCONFIRMED HELPER_UNAVAILABLE HELPER_IO
""".split())
AP_PHASES = frozenset("""
    NO_PHASE HOTSPOT_CHECK PREFLIGHT_GROUP_CHECK PUBLISHER_CREATE PUBLISHER_CONFIGURE
    START_ENTER START_RETURN GROUP_WAIT GROUP_ENUM_ENTER GROUP_ENUM_RETURN
    CHANNEL_QUERY_ENTER CHANNEL_QUERY_RETURN BSS_QUERY_ENTER BSS_QUERY_RETURN
    GROUP_VERIFY_ENTER GROUP_VERIFY_RETURN
""".split())
AP_EXITS = frozenset((*range(10), 11))
AP_CLEANUP = frozenset(("UNCONFIRMED", "GROUP_REMAINED", "PREFLIGHT_BLOCKED"))
WIFI_STATES = frozenset(("ready", "missing", "reset_54", "adapter_error",
                         "interface_down", "wlan_stopped", "unknown"))

LINK_ENDS = frozenset("""
    phone_eof guest_eof phone_read guest_read phone_write guest_write
    phone_frame_limit guest_frame_limit phone_rejected lifetime_expired wired_takeover
""".split())
HANDOFF_EVENTS = LINK_ENDS | frozenset("""
    owner_ready controller_closed owner_revoked owner_expired owner_closed
    cleanup_error cleanup_timeout session_stopped phone_exited guest_closed
    boot_network_changed owner_changed lease_failed caller_stop
    controller_ok media_wait_ended receiver_stopped advertisement_lost
    receiver_check publisher_check selection_check deadline cleanup_started
""".split()) | frozenset(f"media_{service}_{direction}_{flag}"
                          for service in ("rtsp", "event", "screen")
                          for direction in ("in", "out")
                          for flag in ("syn", "synack", "rst", "fin"))
TIMING_FIELDS = frozenset("""
    clock_requests clock_submitted clock_sent clock_replies clock_queued
    clock_errors clock_timeouts controller_writes clock_writes inlet_errors
""".split())


class Handoff:
    """Per-attempt observations only. No worker performs file I/O or holds a lease here."""
    def __init__(self, started):
        self._started = started
        self._lock = threading.Lock()
        self._seen = {}
        self._counts = {}

    def mark(self, event, *, observed_at=None):
        if type(event) is str and event in HANDOFF_EVENTS:
            with self._lock:
                now = time.monotonic()
                at = now if observed_at is None else observed_at
                if (type(at) not in (float, int) or not self._started <= at <= now
                        or not math.isfinite(at)):
                    return
                stamp = int((at - self._started) * 1000)
                self._seen[event] = min(stamp, self._seen.get(event, stamp))

    def link_close(self, session):
        # The owner check can lag the actual EOF by an entire AP teardown.
        # Use the pair sampled under the relay's lock, or no timestamp.
        event = getattr(session, "first_close", None)
        if type(event) is tuple and len(event) == 2:
            reason, at = event
            if type(reason) is str and reason in LINK_ENDS and at is not None:
                self.mark(reason, observed_at=at)

    def counters(self, *sources):
        # Sample after the owner's cleanup completes. A failed diagnostic
        # must neither hide the original failure nor strand the AP.
        for source in sources:
            if source is None:
                continue
            try:
                values = source.snapshot()
            except Exception:
                continue
            if valid_detail("timing", values):
                with self._lock:
                    self._counts.update(values)

    def publish(self, progress, attempt):
        with self._lock:
            events = dict(sorted(self._seen.items(), key=lambda pair: pair[1]))
            counters = self._counts.copy()
        if events:
            progress.detail(attempt, "handoff_ms", events)
        if counters:
            progress.detail(attempt, "timing", counters)


def valid_detail(name, value):
    if name in ("handoff_ms", "timing"):
        allowed = HANDOFF_EVENTS if name == "handoff_ms" else TIMING_FIELDS
        return (type(value) is dict and bool(value) and value.keys() <= allowed and
                all(type(n) is int and 0 <= n <= 0xffffffff for n in value.values()))
    if name == "wifi_after":
        return type(value) is str and value in WIFI_STATES
    if name == "ap_cleanup":
        return type(value) is str and value in AP_CLEANUP
    if name != "publisher" or type(value) is not dict or value.keys() != {
            "reason", "phase", "exit_code"}:
        return False
    reason, phase, code = value["reason"], value["phase"], value["exit_code"]
    return (type(reason) is str and reason in AP_REASONS
            and type(phase) is str and phase in AP_PHASES
            and (code is None or type(code) is int and code in AP_EXITS))


class Progress:
    """Owned exclusively by the session thread. Hold no records from an old link."""
    def __init__(self, run, started):
        self.started = started
        self.data = {}
        self.path = None
        run = Path(run)
        if (re.fullmatch(r"qnx-linux-vmvga\.[a-z0-9_]{8}", run.name)
                and run.parent.name == "qnx-linux-vmvga-runs"):
            self.path = run / "paired-progress.json"

    def record(self, step, attempt, result=None):
        if (self.path is None or type(step) is not str or step not in STEPS
                or type(attempt) is not int or not 0 <= attempt <= 65535
                or result not in (None, "unconfirmed", "timeout_unknown")):
            return
        elapsed = int((time.monotonic() - self.started)*1000)
        if self.data.get("attempt") != attempt:
            self.data = dict(attempt=attempt, first_stop=None, result=None, observations_ms={})
        self.data.update(last=step, elapsed_ms=elapsed)
        if result is not None:
            if self.data["first_stop"] is None:
                self.data.update(first_stop=step, result=result)
        else:
            self.data["observations_ms"].setdefault(step, elapsed)
        self._write()

    def detail(self, attempt, name, value):
        """Keep the initial startup failure independent of the cleanup verdict."""
        if (self.path is None or type(attempt) is not int or self.data.get("attempt") != attempt
                or type(name) is not str or name in self.data or not valid_detail(name, value)):
            return
        self.data[name] = value.copy() if type(value) is dict else value
        self._write()

    def _write(self):
        # An observer holding a file open on Windows must never break a run.
        temp = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False,
                                             mode="w", encoding="ascii") as out:
                temp = Path(out.name)
                json.dump(self.data, out, separators=(",", ":"))
            temp.replace(self.path)
        except OSError:
            if temp is not None:
                try:
                    temp.unlink(missing_ok=True)
                except OSError:
                    pass
