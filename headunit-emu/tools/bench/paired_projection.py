"""Hand the current paired-boot phone session to the A14 IP receiver.

This entry point borrows a caller-approved session *after* the phone event.
It cannot open a phone, launch a second guest, load an identity or select
a remembered device. The session provider must own separate application
and phone endpoints. QMP and the factory UART stay with the supervisor.
"""
from __future__ import annotations

import math
from pathlib import Path
import sys
import time

from carplay_live import LiveOwner, LiveSources, OwnerRevoked
from controller_handoff import OwnerLease
from wifi_5703_host import Local5703Ack

GRAPHICS = str(Path(__file__).resolve().parents[1] / "graphics")
if GRAPHICS not in sys.path:
    sys.path.insert(0, GRAPHICS)
from a14_paired_receiver import PairedReceiver
from a14_projection_owner import ProjectionOwner

_CLEANUP_RESERVE = 8.0


def _time(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError("invalid paired session time")
    return value


def project_phone(receiver, session, sources: LiveSources, *, deadline, trace=None):
    """Run once on the session worker, returning the controller HTTP status.

    The three host callbacks are the ones used by the Windows bench. The
    receiver owns its feed, routes and clock for the lifetime of this boot.
    A local 5703 ACK only reports delivery to the guest application. It
    cannot establish a Wi-Fi association or a CarPlay video session.
    """
    if (type(receiver) is not PairedReceiver or not isinstance(sources, LiveSources)
            or not all(callable(f) for f in
                       (sources.ap_factory, sources.rf_channel, sources.wifi_5703))):
        raise ValueError("paired receiver and host callbacks required")
    link = session.endpoints
    if link is None or getattr(link, "receiver", None) is not receiver:
        raise OwnerRevoked("phone driver belongs to a different boot")
    linux = getattr(link, "linux", None)
    phone, app = link.phone, link.guest
    live, attempt = session.owner, session.attempt
    if (not isinstance(live, LiveOwner) or live.state != "accepted" or
            attempt is None or attempt is not live.attempt or live.child is not phone or
            app is None or phone is None or app is linux or phone is linux or app is phone):
        raise OwnerRevoked("current accepted phone and dedicated endpoint required")

    def require_session():
        if (session.endpoints is not link or link.receiver is not receiver or
                link.linux is not linux or session.owner is not live or
                session.attempt is not attempt or live.attempt is not attempt or
                live.child is not phone or link.phone is not phone or link.guest is not app or
                session.stopped.is_set() or phone.poll() is not None or app.poll() is not None or
                time.monotonic() >= end):
            raise OwnerRevoked("paired session ended")

    def require_media():
        if (session.endpoints is not link or link.receiver is not receiver or
                link.linux is not linux or session.owner is not live or
                session.attempt is not attempt or live.attempt is not attempt or
                link.phone is not phone or link.guest is not app or
                not session.media_released.is_set() or live.state != "media" or
                linux.poll() is not None or time.monotonic() >= end):
            raise OwnerRevoked("selected media session ended")

    def require_releasing():
        if (not getattr(session, "media_releasing", None) or
                not session.media_releasing.is_set() or not app.remote_disc or
                session.endpoints is not link or link.receiver is not receiver or
                link.linux is not linux or session.owner is not live or
                session.attempt is not attempt or link.phone is not phone or
                link.guest is not app or session.stopped.is_set() or
                live.state not in ("active", "media") or linux.poll() is not None or
                time.monotonic() >= end):
            raise OwnerRevoked("Bluetooth release is no longer current")

    def require_link():
        if getattr(session, "media_released", None) is not None and session.media_released.is_set():
            require_media()
        elif getattr(session, "media_releasing", None) is not None and session.media_releasing.is_set():
            require_releasing()
        else:
            require_session()

    def observe(event):
        if trace is None:
            return
        if event == "lease_failed":
            # Inspect only the borrowed endpoints. Do this before teardown,
            # which itself requests a guest disconnect and stops the helper.
            trace.mark(getattr(session, "close_cause", None))
            if session.stopped.is_set():
                trace.mark("session_stopped")
            for endpoint, label in ((phone, "phone_exited"), (app, "guest_closed")):
                try:
                    if endpoint.poll() is not None:
                        trace.mark(label)
                except Exception:
                    pass  # A diagnostic must not replace the originating failure.
            if live.state != "active":
                trace.mark("owner_changed")
        trace.mark(event)

    def current_boot():
        # A network sample observes the guest processes, not the lifetime
        # of the session that requested it. Recheck both sides of the read.
        require_link()
        try:
            sample = receiver.network_for(linux)
        except Exception:
            observe("boot_network_changed")
            raise
        require_link()
        return sample

    try:
        # Preserve the existing Windows launcher's cleanup reserve and do
        # not extend either the session lifetime or the boot deadline.
        end = min(_time(deadline), _time(session.expires_at) - _CLEANUP_RESERVE)
        network = current_boot()
        selected = session.selected_bluetooth()
        if current_boot() != network or live.state != "accepted":
            raise OwnerRevoked("phone selection no longer current")
        with sources.ap_factory() as ap:
            if current_boot() != network or live.state != "accepted":
                raise OwnerRevoked("projection network changed during AP setup")
            accepted = live.bind_ap(ap, selected_bluetooth=selected,
                                    guest_interface_index=network[0],
                                    guest_ipv4=network[1], gateway_ipv4=network[2])
            end = min(end, _time(accepted.expires_at))
            media_guard = {}

            def read_lease():
                try:
                    require_link()
                    if (getattr(session, "media_released", None) is not None and
                            session.media_released.is_set()):
                        baseline = media_guard.get("baseline")
                        flows = media_guard.get("flows")
                        counts = receiver.receiver_entries()
                        if (baseline is None or flows is None or not flows.current() or
                                counts["session_end"] != baseline["session_end"] or
                                counts["teardown"] != baseline["teardown"]):
                            raise OwnerRevoked("stock media session ended")
                    lease = live.current()
                    if live.ap is not ap or lease != accepted or current_boot() != network:
                        raise OwnerRevoked("paired boot or AP generation changed")
                except Exception:
                    observe("lease_failed")
                    raise
                return OwnerLease(lease.binding, lease.issued_at, end)

            def controller_ready(media, baseline):
                # These stock counters are an additional guest gate, never a
                # substitute for AA05, AP, selected controller and live flows.
                def release():
                    if (session.endpoints is not link or link.receiver is not receiver or
                            session.owner is not live or session.attempt is not attempt or
                            link.phone is not phone or link.guest is not app or
                            session.stopped.is_set() or time.monotonic() >= end):
                        return False
                    if live.current() != accepted or not media.media_flows:
                        return False
                    counts = receiver.receiver_entries()
                    if (counts["session_start"] <= baseline["session_start"] or
                            counts["disable_bt"] <= baseline["disable_bt"] or
                            counts["session_end"] != baseline["session_end"] or
                            counts["teardown"] != baseline["teardown"]):
                        return False
                    media.media_flows.arm(owner.revoke)
                    if owner.stopped.is_set() or not media.media_flows.current():
                        return False
                    live.release_bluetooth(accepted)
                    media_guard.update(baseline=baseline, flows=media.media_flows)
                    return not owner.stopped.is_set() and media.media_flows.current()

                session.install_media_release(release)

            def publish(binding, until):
                if binding != owner.current().binding or _time(until) > end:
                    raise OwnerRevoked("unexpected phone handoff")
                state = ap.require_binding(binding)
                channel = sources.rf_channel(state)
                if (type(channel) is not int or not 1 <= channel <= 196 or
                        channel != state.channel):
                    raise OwnerRevoked("no current AP channel")
                owner.require_current()
                started = time.monotonic()
                if started >= until:
                    raise TimeoutError("phone handoff window ended")
                ack = sources.wifi_5703(session, ap.credentials, channel, binding, until)
                owner.require_current()
                if (not isinstance(ack, Local5703Ack) or
                        type(ack.owner_token) is not int or ack.owner_token != binding.token or
                        type(ack.ap_generation) is not int or ack.ap_generation != binding.ap_generation or
                        type(ack.local_id) is not int or not 1 <= ack.local_id <= 0xffffffff or
                        not started <= _time(ack.observed_at) <= time.monotonic() < until):
                    raise OwnerRevoked("current application handoff unconfirmed")

            owner = ProjectionOwner(ap, read_lease, on_event=observe, cleanup_timeout=_CLEANUP_RESERVE)
            try:
                return receiver.project(owner, host_name=session.airplay_host_name,
                                        deadline=end, publish_network=publish,
                                        on_controller_ok=controller_ready, trace=trace)
            finally:
                # Drain the receiver workers while the borrowed AP still exists.
                if not owner.close():
                    raise RuntimeError("paired receiver cleanup incomplete")
    finally:
        live.revoke("paired projection ended")
