"""One owner-gated CarPlay launch plan. Live entry fails before side effects.

The existing Bluetooth, AP, Bonjour and TCP adapters have not yet been joined
by a real A14 5702/5703 event source. Until that source exists, --run raises a
typed blocker before starting a phone, guest, AP, signer or development pair.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import secrets
import subprocess
import sys
import time
from pathlib import Path

from auth_attempt import AuthAttempt
from private_peer import ObservedPairedPeer


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "ap_bridge"))
from controller_answer import OwnerBinding, normalize_bt  # noqa: E402


class LaunchBlocker(RuntimeError):
    code = "LAUNCH_BLOCKED"


class Missing5703Source(LaunchBlocker):
    code = "MISSING_REAL_5702_5703_SOURCE"


class MissingSessionDriver(LaunchBlocker):
    code = "MISSING_SERIALIZED_PHONE_GUEST_DRIVER"


class MissingRfChannel(LaunchBlocker):
    code = "MISSING_CURRENT_AP_RF_CHANNEL"


class MissingGuestInterface(LaunchBlocker):
    code = "MISSING_MEASURED_GUEST_INTERFACE"


class MissingApClient(LaunchBlocker):
    code = "MISSING_SELECTED_AP_CLIENT_EVENT"


class OwnerRevoked(LaunchBlocker):
    code = "OWNER_REVOKED"


@dataclass(frozen=True, repr=False)
class OwnerLease:
    binding: OwnerBinding
    issued_at: float
    expires_at: float
    generation: int


class LiveOwner:
    """Single generation shared by AA05, AP, receiver and controller route."""

    def __init__(self, *, clock=time.monotonic):
        self.clock = clock
        self.state = "new"
        self.attempt: AuthAttempt | None = None
        self.child = None
        self.peer: ObservedPairedPeer | None = None
        self.ap = None
        self.ap_state = None
        self.lease: OwnerLease | None = None
        self.reason = None
        self.generation = 0

    def accepted(self, attempt: AuthAttempt, child) -> None:
        if self.state != "new" or not isinstance(attempt, AuthAttempt):
            raise OwnerRevoked("duplicate or invalid AA05 owner")
        peer = attempt.accepted_peer(child)
        self.attempt, self.child, self.peer = attempt, child, peer
        self.state = "accepted"

    def bind_ap(self, ap, *, selected_bluetooth: str, guest_interface_index: int,
                guest_ipv4: str, gateway_ipv4: str) -> OwnerLease:
        if self.state != "accepted" or self.peer is None or self.attempt is None:
            raise OwnerRevoked("real AA05 is required before an owner lease")
        if not isinstance(guest_interface_index, int) or guest_interface_index <= 0:
            raise MissingGuestInterface("guest interface index is not measured")
        normalized = normalize_bt(selected_bluetooth)
        if int(normalized.replace(":", ""), 16) != self.peer.address:
            raise OwnerRevoked("selected Bluetooth identity differs from AA05 peer")
        state = ap.current()
        if not state or state.generation <= 0 or state.interface_index <= 0:
            raise OwnerRevoked("current AP generation is unavailable")
        self.generation += 1
        binding = OwnerBinding(secrets.randbits(63) or 1, self.peer.address,
                               state.interface_index, state.generation, state.ipv4,
                               guest_interface_index, guest_ipv4, gateway_ipv4,
                               normalized)
        ap.require_binding(binding)
        self.ap, self.ap_state = ap, state
        now = self.clock()
        self.lease = OwnerLease(binding, now, now + 120, self.generation)
        self.state = "active"
        return self.lease

    def current(self) -> OwnerLease:
        lease = self.lease
        if self.state not in ("active", "media") or lease is None:
            raise OwnerRevoked("no active CarPlay owner")
        if self.clock() >= lease.expires_at:
            self.revoke("owner timeout")
            raise OwnerRevoked("CarPlay owner expired")
        try:
            if self.state == "active" and (
                    self.attempt is None or
                    self.attempt.accepted_peer(self.child) != self.peer):
                raise OwnerRevoked("Bluetooth selection changed")
            if self.ap.current() != self.ap_state:
                raise OwnerRevoked("peer or AP generation changed")
            self.ap.require_binding(lease.binding)
        except (RuntimeError, ValueError):
            self.revoke("owner source changed")
            raise OwnerRevoked("CarPlay owner source changed") from None
        return lease

    def release_bluetooth(self, lease: OwnerLease) -> None:
        """Retain the same AP lease after an independently proved Wi-Fi session.

        The caller proves the stock receiver and selected media flows before
        accepting remote DISC. A later phone or guest process cannot renew it.
        """
        if self.state != "active" or self.current() != lease:
            raise OwnerRevoked("Bluetooth handoff differs from active lease")
        self.state = "media"
        self.child = None

    def revoke(self, reason: str) -> None:
        if self.state == "revoked":
            return
        self.state, self.reason = "revoked", reason
        self.lease = None
        if self.attempt is not None:
            self.attempt.revoke()
        self.peer = self.ap = self.ap_state = self.child = None

    def disconnected(self) -> None:
        self.revoke("phone disconnected")

    def ap_stopped(self) -> None:
        self.revoke("AP stopped")

    def wired_takeover(self) -> None:
        self.revoke("wired takeover")


@dataclass(frozen=True, repr=False)
class LiveSources:
    wifi_5703: object | None = None
    rf_channel: object | None = None
    session_driver: object | None = None
    guest_interface: object | None = None
    ap_client: object | None = None
    ap_diagnostics: object | None = None
    ap_factory: object | None = None
    receiver_factory: object | None = None
    airplay_factory: object | None = None
    controller_factory: object | None = None
    wait_projection: object | None = None


def host_sources(*, wifi_5703=None, session_driver=None,
                 guest_interface=None, ap_client=None) -> LiveSources:
    """Assemble real host adapters; absent guest/phone sources remain gated.

    Calling this function only creates factories. It does not start the AP,
    QEMU, Bluetooth, Bonjour, signer, or read a credential.
    """
    from ap_lifecycle import OwnedAp
    from ap_neighbor_probe import ApDiagnostics
    from owner_adapters import (airplay_factory, ap_client_source,
                                controller_factory, receiver_factory)

    def measured_channel(state):
        channel = state.channel
        if not isinstance(channel, int) or isinstance(channel, bool) or \
                not 1 <= channel <= 196:
            raise MissingRfChannel("current AP state lacks a measured RF channel")
        return channel

    return LiveSources(
        wifi_5703=wifi_5703, rf_channel=measured_channel,
        session_driver=session_driver, guest_interface=guest_interface,
        ap_client=ap_client or ap_client_source,
        ap_diagnostics=ApDiagnostics(),
        ap_factory=lambda: OwnedAp(allow_live=True),
        receiver_factory=receiver_factory, airplay_factory=airplay_factory,
        controller_factory=controller_factory)


class ProjectionOrchestrator:
    """Serialized launch gate and ordered adapter plan; no synthetic success."""

    ORDER = ("guest-and-paired-phone", "real-AA05", "owned-AP",
             "AP-bound-receiver", "fresh-stock-AirPlay-publication",
             "real-5702-to-current-5703", "selected-AP-side-controller",
             "selected-controller-proxy-and-inlet", "stock-session")

    def __init__(self, sources: LiveSources):
        self.sources = sources
        self.owner = LiveOwner()

    def require_sources(self) -> None:
        if self.sources.wifi_5703 is None:
            raise Missing5703Source("no real 5702 event and current-AP 5703 writer")
        if self.sources.rf_channel is None:
            raise MissingRfChannel("current AP generation has no measured RF channel")
        if self.sources.session_driver is None:
            raise MissingSessionDriver("phone and guest are not one persistent owner session")
        if self.sources.guest_interface is None:
            raise MissingGuestInterface("guest wlan0 index has no live measurement")
        if self.sources.ap_client is None:
            raise MissingApClient("selected AP-side controller record and route are unavailable")
        if any(source is None for source in
               (self.sources.ap_factory, self.sources.receiver_factory,
                self.sources.airplay_factory, self.sources.controller_factory)):
            raise LaunchBlocker("AP, receiver, Bonjour and controller adapters must share one owner")

    def run(self) -> None:
        self.require_sources()  # No live side effect may precede this gate.
        try:
            with ExitStack() as resources:
                session = resources.enter_context(self.sources.session_driver())
                session.bind_owner(self.owner)  # Disconnect/wired events revoke it.
                # Guest startup and receiver prewarm have their own bounds.
                # Start the phone's authentication clock only after both.
                attempt, child = session.wait_aa05(time.monotonic() + 60)
                now = time.monotonic()
                session_expiry = getattr(session, "expires_at", None)
                deadline = now + 120
                if session_expiry is not None:
                    deadline = min(deadline, session_expiry - 8)
                if deadline <= now:
                    raise MissingSessionDriver("no bounded post-auth session remains")
                self.owner.accepted(attempt, child)
                ap = resources.enter_context(self.sources.ap_factory())
                guest_index, guest_ipv4, gateway_ipv4 = self.sources.guest_interface(session)
                lease = self.owner.bind_ap(
                    ap, selected_bluetooth=session.selected_bluetooth(),
                    guest_interface_index=guest_index, guest_ipv4=guest_ipv4,
                    gateway_ipv4=gateway_ipv4)
                receiver = resources.enter_context(
                    self.sources.receiver_factory(lease.binding, ap, session))
                airplay = resources.enter_context(
                    self.sources.airplay_factory(lease.binding, ap, session))
                receiver.current()
                airplay.current()
                self.owner.current()
                channel = self.sources.rf_channel(ap.current())
                if not isinstance(channel, int) or isinstance(channel, bool) or not 1 <= channel <= 196:
                    raise MissingRfChannel("current AP RF channel is invalid")
                if self.sources.ap_diagnostics is not None:
                    self.sources.ap_diagnostics("before_5703", lease.binding, ap)
                self.sources.wifi_5703(session, ap.credentials, channel,
                                       lease.binding, deadline)
                if self.sources.ap_diagnostics is not None:
                    self.sources.ap_diagnostics("after_5703", lease.binding, ap)
                self.owner.current()
                receiver.current()
                airplay.current()
                try:
                    selected = self.sources.ap_client(lease.binding, ap, deadline)
                finally:
                    if self.sources.ap_diagnostics is not None:
                        self.sources.ap_diagnostics("after_browse", lease.binding, ap)
                receiver.bind_selected(selected)
                self.owner.current()
                receiver.current()
                airplay.current()
                controller = resources.enter_context(
                    self.sources.controller_factory(lease.binding, ap, session))
                controller.browse_measure_inject(deadline, selected)
                self.owner.current()
                session.wait_stock_session(deadline)
                if self.sources.wait_projection is not None:
                    self.sources.wait_projection(session, deadline)
        finally:
            self.owner.revoke("attempt ended")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight", action="store_true")
    mode.add_argument("--run", action="store_true")
    args = parser.parse_args(argv)
    if args.preflight:
        result = subprocess.run(
            ["wsl.exe", "-d", "Ubuntu", "--exec", "sh", "tools/bench/run.sh",
             "--merged-live-gateway-preflight"], cwd=ROOT, timeout=90,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, check=False)
        if result.returncode:
            print("GR86 projection compile-only preflight failed", file=sys.stderr)
            return 1
        print("GR86 projection compile-only preflight passed; live sources still blocked")
        return 0
    try:
        ProjectionOrchestrator(host_sources()).run()
    except LaunchBlocker as error:
        print(f"GR86 projection blocked: {error.code}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
