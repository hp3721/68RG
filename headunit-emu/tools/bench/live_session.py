"""Persistent one-attempt host owner for a future A14 phone-to-guest run.

This module is not an entrypoint. Importing or constructing it starts nothing.
The live orchestrator intentionally does not supply this driver while the
guest's selected-device/5702 lifetime remains a separate blocker.
"""

from __future__ import annotations

from contextlib import AbstractContextManager, ExitStack
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import sys
from typing import Callable

from auth_attempt import AuthAttempt
from merged_hostfwd import (PORT as RECEIVER_PORT, closed_after_exit,
                            stop_owned_guest, stop_owned_live_tcp_signer)
from phone_detection import (authentication_message, bounded_frame,
                             paired_certificate_response, packet, relay, send,
                             v3_response)
from private_peer import ObservedPairedPeer, phone_child


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "ap_bridge"))
from live_mdns import Feed  # noqa: E402
from owner_adapters import ControllerEndpoints  # noqa: E402
from publish_airplay import verify_receiver  # noqa: E402
from stock_session_observer import StockSessionEvidence, StockSessionObserver  # noqa: E402

MAX_FRAMES = 1024
MAX_SECONDS = 150  # One phone session, inside the guest's selected-route bound.
WIFI_FORWARD_CHECK = r"""
import pathlib, sys
base = pathlib.Path(sys.argv[1])
pid = int((base / 'qemu.pid').read_text().strip())
parts = pathlib.Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
parts = [part for part in parts if part]
valid = (parts and parts[0].endswith(b'qemu-system-x86_64') and
         b'-initrd' in parts and parts[parts.index(b'-initrd')+1] ==
             str(base / 'init.cpio').encode() and
         b'-append' in parts and b'-- merged-live' in
             parts[parts.index(b'-append')+1] and
         any(b'net=192.0.2.0/24,host=192.0.2.2' in part
             for part in parts) and
         any(b'hostfwd=tcp:127.0.0.1:17084-192.0.2.1:7083' in part
             for part in parts) and
         any(b'readonly=on' in part and b'Linux_rfs.img' in part
             for part in parts))
sys.exit(0 if valid else 2)
"""


class SessionEnded(RuntimeError):
    pass


class SessionStageError(SessionEnded):
    """Safe stage-only reason; never carries a frame, address or credential."""

    def __init__(self, stage: str):
        self.stage = stage
        super().__init__("paired phone handshake stopped at " + stage)


class MissingSessionEvidence(RuntimeError):
    pass


def merged_guest_command(manifest: Path, *, capability_ready: bool,
                         environment=None) -> list[str]:
    """Build the one-guest launch; media and crash markers are host opt-ins."""
    environment = os.environ if environment is None else environment
    return ["wsl.exe", "-d", "Ubuntu", "--exec", "env",
            "GR86_MERGED_PHONE=paired-iphone",
            *(["GR86_MERGED_CAPABILITY_READY=1"] if capability_ready else []),
            *(["GR86_CAPTURE_H264=1"]
              if environment.get("GR86_CAPTURE_H264") == "1" else []),
            *(["GR86_CRASH_PC=1"]
              if environment.get("GR86_CRASH_PC") == "1" else []),
            *(["GR86_AIRPLAY_SETUP_PROBE=1"]
              if environment.get("GR86_AIRPLAY_SETUP_PROBE") == "1" else []),
            *(["GR86_AIRPLAY_EC=1"]
              if environment.get("GR86_AIRPLAY_EC") == "1" else []),
            *(["GR86_TIMING_TUNNEL=1"]
              if environment.get("GR86_TIMING_TUNNEL") == "1" else []),
            *(["GR86_SCREEN_PROBE=1"]
              if environment.get("GR86_SCREEN_PROBE") == "1" else []),
            *(["GR86_VIDEO_STAGE_PROBE=1"]
              if environment.get("GR86_VIDEO_STAGE_PROBE") == "1" else []),
            *(["GR86_FILESINK_GATE=1"]
              if environment.get("GR86_FILESINK_GATE") == "1" else []),
            f"GR86_MERGED_MANIFEST={manifest.relative_to(ROOT).as_posix()}",
            "sh", "tools/bench/run.sh", "--merged-live-gateway"]


class RealEndpoints(AbstractContextManager):
    """Own one read-only QEMU guest, its TCP signer and one paired helper.

    The signer is started inside run.sh, never here; all ports and PIDs are
    cleaned using the existing exact-owner predicates in merged_hostfwd.
    """

    def __init__(self, *, capability_ready: bool = False,
                 phone_preflight=None):
        if not isinstance(capability_ready, bool):
            raise ValueError("merged capability readiness must be explicit boolean")
        self.capability_ready = capability_ready
        if phone_preflight is not None and not callable(phone_preflight):
            raise ValueError("phone preflight must be callable")
        self.phone_preflight = phone_preflight
        self.stack = ExitStack()
        self.manifest = None
        self.log = None
        self.guest = None
        self.phone = None
        self.peer_fd = None
        self.directory = None
        self.airplay_feed = None
        self._stop_sent = False

    def __enter__(self):
        try:
            fd, name = tempfile.mkstemp(prefix="gr86-merged-manifest.", dir=ROOT / "tmp")
            os.close(fd)
            self.manifest = Path(name)
            self.log = tempfile.TemporaryFile(dir=ROOT / "tmp")
            command = merged_guest_command(
                self.manifest, capability_ready=self.capability_ready)
            self.guest = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, stderr=self.log)
            # run.sh writes the unique directory to the manifest before it
            # compiles/starts QEMU. Arm Feed before the new pcap is created.
            until = time.monotonic() + 90
            while not self.manifest.stat().st_size:
                if self.guest.poll() is not None or time.monotonic() >= until:
                    raise SessionEnded("guest did not publish a fresh capture path")
                time.sleep(0.05)
            self.directory = self._owned_directory()
            self.airplay_feed = Feed(self.airplay_capture_path)
            ready = threading.Event()
            outcome = []

            def read_ready():
                try:
                    outcome.append(packet(self.guest.stdout, 4))
                except BaseException as exc:
                    outcome.append(exc)
                finally:
                    ready.set()

            reader = threading.Thread(target=read_ready, daemon=True)
            reader.start()
            if not ready.wait(90):
                self.guest.kill()
                reader.join(timeout=3)
                raise SessionEnded("guest serial readiness timed out")
            if outcome != [b"A14?"]:
                raise SessionEnded("guest did not request one live paired helper")
            self.read_guest_network()
            # The guest starts a 30-second serial-owner clock when it sends
            # A14?. Open the paired helper now; receiver readiness is checked
            # through the AP bridge after authentication. Waiting here can
            # starve the guest's Bluetooth owner before the phone connects.
            if self.phone_preflight is not None:
                self.phone_preflight()
            self.phone, self.peer_fd = self.stack.enter_context(
                phone_child([ROOT / "tmp/paired-phone.exe", "--auth-session"],
                            cwd=ROOT, observe=True))
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def wait_receiver_ready(self, *, probe=verify_receiver,
                            clock=time.monotonic, sleep=time.sleep,
                            timeout: float = 45.0):
        """Bound one owned guest's local RTSP OPTIONS readiness window."""
        if self.directory is None or self.guest is None or self.guest.poll() is not None:
            raise SessionEnded("owned guest ended before receiver readiness")
        until = clock() + timeout
        while clock() < until:
            if self.guest.poll() is not None:
                raise SessionEnded("owned guest ended before receiver readiness")
            try:
                probe("127.0.0.1", RECEIVER_PORT)
            except (OSError, RuntimeError):
                sleep(min(0.25, max(0.0, until-clock())))
                continue
            if self.guest.poll() is not None:
                raise SessionEnded("owned guest ended after receiver readiness")
            print("GR86 stock receiver OPTIONS ready=1", flush=True)
            return
        raise SessionEnded("owned guest receiver did not answer OPTIONS within 45 seconds")

    def _owned_directory(self) -> Path:
        if self.manifest is None:
            raise SessionEnded("merged guest manifest missing")
        relative = self.manifest.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"tmp/bench\.[A-Za-z0-9]+", relative):
            raise SessionEnded("merged guest manifest is not an owned bench path")
        directory = ROOT / relative
        if not directory.is_dir():
            raise SessionEnded("merged guest directory is absent")
        return directory

    @property
    def airplay_capture_path(self) -> Path:
        if self.directory is None:
            raise SessionEnded("guest capture unavailable")
        return self.directory / "controller.pcap"

    @property
    def controller_inlet_socket(self) -> str:
        if self.directory is None:
            raise SessionEnded("guest inlet unavailable")
        path = (self.directory / "controller.path").read_text(encoding="ascii").strip()
        if not re.fullmatch(r"/tmp/gr86-merged-live\.[A-Za-z0-9]+/controller\.sock", path):
            raise SessionEnded("guest inlet is not one owned QEMU socket")
        return path

    def require_wifi_forward(self):
        if self.directory is None or self.guest is None or self.guest.poll() is not None:
            raise SessionEnded("owned guest is not active for 5703 delivery")
        relative = self.directory.relative_to(ROOT).as_posix()
        result = subprocess.run(
            ["wsl.exe", "-d", "Ubuntu", "--exec", "python3", "-c",
             WIFI_FORWARD_CHECK, relative], cwd=ROOT,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=6, check=False)
        if result.returncode:
            raise SessionEnded("17084 credential forward is not this owned guest")

    def read_guest_network(self):
        """Read one current guest ioctl measurement from this QEMU console."""
        if self.directory is None or self.guest is None or self.guest.poll() is not None:
            raise SessionEnded("current guest network measurement unavailable")
        self.require_wifi_forward()
        console = self.directory / "console"
        if not console.is_file() or console.stat().st_size > 1_000_000:
            raise SessionEnded("current guest console is absent or oversized")
        marker = re.findall(
            r"^GR86 guest network ifindex=([1-9][0-9]*) ipv4=(192\.0\.2\.1) "
            r"virtio_gateway=(192\.0\.2\.2)$",
            console.read_text(encoding="ascii", errors="ignore"), re.MULTILINE)
        if len(marker) != 1 or int(marker[0][0]) > 0xFFFFFFFF:
            raise SessionEnded("one measured guest virtio interface was not observed")
        return int(marker[0][0]), marker[0][1], marker[0][2]

    def request_guest_stop(self):
        """One live guest ttyS1 stop sentinel, after phone forwarding has stopped."""
        if self._stop_sent or self.guest is None or self.guest.poll() is not None:
            return
        self._stop_sent = True
        if self.guest.stdin is None:
            raise SessionEnded("guest stop stream is unavailable")
        self.guest.stdin.write(b"X")
        self.guest.stdin.flush()
        self.guest.stdin.close()

    def __exit__(self, *_):
        errors = []
        if self.phone is not None and self.phone.poll() is None:
            self.phone.kill()
        try:
            self.stack.close()
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            errors.append(exc)
        if self.directory is not None:
            for action in (lambda: stop_owned_guest(self.directory, "merged-live"),
                           lambda: stop_owned_live_tcp_signer(self.directory)):
                try:
                    action()
                except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                    errors.append(exc)
        if self.guest is not None:
            if self.guest.poll() is None:
                self.guest.kill()
            try:
                self.guest.wait(timeout=8)
            except subprocess.TimeoutExpired as exc:
                errors.append(exc)
            if self.guest.stdin:
                self.guest.stdin.close()
            if self.guest.stdout:
                self.guest.stdout.close()
        if self.directory is not None:
            for port in (19702, RECEIVER_PORT):
                if not closed_after_exit(port):
                    errors.append(SessionEnded("owned guest listener remained"))
        if self.manifest is not None:
            self.manifest.unlink(missing_ok=True)
        if self.log is not None:
            self.log.close()
        self.phone = self.guest = self.directory = None
        if errors:
            raise SessionEnded("exact guest/phone/signer cleanup failed") from errors[0]


class PersistentSession(AbstractContextManager):
    """Keep one real paired helper, AuthAttempt and guest until outer cleanup."""

    def __init__(self, endpoints_factory=RealEndpoints, *,
                 stock_session_probe: Callable | None = None,
                 clock=time.monotonic, v3_auth_relay: bool = False,
                 v3_key_path: Path | None = None, development_service=None):
        if development_service is not None and (not v3_auth_relay or v3_key_path is not None):
            raise ValueError("the isolated provider requires its own explicit V3 profile")
        self.development_service = development_service
        if v3_key_path is not None and not v3_auth_relay:
            raise ValueError("V3 key path requires explicit V3 auth relay")
        self.endpoints_factory = endpoints_factory
        self.stock_session_probe = stock_session_probe
        self.clock = clock
        self.v3_auth_relay = v3_auth_relay
        self.v3_key_path = v3_key_path
        self.endpoints = None
        self.owner = None
        self.attempt = None
        self.peer: ObservedPairedPeer | None = None
        self.accepted = threading.Event()
        self.stopped = threading.Event()
        self.failure = None
        self._close_lock = threading.Lock()
        self._close_cause: str | None = None
        self._close_at: float | None = None
        self._media_release = None
        self._release_lock = threading.Lock()
        self.media_released = threading.Event()
        self.media_releasing = threading.Event()
        self.threads = []
        self.started_at = None
        self.expires_at = None
        self._closed = False
        self._controller_endpoints = None
        self._lifetime_timer = None
        self._stock_observer = None
        self._wifi_request = None
        self._wifi_lock = threading.Lock()
        self._handshake_stage = "SERIAL_DETECTION"

    def __enter__(self):
        self.endpoints = self.endpoints_factory().__enter__()
        self.started_at = self.clock()
        self.expires_at = self.started_at + MAX_SECONDS
        self._lifetime_timer = threading.Timer(MAX_SECONDS, self._expire)
        self._lifetime_timer.daemon = True
        self._lifetime_timer.start()
        return self

    def _expire(self):
        self._stop("lifetime_expired", SessionEnded("one-attempt session lifetime expired"))
        if self.endpoints is not None:
            for child in (self.endpoints.phone, self.endpoints.guest):
                if child is not None and child.poll() is None:
                    child.kill()

    def bind_owner(self, owner):
        if self.owner is not None or self.endpoints is None:
            raise SessionEnded("owner must bind once to one open guest")
        self.owner = owner

    def install_media_release(self, confirm):
        """Arm one current attempt to recognize stock remote Bluetooth DISC."""
        if (not callable(confirm) or self._media_release is not None or
                self.owner is None or self.attempt is None or self.stopped.is_set()):
            raise SessionEnded("media release cannot be armed")
        self._media_release = confirm

    def _confirm_media_release(self):
        guest = self.endpoints.guest if self.endpoints is not None else None
        if (guest is None or not getattr(guest, "remote_disc", False) or
                self._media_release is None):
            return False
        with self._release_lock:
            if self.media_released.is_set():
                return True
            if self.stopped.is_set() or not guest.remote_disc:
                return False
            self.media_releasing.set()
            try:
                if not self._media_release():
                    return False
                self.media_released.set()
                self._stop("guest_eof")
                return True
            finally:
                self.media_releasing.clear()

    @property
    def close_cause(self) -> str | None:
        """First observed relay stop, or None for cleanup or an unclassified stop."""
        with self._close_lock:
            return self._close_cause

    @property
    def first_close(self):
        """Read the clock at the relay stop, before owner or AP teardown."""
        with self._close_lock:
            return self._close_cause, self._close_at

    def _fail(self, error):
        self._stop(None, error)

    def _stop(self, cause: str | None, error=None):
        # Publish the fixed reason before waking waiters. A second relay or
        # timer must never relabel an earlier stop, including owner teardown.
        with self._close_lock:
            if not self.stopped.is_set():
                self._close_cause = cause
                self._close_at = time.monotonic() if cause is not None else None
            if error is not None and self.failure is None:
                self.failure = error
            self.stopped.set()
        if error is None:
            return
        self.accepted.set()
        if self.owner is not None:
            self.owner.disconnected()
        elif self.attempt is not None:
            self.attempt.revoke()

    def _real_handshake(self):
        guest, phone = self.endpoints.guest, self.endpoints.phone
        peer = relay(guest, phone, first=True, pair=True,
                     peer_fd=self.endpoints.peer_fd,
                     private_peer_preamble=True,
                     stage_callback=lambda stage: setattr(
                         self, "_handshake_stage", stage))
        if not isinstance(peer, ObservedPairedPeer):
            raise SessionEnded("no privately observed paired peer")
        self.peer = peer
        self.attempt = AuthAttempt(peer, phone, timeout=60)
        self._handshake_stage = "GUEST_CERTIFICATE"
        if self.development_service is not None:
            response = paired_certificate_response(guest.stdout, provider=self.development_service)
        else:
            response = paired_certificate_response(guest.stdout)
        send(phone.stdin, response)
        challenge_frame = None
        for length in (9, 52):
            self._handshake_stage = "PHONE_AA02" if length == 52 else "PHONE_CERT_ACK"
            frame = bounded_frame(phone.stdout)
            if len(frame) != length or (length == 52 and frame[13:15] != b"\xaa\x02"):
                raise SessionEnded("unexpected paired authentication request")
            if length == 52:
                self.attempt.phone_challenge(frame, phone)
                challenge_frame = frame
            send(guest.stdin, frame)
        for _ in range(3):
            self._handshake_stage = "GUEST_AA03"
            frame = bounded_frame(guest.stdout)
            if len(frame) > 9:
                authentication_message(frame, b"\xaa\x03")
                if self.v3_auth_relay:
                    if challenge_frame is None:
                        raise SessionEnded("missing bound V3 challenge")
                    if self.development_service is not None:
                        from auth_v3_relay import service_response
                        frame = service_response(challenge_frame, frame, self.development_service.sign)
                    else:
                        key_path = self.v3_key_path
                        if key_path is None:
                            key_path = next((ROOT / "tmp/a14-home/private-identity").glob("*.pk8"), None)
                        if key_path is None:
                            raise SessionEnded("local development signing key missing")
                        frame = v3_response(challenge_frame, frame, key_path)
            send(phone.stdin, frame)
            if len(frame) > 9:
                self.attempt.broker_signature_delivered(frame, phone)
                self._handshake_stage = "PHONE_AA05"
                return
        raise SessionEnded("guest did not return one signature response")

    def _relay_phone(self):
        cause = "phone_read"
        try:
            guest, phone = self.endpoints.guest, self.endpoints.phone
            for _ in range(MAX_FRAMES):
                if self.stopped.is_set():
                    return
                cause = "phone_read"
                frame = bounded_frame(phone.stdout, allow_eof=True)
                if frame is None:
                    if self._confirm_media_release():
                        return
                    cause = "phone_eof"
                    raise SessionEnded("selected phone helper disconnected")
                cause = "phone_rejected"
                self.attempt.phone_continuation(frame, phone)
                cause = "guest_write"
                send(guest.stdin, frame)
                if self.attempt.accepted_observed:
                    self.accepted.set()
            cause = "phone_frame_limit"
            raise SessionEnded("phone frame budget exhausted")
        except (OSError, RuntimeError, ValueError) as exc:
            if not self.stopped.is_set():
                self._stop(cause, exc)

    def _relay_guest(self):
        cause = "guest_read"
        try:
            guest, phone = self.endpoints.guest, self.endpoints.phone
            for _ in range(MAX_FRAMES):
                if self.stopped.is_set():
                    return
                cause = "guest_read"
                frame = bounded_frame(guest.stdout, allow_eof=True)
                if frame is None:
                    if self._confirm_media_release():
                        return
                    cause = "guest_eof"
                    raise SessionEnded("selected guest serial client disconnected")
                cause = "phone_write"
                send(phone.stdin, frame)
            cause = "guest_frame_limit"
            raise SessionEnded("guest frame budget exhausted")
        except (OSError, RuntimeError, ValueError) as exc:
            if not self.stopped.is_set():
                self._stop(cause, exc)

    def wait_aa05(self, deadline: float):
        if self.endpoints is None or self.owner is None or self.attempt is not None:
            raise SessionEnded("one open guest and one bound owner are required")
        if deadline <= self.clock() or deadline-self.started_at > 180:
            raise SessionEnded("authentication deadline is not bounded")
        handshake_timer = threading.Timer(60, self._expire)
        handshake_timer.daemon = True
        handshake_timer.start()
        try:
            self._real_handshake()
        except (OSError, RuntimeError, ValueError) as exc:
            self.stopped.set()
            if self.attempt is not None:
                self.attempt.revoke()
            raise SessionStageError(self._handshake_stage) from exc
        except BaseException:
            self.stopped.set()
            if self.attempt is not None:
                self.attempt.revoke()
            raise
        finally:
            handshake_timer.cancel()
        if self.stopped.is_set():
            raise SessionEnded("authentication handshake ended with guest or phone")
        self.threads = [threading.Thread(target=self._relay_guest, daemon=True),
                        threading.Thread(target=self._relay_phone, daemon=True)]
        for worker in self.threads:
            worker.start()
        until = min(deadline, self.clock() + 60)
        while self.clock() < until:
            if self.accepted.wait(0.1):
                if self.failure is not None:
                    raise SessionEnded("paired helper or guest ended before AA05") from self.failure
                self.attempt.accepted_peer(self.endpoints.phone)
                return self.attempt, self.endpoints.phone
            if self.endpoints.phone.poll() is not None or self.endpoints.guest.poll() is not None:
                self._fail(SessionEnded("paired helper or guest exited before AA05"))
        self._fail(SessionEnded("AA05 not observed before deadline"))
        raise SessionEnded("AA05 not observed before deadline")

    def selected_bluetooth(self) -> str:
        if self.attempt is None or self.endpoints is None or self.stopped.is_set():
            raise SessionEnded("no live selected Bluetooth peer")
        peer = self.attempt.accepted_peer(self.endpoints.phone)
        return ":".join(f"{value:02x}" for value in peer.address.to_bytes(6, "big"))

    def claim_wifi_5702_request(self, local_id: int, nonce: bytes):
        """One guest callback request for the same live AA05 helper/guest.

        The guest listener is responsible for proving that its selected stock
        local ID sent 5702; this host has no independent local-ID channel.
        """
        if not isinstance(local_id, int) or not 0 < local_id <= 0xFFFFFFFF or \
                not isinstance(nonce, bytes) or len(nonce) != 16 or not any(nonce) or \
                self.endpoints is None or self.attempt is None or self.stopped.is_set() or \
                self.owner is None or self.endpoints.phone.poll() is not None or \
                self.endpoints.guest.poll() is not None:
            raise SessionEnded("one live selected 5702 request required")
        peer = self.attempt.accepted_peer(self.endpoints.phone)
        if peer.address != self.owner.current().binding.peer:
            raise SessionEnded("guest 5702 request differs from AA05 peer")
        with self._wifi_lock:
            if self._wifi_request is not None:
                raise SessionEnded("5702 credential request was already claimed")
            self._wifi_request = (local_id, nonce)

    def require_wifi_forward(self):
        if self.endpoints is None or self.stopped.is_set() or self.owner is None or \
                self.attempt is None:
            raise SessionEnded("no active AA05 guest for private 5703 channel")
        self.attempt.accepted_peer(self.endpoints.phone)
        self.owner.current()
        self.endpoints.require_wifi_forward()

    def wired_takeover(self):
        self._stop("wired_takeover")
        if self.owner is not None:
            self.owner.wired_takeover()

    def wait_stock_session(self, deadline: float):
        probe = self.stock_session_probe
        if probe is None and self._stock_observer is not None:
            probe = lambda _session, until: self._stock_observer.wait(until)
        if probe is None:
            raise MissingSessionEvidence("no current stock session observer")
        if self.stopped.is_set() or self.owner is None or deadline <= self.clock():
            raise SessionEnded("stock session owner ended")
        evidence = probe(self, deadline)
        if self.stopped.is_set():
            raise SessionEnded("stock session owner ended during observation")
        lease = self.owner.current()
        now = self.clock()
        if self._stock_observer is not None and \
                (self.airplay_feed.identity is None or
                 self._stock_observer.witness.identity != self.airplay_feed.identity):
            raise MissingSessionEvidence("controller witness differs from fresh AirPlay capture")
        if not isinstance(evidence, StockSessionEvidence) or \
                evidence.owner_token != lease.binding.token or \
                evidence.ap_generation != lease.binding.ap_generation or \
                (self._stock_observer is not None and
                 (self._stock_observer.selected is None or
                  evidence.selected_ipv4 != self._stock_observer.selected.record.ipv4 or
                  evidence.controller_port != self._stock_observer.selected.record.port)) or \
                not evidence.controller_get_200 or not evidence.receiver_setup_200 or \
                not 0 <= now-evidence.observed_at <= 30:
            raise MissingSessionEvidence("no fresh stock control/receiver evidence for owner")

    def install_stock_observer(self, observer: StockSessionObserver):
        if not isinstance(observer, StockSessionObserver) or self._stock_observer is not None or \
                self.owner is None or observer.binding != self.owner.current().binding or \
                observer.witness is None or self.endpoints is None or \
                observer.witness.path != self.endpoints.airplay_capture_path:
            raise SessionEnded("stock observer is not bound to this AA05/AP owner")
        self._stock_observer = observer

    @property
    def stock_observer(self) -> StockSessionObserver:
        if self._stock_observer is None:
            raise MissingSessionEvidence("stock observer has not been installed")
        return self._stock_observer

    @property
    def airplay_capture_path(self):
        return self.endpoints.airplay_capture_path

    @property
    def airplay_feed(self):
        if self.endpoints is None or self.endpoints.airplay_feed is None:
            raise SessionEnded("fresh AirPlay feed was not armed before guest boot")
        return self.endpoints.airplay_feed

    @property
    def airplay_host_name(self):
        return "gr86-ap.local"

    def bind_controller_endpoints(self, endpoints: ControllerEndpoints):
        if self.endpoints is None or self.stopped.is_set() or \
                not isinstance(endpoints, ControllerEndpoints) or \
                endpoints.qemu_inlet_socket != self.endpoints.controller_inlet_socket:
            raise SessionEnded("controller endpoints are not bound to this live guest")
        if self._controller_endpoints is not None:
            raise SessionEnded("controller endpoints already bound")
        self._controller_endpoints = endpoints

    @property
    def controller_endpoints(self) -> ControllerEndpoints:
        if self._controller_endpoints is None:
            raise MissingSessionEvidence("measured controller endpoints not supplied")
        return self._controller_endpoints

    def __exit__(self, *_):
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            self.stopped.set()
        if self._lifetime_timer is not None:
            self._lifetime_timer.cancel()
        if self._stock_observer is not None:
            self._stock_observer.revoke()
        stop_error = None
        if self.endpoints is not None:
            phone = self.endpoints.phone
            if phone is not None and phone.poll() is None:
                phone.kill()
            # The phone-to-guest writer must stop before the ttyS1 sentinel.
            if len(self.threads) > 1:
                self.threads[1].join(timeout=3)
            if len(self.threads) <= 1 or not self.threads[1].is_alive():
                try:
                    self.endpoints.request_guest_stop()
                except (OSError, RuntimeError, ValueError) as exc:
                    stop_error = exc
        if self.owner is not None:
            self.owner.disconnected()
        if self.attempt is not None:
            self.attempt.revoke()
        cleanup_error = None
        if self.endpoints is not None:
            try:
                self.endpoints.__exit__(None, None, None)
            except BaseException as exc:
                cleanup_error = exc
        for worker in self.threads:
            worker.join(timeout=3)
            if worker.is_alive():
                raise SessionEnded("serial relay thread remained after guest cleanup")
        if cleanup_error is not None:
            raise SessionEnded("owned endpoint cleanup failed") from cleanup_error
        if stop_error is not None:
            raise SessionEnded("guest stop sentinel failed") from stop_error


def session_driver(*, allow_live: bool = False,
                   v3_auth_relay: bool = False):
    """Explicit opt-in constructor; never used by the blocked CLI."""
    if not allow_live:
        raise SessionEnded("real paired-phone session requires explicit live opt-in")
    return PersistentSession(v3_auth_relay=v3_auth_relay)
