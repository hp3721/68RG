"""Explicit phone owner for the visible QNX + A14 Linux emulator.

An approved virtual hands-free connection opens a stock Bluetooth iAP
channel. Only this worker can borrow that channel and open a Windows bond.
The real phone must accept the normal accessory exchange before Wi-Fi.
The supervisor retains both VMs. No captured screen, PIN or raw message is
needed for these phase reports.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import hashlib
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import time

from a14_projection_devices import Devices
from a14_projection_dlc import DlcPipe, ChannelEnded
from a14_projection_progress import AP_CLEANUP, WIFI_STATES, Handoff, Progress, valid_detail

ROOT = Path(__file__).resolve().parents[2]
for _directory in ("bench", "ap_bridge"):
    _path = str(ROOT / "tools" / _directory)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from ap_lifecycle import ApStartupError, OwnedAp, STARTUP_PHASES
from carplay_live import LiveOwner, host_sources
from live_session import PersistentSession, SessionStageError
from mediatek_go_report import check_driver, query_once, validated_go_channel
from paired_projection import project_phone
from private_peer import phone_child
from wifi_5703_host import wifi_5703

_HELPER = ROOT / "tmp/a14-home/paired-phone.exe"
_HELPER_SHA = "ef1d6923b2cf8e8d2074ce53b4fbc65eed3ae114d38a3732f79a7153f4c0f423"
_STAGES = frozenset(("SERIAL_DETECTION", "GUEST_SYN", "PHONE_SYN_REPLY", "GUEST_LINK_ACK",
                     "PHONE_FIRST_REQUEST", "GUEST_CERTIFICATE", "PHONE_CERT_ACK", "PHONE_AA02",
                     "GUEST_AA03", "PHONE_AA05"))


def check_transport():
    """Static helper verification. Opens no radio, provider, phone or guest."""
    if (_HELPER.resolve(strict=True) != _HELPER or not _HELPER.is_file() or
            hashlib.sha256(_HELPER.read_bytes()).hexdigest() != _HELPER_SHA):
        raise RuntimeError("paired application transport changed")


def wifi_after_failure():
    """Read-only. Query after teardown so Windows CIM latency cannot stall a live link."""
    if sys.platform != "win32":
        return "unknown"
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
             "$ErrorActionPreference='Stop'; . .\\a14_setup_slot.ps1; Get-A14ProjectionWifiState"],
            cwd=Path(__file__).resolve().parent, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        value = result.stdout.decode("ascii").strip()
        if result.returncode == 0 and value in WIFI_STATES:
            return value
    except (OSError, UnicodeError, subprocess.SubprocessError):
        pass
    return "unknown"


class PhoneEndpoints:
    """A relay application, not the Windows guest process, is attempt-owned."""

    def __init__(self, boot, app):
        self.boot = boot
        self.receiver, self.linux = boot.receiver, boot.linux
        self.guest, self.phone, self.peer_fd = app, None, None
        self.resources = ExitStack()

    def __enter__(self):
        try:
            self.boot.require_attempt(self.guest)
            check_transport()
            self.boot.devices.require_active()
            self.phone, self.peer_fd = self.resources.enter_context(phone_child(
                [_HELPER, "--auth-session"], cwd=ROOT, observe=True, quiet=True))
            self.boot.require_attempt(self.guest)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def request_guest_stop(self):
        self.guest.kill()

    def require_wifi_forward(self):
        self.boot.require_attempt(self.guest)
        self.boot.devices.require_active()
        self.receiver.network_for(self.linux)

    def interrupt(self):
        if self.phone is not None and self.phone.poll() is None:
            self.phone.kill()

    def __exit__(self, *_):
        try:
            self.interrupt()
        finally:
            self.resources.close()


class PairedProjection:
    """One boot supervisor. Each later attempt needs a new virtual DLC."""

    def __init__(self, run):
        check_transport()
        self.run = run
        self.devices = Devices(run)
        parent, self.child_socket = socket.socketpair(socket.AF_INET, socket.SOCK_STREAM)
        self.pipe = DlcPipe(parent)
        self.started = time.monotonic()
        self.until = self.linux = self.docker = self.receiver = None
        self.current = self.owner = self.worker = None
        self.stop = threading.Event()
        self._closed = False
        self._safe = True
        self._worker_cleanup_failed = False
        self.stage = "boot"
        self.attempt_number = 0
        self.progress = Progress(run, self.started)

    def note(self, step):
        self.stage = step
        print(f"GR86_PROJECTION t_ms={int((time.monotonic()-self.started)*1000)} state={step}",
              flush=True)
        self.progress.record(step, self.attempt_number)

    def attach(self, cmd):
        self.devices.attach(cmd)

    def start(self, linux, docker, receiver, until):
        if self.worker is not None or self.stop.is_set() or receiver is None:
            raise RuntimeError("invalid paired projection owner")
        self.linux, self.docker = linux, docker
        self.receiver, self.until = receiver, until
        self.receiver.on_projection_step = self.note
        self.pipe.start()
        self.worker = threading.Thread(target=self._run, name="a14-projection")
        self.worker.start()

    def require_attempt(self, app):
        if (self.stop.is_set() or time.monotonic() >= self.until or
                self.linux.poll() is not None or self.docker.poll() is not None or
                self.current is None or self.current.guest is not app):
            raise ChannelEnded("paired boot ended")
        app.require_current()

    @contextmanager
    def _ap(self):
        app, owner = self.current.guest, self.owner

        def require_accepted():
            self.require_attempt(app)
            if (owner is None or self.owner is not owner or owner.state != "accepted" or
                    self.current.phone is None or self.current.phone.poll() is not None):
                raise ChannelEnded("no accepted phone")

        require_accepted()
        self.note("ap_start")
        ap = OwnedAp(allow_live=True, manual_channel=True, require_current=require_accepted)
        self._safe = False
        failed = False
        try:
            try:
                ap.__enter__()
            except ApStartupError as exc:
                event = dict(reason=exc.reason, phase=exc.phase, exit_code=exc.exit_code)
                if valid_detail("publisher", event):
                    self.progress.detail(self.attempt_number, "publisher", event)
                    print(f"GR86_PROJECTION publisher={exc.reason} phase={exc.phase} "
                          f"exit={exc.exit_code}", flush=True)
                raise
            except RuntimeError as exc:
                # Only bounded fixed events emitted by the AP owner. Never
                # log arbitrary errors, including errors from subprocesses.
                self._publisher_failure(exc)
                raise
            self.note("ap_pending")
            require_accepted()
            self.note("channel")
            # The publisher has already reported PENDING. Use only a
            # current matching GO measurement, never a remembered channel.
            channel = validated_go_channel(query_once(), ap.credentials.ssid)
            state = ap.confirm_scanned_channel(observed_ssid=ap.credentials.ssid,
                                               observed_channel=channel)
            if ap.current() != state or state.channel != channel:
                raise ChannelEnded("AP changed at channel confirmation")
            require_accepted()
            self.note("ap_ready")
            yield ap
        except BaseException:
            failed = True
            raise
        finally:
            try:
                ap.stop()
            except Exception:
                reason = ap.cleanup_reason
                if type(reason) is not str or reason not in AP_CLEANUP:
                    reason = "UNCONFIRMED"
                self.progress.detail(self.attempt_number, "ap_cleanup", reason)
                print(f"GR86_PROJECTION ap_cleanup={reason}", flush=True)
                if not failed:
                    self.note("ap_cleanup_unknown")
                    raise
            else:
                self._safe = True
                print("GR86_PROJECTION ap_stopped=1", flush=True)
                self.progress.record("ap_stopped", self.attempt_number)

    @staticmethod
    def _publisher_failure(exc):
        if type(exc) is not RuntimeError or len(exc.args) != 1 or type(exc.args[0]) is not str:
            return
        reason = exc.args[0]
        status = re.fullmatch(r"AP publisher exited before readiness \(exit=([1-6]|None)\)", reason)
        if status:
            print(f"GR86_PROJECTION publisher_exit={status[1]}", flush=True)
        elif reason.startswith("AP startup timeout phase="):
            phase = reason.removeprefix("AP startup timeout phase=")
            if phase in STARTUP_PHASES or phase == "NO_PHASE":
                print(f"GR86_PROJECTION timeout_phase={phase}", flush=True)

    def _wifi(self, session, credentials, channel, binding, deadline):
        if session.endpoints is not self.current or session.owner is not self.owner:
            raise ChannelEnded("unrelated session")
        app = self.current.guest
        self.require_attempt(app)
        self.note("waiting_5702")
        ack = wifi_5703(session, credentials, channel, binding, deadline,
                        connector=self.devices.connect_wifi, application=app)
        self.note("guest_5703")
        return ack

    def _attempt(self, app):
        self.current = PhoneEndpoints(self, app)
        self.owner = LiveOwner()
        try:
            self.require_attempt(app)
            self.receiver.network_for(self.linux)
            self.note("development_service")
            self.devices.start()
            self.note("phone_link")
            with PersistentSession(endpoints_factory=lambda: self.current,
                                   v3_auth_relay=True, development_service=self.devices) as session:
                session.bind_owner(self.owner)
                self.note("phone_exchange")
                attempt, child = session.wait_aa05(min(time.monotonic() + 60, self.until))
                self.require_attempt(app)
                self.owner.accepted(attempt, child)
                app.guest_address_for(self.owner.peer.address)
                self.note("phone_accepted")
                sources = replace(host_sources(wifi_5703=self._wifi), ap_factory=self._ap)
                trace = Handoff(self.started)
                try:
                    result = project_phone(self.receiver, session, sources, deadline=self.until,
                                           trace=trace)
                finally:
                    if self.stop.is_set():
                        trace.mark("caller_stop")
                    trace.link_close(session)
                    trace.publish(self.progress, self.attempt_number)
                if result == 200:
                    self.note("controller_returned")
                else:
                    self.note("controller_unconfirmed")
        finally:
            self.owner.disconnected()
            self.owner = self.current = None

    def _failure(self, exc):
        # Never stringify a Bluetooth, provider, AP, or protocol exception.
        stage = self.stage
        if isinstance(exc, SessionStageError) and exc.stage in _STAGES:
            stage = exc.stage
        timed_out = isinstance(exc, TimeoutError) or (
            isinstance(exc, ApStartupError) and exc.reason == "STARTUP_TIMEOUT")
        cause = "timeout_unknown" if timed_out else "unconfirmed"
        print(f"GR86_PROJECTION stopped_at={stage} result={cause} attempt={self.attempt_number}", flush=True)
        self.progress.record(stage, self.attempt_number, cause)

    def _run(self):
        try:
            self.note("connecting_endpoints")
            self.devices.connect(self.linux, self.docker, self.until, self.stop)
            if self.stop.is_set():
                return
            check_driver()  # verifies the pinned read-only channel provider
            self.note("waiting_receiver")
            while not self.stop.is_set():
                if (time.monotonic() >= self.until or self.linux.poll() is not None or
                        self.docker.poll() is not None or self.pipe.dead):
                    return
                self.devices.on_demand()
                if self.receiver.ready.wait(0.25):
                    if not self.receiver.available():
                        raise ChannelEnded("receiver unavailable")
                    break
            while not self.stop.is_set() and self.receiver.available():
                self.note("waiting_virtual_channel")
                while True:
                    if self.stop.is_set() or self.linux.poll() is not None or self.docker.poll() is not None:
                        return
                    self.devices.on_demand()
                    try:
                        app = self.pipe.next(min(self.until, time.monotonic()+0.25))
                        break
                    except TimeoutError:
                        if time.monotonic() >= self.until or not self.receiver.available():
                            raise
                if self.stop.is_set():
                    return
                self.attempt_number += 1
                self.note("virtual_channel")
                check_wifi = False
                wifi = None
                try:
                    self._attempt(app)
                except Exception as exc:
                    self._failure(exc)
                    check_wifi = self.stage in {"ap_start", "ap_pending", "channel", "ap_cleanup_unknown"}
                finally:
                    if not self.stop.is_set():
                        self.note("closing_channel")
                        try:
                            self.pipe.finish(app)
                        finally:
                            if check_wifi and not self.stop.is_set():
                                wifi = wifi_after_failure()
                                self.progress.detail(self.attempt_number, "wifi_after", wifi)
                                print(f"GR86_PROJECTION wifi_after={wifi}", flush=True)
                if not self._safe or self.stop.is_set():
                    return
                if wifi in {"missing", "reset_54", "adapter_error", "interface_down", "wlan_stopped"}:
                    self.note("wifi_unavailable")
                    return
                if self.devices.worker is not None:
                    self.note("checking_service")
                    self.devices.require_active()
                self.note("checking_receiver")
                if self.pipe.dead or time.monotonic() >= self.until or not self.receiver.available():
                    self.note("receiver_retired")
                    return
                self.note("waiting_guest_drain")
                if not self.receiver.wait_for_drain(
                        self.attempt_number, lambda: self.stop.is_set() or self.pipe.dead):
                    if not self.stop.is_set():
                        self.note("guest_drain_unknown")
                    return
                if self.stop.is_set() or self.pipe.dead or not self.receiver.available():
                    return
                self.note("retry_available")
        except Exception as exc:
            if not self.stop.is_set():
                self._failure(exc)
        finally:
            try:
                with ExitStack() as cleanup:
                    cleanup.callback(self.pipe.close)
                    cleanup.callback(self.devices.close)
            except Exception:
                self._worker_cleanup_failed = True
                print("GR86_PROJECTION cleanup=unknown", flush=True)
                self.progress.record("cleanup_unknown", self.attempt_number, "unconfirmed")
            else:
                print("GR86_PROJECTION worker_done=1", flush=True)
                self.progress.record("worker_done", self.attempt_number)

    def close(self):
        if self._closed:
            return
        self._closed = True
        self.stop.set()
        endpoints, owner = self.current, self.owner
        with ExitStack() as cleanup:
            cleanup.callback(self.devices.close)
            if self.worker is not None:
                cleanup.callback(self.worker.join)
            cleanup.callback(self.pipe.close)
            cleanup.callback(self.child_socket.close)
            if endpoints is not None:
                cleanup.callback(endpoints.interrupt)
            if owner is not None:
                cleanup.callback(owner.disconnected)
        if self._worker_cleanup_failed:
            raise RuntimeError("paired device cleanup unconfirmed")
        if not self._safe:
            raise RuntimeError("AP removal unconfirmed")
