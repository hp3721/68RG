"""Opt-in owner of one bounded Windows Wi-Fi Direct lab group.

The C# publisher sends lifecycle and credentials over separate inherited
anonymous pipes. Credentials remain in this process's memory for a later
iAP2 5703 owner; no owner token or controller lease is created here.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time

from publish_airplay import verify_ap_address


ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "tmp/wifi-group.exe"


@dataclass(frozen=True)
class ApState:
    generation: int
    interface_index: int
    ipv4: str
    started_at: float
    channel: int

    def matches(self, binding) -> bool:
        return (self.generation == binding.ap_generation and
                self.interface_index == binding.ap_interface_index and
                self.ipv4 == binding.ap_ipv4)


@dataclass(frozen=True)
class PendingAp:
    generation: int
    interface_index: int
    ipv4: str
    started_at: float


@dataclass(frozen=True, repr=False)
class ApCredentials:
    ssid: str
    passphrase: str


def parse_started(line: bytes, *, now: float) -> ApState:
    try:
        kind, generation, index, address, channel = line.decode("ascii").strip().split("|")
        generation = int(generation)
        index = int(index)
        channel = int(channel)
        ip = ipaddress.IPv4Address(address)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid private AP started event") from exc
    if kind != "STARTED" or not 0 < generation <= (1 << 63)-1 or \
            not 0 < index <= 0xFFFFFFFF or ip.is_unspecified or ip.is_loopback or \
            ip.is_multicast or ip.is_link_local or ip.is_reserved or \
            not 1 <= channel <= 196:
        raise ValueError("invalid AP lifecycle identity")
    return ApState(generation, index, str(ip), now, channel)


def parse_pending(line: bytes, *, now: float) -> PendingAp:
    try:
        kind, generation, index, address = line.decode("ascii").strip().split("|")
        generation = int(generation)
        index = int(index)
        ip = ipaddress.IPv4Address(address)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid private AP pending event") from exc
    if kind != "PENDING" or not 0 < generation <= (1 << 63)-1 or \
            not 0 < index <= 0xFFFFFFFF or ip.is_unspecified or ip.is_loopback or \
            ip.is_multicast or ip.is_link_local or ip.is_reserved:
        raise ValueError("invalid AP pending identity")
    return PendingAp(generation, index, str(ip), now)


_MEASUREMENT_REASONS = frozenset((
    "NO_GROUP", "NO_GUID", "CHANNEL_ZERO", "GROUP_UNSTABLE", "PUBLISHER_NOT_STARTED",
    "BSS_ABSENT", "BSS_DENIED", "BSS_LAYOUT", "BSS_FREQUENCY", "BSS_AMBIGUOUS",
))


def parse_measurement_failure(line: bytes) -> str:
    """Accept only nonsecret radio failure codes from the publisher."""
    try:
        kind, reason = line.decode("ascii").strip().split("|")
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid private AP failure event") from exc
    if kind != "FAILED" or (reason not in _MEASUREMENT_REASONS and not re.fullmatch(
            r"(?:CHANNEL|BSS)_API_[0-9]{1,10}", reason)):
        raise ValueError("invalid private AP failure event")
    return reason


STARTUP_PHASES = frozenset((
    "HOTSPOT_CHECK", "PREFLIGHT_GROUP_CHECK", "PUBLISHER_CREATE",
    "PUBLISHER_CONFIGURE", "START_ENTER", "START_RETURN", "GROUP_WAIT",
    "GROUP_ENUM_ENTER", "GROUP_ENUM_RETURN", "CHANNEL_QUERY_ENTER",
    "CHANNEL_QUERY_RETURN", "BSS_QUERY_ENTER", "BSS_QUERY_RETURN",
    "GROUP_VERIFY_ENTER", "GROUP_VERIFY_RETURN",
))
STARTUP_EXIT_CODES = frozenset((*range(10), 11))
STARTUP_REASONS = _MEASUREMENT_REASONS | frozenset((
    "CHANNEL_API_ERROR", "BSS_API_ERROR", "PUBLISHER_EXIT", "MULTIPLE_GROUPS",
    "STARTUP_TIMEOUT", "INVALID_EVENT", "ADDRESS_UNCONFIRMED", "HELPER_UNAVAILABLE",
    "HELPER_IO",
))
_STARTUP_SECONDS = 35


class ApStartupError(RuntimeError):
    """A bounded diagnostic. Never include arbitrary helper text or exception strings."""

    def __init__(self, reason: str, phase: str = "NO_PHASE", exit_code: int | None = None):
        if (type(reason) is not str or reason not in STARTUP_REASONS or
                type(phase) is not str or (phase != "NO_PHASE" and phase not in STARTUP_PHASES) or
                (exit_code is not None and
                 (type(exit_code) is not int or exit_code not in STARTUP_EXIT_CODES))):
            raise ValueError("invalid AP startup diagnostic")
        self.reason, self.phase, self.exit_code = reason, phase, exit_code
        if reason == "STARTUP_TIMEOUT":
            message = f"AP startup timeout phase={phase}"
        elif reason in ("PUBLISHER_EXIT", "MULTIPLE_GROUPS"):
            message = f"AP publisher exited before readiness (exit={exit_code})"
        elif reason == "HELPER_UNAVAILABLE":
            message = "explicit Windows lab AP start and compiled helper required"
        elif reason in _MEASUREMENT_REASONS or reason in ("CHANNEL_API_ERROR", "BSS_API_ERROR"):
            message = f"AP channel measurement failed ({reason}, exit={exit_code})"
        else:
            message = f"AP startup failed ({reason}, phase={phase}, exit={exit_code})"
        super().__init__(message)


def parse_startup_progress(line: bytes) -> str:
    """Accept only fixed, nonsecret diagnostic phase names from the helper."""
    try:
        kind, phase = line.decode("ascii").strip().split("|")
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid private AP progress event") from exc
    if kind != "PROGRESS" or phase not in STARTUP_PHASES:
        raise ValueError("invalid private AP progress event")
    return phase


def _startup_line(events, deadline, phase, require_current, *, poll_only=False):
    """Only block in short slices when a live caller needs cancellation checks."""
    while True:
        if require_current is not None:
            require_current()
        remaining = deadline - time.monotonic()
        if remaining <= 0 and not poll_only:
            raise ApStartupError("STARTUP_TIMEOUT", phase)
        wait = max(0, remaining)
        if require_current is not None:
            wait = min(wait, 0.1)
        try:
            return events.get(timeout=wait)
        except queue.Empty:
            if wait >= remaining:
                raise ApStartupError("STARTUP_TIMEOUT", phase) from None


def read_startup_state(events: queue.Queue, *, timeout_seconds: float = _STARTUP_SECONDS,
                       require_current=None, on_phase=None, deadline=None) -> bytes | None:
    """Consume progress and preserve the first lifecycle event within one deadline."""
    poll_only = deadline is None and timeout_seconds == 0
    if deadline is None:
        deadline = time.monotonic() + timeout_seconds
    phase = "NO_PHASE"
    while True:
        line = _startup_line(events, deadline, phase, require_current, poll_only=poll_only)
        if line is None or not line.startswith(b"PROGRESS|"):
            return line
        try:
            phase = parse_startup_progress(line)
        except ValueError:
            raise ApStartupError("INVALID_EVENT", phase) from None
        if on_phase is not None:
            on_phase(phase)


def parse_credentials(line: bytes) -> ApCredentials:
    try:
        name, key = line.decode("ascii").strip().split("|")
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid private AP credentials") from exc
    if not re.fullmatch(r"GR86-Lab-[A-HJ-NP-Z2-9]{4}", name) or \
            not re.fullmatch(r"[A-HJ-NP-Z2-9]{12}", key):
        raise ValueError("unexpected AP credential format")
    return ApCredentials(name, key)


def parse_stopped(line: bytes, generation: int) -> bool:
    try:
        kind, current = line.decode("ascii").strip().split("|")
        current = int(current)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid private AP stop event") from exc
    if current != generation or kind not in ("STOPPED", "STOP_FAILED"):
        raise ValueError("AP generation changed during stop")
    return kind == "STOPPED"


def _line_reader(fd: int, out: queue.Queue) -> None:
    data = bytearray()
    try:
        while len(data) <= 256:
            part = os.read(fd, 1)
            if not part:
                out.put(None)
                return
            if part == b"\n":
                out.put(bytes(data))
                data.clear()
            else:
                data.extend(part)
        out.put(None)
    except OSError:
        out.put(None)


class _PreflightBlocked(RuntimeError):
    """The helper saw a hotspot or group, without attributing it to this run."""


def verify_no_group() -> None:
    """Only exit 2 reports a blocked preflight. Other failures are inconclusive."""
    result = subprocess.run([EXE,"--preflight"],cwd=ROOT,
                            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                            timeout=8,check=False)
    if result.returncode == 2:
        raise _PreflightBlocked("Wi-Fi Direct group or hotspot blocked the post-stop check")
    if result.returncode:
        raise RuntimeError("AP removal unconfirmed")


class OwnedAp:
    """One group per process; explicit allow_live is required for Start()."""

    def __init__(self, *, allow_live: bool = False,
                 manual_channel: bool = False,
                 check_address=verify_ap_address,
                 check_closed=verify_no_group,
                 require_current=None):
        if require_current is not None and not callable(require_current):
            raise TypeError("require_current must be callable")
        self.allow_live = allow_live
        self.manual_channel = manual_channel
        self.check_address = check_address
        self.check_closed = check_closed
        self.require_current = require_current
        self.process = None
        self.state = None
        self.pending = None
        self.credentials = None
        self.launched_at = None
        self._fds = []
        self._state_events = queue.Queue()
        self._credential_events = queue.Queue()
        self._stopped = False
        self._cleanup_failed = False
        self._cleanup_reason = None
        self._stop_lock = threading.Lock()

    @property
    def cleanup_reason(self):
        """Separate, sticky cleanup verdict even if startup raised first."""
        return self._cleanup_reason

    def __enter__(self):
        if self._stopped or self._cleanup_failed or self.process is not None:
            raise RuntimeError("AP owner cannot be reused")
        if not self.allow_live or sys.platform != "win32" or not EXE.is_file():
            raise ApStartupError("HELPER_UNAVAILABLE")
        try:
            if self.require_current is not None:
                self.require_current()
            try:
                self._launch()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                raise ApStartupError("HELPER_IO") from None
            self._wait_for_startup()
            return self
        except BaseException:
            try:
                self.stop()
            except Exception:
                # stop() records a sticky verdict. Preserve the original error,
                # including cancellation by the owner of this phone attempt.
                pass
            raise

    def _launch(self):
        import msvcrt

        state_read, state_write = os.pipe()
        self._fds.extend((state_read, state_write))
        cred_read, cred_write = os.pipe()
        self._fds.extend((cred_read, cred_write))
        try:
            state_handle = msvcrt.get_osfhandle(state_write)
            cred_handle = msvcrt.get_osfhandle(cred_write)
            for handle in (state_handle, cred_handle):
                os.set_handle_inheritable(handle, True)
            startup = subprocess.STARTUPINFO()
            startup.lpAttributeList = {"handle_list": [state_handle, cred_handle]}
            # Conservative start of the helper's own 298-second stopwatch.
            # This precedes process creation, so it cannot overstate remaining
            # AP lifetime when the phone is finally opened.
            self.launched_at = time.monotonic()
            self.process = subprocess.Popen(
                [EXE, "--owned-manual-five-minutes" if self.manual_channel else
                 "--owned-five-minutes", "--state-handle", str(state_handle),
                 "--credential-handle", str(cred_handle)], cwd=ROOT,
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, startupinfo=startup, close_fds=True)
        finally:
            for fd in (state_write, cred_write):
                os.close(fd)
                self._fds.remove(fd)
        threading.Thread(target=_line_reader, args=(state_read,self._state_events),
                         daemon=True).start()
        threading.Thread(target=_line_reader, args=(cred_read,self._credential_events),
                         daemon=True).start()

    def _wait_for_startup(self):
        deadline = time.monotonic() + _STARTUP_SECONDS
        phase = "NO_PHASE"

        def remember(value):
            nonlocal phase
            phase = value

        def failure(reason):
            try:
                code = self.process.wait(timeout=min(4, max(0, deadline - time.monotonic())))
            except (subprocess.TimeoutExpired, OSError):
                code = None
            if type(code) is not int or code not in STARTUP_EXIT_CODES:
                code = None
            if reason == "PUBLISHER_EXIT" and code == 7:
                reason = "MULTIPLE_GROUPS"
            return ApStartupError(reason, phase, code)

        state_line = read_startup_state(self._state_events, deadline=deadline,
                                        require_current=self.require_current, on_phase=remember)
        if state_line is None:
            raise failure("PUBLISHER_EXIT")
        if state_line.startswith(b"FAILED|"):
            try:
                reason = parse_measurement_failure(state_line)
            except ValueError:
                raise ApStartupError("INVALID_EVENT", phase) from None
            if reason.startswith(("CHANNEL_API_", "BSS_API_")):
                reason = reason.rsplit("_", 1)[0] + "_ERROR"
            raise failure(reason)
        cred_line = _startup_line(self._credential_events, deadline, phase, self.require_current)
        if cred_line is None:
            raise failure("PUBLISHER_EXIT")
        try:
            self.credentials = parse_credentials(cred_line)
            if self.manual_channel:
                self.pending = parse_pending(state_line, now=time.monotonic())
                identity = self.pending
            else:
                self.state = parse_started(state_line, now=time.monotonic())
                identity = self.state
        except ValueError:
            raise ApStartupError("INVALID_EVENT", phase) from None
        if self.require_current is not None:
            self.require_current()
        try:
            self.check_address(identity.interface_index, identity.ipv4)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            raise ApStartupError("ADDRESS_UNCONFIRMED", phase) from None
        if self.process.poll() is not None:
            raise failure("PUBLISHER_EXIT")
        if self.require_current is not None:
            self.require_current()

    def confirm_scanned_channel(self, *, observed_ssid: str,
                                observed_channel: int) -> ApState:
        """Activate this pending generation from a fresh external scanner result.

        The caller must obtain both values from an independent radio observing
        this very AP while it remains running. The key is never requested.
        """
        pending = self.pending
        if not self.manual_channel or pending is None or self.state is not None or \
                self._stopped or self.process is None or self.process.poll() is not None:
            raise RuntimeError("no pending AP generation for channel confirmation")
        if time.monotonic()-pending.started_at >= 85:
            raise RuntimeError("AP channel observation window expired")
        if self.credentials is None or observed_ssid != self.credentials.ssid or \
                isinstance(observed_channel, bool) or not isinstance(observed_channel, int) or \
                not 1 <= observed_channel <= 196:
            raise ValueError("scanner result does not match pending AP")
        self.check_address(pending.interface_index,pending.ipv4)
        self.process.stdin.write(f"C|{observed_channel}\n".encode("ascii"))
        self.process.stdin.flush()
        line = self._state_events.get(timeout=5)
        if line is None:
            raise RuntimeError("AP publisher ended before channel confirmation")
        state = parse_started(line, now=time.monotonic())
        if (state.generation, state.interface_index, state.ipv4,
                state.channel) != (pending.generation, pending.interface_index,
                                   pending.ipv4, observed_channel):
            raise RuntimeError("AP generation changed during channel confirmation")
        self.check_address(state.interface_index,state.ipv4)
        if self.process.poll() is not None:
            raise RuntimeError("AP publisher ended after channel confirmation")
        self.state = state
        self.pending = None
        return state

    def current(self) -> ApState:
        if self.state is None or self._stopped or self._cleanup_failed or self.process.poll() is not None or \
                time.monotonic()-self.state.started_at >= 298 or \
                not 1 <= self.state.channel <= 196:
            raise RuntimeError("AP generation is no longer live")
        try:
            event = self._state_events.get_nowait()
        except queue.Empty:
            pass
        else:
            # This read may consume the only removal report before stop().
            # EOF, STOP_FAILED or a malformed report cannot confirm removal.
            try:
                if event is None:
                    self._mark_cleanup_failed()
                elif not parse_stopped(event, self.state.generation):
                    self._mark_cleanup_failed("GROUP_REMAINED")
            except ValueError:
                self._mark_cleanup_failed()
            self._stopped = True
            raise RuntimeError("AP generation ended or changed")
        # The owned publisher checks the exact GO index/address/GUID every
        # 500 ms and exits when the group changes. Its process and private
        # state pipe are the hot-path liveness checks here. A PowerShell
        # Get-NetIPAddress call on every bridge accept or TCP chunk stalls
        # the asyncio relay long enough to time out RTSP.
        return self.state

    def require_binding(self, owner) -> ApState:
        """Fail a caller's AP generation/index/address after any group change."""
        state = self.current()
        if not state.matches(owner):
            raise RuntimeError("owner AP binding differs from active group")
        return state

    def _mark_cleanup_failed(self, reason="UNCONFIRMED"):
        self._cleanup_failed = True
        # A STOP_FAILED for the announced generation is stronger evidence
        # than a later, global preflight check.
        if self._cleanup_reason in (None, "UNCONFIRMED") or reason == "GROUP_REMAINED":
            self._cleanup_reason = reason

    def stop(self) -> None:
        """Repeat the verdict even when failed startup already reaped the helper."""
        with self._stop_lock:
            if self.process is not None or self._fds or not self._stopped:
                try:
                    self._stop_once()
                except BaseException:
                    self._mark_cleanup_failed()
                    raise
            if self._cleanup_failed:
                raise RuntimeError("AP removal unconfirmed")

    def _stop_once(self) -> None:
        failure = None
        had_process = self.process is not None
        if self.process is not None:
            if self.process.poll() is None:
                try:
                    self.process.stdin.write(b"X")
                    self.process.stdin.flush()
                except (OSError, ValueError):
                    pass
            if self.process.stdin:
                self.process.stdin.close()  # EOF also requests graceful Stop().
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:
                    self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
                failure = RuntimeError("AP publisher required forced termination")
        if self.state is not None and not self._stopped:
            try:
                event = self._state_events.get(timeout=4)
                if event is None:
                    failure = RuntimeError("AP publisher did not confirm group removal")
                elif not parse_stopped(event, self.state.generation):
                    self._mark_cleanup_failed("GROUP_REMAINED")
                    failure = RuntimeError("AP publisher confirmed a remaining group")
            except (queue.Empty, ValueError):
                failure = RuntimeError("AP stop event missing or invalid")
        if self.state is not None:
            until=time.monotonic()+3
            while time.monotonic()<until:
                try:
                    self.check_address(self.state.interface_index,self.state.ipv4)
                except RuntimeError:
                    break
                time.sleep(0.1)
            else:
                failure = RuntimeError("AP interface remained after publisher stop")
        if had_process:
            try:
                self.check_closed()
            except _PreflightBlocked as exc:
                self._mark_cleanup_failed("PREFLIGHT_BLOCKED")
                failure = failure or exc
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                failure = failure or RuntimeError("AP removal unconfirmed")
        for fd in self._fds:
            try:
                os.close(fd)
            except OSError:
                pass
        self._fds = []
        self._stopped = True
        self.credentials = None
        self.pending = None
        self.process = None
        if failure:
            raise failure

    def __exit__(self, exc_type=None, exc=None, traceback=None):
        try:
            self.stop()
        except Exception:
            if exc_type is None:
                raise
            # The original error leaves the context. The failed removal
            # remains visible via cleanup_reason and every later stop().


def main() -> int:
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-live",action="store_true")
    parser.add_argument("--start",action="store_true")
    parser.add_argument("--seconds",type=int,default=30)
    args=parser.parse_args()
    if not args.allow_live or not args.start or not 1<=args.seconds<=290:
        parser.error("explicit --allow-live --start and 1–290 seconds required")
    with OwnedAp(allow_live=True) as ap:
        print("AP started; interface and generation retained privately")
        deadline=time.monotonic()+args.seconds
        while time.monotonic()<deadline:
            ap.current()
            time.sleep(0.5)
    print("AP stopped and address removed")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
