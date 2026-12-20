"""One pre-identity iAP2 check on the paired guest's dedicated PCI UART.

The local path ends at the link ACK. Only an explicit paired check may
start the one-shot phone helper and pass its first empty request unchanged.
"""
import json
import math
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

from a14_phone_port import PhonePortCheck, _expect
from radio_peer.local_iap_link import DETECT, make_syn_ack


ROOT = Path(__file__).resolve().parents[2]
_SYN_SIZES = (20, 23, 26, 29, 32)


def _valid(frame, sizes, flags, session=0):
    return (len(frame) in sizes and frame[:3] == b"\xff\x5a\0" and frame[3] == len(frame)
            and frame[4] == flags and frame[7] == session and not sum(frame[:9]) % 256
            and not sum(frame[9:]) % 256)


class _Guest:
    """Exact socket reads for the bench relay. Allow only the link exchange."""

    def __init__(self, stream, active, paired):
        self.stream, self.active, self.paired = stream, active, paired
        self.next = "ready"

    def check(self):
        if not self.active():
            raise TimeoutError

    def read(self, size):
        if size != {"detect": 6, "syn": 26, "ack": 9}.get(self.next):
            raise ValueError
        data = b""
        while len(data) < size:
            self.check()
            try:
                block = self.stream.recv(size - len(data))
            except socket.timeout:
                continue
            if not block:
                raise ValueError
            data += block
        self.check()
        if self.next == "detect" and data == DETECT:
            self.next = "echo"
        elif (self.next == "syn" and _valid(data, (26,), 0x80) and data[9] == 1
              and data[19:22] == b"\x0a\0\x01" and data[23:25] == b"\x02\x01"):
            self.syn = data[5]
            self.next = "synack"
        elif self.next == "ack" and _valid(data, (9,), 0x40) and data[6] == self.reply:
            self.ack = data[5]
            self.next = "request" if self.paired else "done"
        else:
            raise ValueError
        return data

    def write(self, data):
        if self.next == "ready" and data == b"Y":
            self.next = "detect"
        elif self.next == "echo" and data == DETECT:
            self.next = "syn"
        elif (self.next == "synack" and _valid(data, _SYN_SIZES, 0xc0)
              and data[9] == 1 and data[6] == self.syn):
            self.reply = data[5]
            self.next = "ack"
        elif (self.next == "request" and _valid(data, (16,), 0x40, 10)
              and data[5] == (self.reply + 1) % 256 and data[6] == self.ack
              and data[9:13] == b"@@\0\x06" and data[13:15] in (b"\xaa\0", b"\x1d\0")):
            self.next = "done"
        else:
            raise ValueError
        self.check()
        self.stream.sendall(data)
        return len(data)

    def flush(self):
        self.check()  # sendall has already completed.


def _local(guest):
    # The bench's full local relay would continue into control traffic.
    guest.write(b"Y")
    guest.write(guest.read(6))
    syn = guest.read(26)
    guest.write(make_syn_ack(syn))
    guest.read(9)


def _paired(guest, *, quiet=False):
    bench = str(ROOT / "tools" / "bench")
    if bench not in sys.path:
        sys.path.insert(0, bench)
    from phone_detection import phone_child, relay

    guest.check()
    command = [ROOT / "tmp" / "a14-home" / "paired-phone.exe", "--first-request"]
    with phone_child(command, cwd=ROOT, observe=False, quiet=quiet) as (phone, _):
        done, killed = threading.Event(), threading.Event()

        def interrupt():
            # The Windows helper's stdout is a blocking pipe. Killing only
            # this child releases any pending read when the paired boot ends.
            while not done.wait(0.05):
                if not guest.active():
                    try:
                        if phone.poll() is None:
                            phone.kill()
                            killed.set()
                    except OSError:
                        continue  # Retry a failed interruption while the read is pending.
                    return

        watchdog = threading.Thread(target=interrupt, name="phone-link-stop", daemon=True)
        try:
            watchdog.start()
            guest.check()
            relay(SimpleNamespace(stdin=guest, stdout=guest), phone, first=True, pair=False)
        finally:
            done.set()
            if watchdog.ident is not None:
                watchdog.join(0.5)
            if not killed.is_set() and phone.poll() is None:
                phone.kill()
                killed.set()
            if killed.is_set():
                phone.wait(timeout=1)


class PhoneLinkCheck(PhonePortCheck):
    def __init__(self, run, *, use_phone: bool):
        if type(use_phone) is not bool:
            raise ValueError("explicit phone link mode required")
        super().__init__(run)
        self._path = run / "phone-link-check.json"
        self._scope = "paired" if use_phone else "local"
        self._attached = False

    def attach(self, command):
        if self._attached or self._stop.is_set() or command.count("-append") != 1:
            raise ValueError("expected one unused paired command")
        index = command.index("-append") + 1
        serials = [command[i + 1] for i, arg in enumerate(command[:-1]) if arg == "-serial"]
        if (index >= len(command) or len(serials) != 2 or serials[1] != "chardev:hydra_uart"
                or serials[0] == serials[1]
                or any(arg.startswith(("gr86.phone_port_check", "gr86.phone_link_check"))
                       for arg in command[index].split())):
            raise ValueError("conflicting paired serial configuration")
        kernel = command[index]
        super().attach(command)
        command[index] = kernel + " gr86.phone_link_check=" + self._scope
        self._attached = True

    def start(self, linux, docker, until):
        if (not self._attached or self._worker is not None or self._stop.is_set()
                or type(until) not in (int, float) or not math.isfinite(until)):
            raise RuntimeError("expected one bounded phone link check")
        super().start(linux, docker, until)

    def _run(self, active):
        connected, state = False, "unknown"
        current = active
        try:
            while active():
                try:
                    stream, peer = self._listener.accept()
                except socket.timeout:
                    continue
                with stream:
                    self._listener.close()
                    if peer[0] != "127.0.0.1":
                        raise ValueError
                    connected = True
                    stream.settimeout(0.25)
                    _expect(stream, b"A14?", active)
                    until = time.monotonic() + 60
                    current = lambda: time.monotonic() < until and active()
                    paired = self._scope == "paired"
                    guest = _Guest(stream, current, paired)
                    if paired:
                        _paired(guest)
                    else:
                        _local(guest)
                    guest.check()
                    if guest.next != "done":
                        raise ValueError
                    state = "first_request" if paired else "link_ack"
                break
        except (TimeoutError, subprocess.TimeoutExpired):
            pass
        except (RuntimeError, ValueError):
            if current():
                state = "unexpected"
        except OSError:
            if current():
                state = "transport_error"
        finally:
            self._listener.close()
            try:
                with self._path.open("x", encoding="ascii") as report:
                    json.dump(dict(scope=self._scope, connected=connected, state=state), report)
                    report.write("\n")
            except OSError:
                print("GR86_PHONE_LINK report_unavailable=1", flush=True)
