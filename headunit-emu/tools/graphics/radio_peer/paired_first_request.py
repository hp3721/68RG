"""One explicitly selected phone check on the A14 Bluetooth service.

The Windows helper owns the encrypted phone link. A14 supplies only detection,
SYN and ACK. Consume the phone's empty first request here, leaving the guest
and the helper with no path to exchange identity or application data.
"""
from __future__ import annotations

import asyncio
from queue import Empty, Full, Queue
import subprocess
import threading
import time

import bench_iap
from a14_phone_link import DETECT, ROOT, _Guest, _paired


class FirstRequest:
    """A single-use session factory. Neither rediscovery nor a new ACL retries it."""

    def __init__(self):
        self.used = False
        self.task = None

    def __call__(self, service, dlc, link):
        if self.used:
            return None
        self.used = True
        return _PhoneSession(self, service, dlc, link)

    async def wait_closed(self):
        if self.task is not None:
            await asyncio.shield(self.task)


class _PhoneSession(bench_iap._Session):
    """Bridge the existing blocking, validated phone check to the Bumble loop."""

    def __init__(self, owner, service, dlc, link):
        super().__init__(service, dlc, link)
        self.owner = owner
        self.loop = asyncio.get_running_loop()
        self.stopped = threading.Event()
        self.inbox = Queue(maxsize=1)
        self.stage = "detect"
        self.fragment = b""

    def attach(self):
        self.dlc.on(self.dlc.EVENT_CLOSE, self.detach)
        try:
            self.service._report("rfcomm")
            if self.service._session is not self:
                return
            if self.service._allowed(self.dlc) is not self.link or self.dlc.sink is not None:
                raise ValueError
            # Like the local session, attach only after all callbacks are ready.
            self.exchange = self
            self.dlc.sink = self.receive
        except Exception:
            self.fail()

    def detach(self, *_):
        self.stopped.set()
        self.fragment = b""
        try:
            self.inbox.put_nowait(b"")
        except Full:
            pass
        super().detach()

    def receive(self, data):
        """Called only by Bumble. Never buffer bytes past the guest ACK."""
        try:
            if not self.current():
                return
            for byte in data:
                if self.stage in ("request", "done"):
                    return
                self.fragment += bytes((byte,))
                # RFCOMM is a stream. A retry can straddle the echo and
                # share a delivery with the first SYN. Hold just its prefix.
                if self.stage in ("detect", "echo", "syn") and DETECT.startswith(self.fragment):
                    if self.fragment == DETECT:
                        self.fragment = b""
                        if self.stage == "detect":
                            self.stage = "echo"
                            self.inbox.put_nowait(DETECT)
                            self.until = time.monotonic() + 60  # Same bound as the PCI UART.
                            self.owner.task = asyncio.create_task(self._run())
                    continue
                if self.stage not in ("syn", "ack") or not self.fragment.startswith(b"\xff\x5a"[:len(self.fragment)]):
                    raise ValueError
                size, following = (26, "synack") if self.stage == "syn" else (9, "request")
                if len(self.fragment) == size:
                    self.stage = following
                    self.inbox.put_nowait(self.fragment)
                    self.fragment = b""
        except Exception:
            self.fail()

    def active(self):
        return not self.stopped.is_set() and time.monotonic() < self.until

    def recv(self, size):
        # Each queue item is exactly one framed guest message. _Guest checks
        # header, lengths, checksums, session, and the actual peer sequence.
        try:
            block = self.inbox.get(timeout=max(0, self.until - time.monotonic()))
        except Empty:
            raise TimeoutError from None
        if not self.active():
            raise TimeoutError
        if len(block) != size:
            raise ValueError
        return block

    def sendall(self, data):
        # _Guest consumes the local helper ready marker. There is no UART
        # command preamble or readiness byte on a Bluetooth DLC.
        if data == b"Y":
            return
        result = asyncio.run_coroutine_threadsafe(self._deliver(data), self.loop)
        try:
            result.result(timeout=max(0, self.until - time.monotonic()))
        finally:
            result.cancel()

    async def _deliver(self, data):
        if not self.active() or not self.current():
            raise TimeoutError
        if self.stage == "request":
            # _Guest validated the empty request after the helper exited.
            # Do not deliver it to stock services or elicit a response.
            self.stage = "done"
            return
        self.stage, event = {"echo": ("syn", "detect"),
                             "synack": ("ack", "syn")}[self.stage]
        self.dlc.write(data)
        if not self.current():
            raise TimeoutError
        self.service._report(event)

    async def _run(self):
        try:
            if not self.current():
                return
            path = ROOT / "tmp" / "a14-home" / "paired-phone.exe"
            if path.resolve(strict=True) != path or not path.is_file():
                raise ValueError
            self.service._report("phone_attempt")
            if not self.current():
                return
            guest = _Guest(self, self.active, True)
            await asyncio.to_thread(_paired, guest, quiet=True)
            if not self.current():
                return
            if not self.active():
                raise TimeoutError
            if guest.next != "done" or self.stage != "done":
                raise ValueError
            self.service._report("link_ack")
            if self.current():
                self.exchange = None
                self.service._report("phone_first_request")
        except (TimeoutError, subprocess.TimeoutExpired, RuntimeError, OSError):
            if self.current():
                self.service._report("phone_unknown")
                self.detach()
        except Exception:
            if self.current():
                if self.active():
                    self.fail()
                else:
                    self.service._report("phone_unknown")
                    self.detach()
        finally:
            self.stopped.set()
