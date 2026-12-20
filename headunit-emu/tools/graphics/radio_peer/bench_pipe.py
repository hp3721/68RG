"""Private two-port H4 bus for a stock A14 host and an optional test host.

This transport takes only the staged BlueZ pipe. There is no selector for
USB, Windows Bluetooth, a network address or a raw trace file.
"""
from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
import subprocess
import sys
import threading


ROOT = Path(__file__).absolute().parents[3]
STACK = ROOT / "tmp/hci-reference/controller-0236"
# Local disposable CPython 3.12 environment, Bumble 0.0.236. Kept distinct
# from the user's installed packages. Do not check this environment into git.
STACK_DIGEST = "51546590356fd26e7e55b0dbeeabf2886a92fa44ed0eb2dbdd139fb8152b805b"


def verify_stack():
    if sys.version_info[:2] != (3, 12) or STACK.resolve(strict=True) != STACK:
        raise ValueError("incompatible private test host")
    digest = hashlib.sha256()
    for path in sorted(STACK.rglob("*")):
        if path.is_symlink() or path.is_junction():
            raise ValueError("redirected test host package")
        if path.is_file() and path.suffix.lower() in {".py", ".pyd", ".dll", ".pyc"}:
            digest.update(path.relative_to(STACK).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    if digest.hexdigest() != STACK_DIGEST:
        raise ValueError("changed private test host")
    return STACK


def header_size(kind, *, outbound):
    if kind == 2:
        return 4
    if kind == 1 and outbound:
        return 3
    if kind == 4 and not outbound:
        return 2
    raise ValueError("unexpected H4 direction")


def payload_size(kind, header):
    count = int.from_bytes(header[-2:] if kind == 2 else header[-1:], "little")
    if len(header) + count > 4095:
        raise ValueError("H4 packet exceeds virtual UART limit")
    return count


def read_guest(stream):
    first = stream.read(1)
    if not first:
        return None
    size = header_size(first[0], outbound=True)
    header = stream.read(size)
    if len(header) != size:
        raise EOFError
    count = payload_size(first[0], header)
    data = stream.read(count)
    if len(data) != count:
        raise EOFError
    return first + header + data


async def read_pair(stream):
    side, kind = await stream.readexactly(2)
    if side not in (0, 1):
        raise ValueError("invalid private port")
    header = await stream.readexactly(header_size(kind, outbound=False))
    data = await stream.readexactly(payload_size(kind, header))
    return side, bytes([kind]) + header + data


class Scan:
    """Start the test exactly once on the guest's successful Add Device scan."""

    def __init__(self):
        self.pending = self.target = None
        self.active = False
        self.ready = asyncio.Event()

    def command(self, data):
        if len(data) == 5 and data[:4] == b"\x01\x1a\x0c\x01" and data[-1] <= 3:
            self.pending = data[-1]
        elif data == b"\x01\x03\x0c\x00":
            self.pending = self.target = None
            self.active = False
            self.ready.clear()

    def event(self, data):
        if data[:2] != b"\x04\x0e" or len(data) < 3 or data[2] != len(data) - 3:
            return
        if len(data) == 13 and data[4:7] == b"\x09\x10\x00":
            self.target = data[7:]
        elif len(data) == 7 and data[4:6] == b"\x1a\x0c":
            if data[6] == 0 and self.pending is not None:
                self.active = self.pending == 3
            self.pending = None
        if self.active and self.target is not None:
            self.ready.set()
        else:
            self.ready.clear()


class Bus:
    def __init__(self, controller_command, guest_in, guest_out, *, report=None, two_acl=False):
        if type(two_acl) is not bool or (two_acl and (guest_in is None or guest_out is None)):
            raise ValueError("two ACL buffers need a guest")
        self.two_acl = two_acl
        self.command = controller_command
        self.guest_in = guest_in
        self.guest_out = guest_out
        self.report = report
        self.scan = Scan()
        self.sink = None
        self.controller = None
        self.tasks = []
        self.closing = False
        self.credits = [asyncio.Event(), asyncio.Event()]

    def set_packet_sink(self, sink):
        self.sink = sink

    def on_packet(self, data):
        if self.closing:
            return
        if not data:
            raise ValueError("empty test host packet")
        size = header_size(data[0], outbound=True)
        if (len(data) < size + 1 or
                len(data) != 1 + size + payload_size(data[0], data[1:1 + size])):
            raise ValueError("invalid test host packet")
        self._send(b"\x01" + data)

    def _send(self, frame):
        if self.controller.stdin.transport.get_write_buffer_size() > 65536:
            raise BufferError("stalled controller")
        self.controller.stdin.write(frame)

    async def _send_guest(self, frame):
        if frame is not None:
            self.scan.command(frame)
            if self.report is not None:
                # Only label ordinary link lifecycle commands. The address,
                # handle and any command payload stay inside the transport.
                if frame[:4] == b"\x01\x05\x04\x0d":
                    self.report("guest_page")
                elif frame[:4] == b"\x01\x06\x04\x03":
                    self.report("guest_disconnect_request")
            self._send(b"\x00" + frame)
            await self.controller.stdin.drain()

    def _read_guest(self, loop, finished):
        # Anonymous Windows CRT pipes are synchronous. This reader owns only
        # stdin and posts at most one frame to the event loop at a time.
        error = False
        try:
            while not self.closing:
                frame = read_guest(self.guest_in)
                if frame is None or self.closing:
                    break
                asyncio.run_coroutine_threadsafe(self._send_guest(frame), loop).result()
        except Exception:
            error = True
        if not self.closing and not loop.is_closed():
            loop.call_soon_threadsafe(finished, error)

    async def receive_guest(self):
        loop = asyncio.get_running_loop()
        done = loop.create_future()

        def finished(error):
            if not done.done():
                done.set_result(error)

        threading.Thread(target=self._read_guest, args=(loop, finished),
                         name="bench-uart", daemon=True).start()
        if await done:
            raise IOError("guest pipe error")

    async def receive_controller(self):
        while True:
            side, frame = await read_pair(self.controller.stdout)
            if not self.credits[side].is_set():
                if frame != b"\x04\x0f\x04\x00\x01\x00\x00":
                    raise ValueError("missing initial command credit")
                self.credits[side].set()
                if side:
                    # Bumble starts with one command credit of its own.
                    continue
            if side:
                self.sink.on_packet(frame)
            elif self.guest_out is not None:
                self.scan.event(frame)
                self.guest_out.write(frame)
                self.guest_out.flush()

    def controller_args(self):
        args = [*self.command(), "--bench"]
        if self.two_acl:
            args.append("--two-acl")
        return args

    async def __aenter__(self):
        self.controller = await asyncio.create_subprocess_exec(
            *self.controller_args(), cwd=ROOT,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self.tasks.append(asyncio.create_task(self.receive_controller()))
        if self.guest_in is not None:
            self.tasks.append(asyncio.create_task(self.receive_guest()))
        return self

    async def __aexit__(self, *exc):
        self.closing = True
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.controller.stdin.close()
        try:
            await asyncio.wait_for(self.controller.communicate(), 3)
        except TimeoutError:
            if self.controller.returncode is None:
                self.controller.terminate()
            await self.controller.wait()
            raise
        if self.controller.returncode:
            raise IOError("private controller exited abnormally")
