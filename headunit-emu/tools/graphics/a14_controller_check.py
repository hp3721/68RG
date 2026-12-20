"""One isolated service-discovery check on the paired A14 WHPX guest.

Uses the same controller fixture, HTTP response and RTSP OPTIONS request as
the earlier bench. Only the local QEMU connection is used. No AP, Bluetooth,
identity, pairing, session setup, user input or application state changes.
"""
from __future__ import annotations

import json
from collections import deque
from pathlib import Path
from queue import Full, Queue
import re
import socket
import struct
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools.bench import controller, controller_http_fixture as http, transport
from a14_projection_link import GUEST, isolated_nic
from a14_receiver_info import read_receiver_info
from a14_receiver_feed import ReceiverFeed
from a14_controller_exchange import ControllerProtocolError, exchange
from a14_controller_witness import ControllerWitness
from a14_timing_link import LocalClock
from adapter_loop import AdapterLoop

LOOPBACK = "127.0.0.1"
V4_LISTENER = re.compile(rb"GR86_PHONE_SERVICES t=([0-9]+) hydra=[01] ptap=[01] "
                         rb"aaam_listen=(?:[0-9]+|unknown) control_listen=(?:[0-9]+|unknown) "
                         rb"control_accepted=(?:[0-9]+|unknown) tcp7000_v4=[1-9][0-9]* "
                         rb"tcp7000_v6=(?:[0-9]+|unknown) owner=unknown client=unknown\r?\n")


def read_header(peer):
    # No bodies, raw content in exceptions or output files.
    data = bytearray()
    while len(data) < 4096:
        chunk = peer.recv(4096 - len(data))
        if not chunk:
            break
        data.extend(chunk)
        if b"\r\n\r\n" in data:
            return bytes(data).split(b"\r\n\r\n", 1)[0].split(b"\r\n")
    return []


def options_ok(lines):
    if not lines or lines[0] != b"RTSP/1.0 200 OK":
        return False
    fields = [field.partition(b":") for field in lines[1:]]
    ids = [v.strip() for k, sep, v in fields if sep and k.lower() == b"cseq"]
    return ids == [b"1"] and any(k.lower() == b"public" and sep and
        b"OPTIONS" in [item.strip() for item in v.split(b",")] for k, sep, v in fields)


def local_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((LOOPBACK, 0))
        return sock
    except BaseException:
        sock.close()
        raise


class ControllerCheck:
    """No generic inlet. The only generated answer describes this local fixture."""
    announcement = controller.announcement()
    media_check = False
    _media_prefix = None

    def __init__(self, run, *, media_check: bool = False):
        if type(media_check) is not bool:
            raise ValueError("expected an explicit media check flag")
        self.media_check = media_check
        if media_check:
            from a14_media_ports import MEDIA_PORTS
            self.rtsp, = (local for local, guest in MEDIA_PORTS if guest == transport.PORT)
        self.inlet = self.control = self.rtsp_peer = None
        self.controller_link = self.test_peer = None
        self.deadline = None
        self.clock_replies = Queue(maxsize=8)
        self.expected_udp = deque(maxlen=8)
        self.listeners = []
        self.workers = []
        self.inlet_lock = threading.Lock()
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self.serial = run / "linux-serial.log"
        self.path = run / "controller-check.json"
        if self.path.exists():
            raise ValueError("use a new boot")
        self.clock = LocalClock()
        self.clock_loop = None
        self.receiver_feed = ReceiverFeed()
        self.witness = ControllerWitness()
        self.result = dict(questions=0, answers=0, http="unknown", options="unknown",
                           feed="waiting",
                           controller_sent=0, controller_received=0,
                           udp_check="unknown", udp_protocol="rtcp_v2", udp_writes=0,
                           udp_mirrors=0, info="unknown")
        try:
            for _ in range(2):
                listener = local_socket()
                self.listeners.append(listener)
                listener.listen(1)
                listener.settimeout(0.25)
            # QEMU owns the loopback forwards and aborts on a port collision.
            if not media_check:
                with local_socket() as reserve:
                    self.rtsp = reserve.getsockname()[1]
        except BaseException:
            self.close()
            raise

    def attach_media(self, args, *, feed_port, uart_port, factory_port):
        """Validate the original observed LAN before adding hardware devices."""
        if not self.media_check or self._media_prefix is not None:
            raise ValueError("media check is disabled or already attached")
        from a14_media_ports import attach_media_ports
        inlet, control = (sock.getsockname()[1] for sock in self.listeners)
        attach_media_ports(args, feed_port=feed_port, uart_port=uart_port,
                           reserved_ports=(factory_port, inlet, control))
        self._media_prefix = args.copy()
        self._media_listeners = inlet, control

    def attach(self, args):
        # Match the complete NIC pair. COM2 belongs to the independent
        # hardware profile and has no bearing on host forwarding.
        expected = isolated_nic()
        if self.media_check:
            prefix = self._media_prefix
            if prefix is None or args[:len(prefix)] != prefix:
                raise ValueError("missing or changed media forwarding configuration")
            extra = args[len(prefix):]
            if len(extra) % 2 or any(flag != "-device" for flag in extra[::2]):
                raise ValueError("only device options may follow the media configuration")
        elif args[:len(expected)] != expected:
            raise ValueError("requires the restricted offline projection NIC")
        mdns, ctrl = [sock.getsockname()[1] for sock in self.listeners]
        if self.media_check and (mdns, ctrl) != self._media_listeners:
            raise ValueError("media check listeners changed")
        remote = socket.inet_ntoa(controller.HOST)
        args[1] += f",guestfwd=tcp:{remote}:{controller.PORT}-tcp:{LOOPBACK}:{ctrl}"
        if not self.media_check:
            args[1] += f",hostfwd=tcp:{LOOPBACK}:{self.rtsp}-{GUEST}:{transport.PORT}"
        # The TX path resumes immediately after the redirector. Put our
        # mirror downstream so it sees the reply actually delivered by QEMU.
        args[len(expected):len(expected)] = [
            "-chardev", f"socket,id=fixture_in,host={LOOPBACK},port={mdns},server=off",
            "-object", "filter-redirector,id=fixture_ctrl,netdev=projection,queue=tx,indev=fixture_in",
        ]

    def _set(self, **fields):
        with self.lock:
            self.result.update(fields)
            if "http" in fields or "options" in fields:
                print("GR86_CONTROLLER_CHECK scope=isolated"
                      f" http={self.result['http']} options={self.result['options']}", flush=True)
            temp = self.path.with_suffix(".tmp")
            try:
                temp.write_text(json.dumps(self.result, sort_keys=True)+"\n", encoding="ascii")
                temp.replace(self.path)
            except OSError:
                pass

    def _start(self, func):
        thread = threading.Thread(target=func, daemon=True)
        thread.start()
        self.workers.append(thread)

    def connect(self, linux, docker, until):
        self.deadline = until
        for key, sock in zip(("inlet", "control"), self.listeners):
            while linux.poll() is None and docker.poll() is None and time.monotonic() < until:
                try:
                    con, _ = sock.accept()
                    # A stalled QEMU input must not retain the writer on close.
                    con.settimeout(3 if key == "inlet" else None)
                    setattr(self, key, con)
                    break
                except socket.timeout:
                    continue
            sock.close()
            if getattr(self, key) is None:
                raise RuntimeError("isolated fixture transport unavailable")
        self.clock_loop = AdapterLoop()
        self.controller_link, self.test_peer = socket.socketpair()
        self._start(self._local_controller)
        self._start(self._drain_clock)
        self.clock_loop.call(self.clock.start(self._clock_reply, self._guard_clock))
        self._set()
        self._start(self._http)

    def observed(self, counts):
        # A controller question and a receiver advertisement can arrive in
        # either order. Neither path is delayed to guess when the other starts.
        if self._fresh_registration() and self.result["options"] == "unknown":
            self._set(options="waiting_for_listener")
            self._start(self._options)
        if counts["controller_questions"] <= self.result["questions"]:
            return
        self._set(questions=counts["controller_questions"])
        if self.result["http"] != "unknown":
            return
        packet = self.announcement
        try:
            with self.inlet_lock:
                self.witness.arm()
                self.inlet.sendall(struct.pack("!I", len(packet)) + packet)
            self._set(answers=self.result["answers"]+1)
        except OSError:
            self._set(http="inlet_error")

    def _guard_clock(self):
        if self.stopped.is_set():
            raise RuntimeError("test ended")

    def _fresh_registration(self):
        # Inspection must not lease a registration on behalf of a future
        # publisher. Recheck after asynchronous listener discovery.
        state = self.receiver_feed.status()
        if self.result["feed"] != state:
            self._set(feed=state)
        return state == "ready" and not self.stopped.is_set()

    def connected_udp(self, frame):
        if self.stopped.is_set():
            return
        if len(frame) == 74 and frame[42:46] == b"\x80\xd3\0\x07":
            with self.inlet_lock:
                if frame in self.expected_udp:
                    self.expected_udp.remove(frame)
                    self._set(udp_check="reply_mirrored",
                              udp_mirrors=self.result["udp_mirrors"] + 1)
            return
        if self.clock.session is not None:
            self.clock.session.submit(frame)

    def _clock_reply(self, packet):
        # On the clock loop only enqueue. Disk writes and blocking socket
        # IO belong to the bounded worker, even during a late shutdown.
        self._guard_clock()
        self.clock_replies.put_nowait(packet)

    def _drain_clock(self):
        while not self.stopped.is_set():
            packet = self.clock_replies.get()
            if packet is None or self.stopped.is_set():
                return
            try:
                with self.inlet_lock:
                    if self.stopped.is_set():
                        return
                    self.inlet.sendall(struct.pack("!I", len(packet)) + packet)
                    self.expected_udp.append(packet)
                    self._set(udp_check="reply_written", udp_writes=self.result["udp_writes"] + 1)
            except OSError:
                self._set(udp_check="stopped_unknown" if self.stopped.is_set() else "inlet_error")
                return

    def _local_controller(self):
        """Only this isolated peer knows the test HTTP response."""
        try:
            lines = read_header(self.test_peer)
            if not lines or lines[0] + b"\r\n" != http.REQUEST or self.stopped.is_set():
                return
            self._set(controller_received=1)
            self.test_peer.sendall(http.RESPONSE)
        except OSError:
            pass
        finally:
            try:
                self.test_peer.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _http(self):
        def guard():
            if self.stopped.is_set():
                raise RuntimeError("paired check ended")

        def progress(kind, code):
            if kind == "request":
                self._set(controller_sent=1)
            elif kind == "header":
                self._set(controller_status=code)

        try:
            status = exchange(self.control, self.controller_link, guard,
                              deadline=self.deadline, observed=progress)
            ok = status == 200 and self.result["questions"] and self.result["controller_received"]
            self._set(http="get_answered" if ok else "unexpected")
        except TimeoutError:
            self._set(http="timeout_unknown")
        except ControllerProtocolError:
            self._set(http="stopped_unknown" if self.stopped.is_set() else "invalid_exchange")
        except (OSError, RuntimeError):
            self._set(http="stopped_unknown" if self.stopped.is_set() else "transport_error")

    def _options(self):
        # Use the stock listener and an accepted registration from *this*
        # boot. No timers decide whether the guest is ready to receive.
        tail = b""
        offset = 0
        while not self.stopped.is_set():
            try:
                with self.serial.open("rb") as serial:
                    serial.seek(offset)
                    data = tail + serial.read(65536)
                    offset = serial.tell()
            except FileNotFoundError:
                data = tail
            except OSError:
                self._set(options="listener_unknown")
                return
            match = V4_LISTENER.search(data)
            if match:
                self._set(options="started", listener_uptime_s=int(match[1]))
                break
            tail = data[-256:]
            self.stopped.wait(0.1)
        if self.stopped.is_set():
            return
        try:
            if not self._fresh_registration():
                self._set(options="registration_unknown")
                return
            with socket.create_connection((LOOPBACK, self.rtsp), timeout=10) as peer:
                self.rtsp_peer = peer
                if not self._fresh_registration():
                    self._set(options="registration_unknown")
                    return
                peer.sendall(transport.OPTIONS)
                lines = read_header(peer)
            result = "ok" if options_ok(lines) else ("other" if lines else "no_header")
        except TimeoutError:
            result = "timeout_unknown"
        except OSError:
            result = "transport_error"
        if self.stopped.is_set() and result != "ok":
            result = "stopped_unknown"
        self._set(options=result)
        if result == "ok" and not self.stopped.is_set():
            self._info()

    def _info(self):
        # A fresh connection makes a missing CSeq distinguishable from
        # an earlier response. Do not attempt pairing or session setup.
        try:
            if not self._fresh_registration():
                self._set(info="registration_unknown")
                return
            with socket.create_connection((LOOPBACK, self.rtsp), timeout=10) as peer:
                self.rtsp_peer = peer
                if not self._fresh_registration():
                    self._set(info="registration_unknown")
                    return
                summary = read_receiver_info(peer)
        except TimeoutError:
            summary = {"info": "timeout_unknown"}
        except OSError:
            summary = {"info": "transport_error"}
        if self.stopped.is_set() and summary["info"] != "ok":
            self._set(info="stopped_unknown")
        else:
            self._set(**summary)

    def close(self):
        self.stopped.set()
        self.receiver_feed.close()
        try:
            self.clock_replies.put_nowait(None)
        except Full:
            pass  # A nonempty worker will see stopped without a sentinel.
        for listener in self.listeners:
            listener.close()
        for peer in (self.inlet, self.control, self.rtsp_peer, self.controller_link, self.test_peer):
            if peer:
                try:
                    peer.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                peer.close()
        for thread in self.workers:
            thread.join(timeout=4)
        if self.clock_loop is None:
            self.clock.close()
        else:
            try:
                self.clock_loop.call(self.clock.shutdown())
                session = self.clock.session
                if session is not None:
                    self._set(udp_requests=session.bridge.count_guest,
                              udp_accepted=session.bridge.count_phone,
                              udp_unmirrored=len(self.expected_udp))
            finally:
                self.clock_loop.close()
                self.clock_loop = None
        if self.path.is_file():
            if self.result["options"] in ("started", "waiting_for_listener"):
                self._set(options="stopped_unknown")
            print("GR86_CONTROLLER_SUMMARY scope=isolated"
                  f" questions={self.result['questions']} answers={self.result['answers']}"
                  f" http={self.result['http']} options={self.result['options']}"
                  f" info={self.result['info']} udp_check={self.result['udp_check']}", flush=True)
