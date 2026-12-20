"""Header-only evidence for one owner-bound factory control and RTSP exchange.

No traffic is sent here. Constructing this object has no network side effects.
The result proves two control/transport handshakes, not CarPlay UI or media.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from pathlib import Path
import threading
import time
from typing import Callable

from controller_answer import MeasuredGatewayRoute, OwnerBinding
from live_mdns import complete_frames, MAX_CAPTURE
from selected_ap_controller import SelectedApController, require_selected


MAX_HEADER = 4096
MAX_RTSP_BODY = 1 << 20
MAX_ENCRYPTED_PLAINTEXT = 1024
ENCRYPTED_CLOSE_GRACE = 5.0
POST_SETUP_OBSERVE = 60.0
SETUP_WRITTEN_MARKER = b"GR86 AirPlay SETUP response written=1 result=0"


class EncryptedAirPlayFlowEnded(TimeoutError):
    """An authenticated encrypted receiver flow closed with no replacement."""


@dataclass(frozen=True, repr=False)
class StockSessionEvidence:
    owner_token: int
    ap_generation: int
    selected_ipv4: str
    controller_port: int
    controller_get_200: bool
    receiver_setup_200: bool
    observed_at: float


class _Head:
    def __init__(self):
        self.data = bytearray()
        self.done = False

    def push(self, chunk: bytes) -> bytes | None:
        if self.done:
            return None
        remaining = MAX_HEADER - len(self.data)
        if remaining <= 0:
            self.done = True
            self.data.clear()
            return None
        self.data.extend(chunk[:remaining])
        end = self.data.find(b"\r\n\r\n")
        if end < 0:
            if len(chunk) > remaining or len(self.data) >= MAX_HEADER:
                self.done = True
                self.data.clear()
            return None
        result = bytes(self.data[:end+4])
        self.done = True
        self.data.clear()
        return result


class _RtspFramer:
    """Return headers from a TCP stream while skipping bounded message bodies."""

    def __init__(self):
        self.data = bytearray()
        self.body_remaining = 0

    def push(self, chunk: bytes) -> list[bytes]:
        self.data.extend(chunk)
        heads = []
        while True:
            if self.body_remaining:
                discard = min(self.body_remaining, len(self.data))
                del self.data[:discard]
                self.body_remaining -= discard
                if self.body_remaining:
                    break
            end = self.data.find(b"\r\n\r\n")
            if end < 0:
                if len(self.data) > MAX_HEADER:
                    raise ValueError("RTSP header too large")
                break
            if end + 4 > MAX_HEADER:
                raise ValueError("RTSP header too large")
            head = bytes(self.data[:end+4])
            del self.data[:end+4]
            # Absence means no body. Duplicate or malformed lengths must not
            # desynchronize the following transaction on a persistent socket.
            lengths = [line.split(b":", 1)[1].strip()
                       for line in head.split(b"\r\n")[1:]
                       if b":" in line and
                       line.split(b":", 1)[0].lower() == b"content-length"]
            if len(lengths) > 1 or (lengths and not lengths[0].isdigit()):
                raise ValueError("invalid RTSP content length")
            self.body_remaining = int(lengths[0]) if lengths else 0
            if self.body_remaining > MAX_RTSP_BODY:
                raise ValueError("RTSP body too large")
            heads.append(head)
        return heads


class _EncryptedRecordFramer:
    """Recognize bounded AirPlay control records without inspecting plaintext."""

    def __init__(self):
        self.data = bytearray()

    def push(self, chunk: bytes) -> int:
        self.data.extend(chunk)
        complete = 0
        while len(self.data) >= 2:
            length = int.from_bytes(self.data[:2], "little")
            if not 0 < length <= MAX_ENCRYPTED_PLAINTEXT:
                raise ValueError("invalid encrypted AirPlay record length")
            total = 2 + length + 16
            if len(self.data) < total:
                break
            del self.data[:total]
            complete += 1
        if len(self.data) > 2 + MAX_ENCRYPTED_PLAINTEXT + 16:
            raise ValueError("encrypted AirPlay record buffer exceeded")
        return complete


def _header(head: bytes, name: bytes) -> bytes | None:
    values = [line.split(b":", 1)[1].strip() for line in head.split(b"\r\n")[1:]
              if b":" in line and line.split(b":", 1)[0].lower() == name.lower()]
    return values[0] if len(values) == 1 else None


def _status_code(head: bytes) -> str:
    """Only the three-digit HTTP/RTSP status, never a header value."""
    first = head.split(b"\r\n", 1)[0].split(b" ")
    if len(first) >= 2 and len(first[1]) == 3 and first[1].isdigit():
        return first[1].decode("ascii")
    return "other"


class _Exchange:
    def __init__(self, owner, kind: str, flow_id: int = 0):
        self.owner, self.kind = owner, kind
        self.flow_id = flow_id
        self.request_head = _Head()
        self.response_head = _Head()
        self.request_ok = False
        self.cseq = None
        self.requests = _RtspFramer() if kind == "receiver" else None
        self.responses = _RtspFramer() if kind == "receiver" else None
        self.pending: dict[bytes, tuple[bytes, str]] = {}
        self.pair_verify_count = 0
        self.encrypted_mode = False
        self.encrypted_client = _EncryptedRecordFramer() if kind == "receiver" else None
        self.encrypted_upstream = _EncryptedRecordFramer() if kind == "receiver" else None
        self.encrypted_request_seen = False
        self.encrypted_reply_seen = False
        self.encrypted_invalid = False

    def _encrypted(self, chunk: bytes, *, from_phone: bool):
        if self.encrypted_invalid or not chunk:
            return
        framer = self.encrypted_client if from_phone else self.encrypted_upstream
        try:
            count = framer.push(chunk)
        except ValueError:
            self.encrypted_invalid = True
            print("GR86 stock receiver encrypted framing valid=0", flush=True)
            return
        if not count:
            return
        if from_phone:
            self.encrypted_request_seen = True
        else:
            self.encrypted_reply_seen = True
        print(f"GR86 stock receiver encrypted records direction="
              f"{'phone' if from_phone else 'guest'} count={count}", flush=True)
        if self.encrypted_request_seen and self.encrypted_reply_seen:
            self.owner._record_encrypted_exchange()

    def closed(self):
        if (self.kind == "receiver" and self.encrypted_mode and
                not self.encrypted_invalid and self.encrypted_request_seen and
                self.encrypted_reply_seen):
            self.owner._receiver_flow_closed(self.flow_id)

    def client(self, chunk: bytes):
        self.owner._current()
        if self.kind == "receiver":
            if self.encrypted_mode:
                self._encrypted(chunk, from_phone=True)
                return
            for head in self.requests.push(chunk):
                start = head.split(b"\r\n", 1)[0].split(b" ")
                cseq = _header(head, b"CSeq")
                allowed = {b"OPTIONS", b"ANNOUNCE", b"SETUP", b"RECORD",
                           b"POST", b"GET", b"GET_PARAMETER", b"SET_PARAMETER"}
                valid = (len(start) == 3 and start[0] in allowed and
                         start[2] == b"RTSP/1.0" and cseq is not None and
                         cseq.isdigit() and 0 <= int(cseq) < 1 << 31)
                method = start[0] if start and start[0] in allowed else b"other"
                endpoint = (start[1] if len(start) == 3 and
                            start[1] in {b"/pair-setup", b"/pair-verify",
                                         b"/auth-setup", b"/fp-setup", b"/command",
                                         b"/info"} else b"")
                route = endpoint[1:].decode("ascii") if endpoint else "other"
                print(f"GR86 stock receiver request={method.decode('ascii')} "
                      f"endpoint={route} valid={int(valid)}", flush=True)
                if valid:
                    if len(self.pending) >= 32:
                        self.pending.pop(next(iter(self.pending)))
                    self.pending[cseq] = (method, route)
            return
        if self.request_head.done:
            return
        head = self.request_head.push(chunk)
        if head is None:
            return
        if self.kind == "controller":
            self.request_ok = head.startswith(
                (b"GET /ctrl-int/1/connect HTTP/1.1\r\n",
                 b"GET /ctrl-int/1/connect HTTP/1.0\r\n"))
            print(f"GR86 stock controller GET observed={int(self.request_ok)}",
                  flush=True)

    def upstream(self, chunk: bytes):
        self.owner._current()
        if self.kind == "receiver":
            if self.encrypted_mode:
                self._encrypted(chunk, from_phone=False)
                return
            for head in self.responses.push(chunk):
                cseq = _header(head, b"CSeq")
                match = self.pending.pop(cseq, None) if cseq is not None else None
                accepted = bool(match and head.startswith(b"RTSP/1.0 200 "))
                method, route = match if match else (b"other", "other")
                print(f"GR86 stock receiver RTSP status={_status_code(head)} "
                      f"method={method.decode('ascii')} endpoint={route} "
                      f"cseq_match={int(match is not None)} "
                      f"accepted={int(accepted)}", flush=True)
                if accepted:
                    self.owner._record("receiver", method=method, endpoint=route)
                    if method == b"POST" and route == "pair-verify":
                        self.pair_verify_count += 1
                        if self.pair_verify_count == 2:
                            self.encrypted_mode = True
                            # A TCP read may contain the final plaintext reply
                            # and the first encrypted record together.
                            if self.requests.data:
                                remaining = bytes(self.requests.data)
                                self.requests.data.clear()
                                self._encrypted(remaining, from_phone=True)
                            if self.responses.data:
                                remaining = bytes(self.responses.data)
                                self.responses.data.clear()
                                self._encrypted(remaining, from_phone=False)
            return
        if self.response_head.done:
            return
        head = self.response_head.push(chunk)
        if head is None:
            return
        if self.kind == "controller":
            accepted = self.request_ok and head.startswith(
                (b"HTTP/1.1 200 ", b"HTTP/1.0 200 "))
            print(f"GR86 stock controller HTTP status={_status_code(head)} "
                  f"accepted={int(accepted)}", flush=True)
        if accepted:
            self.owner._record(self.kind)


def _tcp(frame: bytes):
    if len(frame) < 54 or frame[12:14] != b"\x08\x00" or frame[23] != 6:
        return None
    ihl = (frame[14] & 15) * 4
    offset = 14 + ihl
    if ihl < 20 or len(frame) < offset + 20:
        return None
    total = int.from_bytes(frame[16:18], "big")
    tcp_len = (frame[offset+12] >> 4) * 4
    end = min(len(frame), 14+total)
    if total < ihl+tcp_len or tcp_len < 20 or end < offset+tcp_len:
        return None
    return (str(ipaddress.IPv4Address(frame[26:30])),
            str(ipaddress.IPv4Address(frame[30:34])),
            int.from_bytes(frame[offset:offset+2], "big"),
            int.from_bytes(frame[offset+2:offset+4], "big"),
            frame[offset+tcp_len:end])


class _PcapWitness:
    """Fresh guest GET/reply tuple after inlet arm; no packet bytes leave memory."""

    def __init__(self, path: Path, guest: str, gateway: str, *, clock):
        self.path = path
        self.guest, self.gateway, self.clock = guest, gateway, clock
        self.identity = None
        self.count = 0
        self.armed_at = None
        self.exchanges = {}
        self.ok = False
        self.seen_get = False
        self.seen_http = False

    def _frames(self):
        stat = self.path.stat()
        identity = (stat.st_dev, stat.st_ino)
        if stat.st_size > MAX_CAPTURE or stat.st_size < 24 or \
                self.identity is not None and identity != self.identity:
            raise RuntimeError("guest capture replaced, oversized or unavailable")
        data = self.path.read_bytes()
        frames, _partial = complete_frames(data)
        if self.identity is None:
            self.identity = identity
        if len(frames) < self.count:
            raise RuntimeError("guest capture lost prior packets")
        return frames

    def arm(self):
        self.count = len(self._frames())
        self.armed_at = self.clock()

    def poll(self):
        if self.ok:
            return True
        if self.armed_at is None or self.clock() < self.armed_at:
            raise RuntimeError("guest capture witness is not current")
        frames = self._frames()
        for frame in frames[self.count:]:
            item = _tcp(frame)
            if item is None:
                continue
            source, destination, sport, dport, payload = item
            if not payload:
                continue
            if source == self.guest and destination == self.gateway and dport == 19703:
                port = sport
                request, response = self.exchanges.setdefault(port, (_Head(), _Head()))
                head = request.push(payload)
                if head is not None and head.startswith((
                        b"GET /ctrl-int/1/connect HTTP/1.1\r\n",
                        b"GET /ctrl-int/1/connect HTTP/1.0\r\n")) and not self.seen_get:
                    self.seen_get = True
                    print("GR86 guest controller GET observed=1", flush=True)
                if head is not None and not head.startswith((
                        b"GET /ctrl-int/1/connect HTTP/1.1\r\n",
                        b"GET /ctrl-int/1/connect HTTP/1.0\r\n")):
                    self.exchanges.pop(port, None)
            elif source == self.gateway and destination == self.guest and sport == 19703:
                pair = self.exchanges.get(dport)
                if pair is None:
                    continue
                request, response = pair
                head = response.push(payload)
                if head is not None and not self.seen_http:
                    self.seen_http = True
                    print(f"GR86 guest controller HTTP status={_status_code(head)}",
                          flush=True)
                if head is not None and request.done and head.startswith((
                        b"HTTP/1.1 200 ", b"HTTP/1.0 200 ")):
                    self.ok = True
        self.count = len(frames)
        return self.ok


class StockSessionObserver:
    """One owner, current AP generation, selected phone endpoint and route."""

    def __init__(self, binding: OwnerBinding, ap, read_owner: Callable,
                 *, selected_check=require_selected,
                 clock=time.monotonic, allow_fixture: bool = False,
                 capture: Path | None = None,
                 guest_console: Path | None = None,
                 post_setup_observe: float | None = None):
        if not isinstance(binding, OwnerBinding) or not callable(read_owner):
            raise ValueError("one owner binding and live reader required")
        if capture is None and not allow_fixture:
            raise ValueError("fresh owned guest capture required for factory provenance")
        self.binding, self.ap, self.read_owner = binding, ap, read_owner
        self.selected_check, self.clock = selected_check, clock
        self.allow_fixture = allow_fixture
        self.guest_console = Path(guest_console) if guest_console is not None else None
        self.post_setup_observe = post_setup_observe
        self.receiver_setup_written_at: float | None = None
        self.witness = (_PcapWitness(Path(capture), binding.guest_ipv4,
                                     binding.gateway_ipv4, clock=clock)
                        if capture is not None else None)
        self.selected: SelectedApController | None = None
        self.route: MeasuredGatewayRoute | None = None
        self.controller_ok = False
        self.receiver_ok = False
        self.receiver_pair_setup_ok = False
        self.receiver_pair_verify_ok = False
        self.receiver_encrypted_exchange_ok = False
        self.receiver_flow_id = 0
        self.receiver_closed_at: float | None = None
        self.receiver_transactions: list[tuple[str, str]] = []
        self.revoked = False
        self._lock = threading.RLock()
        self._changed = threading.Event()

    def _current(self):
        with self._lock:
            if self.revoked:
                raise RuntimeError("stock session observer revoked")
            try:
                lease = self.read_owner()
                if lease.binding != self.binding or self.clock() >= lease.expires_at:
                    raise RuntimeError("owner lease ended")
                self.ap.require_binding(self.binding)
            except (RuntimeError, ValueError, AttributeError):
                self.revoked = True
                self._changed.set()
                raise RuntimeError("stock session owner/AP changed") from None

    def bind_selected(self, selected: SelectedApController):
        self._current()
        record = self.selected_check(selected, self.binding, self.ap)
        with self._lock:
            if self.selected is not None or record is not selected.record:
                raise RuntimeError("selected controller changed during attempt")
            self.selected = selected

    def arm_controller(self, route: MeasuredGatewayRoute):
        self._current()
        with self._lock:
            if self.selected is None or self.route is not None or \
                    not isinstance(route, MeasuredGatewayRoute):
                raise RuntimeError("one selected controller and measured route required")
            record = self.selected_check(self.selected, self.binding, self.ap)
            if (route.source_ipv4 != record.ipv4 or route.source_port != record.port or
                    route.ap_generation != self.binding.ap_generation or
                    route.owner_token != self.binding.token or route.peer != self.binding.peer or
                    route.guest_ipv4 != self.binding.gateway_ipv4 or route.guest_port != 19703 or
                    self.clock() < route.measured_at or
                    (not self.allow_fixture and route.proof_id.startswith(
                        ("fixture", "synthetic", "test")))):
                raise RuntimeError("measured route differs from selected phone")
            self.route = route
            if self.witness is not None:
                self.witness.arm()

    def receiver_traffic(self, peer, upstream):
        self._current()
        with self._lock:
            if self.selected is None or not isinstance(peer, tuple) or len(peer) < 2 or \
                    upstream != ("127.0.0.1", 17081):
                return None
            record = self.selected.record
            if (peer[0] != record.ipv4 or peer[0] == self.binding.ap_ipv4 or
                    ipaddress.IPv4Address(peer[0]).is_loopback and not self.allow_fixture):
                return None
            self.receiver_flow_id += 1
            self.receiver_closed_at = None
            return _Exchange(self, "receiver", self.receiver_flow_id)

    def controller_traffic(self, _peer, upstream):
        self._current()
        with self._lock:
            if self.route is None or self.selected is None or \
                    upstream != (self.selected.record.ipv4, self.selected.record.port) or \
                    self.clock() < self.route.measured_at or \
                    self.clock() >= self.selected.record.expires_at:
                return None
            return _Exchange(self, "controller")

    def _record(self, kind: str, *, method: bytes = b"", endpoint: str = ""):
        self._current()
        with self._lock:
            if kind == "controller":
                self.controller_ok = True
            elif kind == "receiver":
                self.receiver_transactions.append((method.decode("ascii"), endpoint))
                if len(self.receiver_transactions) > 32:
                    self.receiver_transactions.pop(0)
                if method == b"POST" and endpoint == "pair-setup":
                    self.receiver_pair_setup_ok = True
                elif method == b"POST" and endpoint == "pair-verify":
                    self.receiver_pair_verify_ok = True
                elif method == b"SETUP":
                    self.receiver_ok = True
            if self.controller_ok and self.receiver_ok:
                self._changed.set()

    def _record_encrypted_exchange(self):
        self._current()
        with self._lock:
            if self.receiver_pair_verify_ok and not self.receiver_encrypted_exchange_ok:
                self.receiver_encrypted_exchange_ok = True
                print("GR86 stock receiver encrypted AirPlay exchange observed=1",
                      flush=True)
                self._changed.set()

    def _receiver_flow_closed(self, flow_id: int):
        self._current()
        with self._lock:
            if (flow_id == self.receiver_flow_id and
                    self.receiver_encrypted_exchange_ok and not self.receiver_ok):
                self.receiver_closed_at = self.clock()
                print("GR86 stock receiver encrypted flow closed=1", flush=True)
                self._changed.set()

    def wait(self, deadline: float) -> StockSessionEvidence:
        while self.clock() < deadline:
            self._current()
            witnessed = (self.witness.poll() if self.witness is not None
                         else self.allow_fixture)
            with self._lock:
                # After pair-verify, RTSP is encrypted: the host cannot parse
                # SETUP from TCP. Accept only the current guest's bounded,
                # metadata-only completion marker, with a selected phone and
                # the matching encrypted exchange already observed.
                if (self.guest_console is not None and self.selected is not None and
                        self.route is not None and self.controller_ok and
                        self.receiver_pair_verify_ok and
                        self.receiver_encrypted_exchange_ok and witnessed and
                        self.receiver_setup_written_at is None and
                        self._guest_setup_written()):
                    self.receiver_ok = True
                    self.receiver_setup_written_at = self.clock()
                    print("GR86 stock receiver encrypted SETUP written=1", flush=True)
                if self.controller_ok and self.receiver_ok and witnessed and \
                        self.selected is not None and \
                        (self.receiver_setup_written_at is None or
                         self.clock() - self.receiver_setup_written_at >= (
                             POST_SETUP_OBSERVE if self.post_setup_observe is None
                             else self.post_setup_observe)):
                    record = self.selected.record
                    return StockSessionEvidence(
                        self.binding.token, self.binding.ap_generation,
                        record.ipv4, record.port, True, True, self.clock())
                if (self.controller_ok and self.receiver_encrypted_exchange_ok and
                        self.receiver_closed_at is not None and not self.receiver_ok and
                        self.clock() - self.receiver_closed_at >= ENCRYPTED_CLOSE_GRACE):
                    print("GR86 stock receiver encrypted flow ended "
                          "without replacement=1", flush=True)
                    raise EncryptedAirPlayFlowEnded(
                        "encrypted AirPlay flow ended before confirmed SETUP")
            self._changed.wait(min(0.1, max(0.0, deadline-self.clock())))
        print(f"GR86 stock session timeout controller_http200={int(self.controller_ok)} "
              f"pair_setup200={int(self.receiver_pair_setup_ok)} "
              f"pair_verify200={int(self.receiver_pair_verify_ok)} "
              f"encrypted_exchange={int(self.receiver_encrypted_exchange_ok)} "
              f"receiver_setup200={int(self.receiver_ok)} "
              f"encrypted_setup_written={int(self.receiver_setup_written_at is not None)} "
              f"guest_get200={int(self.witness.ok) if self.witness else 0}",
              flush=True)
        raise TimeoutError("selected phone control/RTSP exchanges not observed")

    def _guest_setup_written(self) -> bool:
        path = self.guest_console
        if path is None:
            return False
        try:
            if not path.is_file() or path.stat().st_size > 1_000_000:
                return False
            return SETUP_WRITTEN_MARKER in path.read_bytes()
        except OSError:
            return False

    def revoke(self):
        with self._lock:
            self.revoked = True
            self._changed.set()
