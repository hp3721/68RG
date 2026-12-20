"""One passive HTTP first-line observation per isolated A14 controller slot.

Allocate once per boot. Arm the selected slot before its local DNS-SD answer.
A complete status describes virtual traffic only. No peer or route claims.
"""

import re
import struct
import threading


_GUEST = b"\xc0\x00\x02\x01"
_ALIAS = b"\xc0\x00\x02\x0b"
_CONTROLLER = 19701
_RETRY_CONTROLLER = 19705
_GET = (b"GET /ctrl-int/1/connect HTTP/1.0\r\n", b"GET /ctrl-int/1/connect HTTP/1.1\r\n")
_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2}) [\t -~]*\r\n")
_MASK = 0xffffffff
_FIN, _SYN, _RST, _ACK = 1, 2, 4, 16


def _segment(frame, controller_port):
    """Return a transient view of one complete unfragmented IPv4/TCP segment."""
    if not isinstance(frame, (bytes, bytearray)) or len(frame) < 54:
        return None
    if frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4 or frame[23] != 6:
        return None
    direction = frame[26:34]
    outgoing = direction == _GUEST + _ALIAS
    if not outgoing and direction != _ALIAS + _GUEST:
        return None
    # Ignore Ethernet padding. The virtual NIC can defer checksums to the host.
    end = 14 + struct.unpack_from("!H", frame, 16)[0]
    tcp = 14 + (frame[14] & 15) * 4
    if tcp < 34 or not tcp + 20 <= end <= len(frame):
        return None
    if struct.unpack_from("!H", frame, 20)[0] & 0xbfff:  # only DF allowed
        return None
    start = tcp + (frame[tcp + 12] >> 4) * 4
    if not tcp + 20 <= start <= end:
        return None
    sport, dport, seq, ack = struct.unpack_from("!HHII", frame, tcp)
    port, controller = (sport, dport) if outgoing else (dport, sport)
    if controller != controller_port or not port:
        return None
    return outgoing, port, seq, ack, frame[tcp + 13], memoryview(frame)[start:end]


class _Line:
    """Only a contiguous first line. Never queue out-of-order segments."""

    def __init__(self):
        self.base = None
        self.seen = 0
        self.prefix = bytearray()

    def push(self, seq, payload, flags, request):
        if flags & _SYN:
            seq = (seq + 1) & _MASK
            if self.base is not None and seq != self.base:
                raise ValueError  # new connection on a reused port
        if self.base is None:
            self.base = seq
        offset = (seq - self.base) & _MASK
        if offset > self.seen:
            raise ValueError
        # Count contiguous sequence space beyond the first line without saving it.
        self.seen = max(self.seen, offset + len(payload) + bool(flags & _FIN))
        line = self.prefix
        complete = line.endswith(b"\r\n")
        if offset > len(line):
            return True  # later request headers and bodies are outside scope
        overlap = min(len(payload), len(line) - offset)
        if payload[:overlap] != line[offset:offset + overlap]:
            raise ValueError
        if complete:
            return True
        for byte in payload[overlap:]:
            if len(line) >= 128:
                raise ValueError
            line.append(byte)
            if request and not any(pattern.startswith(line) for pattern in _GET):
                raise ValueError
            if byte == 10:
                if not line.endswith(b"\r\n"):
                    raise ValueError
                return True
        return False


class ControllerWitness:
    """BootFeed retains this object. Switching slots freezes only prior counts."""

    def __init__(self):
        self._lock = threading.Lock()
        self._first = None
        self._controller_port = _CONTROLLER
        self._armed = False
        self._new_stream()

    def _new_stream(self):
        self._get = self._ambiguous = False
        self._port = self._status = None
        self._request, self._response = _Line(), _Line()

    @staticmethod
    def _check_port(port):
        if type(port) is not int or port not in (_CONTROLLER, _RETRY_CONTROLLER):
            raise ValueError("expected an isolated A14 controller slot")

    def arm(self, controller_port=_CONTROLLER):
        """Advance once. Duplicate or stale arm calls never restart a stream."""
        self._check_port(controller_port)
        with self._lock:
            if self._controller_port == _RETRY_CONTROLLER:
                return
            if controller_port == _RETRY_CONTROLLER:
                self._first = self._snapshot()
                self._new_stream()
                self._controller_port = controller_port
            self._armed = True

    def _snapshot(self):
        return dict(witness_armed=int(self._armed), witness_get=int(self._get),
                    witness_status=self._status, witness_ambiguous=int(self._ambiguous))

    def snapshot(self, controller_port=None):
        """Default to the active slot. Explicit reads never change selection."""
        if controller_port is not None:
            self._check_port(controller_port)
        with self._lock:
            if controller_port is None or controller_port == self._controller_port:
                return self._snapshot()
            if controller_port == _CONTROLLER:
                return self._first.copy()
            return dict(witness_armed=0, witness_get=0, witness_status=None, witness_ambiguous=0)

    def observe(self, frame):
        with self._lock:
            if not self._armed or self._ambiguous or self._status is not None:
                return
            segment = _segment(frame, self._controller_port)
            if segment is None:
                return
            outgoing, port, seq, ack, flags, payload = segment
            if self._port is None:
                if not outgoing or not (flags & _SYN or payload):
                    return
                self._port = port
            if port != self._port:
                return
            try:
                if flags & _RST or (payload and not flags & _ACK):
                    raise ValueError
                if flags & _SYN:
                    if payload or flags & _FIN or (outgoing and flags & _ACK):
                        raise ValueError
                    if not outgoing and (not flags & _ACK or ack != self._request.base):
                        raise ValueError
                if outgoing and payload and not self._get:
                    # The GET's ACK anchors the reply even when the SYN-ACK was
                    # missed. A wrapped ACK of zero is a valid sequence number.
                    if self._response.base is not None and self._response.base != ack:
                        raise ValueError
                    self._response.base = ack
                if not outgoing and payload:
                    if not self._get:
                        raise ValueError
                    # The reply must acknowledge this GET and no unseen bytes.
                    covered = (ack - self._request.base) & _MASK
                    if not len(self._request.prefix) <= covered <= self._request.seen:
                        raise ValueError
                line = self._request if outgoing else self._response
                if payload or flags & (_SYN | _FIN):
                    done = line.push(seq, payload, flags, outgoing)
                    if done and outgoing:
                        self._get = True
                    elif done:
                        match = _STATUS.fullmatch(line.prefix)
                        if not match:
                            raise ValueError
                        self._status = int(match[1])
                if flags & _FIN and not line.prefix.endswith(b"\r\n"):
                    raise ValueError
            except ValueError:
                self._ambiguous = True
            if self._ambiguous or self._status is not None:
                self._port = self._request = self._response = None
