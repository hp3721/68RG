"""In-memory A14 link check. Stop after detection, SYN and the final ACK."""

DETECT = bytes.fromhex("ff 55 02 00 ee 10")
_REPLY_SEQ = 49
_SIZE = {"detect": len(DETECT), "syn": 26, "ack": 9}


def _expect(frame, offset, value):
    # Reject a known mismatch even when the field spans multiple fragments.
    if not value.startswith(frame[offset:offset + len(value)]):
        raise ValueError


def _check(frame, stage):
    if stage == "detect":
        _expect(frame, 0, DETECT)
        return
    if stage == "syn":
        _expect(frame, 0, b"\xff\x5a\x00\x1a\x80")
        _expect(frame, 7, b"\x00")
        _expect(frame, 9, b"\x01")
        _expect(frame, 19, b"\x0a\x00\x01")
        _expect(frame, 23, b"\x02\x01")
    else:
        _expect(frame, 0, b"\xff\x5a\x00\x09\x40")
        _expect(frame, 6, bytes((_REPLY_SEQ, 0)))
    if len(frame) >= 9 and sum(frame[:9]) % 256:
        raise ValueError
    if len(frame) == 26 and sum(frame[9:]) % 256:
        raise ValueError


def make_syn_ack(syn: bytes) -> bytes:
    """Validate the local 26-byte SYN and preserve its link parameters."""
    if type(syn) is not bytes or len(syn) != _SIZE["syn"]:
        raise ValueError
    _check(syn, "syn")
    header = syn[:4] + bytes((0xc0, _REPLY_SEQ, syn[5], 0))
    return header + bytes((-sum(header) % 256,)) + syn[9:]


class LocalLink:
    """One exchange per stream. A rejected fragment permanently ends the check."""

    def __init__(self, *, on_complete=None):
        self._on_complete = on_complete
        self._syn = None
        self._state = "detect"
        self._pending = b""

    @property
    def state(self) -> str:
        return self._state

    def feed(self, data: bytes) -> bytes:
        pending = self._pending
        self._pending = None  # Only restore the buffer after successful validation.
        if pending is None or type(data) is not bytes or not data:
            raise ValueError
        size = _SIZE[self._state]
        if len(data) > size - len(pending):
            raise ValueError
        frame = pending + data
        if len(frame) < size:
            _check(frame, self._state)
            self._pending = frame
            return b""
        if self._state == "syn":
            reply = make_syn_ack(frame)
            if self._on_complete is not None:
                self._syn = frame
            self._state = "ack"
        else:
            _check(frame, self._state)
            if self._state == "ack":
                self._state = "done"
                if self._on_complete is not None:
                    self._on_complete(self._syn, _REPLY_SEQ, frame[5])
                    self._on_complete = self._syn = None
                return b""
            self._state = "syn"
            reply = DETECT
        self._pending = b""
        return reply
