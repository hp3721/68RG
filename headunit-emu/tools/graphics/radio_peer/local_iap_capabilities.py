"""One StartIdentification query for the private, in-memory A14 link."""
from dataclasses import dataclass


_MAX_MESSAGE = 6 + 4096
_MAX_FRAMES = 12
_START = b"\x40\x40\x00\x06\x1d\x00"


@dataclass(frozen=True, slots=True)
class Capabilities:
    bluetooth: bool
    wireless: bool
    wifi_send: bool
    wifi_request: bool
    updates: bool


def _word(data, offset):
    return data[offset] << 8 | data[offset + 1]


def _fields(data, start, end):
    while start < end:
        if end - start < 4:
            raise ValueError
        size = _word(data, start)
        if size < 4 or size > end - start:
            raise ValueError
        yield _word(data, start + 2), start + 4, start + size
        start += size


def _capabilities(message):
    seen = set()
    send = request = availability = transport = False
    for key, start, end in _fields(message, 6, len(message)):
        if key not in (6, 7, 17, 24):
            continue
        if key in seen:
            raise ValueError
        seen.add(key)
        if key in (17, 24):
            if start == end:
                raise ValueError
            # Validate the component envelope only. Skip all field values.
            for _ in _fields(message, start, end):
                pass
        else:
            if (end - start) % 2:
                raise ValueError
            for i in range(start, end, 2):
                code = _word(message, i)
                if key == 6:
                    send |= code == 0x5703
                else:
                    request |= code == 0x5702
                    availability |= code == 0x4E0D
                    transport |= code == 0x4E0E
    return Capabilities(17 in seen, 24 in seen, send, request, availability and transport)


def _checked(data):
    return data + bytes((-sum(data) & 255,))


class CapabilityQuery:
    """Send request once after the caller validates the final link ACK.

    feed returns only link ACKs. Completion or a rejected fragment ends the
    query. A missing response remains unknown; the caller owns its timeout.
    """

    def __init__(self, syn: bytes, reply_seq: int, accessory_seq: int):
        if (type(syn) is not bytes or len(syn) != 26 or syn[:5] != b"\xff\x5a\x00\x1a\x80"
                or syn[7] or syn[9] != 1 or sum(syn[:9]) % 256 or sum(syn[9:]) % 256
                or type(reply_seq) is not int or not 0 <= reply_seq <= 255
                or type(accessory_seq) is not int or not 0 <= accessory_seq <= 255):
            raise ValueError
        # The two A14 session descriptors follow ten link parameter bytes.
        if (not syn[19] or not syn[22] or syn[19] == syn[22] or
                {syn[20:22], syn[23:25]} != {b"\x00\x01", b"\x02\x01"}):
            raise ValueError
        self._session = syn[19] if syn[20] == 0 else syn[22]
        self._seq = (reply_seq + 1) & 255
        # The final guest ACK can advance beyond the original SYN.
        self._next = (accessory_seq + 1) & 255
        self.request = _checked(b"\xff\x5a\x00\x10\x40" + bytes(
            (self._seq, accessory_seq, self._session))) + _checked(_START)
        self._wire = bytearray()
        self._message = bytearray()
        self._frames = 0
        self._ended = False
        self.result: Capabilities | None = None

    def _frame_size(self):
        wire = self._wire
        if not b"\xff\x5a".startswith(wire[:2]):
            raise ValueError
        if len(wire) < 4:
            return None
        size = _word(wire, 2)
        limit = _word(self._message, 2) if len(self._message) >= 4 else _MAX_MESSAGE
        if size != 9 and not 11 <= size <= 10 + limit - len(self._message):
            raise ValueError
        if ((len(wire) >= 5 and wire[4] != 0x40)
                or (len(wire) >= 6 and size != 9 and wire[5] != self._next)
                or (len(wire) >= 7 and wire[6] != self._seq)
                or (len(wire) >= 8 and wire[7] != (0 if size == 9 else self._session))
                or (len(wire) >= 9 and sum(wire[:9]) % 256)):
            raise ValueError
        return size

    def _complete(self):
        message = self._message
        if not b"\x40\x40".startswith(message[:2]) or not b"\x1d\x01".startswith(message[4:6]):
            raise ValueError
        if len(message) < 4:
            return False
        size = _word(message, 2)
        if not 10 <= size <= _MAX_MESSAGE or len(message) > size:
            raise ValueError
        return len(message) == size

    def feed(self, data: bytes) -> bytes:
        if self._ended:
            raise ValueError
        self._ended = True
        try:
            if (type(data) is not bytes or not data or
                    len(data) + len(self._wire) > _MAX_MESSAGE - len(self._message)
                    + 10 * (_MAX_FRAMES - self._frames)):
                raise ValueError
            self._wire.extend(data)
            replies = bytearray()
            while self._wire:
                size = self._frame_size()
                if size is None or len(self._wire) < size:
                    break
                self._frames += 1
                if size != 9:
                    if sum(self._wire[9:size]) % 256:
                        raise ValueError
                    self._message.extend(self._wire[9:size - 1])
                    replies.extend(_checked(b"\xff\x5a\x00\x09\x40" +
                                            bytes((self._seq, self._next, 0))))
                    self._next = (self._next + 1) & 255
                del self._wire[:size]
                if self._complete():
                    if self._wire:
                        raise ValueError
                    self.result = _capabilities(self._message)
                    return bytes(replies)
                if self._frames >= _MAX_FRAMES:
                    raise ValueError
            self._ended = False
            return bytes(replies)
        finally:
            if self._ended:
                self._wire.clear()
                self._message.clear()
