"""Passive, transport-independent counters for the A14 5aee UART TX stream.

The stock devc-uartmid ELF (fa90c7d312) frames queued payloads at 0x2dd0
and 0x27a0. Its receive checks at 0x2910 and 0x2af0 confirm the flag,
escape and 16-bit residue. This observer requires the delimiters and
canonical escapes emitted by TX. Feed serial octets, without a QNX devctl
length header. It has no I/O, transmit operation or payload history.

The EXFM labels are shape matches based on exfm (2084f0ddf1) at 0xb910
and 0xcc9a. A matching reply cannot identify the process state or prove
that a boot request arrived, that shared memory was updated or that a
peer accepted anything. Real wire timing and peer behavior are unknown.
See analysis/graphics/a14-uartmid-transport-review.md.
"""

from __future__ import annotations


_FLAG = 0x7E
_ESCAPE = 0x7D
_OVERHEAD = 4  # Unescaped address, control and two FCS octets.
_MAX_PAYLOAD = 0x128  # devc-uartmid 0x2660 and 0x2ec5
_GOOD_RESIDUE = 0xF0B8
_COUNTERS = (
    "bytes_seen", "noise_bytes", "valid_frames",
    "bad_address", "bad_control", "bad_checksum", "bad_escape",
    "too_short", "too_long", "truncated",
    "length_10", "length_12", "length_other",
    "exfm_tx", "exfm_event_00", "exfm_event_20",
    "exfm_event_other", "exfm_event_missing", "boot_conf_candidate",
    "neutral_boot_confirmation", "boot_info_candidate", "power_state_confirmation_candidate",
)


def _fcs_entry(value: int) -> int:
    """One entry of the reflected lookup table at stock ELF offset 0x48a0."""
    for _ in range(8):
        value = (value >> 1) ^ (0x8408 if value & 1 else 0)
    return value


_FCS_TABLE = tuple(_fcs_entry(i) for i in range(256))


class UartMidTxDecoder:
    """Consume arbitrary chunks from one ordered QEMU TX stream at a time.

    Invalid frames count once, at the first detected error. Bytes skipped
    before synchronization or after rejection count as noise. Repeated
    flags are idle, and a closing flag can start the next frame.
    """

    def __init__(self) -> None:
        self._counts = dict.fromkeys(_COUNTERS, 0)
        self._events = [0] * 256
        self._reset(synced=False)

    def _reset(self, synced: bool) -> None:
        self._synced = synced
        self._escaped = False
        self._size = 0
        self._fcs = 0xFFFF
        self._exfm = False
        self._echo_clear = True
        self._event: int | None = None

    def feed(self, chunk: bytes) -> None:
        """Fold a chunk into fixed counters, without storing decoded frames."""
        self._counts["bytes_seen"] += len(chunk)
        for value in chunk:
            if value == _FLAG:
                if self._escaped:
                    self._counts["bad_escape"] += 1
                elif self._size:
                    self._end_frame()
                self._reset(synced=True)
                continue
            if not self._synced:
                self._counts["noise_bytes"] += 1
                continue

            if self._escaped:
                self._escaped = False
                value ^= 0x20
                if value not in (_ESCAPE, _FLAG):
                    self._counts["bad_escape"] += 1
                    self._reset(synced=False)
                    continue
            elif value == _ESCAPE:
                self._escaped = True
                continue

            if self._size == 0 and value != 0xFF:
                self._counts["bad_address"] += 1
                self._reset(synced=False)
                continue
            if self._size == 1 and value != 0x03:
                self._counts["bad_control"] += 1
                self._reset(synced=False)
                continue
            if self._size >= _OVERHEAD + _MAX_PAYLOAD:
                self._counts["too_long"] += 1
                self._reset(synced=False)
                continue

            if self._size == 2:
                self._exfm = value == 0x90
            elif self._size == 3 and self._exfm:
                # Keep the one-byte event type through the FCS check. The
                # cumulative histogram excludes parameters and invalid frames.
                self._event = value
            elif 4 <= self._size < 12 and value:
                self._echo_clear = False
            self._size += 1
            self._fcs = (self._fcs >> 8) ^ _FCS_TABLE[(self._fcs ^ value) & 0xFF]

    def _end_frame(self) -> None:
        length = self._size - _OVERHEAD
        if length < 1:
            self._counts["too_short"] += 1
        elif self._fcs != _GOOD_RESIDUE:
            self._counts["bad_checksum"] += 1
        else:
            self._record_valid(length, self._exfm, self._event)
            # Stock handler copies the eight request parameters plus two
            # run-time status bytes. Match the echo without storing either.
            if length == 12 and self._exfm and self._event == 0 and self._echo_clear:
                self._counts["neutral_boot_confirmation"] += 1

    def _record_valid(self, length: int, exfm: bool, event: int | None) -> None:
        counts = self._counts
        counts["valid_frames"] += 1
        if length == 10:
            counts["length_10"] += 1
        elif length == 12:
            counts["length_12"] += 1
        else:
            counts["length_other"] += 1
        if not exfm:
            return

        counts["exfm_tx"] += 1
        if length == 12 and event is not None:
            self._events[event] += 1
        if length < 2:  # The octet after the route belonged to the FCS.
            counts["exfm_event_missing"] += 1
        elif event == 0:
            counts["exfm_event_00"] += 1
            if length == 12:
                counts["boot_conf_candidate"] += 1
        elif event == 0x20:
            counts["exfm_event_20"] += 1
        else:
            counts["exfm_event_other"] += 1
            if length == 12 and event == 3:
                counts["boot_info_candidate"] += 1
            elif length == 12 and event == 1:
                counts["power_state_confirmation_candidate"] += 1

    def event_counts(self) -> dict[str, int]:
        """Counts by event ID for valid 12-byte EXFM frames. No parameters."""
        return {f"{code:02x}": total for code, total in enumerate(self._events) if total}

    def snapshot(self) -> dict[str, int]:
        """Return independent cumulative counters without disturbing a partial frame."""
        return self._counts.copy()

    def finish(self) -> dict[str, int]:
        """Count any unfinished tail once and break synchronization at EOF.

        Counts persist. A later feed starts a new stream at its first flag.
        """
        if self._size or self._escaped:
            self._counts["truncated"] += 1
        self._reset(synced=False)
        return self.snapshot()
