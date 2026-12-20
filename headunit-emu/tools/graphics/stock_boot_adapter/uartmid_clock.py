"""One fresh RTC sample for the private A14 QEMU UARTMID peer.

This module performs no serial I/O and schedules no transmissions. QNX TMM
decodes the received calendar as UTC seconds since 1970 at 0x2f830. Local
time, the display format and subsequent clock adjustments belong to TMM.
"""

from datetime import datetime, timezone

from .uartmid_peer import _FCS_TABLE


def _bcd(value: int) -> int:
    tens, units = divmod(value, 10)
    return (tens << 4) | units


def rtc_frame() -> bytes:
    """Encode one UTC reading for /dev/uart2 without the local devctl count."""
    now = datetime.now(timezone.utc)
    # TMM supplies a fixed BCD century of 0x20 at 0x2eea5.
    if not 2000 <= now.year <= 2099:
        raise ValueError("Host UTC year outside the A14 RTC range")

    # TMM 0x2ee7a..0x2eed9 consumes 30 01 and seven calendar bytes.
    # Its sole RTC writer clears the fourth byte at 0x2c515 before
    # marshalling it at 0x2f207..0x2f20c. No weekday convention is assumed.
    body = bytes((
        0xff, 0x03, 0x30, 0x01,
        _bcd(now.second), _bcd(now.minute), _bcd(now.hour), 0,
        _bcd(now.day), _bcd(now.month), _bcd(now.year - 2000),
    ))
    check = 0xffff
    for octet in body:
        check = (check >> 8) ^ _FCS_TABLE[(check ^ octet) & 0xff]
    content = body + (check ^ 0xffff).to_bytes(2, "little")
    escaped = content.replace(b"\x7d", b"\x7d\x5d").replace(b"\x7e", b"\x7d\x5e")
    return b"\x7e" + escaped + b"\x7e"
