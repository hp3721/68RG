"""Count A14 virtual TCP and UDP frames for one boot. No flow or content retention.

In is virtual host to guest and out is guest to virtual host. Retransmits
count again. A separate timing bucket covers other virtual LAN destinations.
These observations cannot establish acceptance or playback.
"""

import struct
import threading


_GUEST = b"\xc0\x00\x02\x01"
_HOST = b"\xc0\x00\x02\x02"
_TIMING_REQUEST = b"\x80\xd2\x00\x07"
_SERVICES = {7000: "rtsp", 5001: "event", 6030: "screen"}
_FIELDS = ("syn", "synack", "rst", "fin", "payload_frames", "payload_bytes")
_FIN, _SYN, _RST, _ACK = 1, 2, 4, 16


class MediaWitness:
    def __init__(self, mark=None):
        self._mark = mark
        self._lock = threading.Lock()
        self._counts = {f"media_{service}_{direction}_{field}": 0
                        for service in _SERVICES.values()
                        for direction in ("in", "out") for field in _FIELDS}
        self._counts.update(media_udp_out_6020=0, media_udp_in_6020=0,
                            media_udp_out_gateway=0, media_udp_out_timing_6020=0,
                            media_udp_out_timing_other_port=0, media_udp_out_timing_other_target=0)

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return self._counts.copy()

    def observe(self, frame: bytes) -> None:
        if not isinstance(frame, (bytes, bytearray)) or not 42 <= len(frame) <= 65536:
            return
        if frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4 or frame[23] not in (6, 17):
            return
        pair = frame[26:34]
        outgoing = pair == _GUEST + _HOST
        # Only a request from this guest to another unicast address on the
        # isolated /24 can contribute to the alternate-target counter.
        other_target = (frame[23] == 17 and pair[:4] == _GUEST
                        and pair[4:7] == _HOST[:3] and 2 < pair[7] < 255)
        if not outgoing and not other_target and pair != _HOST + _GUEST:
            return

        # Checksums can be deferred by virtio. Only DF is permitted. Use
        # IPv4 length to exclude Ethernet padding without slicing payload.
        length, fragment = struct.unpack_from("!H2xH", frame, 16)
        end = 14 + length
        transport = 14 + 4 * (frame[14] & 15)
        if fragment & 0xbfff or transport < 34 or not transport + 8 <= end <= len(frame):
            return
        if frame[23] == 17:
            src, dst, size = struct.unpack_from("!HHH", frame, transport)
            if not src or not dst or transport + size != end:
                return
            # Classify only the fixed 32-byte RTCP request shape. Do not
            # inspect timestamps, remember endpoints or affect clock routing.
            timing = ((outgoing or other_target) and size == 40
                      and frame.startswith(_TIMING_REQUEST, transport + 8))
            with self._lock:
                if outgoing:
                    self._counts["media_udp_out_gateway"] += 1
                    if src == 6020:
                        self._counts["media_udp_out_6020"] += 1
                elif not other_target and dst == 6020:
                    self._counts["media_udp_in_6020"] += 1
                if timing:
                    if other_target:
                        self._counts["media_udp_out_timing_other_target"] += 1
                    elif src == 6020:
                        self._counts["media_udp_out_timing_6020"] += 1
                    else:
                        self._counts["media_udp_out_timing_other_port"] += 1
            return
        tcp = transport
        if tcp + 20 > end:
            return
        start = tcp + 4 * (frame[tcp + 12] >> 4)
        if not tcp + 20 <= start <= end:
            return
        src, dst = struct.unpack_from("!HH", frame, tcp)
        service = _SERVICES.get(src if outgoing else dst)
        if not service or not src or not dst:
            return
        flags = frame[tcp + 13]
        control = flags & (_FIN | _SYN | _RST)
        if control not in (0, _FIN, _SYN, _RST):
            return
        if start == end and not control:
            return  # Empty ACKs do not need to acquire the counter lock.

        prefix = f"media_{service}_{'out' if outgoing else 'in'}_"
        with self._lock:
            if control == _SYN:
                self._counts[prefix + ("synack" if flags & _ACK else "syn")] += 1
            elif control == _RST:
                self._counts[prefix + "rst"] += 1
            elif control == _FIN:
                self._counts[prefix + "fin"] += 1
            if end > start:
                self._counts[prefix + "payload_frames"] += 1
                self._counts[prefix + "payload_bytes"] += end - start
        if self._mark is not None and control:
            # Observe only transport flags. A forwarded FIN does not tell
            # whether the phone or the relay closed the upstream socket.
            flag = "synack" if control == _SYN and flags & _ACK else (
                "syn" if control == _SYN else "rst" if control == _RST else "fin")
            try:
                self._mark(prefix + flag)
            except Exception:
                pass  # No diagnostic should take down the QEMU mirror.
