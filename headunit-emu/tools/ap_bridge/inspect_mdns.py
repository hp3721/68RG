"""Read DNS-SD resource records from a saved Ethernet pcap; never send packets."""

from __future__ import annotations

import argparse
import ipaddress
from pathlib import Path
import struct


def name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    seen: set[int] = set()
    resume: int | None = None
    while offset < len(packet) and offset not in seen:
        seen.add(offset)
        size = packet[offset]
        if size == 0:
            return ".".join(labels), resume if resume is not None else offset + 1
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                break
            if resume is None:
                resume = offset + 2
            offset = ((size & 0x3F) << 8) | packet[offset + 1]
            continue
        if size > 63 or offset + 1 + size > len(packet):
            break
        labels.append(packet[offset + 1 : offset + 1 + size].decode("ascii"))
        offset += size + 1
    raise ValueError("invalid DNS name")


def packets(pcap: Path):
    data = pcap.read_bytes()
    if data[:4] != b"\xd4\xc3\xb2\xa1" or data[20:24] != b"\x01\x00\x00\x00":
        raise ValueError("expected little-endian Ethernet pcap")
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError("truncated pcap header")
        _, _, length, original = struct.unpack_from("<4I", data, offset)
        offset += 16
        frame = data[offset : offset + length]
        if len(frame) != length or length != original:
            raise ValueError("truncated pcap frame")
        offset += length
        if len(frame) < 34:
            continue
        if frame[12:14] == b"\x08\x00" and frame[23] == 17:
            udp = 14 + 4 * (frame[14] & 15)
        elif frame[12:14] == b"\x86\xdd" and len(frame) >= 62 and frame[20] == 17:
            udp = 54
        else:
            continue
        if len(frame) < udp + 8 or frame[udp + 2 : udp + 4] != b"\x14\xe9":
            continue
        udp_length = int.from_bytes(frame[udp + 4 : udp + 6], "big")
        payload = frame[udp + 8 : udp + udp_length]
        if len(payload) == udp_length - 8:
            yield payload


def records(packet: bytes):
    if len(packet) < 12:
        return
    qd, an, ns, ar = struct.unpack_from("!4H", packet, 4)
    cursor = 12
    for _ in range(qd):
        _, cursor = name(packet, cursor)
        cursor += 4
    for _ in range(an + ns + ar):
        owner, cursor = name(packet, cursor)
        if cursor + 10 > len(packet):
            raise ValueError("truncated resource record")
        kind, klass, ttl, length = struct.unpack_from("!HHIH", packet, cursor)
        cursor += 10
        end = cursor + length
        if end > len(packet):
            raise ValueError("truncated resource data")
        value: object | None = None
        if kind == 12:
            value, _ = name(packet, cursor)
        elif kind == 33 and length >= 6:
            priority, weight, port = struct.unpack_from("!HHH", packet, cursor)
            target, _ = name(packet, cursor + 6)
            value = {"priority": priority, "weight": weight, "port": port, "target": target}
        elif kind == 16:
            items: list[str] = []
            at = cursor
            while at < end:
                size = packet[at]
                at += 1
                if at + size > end:
                    raise ValueError("truncated TXT item")
                items.append(packet[at : at + size].decode("ascii"))
                at += size
            value = items
        elif kind == 1 and length == 4:
            value = str(ipaddress.IPv4Address(packet[cursor:end]))
        elif kind == 28 and length == 16:
            value = str(ipaddress.IPv6Address(packet[cursor:end]))
        if value is not None:
            yield owner, kind, klass & 0x7FFF, ttl, value
        cursor = end


def inspect(path: Path) -> list[tuple[str, int, int, int, object]]:
    unique = {}
    for packet in packets(path):
        for record in records(packet):
            if "airplay" in record[0].lower() or record[1] in (1, 28):
                unique[(record[0], record[1], repr(record[4]))] = record
    return list(unique.values())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    args = parser.parse_args()
    for record in inspect(args.pcap):
        print(record)


if __name__ == "__main__":
    main()
