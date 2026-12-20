"""Count TCP data segment sizes on the isolated stock boot and graphics links.

Read just the QEMU legacy pcap headers. A segment may contain part of a
message, multiple messages, or a retransmission. No application data is read.
"""
import argparse
import struct
from collections import Counter
from pathlib import Path


def segments(path):
    with path.open("rb") as src:
        hdr = src.read(24)
        if len(hdr) != 24 or hdr[:4] != bytes.fromhex("d4c3b2a1") or int.from_bytes(hdr[20:], "little") != 1:
            raise ValueError("QEMU little-endian Ethernet capture required")
        while len(rec := src.read(16)) == 16:
            sec, usec, cap, _ = struct.unpack("<4I", rec)
            following = src.tell() + cap
            try:
                if cap < 54 or src.read(14)[12:] != b"\x08\x00":
                    continue
                ip = src.read(20)
                if len(ip) != 20 or ip[9] != 6 or ip[0] >> 4 != 4 or int.from_bytes(ip[6:8], "big") & 0x3fff:
                    continue
                ip_header = (ip[0] & 15) * 4
                length = int.from_bytes(ip[2:4], "big")
                if ip_header < 20 or length < ip_header + 20 or cap < 14 + length:
                    continue
                src.seek(ip_header - 20, 1)
                tcp = src.read(20)
                if len(tcp) < 20 or tcp[12] >> 4 < 5:
                    continue
                sent = length - ip_header - (tcp[12] >> 4) * 4
                qnx, linux = bytes([172, 16, 21, 2]), bytes([172, 16, 21, 3])
                if ip[12:] == qnx + linux:
                    port, sender = int.from_bytes(tcp[:2], "big"), "qnx"
                elif ip[12:] == linux + qnx:
                    port, sender = int.from_bytes(tcp[2:4], "big"), "linux"
                else:
                    continue
                if port in (54534, 65005) and sent > 0:
                    yield sec * 1_000_000 + usec, port, sender, sent
            finally:
                src.seek(following)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    args = parser.parse_args()
    for path in [args.run / "linux-link.pcap", *args.run.glob("qnx-stockpair-*/qnx-link.pcap")]:
        counts = Counter()
        first = None
        for t, port, sender, size in segments(path):
            if first is None:
                first = t
            if counts.total() < 8:
                print(path.name, f"+{(t-first)/1000:.1f}ms", port, sender, size, "bytes")
            counts[port, sender] += 1
        print(path.name, "data segments", dict(counts))


if __name__ == "__main__":
    main()
