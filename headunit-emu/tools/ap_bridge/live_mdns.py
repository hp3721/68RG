"""Extract one current A14 AirPlay registration from a growing QEMU pcap.

Read-only. This program does not publish DNS-SD, open network sockets, or
accept an existing capture in follow mode.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import struct
import sys
import time

from inspect_mdns import records


HEADER = b"\xd4\xc3\xb2\xa1"
SERVICE = "_airplay._tcp.local"
REQUIRED_TXT = {"deviceid", "features", "fv", "flags", "model", "pi", "srcvers"}
MAX_CAPTURE = 16 * 1024 * 1024


def complete_frames(data: bytes) -> tuple[list[bytes], bool]:
    """Return whole Ethernet frames and whether the next pcap item is partial."""
    if len(data) < 24:
        return [], True
    if data[:4] != HEADER or data[20:24] != b"\x01\0\0\0":
        raise ValueError("expected little-endian Ethernet pcap")
    offset = 24
    frames: list[bytes] = []
    while offset < len(data):
        if offset + 16 > len(data):
            return frames, True
        length, original = struct.unpack_from("<II", data, offset + 8)
        if length != original or length > 65536:
            raise ValueError("invalid pcap frame length")
        if offset + 16 + length > len(data):
            return frames, True
        frames.append(data[offset + 16 : offset + 16 + length])
        offset += 16 + length
    return frames, False


def ipv4_mdns(frame: bytes) -> tuple[str, bytes] | None:
    if len(frame) < 42 or frame[12:14] != b"\x08\0" or frame[23] != 17:
        return None
    ip_bytes = 4 * (frame[14] & 15)
    udp = 14 + ip_bytes
    if ip_bytes < 20 or len(frame) < udp + 8:
        return None
    if frame[30:34] != b"\xe0\0\0\xfb" or frame[udp : udp + 4] != b"\x14\xe9\x14\xe9":
        return None
    udp_size = int.from_bytes(frame[udp + 4 : udp + 6], "big")
    if udp_size < 8 or len(frame) < udp + udp_size:
        return None
    return str(ipaddress.IPv4Address(frame[26:30])), frame[udp + 8 : udp + udp_size]


def select_aaaa(items: list[tuple[int, str]]) -> tuple[int, str] | None:
    """Keep A14's link-local address when QEMU also advertises global IPv6."""
    if len(items) == 1:
        return items[0]
    if len(items) != 2:
        return None
    try:
        link_local = [item for item in items
                      if ipaddress.IPv6Address(item[1]).is_link_local]
        global_ip = [item for item in items
                     if ipaddress.IPv6Address(item[1]).is_global]
    except ipaddress.AddressValueError:
        return None
    if len(link_local) != 1 or len(global_ip) != 1:
        return None
    return link_local[0]


def registration(frame: bytes) -> dict | None:
    wire = ipv4_mdns(frame)
    if wire is None:
        return None
    source, packet = wire
    if len(packet) < 12 or not packet[2] & 0x80:
        return None
    # The capture also includes the phone's multicast replies. Their DNS
    # labels and unrelated TXT data may contain UTF-8 or binary values that
    # the stock-record inspector does not decode. They are not A14 records.
    if b"_airplay" not in packet.lower():
        return None
    try:
        parsed = list(records(packet))
    except (ValueError, UnicodeDecodeError, struct.error):
        return None
    groups: dict[tuple[str, int], list[tuple[int, object]]] = {}
    for owner, kind, klass, ttl, value in parsed:
        if klass != 1 or ttl <= 0:
            continue
        groups.setdefault((owner.lower(), kind), []).append((ttl, value))
    ptrs = groups.get((SERVICE, 12), [])
    if len(ptrs) != 1 or not isinstance(ptrs[0][1], str):
        return None
    owner = ptrs[0][1]
    suffix = "." + SERVICE
    if not owner.lower().endswith(suffix) or len(owner) <= len(suffix):
        return None
    srv_items = groups.get((owner.lower(), 33), [])
    txt_items = groups.get((owner.lower(), 16), [])
    if len(srv_items) != 1 or len(txt_items) != 1:
        return None
    srv = srv_items[0][1]
    txt_list = txt_items[0][1]
    if not isinstance(srv, dict) or not isinstance(txt_list, list) or srv["port"] != 7000:
        return None
    txt: dict[str, str] = {}
    for item in txt_list:
        if "=" not in item:
            return None
        key, value = item.split("=", 1)
        if not key or key in txt or not value:
            return None
        txt[key] = value
    # Emit only the known A14 public service fields. An unexpected TXT key
    # must be reviewed before it can flow to any future AP publisher.
    if txt.keys() != REQUIRED_TXT:
        return None
    target = srv["target"]
    a = groups.get((target.lower(), 1), [])
    aaaa = groups.get((target.lower(), 28), [])
    selected_aaaa = select_aaaa(aaaa)
    if len(a) != 1 or selected_aaaa is None or a[0][1] != source:
        return None
    return {
        "service_type": SERVICE,
        "ptr": {"instance": owner, "ttl": ptrs[0][0]},
        "instance": owner[: -len(suffix)],
        "srv": {**srv, "ttl": srv_items[0][0]},
        "txt": {"items": txt_list, "ttl": txt_items[0][0]},
        "pi": txt["pi"],
        "addresses": {"A": {"value": a[0][1], "ttl": a[0][0]},
                      "AAAA": {"value": selected_aaaa[1], "ttl": selected_aaaa[0]}},
    }


def extract(data: bytes, *, allow_partial_tail: bool = False) -> dict | None:
    frames, partial = complete_frames(data)
    if partial and not allow_partial_tail:
        return None
    found = [item for frame in frames if (item := registration(frame)) is not None]
    if not found:
        return None
    # A14 can reannounce a new address within one boot. A different pi or
    # instance in the same file is instead an ambiguous boot/session mix.
    first = found[0]
    if any(item["pi"] != first["pi"] or item["instance"] != first["instance"]
           for item in found[1:]):
        raise ValueError("multiple AirPlay identities in one capture")
    return found[-1]


class Feed:
    """Arm before QEMU creates a unique capture path; abort on replacement."""

    def __init__(self, path: Path):
        self.path = path
        if path.exists():
            raise ValueError("capture path already exists; use a new path for this boot")
        self.identity: tuple[int, int] | None = None
        self.last_size = 0

    def poll(self) -> dict | None:
        try:
            before = self.path.stat()
        except FileNotFoundError:
            if self.identity is not None:
                raise ValueError("capture disappeared after creation")
            return None
        identity = before.st_dev, before.st_ino
        if not identity[1]:
            raise ValueError("filesystem does not expose a capture identity")
        if self.identity is None:
            self.identity = identity
        elif identity != self.identity or before.st_size < self.last_size:
            raise ValueError("capture was replaced or truncated")
        if before.st_size > MAX_CAPTURE:
            raise ValueError("capture exceeded size limit")
        data = self.path.read_bytes()
        after = self.path.stat()
        if (after.st_dev, after.st_ino) != identity or after.st_size < before.st_size:
            raise ValueError("capture changed while reading")
        self.last_size = after.st_size
        # QEMU appends pcap items while we read. A partially written final
        # item must not hide earlier complete registrations in this boot.
        return extract(data, allow_partial_tail=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--snapshot", action="store_true", help="inspect a saved single-boot capture")
    mode.add_argument("--follow", action="store_true", help="arm before a new capture is created")
    parser.add_argument("--timeout", type=float, default=90.0, help="follow limit in seconds")
    args = parser.parse_args()
    try:
        if args.snapshot:
            data = args.pcap.read_bytes()
            if len(data) > MAX_CAPTURE:
                raise ValueError("capture exceeded size limit")
            result = extract(data)
            if result is None:
                raise ValueError("no complete current AirPlay registration")
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        else:
            if not 0 < args.timeout <= 300:
                raise ValueError("timeout must be 1–300 seconds")
            feed = Feed(args.pcap)
            deadline = time.monotonic() + args.timeout
            result = last = None
            while time.monotonic() < deadline:
                result = feed.poll()
                if result is not None and result != last:
                    print(json.dumps(result, sort_keys=True, separators=(",", ":")),
                          flush=True)
                    last = result
                time.sleep(0.2)
            if last is None:
                raise ValueError("no complete current AirPlay registration")
        return 0
    except (OSError, ValueError, UnicodeError) as exc:
        print(f"AirPlay capture rejected: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
