"""Private, bounded mDNS answer for one owner-selected live controller.

No network or QEMU calls occur here. The caller must obtain ControllerRecord
from a current scoped Windows DNS-SD resolve and OwnerBinding from its
authenticated, serialized session owner. Neither object is a trust proof.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import math
import re
import struct
import time
import unicodedata


SERVICE = "_carplay-ctrl._tcp.local"
GROUP = ipaddress.IPv4Address("224.0.0.251")
MULTICAST_MAC = bytes.fromhex("01005e0000fb")
BRIDGE_MAC = bytes.fromhex("0200000000ae")  # local bench bridge, never the phone MAC


def normalize_bt(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("missing Bluetooth owner")
    compact = value.replace(":", "").replace("-", "")
    if not re.fullmatch(r"[0-9a-fA-F]{12}", compact):
        raise ValueError("invalid Bluetooth owner")
    if compact.lower() in ("000000000000", "ffffffffffff"):
        raise ValueError("invalid Bluetooth owner")
    return ":".join(compact[i:i + 2].lower() for i in range(0, 12, 2))


def usable_ipv4(value: str) -> ipaddress.IPv4Address:
    addr = ipaddress.IPv4Address(value)
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or \
            addr.is_link_local or addr.is_reserved or int(addr) == 0xFFFFFFFF:
        raise ValueError("unusable controller IPv4 address")
    return addr


@dataclass(frozen=True, repr=False)
class ControllerRecord:
    instance: str
    target: str
    port: int
    priority: int
    weight: int
    txt_items: tuple[bytes, ...]
    txt_identity: str
    ipv4: str
    interface_index: int
    ap_generation: int
    expires_at: float  # monotonic; never serialize or log the private record

    def public(self) -> dict:
        return {"instance": self.instance, "target": self.target,
                "port": self.port, "txt_identity": self.txt_identity,
                "interface_index": self.interface_index}


@dataclass(frozen=True, repr=False)
class OwnerBinding:
    token: int
    peer: int
    ap_interface_index: int
    ap_generation: int
    ap_ipv4: str
    guest_interface_index: int
    guest_ipv4: str
    gateway_ipv4: str
    selected_bluetooth: str


@dataclass(frozen=True, repr=False)
class MeasuredAlias:
    """Explicit measured guestfwd route; the owner must supply its proof."""

    source_target: str
    source_ipv4: str
    source_port: int
    guest_ipv4: str
    guest_port: int
    ap_generation: int
    measured_at: float  # monotonic
    proof_id: str  # opaque local route-probe identifier, not a credential


@dataclass(frozen=True, repr=False)
class MeasuredGatewayRoute:
    """One measured direct virtio-gateway route for the current AA05 owner.

    The proxy must prove its Windows/AP hop before creating this value. This
    record alone does not authorize injection or prove an active AP.
    """

    source_target: str
    source_ipv4: str
    source_port: int
    guest_ipv4: str
    guest_port: int
    ap_generation: int
    owner_token: int
    peer: int
    measured_at: float
    proof_id: str


def _dns_name(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("invalid DNS name")
    # DNS-SD presents an instance label with escaped dots/backslashes. Splitting
    # the presentation string on every dot changes the actual service name.
    # RFC 6763 also permits UTF-8 Net-Unicode in that label.
    labels: list[bytes] = []
    label = bytearray()
    at = 0
    while at < len(value):
        char = value[at]
        if char == "\\":
            if at + 3 < len(value) and value[at + 1:at + 4].isascii() and \
                    value[at + 1:at + 4].isdigit():
                octet = int(value[at + 1:at + 4])
                if octet > 255:
                    raise ValueError("invalid DNS escape")
                label.append(octet)
                at += 4
            elif at + 1 < len(value) and value[at + 1] in ".\\":
                label.extend(value[at + 1].encode("ascii"))
                at += 2
            else:
                raise ValueError("invalid DNS escape")
            continue
        if char == ".":
            if not label:
                raise ValueError("invalid DNS labels")
            labels.append(bytes(label))
            label.clear()
        else:
            if ord(char) < 0x20 or ord(char) == 0x7f:
                raise ValueError("invalid DNS label")
            label.extend(char.encode("utf-8"))
        at += 1
    if label:
        labels.append(bytes(label))
    elif not value.endswith("."):
        raise ValueError("invalid DNS labels")
    if not 1 <= len(labels) <= 12:
        raise ValueError("invalid DNS labels")
    result = bytearray()
    for label in labels:
        try:
            part = unicodedata.normalize("NFC", label.decode("utf-8")).encode("utf-8")
        except UnicodeError as exc:
            raise ValueError("invalid DNS label UTF-8") from exc
        if not 1 <= len(part) <= 63 or any(byte < 0x20 or byte == 0x7f for byte in part):
            raise ValueError("invalid DNS label length")
        result.append(len(part))
        result.extend(part)
    result.append(0)
    if len(result) > 255:
        raise ValueError("DNS name too long")
    return bytes(result)


def _checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\0"
    words = struct.unpack("!" + "H" * (len(data) // 2), data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _record(owner: str, kind: int, value: bytes, ttl: int, *, flush: bool) -> bytes:
    klass = 0x8001 if flush else 1
    return _dns_name(owner) + struct.pack("!HHIH", kind, klass, ttl, len(value)) + value


def encode_answer(record: ControllerRecord, owner: OwnerBinding,
                  alias: MeasuredAlias | MeasuredGatewayRoute,
                  *, now: float | None = None) -> bytes:
    """Build one guest-facing frame for a measured route and current owner."""
    now = time.monotonic() if now is None else now
    if not all(isinstance(v, int) and v > 0 for v in
               (owner.token, owner.peer, owner.ap_interface_index,
                owner.ap_generation, owner.guest_interface_index)):
        raise ValueError("incomplete authenticated owner binding")
    if record.interface_index != owner.ap_interface_index or \
            record.ap_generation != owner.ap_generation or \
            alias.ap_generation != owner.ap_generation:
        raise ValueError("stale or wrong-interface AP generation")
    if normalize_bt(record.txt_identity) != normalize_bt(owner.selected_bluetooth):
        raise ValueError("controller identity does not match selected owner")
    if not record.instance.lower().endswith("." + SERVICE) or \
            not record.target.lower().endswith(".local"):
        raise ValueError("wrong controller service or target")
    if not 1 <= record.port <= 65535 or not 0 <= record.priority <= 65535 or \
            not 0 <= record.weight <= 65535:
        raise ValueError("invalid controller SRV")
    if not record.txt_items or len(record.txt_items) > 512:
        raise ValueError("incomplete controller TXT")
    seen: set[bytes] = set()
    txt = bytearray()
    found_id = None
    for item in record.txt_items:
        if not isinstance(item, bytes) or not 1 <= len(item) <= 255:
            raise ValueError("invalid controller TXT item")
        key, _, value = item.partition(b"=")
        if not key or any(ch < 0x20 or ch > 0x7E or ch == 0x3D for ch in key):
            # RFC 6763 says malformed keys are silently ignored.
            continue
        folded = key.lower()
        if folded in seen:
            continue
        seen.add(folded)
        if folded == b"id":
            try:
                found_id = normalize_bt(value.decode("ascii"))
            except UnicodeError as exc:
                raise ValueError("invalid controller TXT identity") from exc
        txt.append(len(item))
        txt.extend(item)
    if found_id != normalize_bt(record.txt_identity) or len(txt) > 1024:
        raise ValueError("controller TXT identity mismatch or too large")
    if not isinstance(record.expires_at, (int, float)) or not math.isfinite(record.expires_at) or \
            record.expires_at - now < 1:
        raise ValueError("expired controller record")
    ttl = min(5, int(record.expires_at - now))
    if not isinstance(alias, (MeasuredAlias, MeasuredGatewayRoute)) or not alias.proof_id or \
            not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", alias.proof_id) or \
            not math.isfinite(alias.measured_at) or now < alias.measured_at or \
            alias.source_target.lower().rstrip(".") != record.target.lower().rstrip(".") or \
            alias.source_ipv4 != record.ipv4 or alias.source_port != record.port or \
            not 1 <= alias.guest_port <= 65535:
        raise ValueError("missing current measured guestfwd alias")
    guest = usable_ipv4(owner.guest_ipv4)
    gateway = usable_ipv4(owner.gateway_ipv4)
    alias_ip = usable_ipv4(alias.guest_ipv4)
    usable_ipv4(owner.ap_ipv4)
    usable_ipv4(record.ipv4)
    if not gateway in ipaddress.IPv4Network(f"{guest}/24", strict=False) or \
            not alias_ip in ipaddress.IPv4Network(f"{guest}/24", strict=False) or \
            guest in (gateway, alias_ip):
        raise ValueError("alias does not belong to isolated guest subnet")
    if isinstance(alias, MeasuredAlias) and gateway == alias_ip:
        raise ValueError("guestfwd alias cannot be the gateway")
    if isinstance(alias, MeasuredGatewayRoute) and (gateway != alias_ip or
            alias.owner_token != owner.token or alias.peer != owner.peer or
            alias.guest_port != 19703):
        raise ValueError("direct gateway route differs from current owner or port")

    instance = _dns_name(record.instance)
    target = _dns_name(record.target)
    dns = (struct.pack("!6H", 0, 0x8400, 0, 1, 0, 3) +
           _record(SERVICE, 12, instance, ttl, flush=False) +
           _record(record.instance, 33,
                   struct.pack("!HHH", record.priority, record.weight,
                               alias.guest_port) + target, ttl, flush=True) +
           _record(record.instance, 16, bytes(txt), ttl, flush=True) +
           _record(record.target, 1, alias_ip.packed, ttl, flush=True))
    return _mdns_frame(gateway.packed, dns)


def _mdns_frame(source: bytes, dns: bytes) -> bytes:
    """Ethernet envelope shared by the isolated controller and receiver."""
    udp_length = 8 + len(dns)
    udp = struct.pack("!HHHH", 5353, 5353, udp_length, 0) + dns
    udp_sum = _checksum(source + GROUP.packed +
                        struct.pack("!BBH", 0, 17, udp_length) + udp)
    udp = udp[:6] + struct.pack("!H", udp_sum or 0xFFFF) + dns
    ip = (struct.pack("!BBHHHBBH", 0x45, 0, 20 + udp_length, 0, 0,
                      255, 17, 0) + source + GROUP.packed)
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    frame = MULTICAST_MAC + BRIDGE_MAC + b"\x08\x00" + ip + udp
    if len(frame) > 1500:
        raise ValueError("controller announcement exceeds Ethernet MTU")
    return frame
