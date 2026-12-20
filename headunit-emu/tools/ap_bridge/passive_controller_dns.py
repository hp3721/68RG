"""Bounded, AP-scoped DNS-SD controller candidate from observed mDNS responses.

This parser does not open a socket, send a query, or log private DNS data. Its
caller supplies datagrams received on the current AP's mDNS membership and
must recheck the owner/AP generation and prove the route before guest handoff.
"""

from __future__ import annotations

import ipaddress
import struct
import threading
import time

from controller_answer import ControllerRecord, OwnerBinding, normalize_bt, usable_ipv4
from mdns_visibility import _name


SERVICE = (b"_carplay-ctrl", b"_tcp", b"local")
MAX_PACKET = 4096
MAX_RECORDS = 128
MAX_CACHE = 128
MAX_AGE = 120


def _presentation(labels: tuple[bytes, ...]) -> str:
    """Keep DNS label boundaries when spelling an escaped DNS-SD name."""
    result: list[str] = []
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError("invalid DNS label")
        decoded = label.decode("utf-8")
        if any(ord(char) < 0x20 or ord(char) == 0x7f for char in decoded):
            raise ValueError("invalid DNS label")
        result.append(decoded.replace("\\", "\\\\").replace(".", "\\."))
    return ".".join(result)


def _txt_items(data: bytes) -> tuple[bytes, ...]:
    if not data or len(data) > 1024:
        raise ValueError("invalid DNS-SD TXT")
    items: list[bytes] = []
    at = 0
    while at < len(data):
        length = data[at]
        at += 1
        if at + length > len(data):
            raise ValueError("short DNS-SD TXT")
        if length:
            items.append(data[at:at + length])
        at += length
    return tuple(items)


def _first_txt_id(items: tuple[bytes, ...]) -> str | None:
    for item in items:
        key, separator, value = item.partition(b"=")
        if key.lower() != b"id":
            continue
        if not separator:
            return None
        try:
            return normalize_bt(value.decode("ascii"))
        except (UnicodeError, ValueError):
            return None
    return None


def _records(wire: bytes) -> list[tuple[tuple[bytes, ...], int, object, int]]:
    """Parse one whole response atomically, including compressed RDATA names."""
    if len(wire) < 12 or len(wire) > MAX_PACKET or not wire[2] & 0x80:
        return []
    questions, answers, authority, additional = struct.unpack_from("!4H", wire, 4)
    if questions + answers + authority + additional > MAX_RECORDS:
        return []
    at = 12
    parsed: list[tuple[tuple[bytes, ...], int, object, int]] = []
    try:
        for _ in range(questions):
            _, at = _name(wire, at)
            if at + 4 > len(wire):
                raise ValueError("short DNS question")
            at += 4
        for _ in range(answers + authority + additional):
            owner, at = _name(wire, at)
            if at + 10 > len(wire):
                raise ValueError("short DNS record")
            kind, rr_class, ttl, length = struct.unpack_from("!HHIH", wire, at)
            at += 10
            end = at + length
            if end > len(wire):
                raise ValueError("short DNS RDATA")
            value: object | None = None
            if rr_class & 0x7fff == 1:
                if kind == 12 and owner == SERVICE:
                    value, consumed = _name(wire, at)
                    if consumed != end or len(value) != 4 or value[1:] != SERVICE:
                        raise ValueError("invalid controller PTR")
                elif kind == 33 and len(owner) == 4 and owner[1:] == SERVICE:
                    if length < 7:
                        raise ValueError("short controller SRV")
                    priority, weight, port = struct.unpack_from("!3H", wire, at)
                    target, consumed = _name(wire, at + 6)
                    if consumed != end or not port or len(target) < 2 or target[-1] != b"local":
                        raise ValueError("invalid controller SRV")
                    value = (priority, weight, port, target)
                elif kind == 16 and len(owner) == 4 and owner[1:] == SERVICE:
                    value = _txt_items(wire[at:end])
                elif kind == 1 and length == 4 and owner[-1:] == (b"local",):
                    value = str(ipaddress.IPv4Address(wire[at:end]))
            if value is not None:
                parsed.append((owner, kind, value, ttl))
            at = end
    except (ValueError, UnicodeError, struct.error):
        return []
    return parsed


class PassiveControllerDns:
    """Per-attempt cache; a complete, unique response chain yields one record."""

    def __init__(self, owner: OwnerBinding, *, clock=time.monotonic):
        if (not owner.token or not owner.peer or not owner.ap_generation or
                not owner.ap_interface_index):
            raise ValueError("missing current owner/AP binding")
        self.owner = owner
        self.ap_ipv4 = str(usable_ipv4(owner.ap_ipv4))
        self.ap_subnet = ipaddress.IPv4Network(f"{self.ap_ipv4}/24", strict=False)
        self.expected_id = normalize_bt(owner.selected_bluetooth)
        self.clock = clock
        self.lock = threading.Lock()
        self.packets = 0
        self.cache: dict[tuple[str, tuple[bytes, ...], int], dict[object, float]] = {}

    def observe(self, wire: bytes, source_ipv4: str) -> None:
        """Consume only an AP peer's response; malformed packets add nothing."""
        try:
            source = usable_ipv4(source_ipv4)
        except ValueError:
            return
        if source == ipaddress.IPv4Address(self.ap_ipv4) or source not in self.ap_subnet:
            return
        records = _records(wire)
        if not records:
            return
        with self.lock:
            if self.packets >= 4096:
                return
            self.packets += 1
            now = self.clock()
            self._expire(now)
            if sum(len(values) for values in self.cache.values()) + len(records) > MAX_CACHE:
                return
            for name, kind, value, ttl in records:
                key = str(source), name, kind
                if ttl == 0:
                    existing = self.cache.get(key)
                    if existing is not None:
                        existing.pop(value, None)
                        if not existing:
                            del self.cache[key]
                    continue
                self.cache.setdefault(key, {})[value] = now + min(ttl, MAX_AGE)

    def _expire(self, now: float) -> None:
        for key, values in tuple(self.cache.items()):
            for value, expiry in tuple(values.items()):
                if expiry <= now:
                    del values[value]
            if not values:
                del self.cache[key]

    def result(self) -> ControllerRecord | None:
        """Return one owner-bound candidate, or None for incomplete/ambiguous."""
        with self.lock:
            self._expire(self.clock())
            candidates: list[ControllerRecord] = []
            ptrs = [(source, name, expiry) for (source, service, kind), values in self.cache.items()
                    if service == SERVICE and kind == 12
                    for name, expiry in values.items()]
            if len(ptrs) != 1:
                return None
            source, instance, ptr_expiry = ptrs[0]
            srv = self.cache.get((source, instance, 33), {})
            txt = self.cache.get((source, instance, 16), {})
            if len(srv) != 1 or len(txt) != 1:
                return None
            (priority, weight, port, target), srv_expiry = next(iter(srv.items()))
            items, txt_expiry = next(iter(txt.items()))
            if _first_txt_id(items) != self.expected_id:
                return None
            addresses = self.cache.get((source, target, 1), {})
            if len(addresses) != 1 or source not in addresses:
                return None
            a_expiry = addresses[source]
            try:
                instance_text = _presentation(instance)
                target_text = _presentation(target)
            except (ValueError, UnicodeError):
                return None
            candidates.append(ControllerRecord(
                instance_text, target_text, port, priority, weight, items,
                self.expected_id, source, self.owner.ap_interface_index,
                self.owner.ap_generation,
                min(ptr_expiry, srv_expiry, txt_expiry, a_expiry)))
            return candidates[0]
