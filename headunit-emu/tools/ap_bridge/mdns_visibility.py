"""Read-only AP multicast visibility during a live controller browse.

The probe joins only the current AP's IPv4 mDNS group. It counts DNS packet
classes and two service labels, and deliberately keeps names and packet bytes
out of logs. It never sends a packet or gates the CarPlay flow.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import socket
import struct
import threading


GROUP = "224.0.0.251"


@dataclass(frozen=True)
class Visibility:
    packets: int = 0
    queries: int = 0
    responses: int = 0
    controller: int = 0
    airplay: int = 0
    sources: int = 0
    local_packets: int = 0
    remote_packets: int = 0


@dataclass(frozen=True)
class AddressCorrelation:
    """Private address relationships; never contains an address or DNS name."""

    remote_controller_srv: bool = False
    remote_controller_a: bool = False
    controller_a_matches_sender: bool = False
    resolved_matches_sender: bool = False
    resolved_matches_controller_a: bool = False
    reversed_resolved_matches_controller_a: bool = False


@dataclass(frozen=True)
class ControllerResponseCounts:
    """Service-specific remote response counts, without peer names or addresses."""

    srv_response_packets: int = 0
    linked_a_response_occurrences: int = 0
    srv_targets: int = 0
    linked_a_targets: int = 0
    srv_senders: int = 0


def _name(wire: bytes, offset: int) -> tuple[tuple[bytes, ...], int]:
    """Read one bounded DNS name, including compression, without decoding text."""
    labels: list[bytes] = []
    end = None
    visited: set[int] = set()
    total = 0
    for _ in range(128):
        if offset >= len(wire) or offset in visited:
            raise ValueError("malformed DNS name")
        visited.add(offset)
        size = wire[offset]
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(wire):
                raise ValueError("short DNS pointer")
            if end is None:
                end = offset + 2
            offset = ((size & 0x3F) << 8) | wire[offset + 1]
            continue
        if size & 0xC0:
            raise ValueError("invalid DNS label")
        offset += 1
        if size == 0:
            return tuple(labels), end if end is not None else offset
        if offset + size > len(wire):
            raise ValueError("short DNS label")
        labels.append(wire[offset:offset + size].lower())
        total += size + 1
        if total > 255:
            raise ValueError("long DNS name")
        offset += size
    raise ValueError("DNS name pointer limit")


def _service_addresses(wire: bytes, service: bytes) -> tuple[set[tuple[bytes, ...]], dict[tuple[bytes, ...], set[bytes]]]:
    """Extract one service's SRV targets and A records from a DNS response.

    No TXT or service instance content is retained. Malformed packets produce
    no evidence rather than interrupting controller discovery.
    """
    if len(wire) < 12 or len(wire) > 4096 or not (wire[2] & 0x80):
        return set(), {}
    questions, answers, authority, additional = struct.unpack_from("!4H", wire, 4)
    if questions + answers + authority + additional > 128:
        return set(), {}
    offset = 12
    targets: set[tuple[bytes, ...]] = set()
    addresses: dict[tuple[bytes, ...], set[bytes]] = {}
    try:
        for _ in range(questions):
            _, offset = _name(wire, offset)
            if offset + 4 > len(wire):
                raise ValueError("short DNS question")
            offset += 4
        for _ in range(answers + authority + additional):
            owner, offset = _name(wire, offset)
            if offset + 10 > len(wire):
                raise ValueError("short DNS record")
            kind, rr_class, ttl, length = struct.unpack_from("!HHIH", wire, offset)
            offset += 10
            end = offset + length
            if end > len(wire):
                raise ValueError("short DNS RDATA")
            if ttl > 0 and (rr_class & 0x7FFF) == 1:
                if kind == 33 and length >= 7 and owner[-3:] == (
                        service, b"_tcp", b"local"):
                    target, consumed = _name(wire, offset + 6)
                    if consumed <= end:
                        targets.add(target)
                elif kind == 1 and length == 4:
                    addresses.setdefault(owner, set()).add(wire[offset:end])
            offset = end
    except ValueError:
        return set(), {}
    return targets, addresses


def controller_addresses(wire: bytes) -> tuple[set[tuple[bytes, ...]], dict[tuple[bytes, ...], set[bytes]]]:
    return _service_addresses(wire, b"_carplay-ctrl")


def airplay_addresses(wire: bytes) -> tuple[set[tuple[bytes, ...]], dict[tuple[bytes, ...], set[bytes]]]:
    return _service_addresses(wire, b"_airplay")


def classify_dns(payload: bytes) -> tuple[bool, bool, bool] | None:
    """Return response bit and service-label presence for a DNS datagram."""
    if len(payload) < 12:
        return None
    # The low-level probe only distinguishes whether a service label occurs
    # on wire. Compression can hide repetitions, so absence is not proof that
    # a record was not present in the message.
    wire = payload.lower()
    return (bool(payload[2] & 0x80), b"_carplay-ctrl" in wire,
            b"_airplay" in wire)


class MdnsVisibility:
    def __init__(self, ap_ipv4: str, *, packet_observer=None):
        address = ipaddress.IPv4Address(ap_ipv4)
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            raise ValueError("invalid AP IPv4 for mDNS visibility")
        self.ap_ipv4 = str(address)
        self.packet_observer = packet_observer
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.counts = [0, 0, 0, 0, 0, 0, 0]
        self.sources: set[str] = set()
        self.controller_targets: set[tuple[bytes, ...]] = set()
        self.remote_a: dict[tuple[bytes, ...], set[bytes]] = {}
        self.controller_senders: dict[tuple[bytes, ...], set[bytes]] = {}
        self.remote_srv_response_packets = 0
        self.remote_a_response_counts: dict[tuple[bytes, ...], int] = {}
        self.airplay_targets: set[tuple[bytes, ...]] = set()
        self.local_a: dict[tuple[bytes, ...], set[bytes]] = {}

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", 5353))
            membership = socket.inet_aton(GROUP) + socket.inet_aton(self.ap_ipv4)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            sock.settimeout(0.25)
        except BaseException:
            sock.close()
            raise
        self.sock = sock
        self.thread = threading.Thread(target=self._receive, name="gr86-mdns-visibility",
                                       daemon=True)
        self.thread.start()

    def _receive(self) -> None:
        assert self.sock is not None
        while not self.stop_event.is_set():
            try:
                payload, source = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self.observe(payload, source[0])

    def observe(self, payload: bytes, source_ipv4: str) -> None:
        """Account for one received datagram; used by the passive socket."""
        if self.packet_observer is not None:
            try:
                self.packet_observer(payload, source_ipv4)
            except (OSError, ValueError):
                pass
        if self.counts[0] >= 4096:
            return
        source = ipaddress.IPv4Address(source_ipv4)
        source_ipv4 = str(source)
        kind = classify_dns(payload)
        if kind is None:
            return
        self.counts[0] += 1
        self.counts[2 if kind[0] else 1] += 1
        self.counts[3] += int(kind[1])
        self.counts[4] += int(kind[2])
        if source_ipv4 == self.ap_ipv4:
            self.counts[5] += 1
            if kind[0]:
                targets, addresses = airplay_addresses(payload)
                for target in targets:
                    if target in self.airplay_targets or len(self.airplay_targets) < 16:
                        self.airplay_targets.add(target)
                for name, values in addresses.items():
                    if name in self.local_a or len(self.local_a) < 64:
                        self.local_a.setdefault(name, set()).update(values)
            return
        self.counts[6] += 1
        if len(self.sources) < 16:
            self.sources.add(source_ipv4)
        if kind[0]:
            targets, addresses = controller_addresses(payload)
            self.remote_srv_response_packets += int(bool(targets))
            for target in targets:
                if target in self.controller_targets or len(self.controller_targets) < 16:
                    self.controller_targets.add(target)
                    self.controller_senders.setdefault(target, set()).add(source.packed)
            for name, values in addresses.items():
                if name in self.remote_a or len(self.remote_a) < 64:
                    self.remote_a.setdefault(name, set()).update(values)
                    # Count A response appearances even when an A arrives
                    # before its matching controller SRV target is observed.
                    self.remote_a_response_counts[name] = (
                        self.remote_a_response_counts.get(name, 0) + 1)

    def controller_response_counts(self) -> ControllerResponseCounts:
        """Summarize remote SRV and linked A evidence after the probe stops."""
        linked = self.controller_targets.intersection(self.remote_a)
        senders = set().union(*self.controller_senders.values())
        return ControllerResponseCounts(
            self.remote_srv_response_packets,
            sum(self.remote_a_response_counts.get(target, 0) for target in linked),
            len(self.controller_targets), len(linked), len(senders))

    def correlate(self, resolved_ipv4: str) -> AddressCorrelation:
        """Compare a copied resolve to AP sender and controller A evidence."""
        address = ipaddress.IPv4Address(resolved_ipv4).packed
        sender_addresses = set().union(*self.controller_senders.values())
        controller_a = set().union(
            *(self.remote_a.get(target, set()) for target in self.controller_targets))
        return AddressCorrelation(
            bool(self.controller_targets), bool(controller_a),
            bool(controller_a & sender_addresses), address in sender_addresses,
            address in controller_a, address[::-1] in controller_a)

    def controller_source_address(self) -> str | None:
        """Return one `_carplay-ctrl` SRV sender, only if unambiguous.

        This is private in-process evidence for a conditional DNS API address
        conversion. It is never written to logs or a result file.
        """
        senders = set().union(*self.controller_senders.values())
        if len(senders) != 1:
            return None
        sender = next(iter(senders))
        controller_a = set().union(
            *(self.remote_a.get(target, set()) for target in self.controller_targets))
        if controller_a and controller_a != {sender}:
            return None
        return str(ipaddress.IPv4Address(sender))

    def local_airplay_address_matches_ap(self) -> tuple[bool, bool, bool]:
        """Return presence, exact match, and reversed-byte match only."""
        airplay_a = set().union(
            *(self.local_a.get(target, set()) for target in self.airplay_targets))
        expected = ipaddress.IPv4Address(self.ap_ipv4).packed
        return bool(airplay_a), expected in airplay_a, expected[::-1] in airplay_a

    def close(self) -> Visibility:
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=1)
        if self.sock is not None:
            self.sock.close()
            self.sock = None
        return Visibility(*self.counts[:5], len(self.sources), *self.counts[5:])
