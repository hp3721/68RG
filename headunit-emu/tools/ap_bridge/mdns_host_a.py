"""Announce and answer the one AP host A record used by AirPlay DNS-SD.

Windows DnsServiceRegister advertises the service, but on the tested AP it
announced SRV without its custom host's A record. This responder is limited
to that host and the current AP address. It does not browse or proxy DNS.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
import time

from mdns_visibility import GROUP, _name


def wire_name(host_name: str) -> bytes:
    labels = host_name.rstrip(".").lower().split(".")
    if len(labels) != 2 or labels[1] != "local":
        raise ValueError("mDNS A host must be one label under .local")
    encoded = [label.encode("ascii") for label in labels]
    if any(not label or len(label) > 63 for label in encoded):
        raise ValueError("invalid mDNS host label")
    return b"".join(bytes((len(label),)) + label for label in encoded) + b"\0"


def a_response(host_name: str, ap_ipv4: str, ttl: int = 120) -> bytes:
    if not 0 <= ttl <= 120:
        raise ValueError("invalid bounded mDNS TTL")
    owner = wire_name(host_name)
    address = ipaddress.IPv4Address(ap_ipv4).packed
    # ID=0, QR|AA, one answer, unique record cache-flush bit, IN class.
    return (struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + owner +
            struct.pack("!HHIH", 1, 0x8001, ttl, 4) + address)


def a_question_match(wire: bytes, host_name: str) -> tuple[bool, bool]:
    """Return (matching A/ANY question, QU bit); reject malformed queries."""
    if not 12 <= len(wire) <= 4096:
        return False, False
    _ident, flags, questions, _answers, _authority, _additional = (
        struct.unpack_from("!6H", wire))
    if flags & 0xF800 or questions > 16 or questions == 0:
        return False, False
    wanted = tuple(part.lower() for part in host_name.rstrip(".").encode("ascii").split(b"."))
    offset = 12
    try:
        for _ in range(questions):
            owner, offset = _name(wire, offset)
            if offset + 4 > len(wire):
                return False, False
            kind, rr_class = struct.unpack_from("!HH", wire, offset)
            offset += 4
            if owner == wanted and kind in (1, 255) and rr_class & 0x7FFF == 1:
                return True, bool(rr_class & 0x8000)
    except (ValueError, UnicodeEncodeError):
        return False, False
    return False, False


class MdnsHostA:
    """One bounded AP-scoped A responder, with two announcements and goodbye."""

    def __init__(self, host_name: str, ap_ipv4: str):
        self.host_name = host_name
        self.ap_ipv4 = str(ipaddress.IPv4Address(ap_ipv4))
        self.ap_subnet = ipaddress.IPv4Network(f"{self.ap_ipv4}/24", strict=False)
        self.answer = a_response(host_name, self.ap_ipv4)
        self.goodbye = a_response(host_name, self.ap_ipv4, 0)
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.error: OSError | None = None

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", 5353))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            socket.inet_aton(GROUP) + socket.inet_aton(self.ap_ipv4))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                            socket.inet_aton(self.ap_ipv4))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
            sock.settimeout(0.2)
        except BaseException:
            sock.close()
            raise
        self.sock = sock
        self.thread = threading.Thread(target=self._run, name="gr86-mdns-host-a",
                                       daemon=True)
        self.thread.start()

    def check(self) -> None:
        if self.error is not None:
            raise RuntimeError("AP mDNS host A publication failed") from self.error

    def _run(self) -> None:
        assert self.sock is not None
        sock = self.sock
        try:
            sock.sendto(self.answer, (GROUP, 5353))
            # The second announcement follows one second later. Queries can
            # arrive in between; a short receive timeout keeps stop prompt.
            next_announce = time.monotonic() + 1
            while not self.stop_event.is_set():
                if next_announce is not None and time.monotonic() >= next_announce:
                    sock.sendto(self.answer, (GROUP, 5353))
                    next_announce = None
                try:
                    wire, source = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                if source[0] == self.ap_ipv4 or ipaddress.IPv4Address(source[0]) not in self.ap_subnet:
                    continue
                matched, unicast = a_question_match(wire, self.host_name)
                if matched:
                    destination = source if (unicast or source[1] != 5353) else (GROUP, 5353)
                    sock.sendto(self.answer, destination)
            sock.sendto(self.goodbye, (GROUP, 5353))
        except OSError as exc:
            self.error = exc

    def close(self) -> None:
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=2)
        alive = self.thread is not None and self.thread.is_alive()
        if self.sock is not None:
            self.sock.close()
            self.sock = None
        if alive:
            raise RuntimeError("AP mDNS host A responder did not stop")
        self.check()
