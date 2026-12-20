"""Opt-in, bounded Windows DNS-SD mirror of the current A14 AirPlay record.

This process only accepts a newly created QEMU capture through live_mdns.Feed.
The standalone CLI never starts an AP or changes firewall settings. A separate
same-process preflight may pass a live OwnedAp generation guard. Registration
requires the explicit --register flag; offline tests mock Windows DNS-SD.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import ipaddress
from pathlib import Path
import queue
import re
import socket
import subprocess
import sys
import time
import uuid

from live_mdns import Feed, REQUIRED_TXT, SERVICE
from mdns_visibility import MdnsVisibility
from mdns_host_a import MdnsHostA


DNS_REQUEST_PENDING = 9506
DNS_QUERY_REQUEST_VERSION1 = 1
CALLBACK = ctypes.WINFUNCTYPE if sys.platform == "win32" else ctypes.CFUNCTYPE


class DnsServiceInstance(ctypes.Structure):
    _fields_ = [
        ("pszInstanceName", ctypes.c_wchar_p),
        ("pszHostName", ctypes.c_wchar_p),
        ("ip4Address", ctypes.POINTER(ctypes.c_uint32)),
        ("ip6Address", ctypes.c_void_p),
        ("wPort", ctypes.c_uint16),
        ("wPriority", ctypes.c_uint16),
        ("wWeight", ctypes.c_uint16),
        ("dwPropertyCount", ctypes.c_uint32),
        ("keys", ctypes.POINTER(ctypes.c_wchar_p)),
        ("values", ctypes.POINTER(ctypes.c_wchar_p)),
        ("dwInterfaceIndex", ctypes.c_uint32),
    ]


RegisterComplete = CALLBACK(None, ctypes.c_uint32, ctypes.c_void_p,
                            ctypes.POINTER(DnsServiceInstance))


class DnsServiceRegisterRequest(ctypes.Structure):
    _fields_ = [
        ("Version", ctypes.c_uint32),
        ("InterfaceIndex", ctypes.c_uint32),
        ("pServiceInstance", ctypes.POINTER(DnsServiceInstance)),
        ("pRegisterCompletionCallback", RegisterComplete),
        ("pQueryContext", ctypes.c_void_p),
        ("hCredentials", ctypes.c_void_p),
        ("unicastEnabled", wintypes.BOOL),
    ]


class DnsServiceCancel(ctypes.Structure):
    _fields_ = [("reserved", ctypes.c_void_p)]


def plan(record: dict, interface_index: int, interface_ipv4: str,
         host_name: str) -> dict:
    """Reject anything other than the current extractor's A14 public schema."""
    if not isinstance(record, dict) or set(record) != {
            "service_type", "ptr", "instance", "srv", "txt", "pi", "addresses"}:
        raise ValueError("unexpected AirPlay record schema")
    if record["service_type"] != SERVICE or not isinstance(record["instance"], str):
        raise ValueError("unexpected AirPlay service")
    instance = record["instance"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 -]{0,62}", instance):
        raise ValueError("invalid service instance")
    full_name = instance + "." + SERVICE
    if record["ptr"] != {"instance": full_name, "ttl": record["ptr"].get("ttl")}:
        raise ValueError("PTR/instance mismatch")
    srv = record["srv"]
    if set(srv) != {"priority", "weight", "port", "target", "ttl"} or \
            srv["port"] != 7000 or not all(isinstance(srv[k], int) and 0 <= srv[k] <= 65535
                                            for k in ("priority", "weight", "port")) or \
            not isinstance(srv["target"], str) or not srv["target"].endswith(".local"):
        raise ValueError("invalid stock SRV")
    txt = record["txt"]
    if set(txt) != {"items", "ttl"} or not isinstance(txt["items"], list):
        raise ValueError("invalid TXT schema")
    pairs = []
    for item in txt["items"]:
        if not isinstance(item, str) or "=" not in item:
            raise ValueError("invalid TXT item")
        key, value = item.split("=", 1)
        if not key or not value or len(item.encode("ascii")) > 255:
            raise ValueError("invalid TXT value")
        pairs.append((key, value))
    if len(pairs) != len(REQUIRED_TXT) or {k for k, _ in pairs} != REQUIRED_TXT:
        raise ValueError("unexpected TXT keys")
    txt_values = dict(pairs)
    if txt_values["pi"] != record["pi"]:
        raise ValueError("pi/TXT mismatch")
    try:
        uuid.UUID(record["pi"])
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("invalid pi") from exc
    addresses = record["addresses"]
    if set(addresses) != {"A", "AAAA"} or \
            any(set(addresses[key]) != {"value", "ttl"} for key in addresses):
        raise ValueError("incomplete stock addresses")
    ipaddress.IPv4Address(addresses["A"]["value"])
    ipaddress.IPv6Address(addresses["AAAA"]["value"])
    for ttl in (record["ptr"]["ttl"], srv["ttl"], txt["ttl"],
                addresses["A"]["ttl"], addresses["AAAA"]["ttl"]):
        if not isinstance(ttl, int) or ttl <= 0:
            raise ValueError("expired record")
    if not isinstance(interface_index, int) or not 0 < interface_index <= 0xFFFFFFFF:
        raise ValueError("explicit nonzero interface index required")
    address = ipaddress.IPv4Address(interface_ipv4)
    if address.is_unspecified or address.is_loopback or address.is_multicast or \
            address.is_link_local or address.is_reserved:
        raise ValueError("AP IPv4 must be a concrete unicast address")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}\.local", host_name):
        raise ValueError("explicit AP host name must be one .local label")
    return {
        "instance_name": full_name,
        "host_name": host_name,
        "ipv4": str(address),
        "port": srv["port"],
        "priority": srv["priority"],
        "weight": srv["weight"],
        "interface_index": interface_index,
        "txt": pairs,
        "pi": record["pi"],
    }


class Buffers:
    """Own every pointer used by the asynchronous Windows registration."""

    def __init__(self, spec: dict, callback: RegisterComplete):
        self.ipv4 = ctypes.c_uint32(int(ipaddress.IPv4Address(spec["ipv4"])))
        self.keys = (ctypes.c_wchar_p * len(spec["txt"]))(*(k for k, _ in spec["txt"]))
        self.values = (ctypes.c_wchar_p * len(spec["txt"]))(*(v for _, v in spec["txt"]))
        self.instance = DnsServiceInstance(
            spec["instance_name"], spec["host_name"], ctypes.pointer(self.ipv4), None,
            spec["port"], spec["priority"], spec["weight"], len(spec["txt"]),
            self.keys, self.values, spec["interface_index"])
        self.request = DnsServiceRegisterRequest(
            DNS_QUERY_REQUEST_VERSION1, spec["interface_index"],
            ctypes.pointer(self.instance), callback, None, None, False)
        self.cancel = DnsServiceCancel()


def verify_ap_address(index: int, address: str) -> None:
    # The values interpolated here have already been reduced to an integer
    # and IPv4Address. No user-supplied shell syntax reaches PowerShell.
    script = (f"$a=@(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex {index} "
              f"-IPAddress '{address}' -ErrorAction SilentlyContinue | "
              "Where-Object { $_.AddressState -eq 'Preferred' }); "
              "if ($a.Count -ne 1) { exit 2 }")
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive",
                             "-Command", script], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=8, check=False)
    if result.returncode:
        raise RuntimeError("AP interface index/address is not active")


def verify_receiver(address: str, port: int) -> None:
    # Local call to the explicitly bound Windows AP->guest bridge. This is
    # not a phone or external network probe.
    with socket.create_connection((address, port), timeout=2) as client:
        client.settimeout(2)
        client.sendall(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")
        reply = b""
        while b"\r\n\r\n" not in reply and len(reply) < 2048:
            chunk = client.recv(512)
            if not chunk:
                break
            reply += chunk
    if not reply.startswith(b"RTSP/1.0 200 OK\r\n") or b"CSeq: 1\r\n" not in reply:
        raise RuntimeError("AP address does not reach the stock receiver")


def publish_until(feed: Feed, spec: dict, deadline: float,
                  *, check_owned_ap=None, stop_event=None,
                  on_registered=None) -> None:
    """Register until expiry, record change, or the owned AP disappears.

    check_owned_ap is an in-process generation check supplied by OwnedAp.
    It is called before registration and on every supervision iteration.
    """
    if sys.platform != "win32":
        raise RuntimeError("Windows DNS-SD is required")
    api = ctypes.WinDLL("dnsapi.dll")
    api.DnsServiceRegister.argtypes = [ctypes.POINTER(DnsServiceRegisterRequest),
                                       ctypes.POINTER(DnsServiceCancel)]
    api.DnsServiceRegister.restype = ctypes.c_uint32
    api.DnsServiceDeRegister.argtypes = [ctypes.POINTER(DnsServiceRegisterRequest),
                                         ctypes.c_void_p]
    api.DnsServiceDeRegister.restype = ctypes.c_uint32
    api.DnsServiceRegisterCancel.argtypes = [ctypes.POINTER(DnsServiceCancel)]
    api.DnsServiceRegisterCancel.restype = ctypes.c_uint32
    api.DnsServiceFreeInstance.argtypes = [ctypes.POINTER(DnsServiceInstance)]
    api.DnsServiceFreeInstance.restype = None
    completions: queue.Queue[int] = queue.Queue()

    @RegisterComplete
    def complete(status, _context, copied):
        if copied:
            api.DnsServiceFreeInstance(copied)
        completions.put(status)

    buffers = Buffers(spec, complete)
    registered = False
    pending = False
    try:
        if check_owned_ap is not None:
            check_owned_ap()
        verify_ap_address(spec["interface_index"], spec["ipv4"])
        verify_receiver(spec["ipv4"], spec["port"])
        if check_owned_ap is not None:
            check_owned_ap()
        rc = api.DnsServiceRegister(ctypes.byref(buffers.request),
                                    ctypes.byref(buffers.cancel))
        if rc != DNS_REQUEST_PENDING:
            raise RuntimeError(f"DNS-SD registration returned {rc}")
        pending = True
        callback_deadline = min(deadline, time.monotonic() + 10)
        while True:
            if stop_event is not None and stop_event.is_set():
                raise RuntimeError("AirPlay publication cancelled before registration")
            if check_owned_ap is not None:
                check_owned_ap()
            remaining = callback_deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("DNS-SD registration callback timed out")
            try:
                status = completions.get(timeout=min(0.2, remaining))
                break
            except queue.Empty:
                continue
        pending = False
        if status != 0:
            raise RuntimeError(f"DNS-SD registration callback returned {status}")
        registered = True
        if on_registered is not None:
            on_registered()
        print("AP-scoped AirPlay registration active", file=sys.stderr)
        next_check = time.monotonic() + 5
        while time.monotonic() < deadline:
            if stop_event is not None and stop_event.is_set():
                break
            if check_owned_ap is not None:
                check_owned_ap()
            current = feed.poll()
            if current is not None and plan(current, spec["interface_index"],
                                            spec["ipv4"], spec["host_name"]) != spec:
                raise RuntimeError("AirPlay record changed; withdrawing registration")
            if time.monotonic() >= next_check:
                verify_ap_address(spec["interface_index"], spec["ipv4"])
                # The stock receiver is probed once before publication. A
                # second RTSP OPTIONS connection during phone pairing can
                # block behind carplayd's active session and time out,
                # withdrawing Bonjour while the phone is using it.
                next_check = time.monotonic() + 5
            if stop_event is None:
                time.sleep(0.2)
            else:
                stop_event.wait(0.2)
    finally:
        if registered:
            rc = api.DnsServiceDeRegister(ctypes.byref(buffers.request), None)
            if rc == DNS_REQUEST_PENDING:
                try:
                    status = completions.get(timeout=5)
                except queue.Empty as exc:
                    raise RuntimeError("DNS-SD deregistration callback timed out") from exc
                if status != 0:
                    raise RuntimeError(f"DNS-SD deregistration returned {status}")
            elif rc != 0:
                raise RuntimeError(f"DNS-SD deregistration call returned {rc}")
            print("AP-scoped AirPlay registration removed", file=sys.stderr)
        elif pending:
            api.DnsServiceRegisterCancel(ctypes.byref(buffers.cancel))


def publish_owned_ap(ap, feed: Feed, host_name: str, deadline: float,
                     *, stop_event=None, on_registered=None) -> None:
    """Publish from one live OwnedAp generation; never infer phone ownership."""
    state = ap.current()
    record = None
    while time.monotonic() < deadline:
        if stop_event is not None and stop_event.is_set():
            raise RuntimeError("AirPlay publication cancelled before registration")
        if ap.current() != state:
            raise RuntimeError("AP generation changed before publication")
        record = feed.poll()
        if record is not None:
            break
        if stop_event is None:
            time.sleep(0.2)
        else:
            stop_event.wait(0.2)
    if record is None:
        raise RuntimeError("no current complete A14 AirPlay registration")
    spec = plan(record, state.interface_index, state.ipv4, host_name)

    def check_generation() -> None:
        if ap.current() != state:
            raise RuntimeError("AP generation changed during publication")

    visibility = None
    host_a = MdnsHostA(spec["host_name"], state.ipv4)

    def registered() -> None:
        host_a.start()
        if on_registered is not None:
            on_registered()

    def check_published_generation() -> None:
        check_generation()
        host_a.check()

    if getattr(ap, "allow_live", False):
        try:
            visibility = MdnsVisibility(state.ipv4)
            visibility.start()
        except (OSError, ValueError):
            visibility = None
    try:
        publish_until(feed, spec, deadline,
                      check_owned_ap=check_published_generation,
                      stop_event=stop_event, on_registered=registered)
    finally:
        try:
            if host_a.thread is not None:
                host_a.close()
        finally:
            if visibility is not None:
                visibility.close()
                present, exact, reversed_bytes = visibility.local_airplay_address_matches_ap()
                print(f"GR86 published AirPlay A present={int(present)} "
                      f"ap_match={int(exact)} reversed={int(reversed_bytes)} "
                      f"srv_targets={len(visibility.airplay_targets)} "
                      f"a_names={len(visibility.local_a)}",
                      flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, required=True,
                        help="new QEMU pcap path; must not exist yet")
    parser.add_argument("--interface-index", type=int, required=True)
    parser.add_argument("--interface-ipv4", required=True)
    parser.add_argument("--host-name", required=True,
                        help="reachable AP host label, e.g. gr86-ap.local")
    parser.add_argument("--duration", type=int, required=True,
                        help="total lifetime, 1–300 seconds")
    parser.add_argument("--register", action="store_true",
                        help="explicitly allow Windows DNS-SD registration")
    args = parser.parse_args()
    try:
        if not args.register or not 0 < args.duration <= 300:
            raise ValueError("--register and a 1–300 second duration are required")
        if sys.platform != "win32":
            raise ValueError("publisher must run on Windows")
        feed = Feed(args.capture)
        deadline = time.monotonic() + args.duration
        record = None
        while time.monotonic() < deadline:
            record = feed.poll()
            if record is not None:
                break
            time.sleep(0.2)
        if record is None:
            raise ValueError("no current complete A14 AirPlay registration")
        spec = plan(record, args.interface_index, args.interface_ipv4,
                    args.host_name)
        publish_until(feed, spec, deadline)
        return 0
    except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as exc:
        print(f"AirPlay publisher stopped: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
