"""Opt-in Windows DNS-SD browse/resolve for one CarPlay controller on one AP.

No browse occurs without --browse. The only stdout result is a typed, minimal
controller record for a future private guest IPC; do not paste it into chat.
"""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import replace
import ipaddress
import json
import queue
import re
import sys
import time

from publish_airplay import (CALLBACK, DNS_QUERY_REQUEST_VERSION1,
                             DNS_REQUEST_PENDING, DnsServiceCancel,
                             DnsServiceInstance, verify_ap_address)
from controller_answer import (ControllerRecord, OwnerBinding, normalize_bt,
                               usable_ipv4)
from mdns_visibility import MdnsVisibility
from passive_controller_dns import PassiveControllerDns


SERVICE = "_carplay-ctrl._tcp.local"
MAX_HOST_RECORD_AGE = 120


class IncompleteResolve(ValueError):
    """A scoped DNS-SD result still lacks a field needed for handoff."""


SAFE_CALLBACK_REASONS = frozenset({
    "unexpected controller service name", "invalid controller instance",
    "invalid browse record chain", "missing TXT identity",
    "invalid TXT identity", "missing scoped resolve",
    "stale or wrong-interface resolve", "incomplete controller endpoint",
    "missing controller TXT", "missing controller TXT id",
    "controller identity differs from selected Bluetooth owner",
    "missing resolved controller IPv4 address",
    "unusable controller IPv4 address", "invalid Bluetooth owner",
    "missing Bluetooth owner", "invalid controller TXT item",
    "controller TXT too large or AP generation absent",
})


def safe_callback_reason(exc: ValueError) -> str:
    """Never pass native DNS/Unicode error text into a live log."""
    message = str(exc)
    return message if message in SAFE_CALLBACK_REASONS else "invalid controller resolve"


def controller_ipv4_from_response(resolved_ipv4: str,
                                  response_sources: set[str]) -> tuple[str, str]:
    """Resolve a Windows DWORD ambiguity only with one matching AP response.

    The numeric IP4_ADDRESS interpretation follows Microsoft's documented
    host-order type. Some DNS-SD callbacks may instead expose the A record's
    wire-order bytes through that DWORD. Only an unambiguous controller mDNS
    response from the byte-reversed address can override the documented form.
    """
    resolved = usable_ipv4(resolved_ipv4)
    if str(resolved) in response_sources:
        return str(resolved), "direct"
    if len(response_sources) != 1:
        return str(resolved), "unmatched"
    reversed_ipv4 = str(ipaddress.IPv4Address(resolved.packed[::-1]))
    if reversed_ipv4 in response_sources:
        return str(usable_ipv4(reversed_ipv4)), "byte_swapped"
    return str(resolved), "unmatched"


class DnsRecordHead(ctypes.Structure):
    """The fixed prefix and PTR pointer of DNS_RECORDW (windnsdef.h)."""

    _fields_ = [
        ("pNext", ctypes.c_void_p),
        ("pName", ctypes.c_wchar_p),
        ("wType", ctypes.c_uint16),
        ("wDataLength", ctypes.c_uint16),
        ("Flags", ctypes.c_uint32),
        ("dwTtl", ctypes.c_uint32),
        ("dwReserved", ctypes.c_uint32),
        ("pNameHost", ctypes.c_wchar_p),
    ]


BrowseCallback = CALLBACK(None, ctypes.c_uint32, ctypes.c_void_p,
                          ctypes.POINTER(DnsRecordHead))
ResolveCallback = CALLBACK(None, ctypes.c_uint32, ctypes.c_void_p,
                           ctypes.POINTER(DnsServiceInstance))


class DnsServiceBrowseRequest(ctypes.Structure):
    _fields_ = [
        ("Version", ctypes.c_uint32),
        ("InterfaceIndex", ctypes.c_uint32),
        ("QueryName", ctypes.c_wchar_p),
        ("pBrowseCallback", BrowseCallback),
        ("pQueryContext", ctypes.c_void_p),
    ]


class DnsServiceResolveRequest(ctypes.Structure):
    _fields_ = [
        ("Version", ctypes.c_uint32),
        ("InterfaceIndex", ctypes.c_uint32),
        ("QueryName", ctypes.c_wchar_p),
        ("pResolveCompletionCallback", ResolveCallback),
        ("pQueryContext", ctypes.c_void_p),
    ]


def controller_name(value: str) -> str:
    if isinstance(value, str):
        value = value.rstrip(".")
    if not isinstance(value, str) or not value.lower().endswith("." + SERVICE):
        raise ValueError("unexpected controller service name")
    instance = value[: -(len(SERVICE) + 1)]
    # DNS-SD instance labels are arbitrary user-visible names. iPhones may
    # use punctuation, Unicode, or Windows' escaped presentation form; the
    # old ASCII product-name regex rejected their real PTR before Resolve.
    # The service suffix and later selected-owner TXT/route checks still bind
    # the record to this attempt.
    if (not instance or len(instance) > 253 or
            any(ord(char) < 0x20 or ord(char) == 0x7f for char in instance)):
        raise ValueError("invalid controller instance")
    return value


def ptr_details(head: ctypes.POINTER(DnsRecordHead)) -> list[tuple[str, bool, int]]:
    """Copy PTR event and TTL; caller frees the Windows record list."""
    result: list[tuple[str, bool, int]] = []
    seen: set[int] = set()
    pointer = head
    while pointer:
        address = ctypes.addressof(pointer.contents)
        if address in seen or len(seen) >= 32:
            raise ValueError("invalid browse record chain")
        seen.add(address)
        item = pointer.contents
        if item.wType == 12 and item.pName and item.pName.lower().rstrip(".") == SERVICE:
            name = controller_name(item.pNameHost)
            result.append((name, bool(item.dwTtl and not (item.Flags & 4)),
                           item.dwTtl))
        pointer = ctypes.cast(item.pNext, ctypes.POINTER(DnsRecordHead)) if item.pNext else None
    return result


def ptr_events(head: ctypes.POINTER(DnsRecordHead)) -> list[tuple[str, bool]]:
    """Compatibility view for the original offline browse checks."""
    return [(name, added) for name, added, _ in ptr_details(head)]


def normalize_identity(value: str) -> str:
    """Only a single Bluetooth-style TXT id is admitted by the A14 owner."""
    if not isinstance(value, str):
        raise ValueError("missing TXT identity")
    if re.fullmatch(r"[0-9A-Fa-f]{12}", value):
        compact = value
    elif re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value) or \
            re.fullmatch(r"(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}", value):
        compact = value.replace(":", "").replace("-", "")
    else:
        raise ValueError("invalid TXT identity")
    if compact.lower() in ("000000000000", "ffffffffffff"):
        raise ValueError("invalid TXT identity")
    return ":".join(compact[i:i + 2].lower() for i in range(0, 12, 2))


def typed_result(instance: ctypes.POINTER(DnsServiceInstance),
                 expected_name: str, interface_index: int) -> dict:
    """Copy only the identity and endpoint required for candidate selection."""
    if not instance or not 0 < interface_index <= 0xFFFFFFFF:
        raise ValueError("missing scoped resolve")
    value = instance.contents
    name = controller_name(value.pszInstanceName)
    if name.lower() != controller_name(expected_name).lower() or \
            value.dwInterfaceIndex != interface_index:
        raise ValueError("stale or wrong-interface resolve")
    target = value.pszHostName
    if isinstance(target, str):
        target = target.rstrip(".")
    labels = target.split(".") if isinstance(target, str) else []
    if len(target or "") > 253 or len(labels) < 2 or labels[-1].lower() != "local" or \
            any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", x)
                for x in labels) or not 0 < value.wPort <= 65535:
        raise ValueError("incomplete controller endpoint")
    count = value.dwPropertyCount
    if not 0 < count <= 512 or not value.keys or not value.values:
        raise IncompleteResolve("missing controller TXT")
    found = None
    for i in range(count):
        key, text = value.keys[i], value.values[i]
        if key and key.lower() == "id" and found is None:
            found = normalize_identity(text)
    if found is None:
        raise IncompleteResolve("missing controller TXT id")
    return {"instance": name, "target": target, "port": value.wPort,
            "txt_identity": found, "interface_index": interface_index}


def windows_resolved_ipv4(instance: ctypes.POINTER(DnsServiceInstance)) -> str | None:
    """Copy a usable IPv4 from one Windows result, if it already has one."""
    if not instance or not instance.contents.ip4Address:
        return None
    try:
        return str(usable_ipv4(str(ipaddress.IPv4Address(
            instance.contents.ip4Address.contents.value))))
    except ValueError:
        return None


def typed_private_result(instance: ctypes.POINTER(DnsServiceInstance),
                         expected_name: str, owner: OwnerBinding,
                         *, fallback_ipv4: str | None = None) -> ControllerRecord:
    """Copy the complete current Windows resolve before Windows frees it."""
    public = typed_result(instance, expected_name, owner.ap_interface_index)
    if normalize_identity(public["txt_identity"]) != normalize_bt(owner.selected_bluetooth):
        raise ValueError("controller identity differs from selected Bluetooth owner")
    value = instance.contents
    ipv4 = windows_resolved_ipv4(instance)
    if ipv4 is None and fallback_ipv4 is not None:
        # The paired owner's TXT id was checked above. The caller may supply
        # only a unique AP-side _carplay-ctrl SRV sender whose linked A record
        # is absent or agrees. The later source-bound TCP handshake proves the
        # endpoint is actually reachable through this AP.
        try:
            candidate = str(usable_ipv4(fallback_ipv4))
        except ValueError:
            candidate = None
        if candidate != owner.ap_ipv4:
            ipv4 = candidate
    elif ipv4 is not None and fallback_ipv4 is not None:
        ipv4, _mode = controller_ipv4_from_response(ipv4, {fallback_ipv4})
    if ipv4 is None:
        reason = ("missing resolved controller IPv4 address" if not value.ip4Address
                  else "unusable controller IPv4 address")
        raise IncompleteResolve(reason)
    txt: list[bytes] = []
    seen: set[bytes] = set()
    for i in range(value.dwPropertyCount):
        key, text = value.keys[i], value.values[i]
        if not isinstance(key, str):
            continue
        try:
            key_bytes = key.encode("ascii")
        except UnicodeEncodeError:
            continue
        # RFC 6763: keys are printable US-ASCII except '='; unknown or
        # malformed keys and later duplicates do not invalidate the service.
        if not key_bytes or any(ch < 0x20 or ch > 0x7E or ch == 0x3D
                                for ch in key_bytes):
            continue
        folded = key_bytes.lower()
        if folded in seen:
            continue
        seen.add(folded)
        if text is not None and not isinstance(text, str):
            raise ValueError("invalid controller TXT item")
        try:
            item = key_bytes + ((b"=" + text.encode("utf-8"))
                                if text is not None else b"")
        except UnicodeEncodeError:
            # Unknown TXT values can be opaque. A malformed Windows wide
            # string should not invalidate the authenticated first id.
            continue
        if len(item) > 255:
            raise ValueError("invalid controller TXT item")
        txt.append(item)
    if sum(len(item) + 1 for item in txt) > 1024 or not owner.ap_generation:
        raise ValueError("controller TXT too large or AP generation absent")
    return ControllerRecord(public["instance"], public["target"], public["port"],
                            value.wPriority, value.wWeight, tuple(txt),
                            public["txt_identity"], ipv4, owner.ap_interface_index,
                            owner.ap_generation,
                            time.monotonic() + MAX_HOST_RECORD_AGE)


class Selection:
    """One active PTR and its matching resolve; removals invalidate it."""

    def __init__(self):
        self.name: str | None = None
        self.generation = 0
        self.result: dict | ControllerRecord | None = None
        self.ptr_expires_at = 0.0

    def ptr(self, name: str, added: bool, ttl: int = 120) -> int | None:
        name = controller_name(name)
        if not added:
            if self.name and self.name.lower() == name.lower():
                self.name = None
                self.result = None
                self.ptr_expires_at = 0.0
                self.generation += 1
                raise ValueError("selected controller disappeared")
            return None
        if self.name and self.name.lower() != name.lower():
            raise ValueError("ambiguous controllers on AP interface")
        if self.name is None:
            self.name = name
            self.ptr_expires_at = time.monotonic() + ttl
            self.generation += 1
            return self.generation
        self.ptr_expires_at = min(self.ptr_expires_at, time.monotonic() + ttl)
        return None

    def resolved(self, result: dict | ControllerRecord,
                 generation: int) -> dict | ControllerRecord:
        instance = result.instance if isinstance(result, ControllerRecord) else result["instance"]
        if generation != self.generation or not self.name or \
                instance.lower() != self.name.lower():
            raise ValueError("stale controller resolve")
        if isinstance(result, ControllerRecord):
            # DNS_SERVICE_INSTANCE omits SRV/TXT/A TTLs. The observed PTR TTL
            # bounds host-side use; live owner/AP and TCP route are checked
            # separately. Guest-facing answer TTL remains at most five seconds.
            result = replace(result, expires_at=min(result.expires_at,
                                                    self.ptr_expires_at))
        if isinstance(self.result, ControllerRecord) and isinstance(result, ControllerRecord):
            # Each Windows callback is a fresh copy and therefore has a new
            # local expiry timestamp even when the actual service is the same.
            # Compare service fields, then retain the shorter lifetime.
            if replace(self.result, expires_at=0) != replace(result, expires_at=0):
                raise ValueError("controller changed within attempt")
            result = replace(self.result, expires_at=min(self.result.expires_at,
                                                         result.expires_at))
        elif self.result is not None and self.result != result:
            raise ValueError("controller changed within attempt")
        self.result = result
        return result


def browse_once(interface_index: int, interface_ipv4: str, duration: int,
                *, owner: OwnerBinding | None = None,
                check_owned_ap=None) -> dict | ControllerRecord:
    if sys.platform != "win32":
        raise RuntimeError("Windows DNS-SD is required")
    if not 0 < interface_index <= 0xFFFFFFFF or not 0 < duration <= 300:
        raise ValueError("one interface and 1–300 second limit required")
    ip = ipaddress.IPv4Address(interface_ipv4)
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        raise ValueError("a concrete AP IPv4 address is required")
    interface_ipv4 = str(ip)
    if owner is not None and (owner.ap_interface_index != interface_index or
                              owner.ap_ipv4 != interface_ipv4 or not owner.ap_generation or
                              not owner.token or not owner.peer or not owner.guest_interface_index):
        raise ValueError("missing current owner/AP binding")
    if check_owned_ap is not None:
        check_owned_ap()
    verify_ap_address(interface_index, interface_ipv4)
    api = ctypes.WinDLL("dnsapi.dll")
    api.DnsServiceBrowse.argtypes = [ctypes.POINTER(DnsServiceBrowseRequest),
                                     ctypes.POINTER(DnsServiceCancel)]
    api.DnsServiceBrowse.restype = ctypes.c_uint32
    api.DnsServiceBrowseCancel.argtypes = [ctypes.POINTER(DnsServiceCancel)]
    api.DnsServiceBrowseCancel.restype = ctypes.c_uint32
    api.DnsServiceResolve.argtypes = [ctypes.POINTER(DnsServiceResolveRequest),
                                      ctypes.POINTER(DnsServiceCancel)]
    api.DnsServiceResolve.restype = ctypes.c_uint32
    api.DnsServiceResolveCancel.argtypes = [ctypes.POINTER(DnsServiceCancel)]
    api.DnsServiceResolveCancel.restype = ctypes.c_uint32
    api.DnsServiceFreeInstance.argtypes = [ctypes.POINTER(DnsServiceInstance)]
    api.DnsServiceFreeInstance.restype = None
    api.DnsFree.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    api.DnsFree.restype = None
    events: queue.Queue[tuple] = queue.Queue()

    @BrowseCallback
    def browsed(status, _context, record):
        try:
            items = ptr_details(record) if record else []
            events.put(("browse", status, items))
        except ValueError as exc:
            events.put(("error", safe_callback_reason(exc)))
        finally:
            if record:
                api.DnsFree(record, 1)  # DnsFreeRecordList

    selected = Selection()
    browse_request = DnsServiceBrowseRequest(
        DNS_QUERY_REQUEST_VERSION1, interface_index, SERVICE, browsed, None)
    browse_cancel = DnsServiceCancel()
    resolve_request = None
    resolve_cancel = None
    resolve_callback = None
    browse_started = resolve_started = False
    settle_at = None
    deadline = time.monotonic() + duration
    browse_callbacks = ptr_records = resolve_callbacks = incomplete_callbacks = 0
    visibility = None
    dns_api_ipv4 = None
    used_mdns_fallback = False
    used_passive_fallback = False
    passive = PassiveControllerDns(owner) if owner is not None else None
    try:
        # Reuse the AP mDNS listener for diagnostics and the owner-bound
        # passive fallback when Windows DNS-SD has no usable selection.
        try:
            visibility = MdnsVisibility(interface_ipv4,
                                        packet_observer=(passive.observe if passive else None))
            visibility.start()
        except OSError:
            visibility = None
        rc = api.DnsServiceBrowse(ctypes.byref(browse_request),
                                  ctypes.byref(browse_cancel))
        if rc != DNS_REQUEST_PENDING:
            raise RuntimeError(f"DNS-SD browse returned {rc}")
        browse_started = True
        while time.monotonic() < deadline:
            if check_owned_ap is not None:
                check_owned_ap()
            if (passive is not None and selected.result is None and
                    visibility is not None and events.empty()):
                candidate = passive.result()
                if candidate is not None and candidate.expires_at - time.monotonic() >= 2:
                    ttl = max(1, int(candidate.expires_at - time.monotonic()))
                    selected.ptr(candidate.instance, True, ttl)
                    selected.resolved(candidate, selected.generation)
                    used_passive_fallback = True
                    settle_at = time.monotonic() + 1.0
            if selected.result is not None and settle_at is not None and \
                    time.monotonic() >= settle_at and events.empty():
                verify_ap_address(interface_index, interface_ipv4)
                if time.monotonic() >= selected.ptr_expires_at:
                    raise ValueError("expired controller PTR")
                if isinstance(selected.result, ControllerRecord) and \
                        selected.result.expires_at-time.monotonic() < 1:
                    raise ValueError("expired private controller resolve")
                if isinstance(selected.result, ControllerRecord) and visibility is not None:
                    # Freeze the AP packet observation before selecting a route.
                    # Only an unambiguous controller SRV sender can resolve a
                    # possible Windows IP4_ADDRESS byte-order discrepancy.
                    visibility.close()
                    source = visibility.controller_source_address()
                    if used_passive_fallback:
                        corrected, mode = selected.result.ipv4, "passive_mdns"
                    elif used_mdns_fallback:
                        corrected, mode = selected.result.ipv4, "mdns_fallback"
                    else:
                        dns_api_ipv4 = selected.result.ipv4
                        corrected, mode = controller_ipv4_from_response(
                            selected.result.ipv4, {source} if source else set())
                    print(f"GR86 controller IPv4 correlation={mode}", flush=True)
                    if corrected != selected.result.ipv4:
                        selected.result = replace(selected.result, ipv4=corrected)
                return selected.result
            try:
                item = events.get(timeout=min(1.0, max(0.01, deadline-time.monotonic())))
            except queue.Empty:
                # The publisher continuously watches the exact GO group and
                # check_owned_ap observes its process/state pipe above. An OS
                # address query on every empty second stalls DNS-SD callbacks.
                continue
            if item[0] == "error":
                print(f"GR86 controller browse reject={item[1]} "
                      f"callbacks={browse_callbacks} ptrs={ptr_records} "
                      f"resolves={resolve_callbacks}", flush=True)
                raise ValueError(item[1])
            if item[0] == "incomplete":
                incomplete_callbacks += 1
                if incomplete_callbacks <= 3:
                    print(f"GR86 controller resolve incomplete={item[1]} "
                          f"count={incomplete_callbacks}", flush=True)
                continue
            if item[1] != 0:
                raise RuntimeError(f"DNS-SD {item[0]} callback returned {item[1]}")
            if item[0] == "browse":
                browse_callbacks += 1
                ptr_records += len(item[2])
                for name, added, ttl in item[2]:
                    generation = selected.ptr(name, added, ttl)
                    if generation is None:
                        continue

                    @ResolveCallback
                    def resolved(status, _context, instance, *, _gen=generation,
                                 _name=name):
                        try:
                            source = None
                            if status == 0 and instance and owner and visibility is not None:
                                try:
                                    source = visibility.controller_source_address()
                                except RuntimeError:
                                    source = None
                            original_ipv4 = (windows_resolved_ipv4(instance)
                                             if status == 0 and instance and owner else None)
                            record = ((typed_private_result(
                                instance, _name, owner, fallback_ipv4=source)
                                       if owner else typed_result(instance, _name, interface_index))
                                      if status == 0 and instance else None)
                            events.put(("resolve", status, record, _gen,
                                        bool(source and original_ipv4 is None and
                                             isinstance(record, ControllerRecord) and
                                             record.ipv4 == source)))
                        except IncompleteResolve as exc:
                            events.put(("incomplete", safe_callback_reason(exc), _gen))
                        except ValueError as exc:
                            events.put(("error", safe_callback_reason(exc)))
                        finally:
                            if instance:
                                api.DnsServiceFreeInstance(instance)

                    resolve_callback = resolved
                    resolve_request = DnsServiceResolveRequest(
                        DNS_QUERY_REQUEST_VERSION1, interface_index, name,
                        resolve_callback, None)
                    resolve_cancel = DnsServiceCancel()
                    rc = api.DnsServiceResolve(ctypes.byref(resolve_request),
                                               ctypes.byref(resolve_cancel))
                    if rc != DNS_REQUEST_PENDING:
                        raise RuntimeError(f"DNS-SD resolve returned {rc}")
                    resolve_started = True
            else:
                resolve_callbacks += 1
                if item[2] is None:
                    raise ValueError("empty controller resolve")
                record = item[2]
                selected.resolved(record, item[3])
                if len(item) > 4 and item[4]:
                    used_mdns_fallback = True
                settle_at = time.monotonic() + 1.0
        print(f"GR86 controller browse callbacks={browse_callbacks} "
              f"ptrs={ptr_records} resolves={resolve_callbacks}", flush=True)
        raise TimeoutError("no unique current CarPlay controller")
    finally:
        if visibility is None:
            print("GR86 AP mDNS visibility=unavailable", flush=True)
        else:
            seen = visibility.close()
            controller_counts = visibility.controller_response_counts()
            print("GR86 AP mDNS remote controller responses "
                  f"srv_packets={controller_counts.srv_response_packets} "
                  f"a_occurrences={controller_counts.linked_a_response_occurrences} "
                  f"srv_targets={controller_counts.srv_targets} "
                  f"a_targets={controller_counts.linked_a_targets} "
                  f"srv_senders={controller_counts.srv_senders}", flush=True)
            if dns_api_ipv4 is not None:
                evidence = visibility.correlate(dns_api_ipv4)
                print("GR86 AP mDNS controller proof "
                      f"srv={int(evidence.remote_controller_srv)} "
                      f"a={int(evidence.remote_controller_a)} "
                      f"a_sender={int(evidence.controller_a_matches_sender)} "
                      f"api_sender={int(evidence.resolved_matches_sender)} "
                      f"api_a={int(evidence.resolved_matches_controller_a)} "
                      f"reverse_a={int(evidence.reversed_resolved_matches_controller_a)}",
                      flush=True)
            airplay_a, airplay_match, airplay_reverse = \
                visibility.local_airplay_address_matches_ap()
            print(f"GR86 AP mDNS local AirPlay A present={int(airplay_a)} "
                  f"ap_match={int(airplay_match)} reversed={int(airplay_reverse)}",
                  flush=True)
            if isinstance(selected.result, ControllerRecord):
                # Correlate the DNS-SD A address with the actual AP-side mDNS
                # sender without exposing either address in the log.
                print("GR86 controller resolve matches AP mDNS source=" +
                      str(int(selected.result.ipv4 in visibility.sources)),
                      flush=True)
            print(f"GR86 AP mDNS packets={seen.packets} queries={seen.queries} "
                  f"responses={seen.responses} controller={seen.controller} "
                  f"airplay={seen.airplay} remote_sources={seen.sources} "
                  f"local={seen.local_packets} remote={seen.remote_packets}",
                  flush=True)
        if resolve_started:
            api.DnsServiceResolveCancel(ctypes.byref(resolve_cancel))
        if browse_started:
            api.DnsServiceBrowseCancel(ctypes.byref(browse_cancel))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface-index", type=int, required=True)
    parser.add_argument("--interface-ipv4", required=True)
    parser.add_argument("--duration", type=int, required=True)
    parser.add_argument("--browse", action="store_true",
                        help="explicitly allow a bounded Windows DNS-SD browse")
    args = parser.parse_args()
    try:
        if not args.browse:
            raise ValueError("--browse is required")
        answer = browse_once(args.interface_index, args.interface_ipv4,
                             args.duration)
        print(json.dumps(answer, sort_keys=True, separators=(",", ":")))
        return 0
    except (OSError, ValueError, RuntimeError, TimeoutError, KeyboardInterrupt) as exc:
        print(f"Controller browse stopped: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
