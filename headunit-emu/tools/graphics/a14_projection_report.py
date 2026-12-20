"""Report one isolated A14 paired boot. Null and *_unknown mean inconclusive.

All input and output are local. Socket and control times use guest uptime.
Established TCP counts do not identify a peer or prove media delivery.
IVI observations describe a surface only. They cannot establish scanout or
a physical connection. Clean exit refers to the Linux QEMU process.
Bluetooth describes the virtual UART. Controller events are counted before
delivery to the guest, and a peer end sample can precede an I/O error.
Phone link results stop at the link ACK or first empty request. Neither
establishes an authenticated phone session.
The iAP route summary counts guest notices only. Its order fields start at
one and count accepted route records, including ones with identical uptime.
QNX launch, the CAN and meter service, and the Linux display are separate
observations. A completed supervisor graph does not establish Home readiness.
"""

from io import BytesIO
import json
from pathlib import Path
import re
import stat
import sys

if __package__:
    from .a14_projection_progress import STEPS, valid_detail
    from .a14_qnx_readiness import summarize_qnx
else:
    from a14_projection_progress import STEPS, valid_detail
    from a14_qnx_readiness import summarize_qnx


_ROOT = Path(__file__).resolve().parents[2]
_TAG = re.compile(r"[a-z0-9_]{8}")
_QNX_GUEST = re.compile(r"qnx-stockpair-vmvga\.[a-z0-9_]{8}")
_UDP = ("received timeout_unknown open_error bind_error timeout_option_error "
        "connect_error send_error peer_refused unreachable receive_error clock_error other")
_INFO = ("ok no_header header_too_large invalid_header denied other_status bad_cseq body_too_large "
         "invalid_length no_body truncated invalid_body timeout_unknown transport_error stopped_unknown registration_unknown")


def _choice(value, allowed):
    return value if isinstance(value, str) and value in allowed.split() else None


def _count(value, low=0, high=0xffffffff):
    return value if type(value) is int and low <= value <= high else None


def _paired_progress(data):
    """Accept a complete, bounded host snapshot for one attempt."""
    required = {"attempt", "last", "elapsed_ms", "first_stop", "result", "observations_ms"}
    if (type(data) is not dict or not required.issubset(data)
            or any(not valid_detail(k, data[k]) for k in data.keys() - required)):
        return None

    def step(label):
        return type(label) is str and label in STEPS

    elapsed = _count(data["elapsed_ms"])
    first, result = data["first_stop"], data["result"]
    observations = data["observations_ms"]
    if (_count(data["attempt"], high=65535) is None or elapsed is None or not step(data["last"])
            or (first is None) != (result is None) or (first is not None and not step(first))
            or (result is not None and _choice(result, "timeout_unknown unconfirmed") is None)
            or type(observations) is not dict
            or any(not step(name) or _count(ms, high=elapsed) is None
                   for name, ms in observations.items())):
        return None
    return data


def _paired_check(check):
    if check.get("scope") != "loopback":
        return None
    return dict(scope="loopback",
                guest_exchange=_choice(check.get("guest_exchange"), "witnessed unknown"),
                state=_choice(check.get("state"), "waiting preflight exchanging replied "
                              "timeout_unknown stopped_unknown incomplete other_status"),
                ready=check.get("ready") if type(check.get("ready")) is bool else None,
                options=_choice(check.get("options"), "unknown ok unexpected"),
                info=_choice(check.get("info"), _INFO + " unknown"),
                info_status=_count(check.get("info_status"), 100, 599),
                info_cseq=_choice(check.get("info_cseq"), "match mismatch invalid missing unknown"),
                info_displays=_count(check.get("info_displays")),
                info_width=_count(check.get("info_width"), 1, 65535),
                info_height=_count(check.get("info_height"), 1, 65535),
                info_audio_formats=_count(check.get("info_audio_formats")),
                info_audio_latencies=_count(check.get("info_audio_latencies")),
                announcement=_count(check.get("announcement"), 0, 1),
                get=_count(check.get("get"), 0, 1), http=_count(check.get("http"), 100, 599))


_LINK_SUCCESS = {"local": "link_ack", "paired": "first_request"}
_LINK_MARKER = re.compile(
    r"scope=(local|paired) state=(absent|ambiguous|changed|unavailable|configure|io|restore|clock|"
    r"create|ready|attach|detection|syn|syn_io|reply|link|ack_io|request|timeout|link_ack|first_request)"
    r" line=([23]|unknown)")


def _phone_link(host, guest):
    scope = _choice(host.get("scope"), "local paired")
    state = None
    if scope is not None:
        state = _choice(host.get("state"), "unknown unexpected transport_error " + _LINK_SUCCESS[scope])
    # Connected only describes QEMU's local serial socket. Require both ends
    # to reach the milestone for this particular check on a known UART.
    matched = (scope is not None and host.get("connected") is True and guest.get("line") in (2, 3)
               and scope == guest.get("scope") and state == guest.get("state") == _LINK_SUCCESS[scope])
    return dict(host_scope=scope, host=state, guest_scope=guest.get("scope"),
                guest=guest.get("state"), line=guest.get("line"),
                local_link_ack=True if matched and scope == "local" else None,
                paired_first_request=True if matched and scope == "paired" else None)


def _controller(check, counts):
    return {
        "listener_uptime_s": _count(check.get("listener_uptime_s")),
        "questions": _count(check.get("questions")),
        "answers": _count(check.get("answers")),
        "link_questions": _count(counts.get("controller_questions")),
        "mirrored_discovery_answers": _count(counts.get("fixture_replies")),
        "receiver_advertisements": _count(counts.get("accepted")),
        "publisher_schema_matches": _count(counts.get("publishable")),
        "http": _choice(check.get("http"), "get_answered inlet_error unexpected timeout_unknown "
                        "stopped_unknown invalid_exchange transport_error"),
        "options": _choice(check.get("options"), "ok other no_header started waiting_for_listener "
                           "listener_unknown timeout_unknown transport_error stopped_unknown registration_unknown"),
        "info": _choice(check.get("info"), _INFO),
        "info_status": _count(check.get("info_status"), 100, 599),
        "info_cseq": _choice(check.get("info_cseq"), "match mismatch invalid missing"),
        "info_audio_formats": _count(check.get("info_audio_formats")),
        "info_audio_latencies": _count(check.get("info_audio_latencies")),
        "info_displays": _count(check.get("info_displays")),
        "info_width": _count(check.get("info_width"), 1, 65535),
        "info_height": _count(check.get("info_height"), 1, 65535),
    }


def _shutdown(status):
    code = _count(status.get("exit_code"), -255)
    result = _count(status.get("result"), -255)
    fallback = _choice(status.get("fallback"), "none terminate kill")
    reason = _choice(status.get("shutdown_reason"), "host-qmp-quit guest-shutdown host-error "
                     "host-signal host-ui guest-panic guest-reset host-qmp-system-reset")
    reply = _choice(status.get("quit_reply"), "ok error timeout_unknown")
    clean = None
    # The supervisor substitutes result 1 if the exit code was never observed.
    if fallback in ("terminate", "kill") or code or (code == 0 and result):
        clean = False
    elif (code == result == 0 and fallback == "none" and reason == "host-qmp-quit"
          and reply == "ok" and status.get("observation_error") is False
          and status.get("reader_drained") is True and status.get("writer_done") is True):
        clean = True
    return dict(clean_qemu_exit=clean, exit_code=code, result=result, fallback=fallback,
                reason=reason, quit_reply=reply)


# Keep local binds/listeners and established streams independent.
_PORT_FIELDS = {
    "PROJECTION_PORTS": "tcp5001_v4 tcp5001_v6 tcp6030_v4 tcp6030_v6 udp6020_v4 udp6020_v6".split(),
    "MEDIA_ESTABLISHED": "tcp7000_v4 tcp7000_v6 tcp5001_v4 tcp5001_v6 tcp6030_v4 tcp6030_v6".split(),
}
# Independent last samples for the two roles sharing GR86_TEL_OWNER.
_OWNER_KEYS = {"ldattach": "TEL_OWNER", "proc_tel": "PROC_TEL"}
_SDP_COUNTERS = ("start incoming allowed server server_cfm gap request config_in config_cfm "
                 "configured confirm opened failed notify search attributes dispatch build "
                 "submit written close")
_SDP_TX = ("response auto_reply conn_reply result_ok result_no config_out signals queued "
           "credit_check shim_tx hci_tx hci_done chan_done reserve header")
_IAP_ROUTE_STATES = "ready attached offered submitted matched withdrawn lost late ignored unknown".split()
_IAP_ROUTE = re.compile(r"t=([0-9]{1,10}) state=(" + "|".join(_IAP_ROUTE_STATES) + ")")
_IAP_PROJECTION_STATES = "subscribed listening refreshed requested queued withdrawn failed".split()
_IAP_PROJECTION = re.compile(r"t=([0-9]{1,10}) state=(" + "|".join(_IAP_PROJECTION_STATES) + ")")
# Match each complete producer record. Ignore partial lines and other surface IDs.
_SCHEMAS = {
    **{name: "t " + " ".join(fields) for name, fields in _PORT_FIELDS.items()},
    "SDP_COUNTS": "t " + _SDP_COUNTERS,
    "COOP_COUNTS": "t iap_submit iap_indication tel_update coop_activate coop_reply "
                   "apple_check iap_control coop_request iap_plan iap_request",
    "IAP_PATH": "t scope=library_global discovery transport bt_init detect "
                "usb_host usb_device over_carplay session_start",
    "IAP_TRANSPORT": "t adds removals ambiguous",
    "RX_ENTRIES": "ms create setup start teardown screen_setup screen_start screen_stop "
                  "disable_bt session_start session_end disconnect indication watchdog",
    "PHONE_SERVICES": "t hydra ptap aaam_listen control_listen control_accepted "
                      "tcp7000_v4 tcp7000_v6 owner=unknown client=unknown",
    "PLAYER_STATUS": "t broker_running player_running usb_root broker_listen "
                     "broker_accepted player_seqpacket over_listen player_registered=unknown",
    "IVI_SURFACE": "ms id=5633 present created destroyed width height visible stats frames draw errors",
    "USB_SUMMARY": "uptime sysok mountsok interfaces disks partitions mounted readonly visible source sink distinct",
    "TEL_OWNER": "t role present device",
    "TEL_PROXY": "t registered children has_enable bound",
    "TEL_UART": "t tx rx",
    "SDIO": "t functions bound",
    "TEL_SDIOEMB": "t functions claimed",
    "TEL_SDIO_BUS": "t entries common functions claimed",
    "UDP_CHECK": "t virtual_replies",
    "CLOCK_SESSION": "matched requested",
    "CONNECTED_UDP": "scope=isolated result",
}
_BITS = set("hydra ptap present stats draw sysok mountsok source sink distinct".split())
_OPTIONAL = set("aaam_listen control_listen control_accepted tcp7000_v4 tcp7000_v6 functions bound claimed device entries common".split())
_OPTIONAL.update(("registered", "children", "has_enable"))
_OPTIONAL.update(("broker_listen", "broker_accepted", "player_seqpacket", "over_listen"))
_OPTIONAL.update(*_PORT_FIELDS.values())


def _field(name, key):
    if "=" in key:
        return key
    pattern = r"[0-9]{1,10}"
    if key in _BITS:
        pattern = "[01]"
    elif name == "IAP_PATH" and key != "t":
        pattern += "|unknown"
    elif name == "PLAYER_STATUS" and key in ("broker_running", "player_running", "usb_root"):
        pattern = "[01]|unknown"
    elif name == "TEL_OWNER" and key == "role":
        pattern = "|".join(_OWNER_KEYS)
    elif key == "visible" and name == "IVI_SURFACE":
        pattern = "-1|[01]"
    elif key == "result":
        pattern = "|".join(_UDP.split())
    elif key in _OPTIONAL:
        pattern = ("[01]" if key in ("device", "registered") else pattern) + "|unknown"
    return f"{key}=(?P<{key}>{pattern})"


_PATTERNS = {
    name: re.compile(" ".join(_field(name, key) for key in schema.split()))
    for name, schema in _SCHEMAS.items()
}
_PATTERNS["SDP_COUNTS"] = re.compile(
    _PATTERNS["SDP_COUNTS"].pattern + "(?: " +
    " ".join(_field("SDP_COUNTS", key) for key in _SDP_TX.split()) + ")?")


def _marker_lines(stream):
    while line := stream.readline(1024):
        if not line.endswith(b"\n"):
            while line and not line.endswith(b"\n"):
                line = stream.readline(1024)
            continue
        if not line.startswith(b"GR86_") or not line.isascii():
            continue
        name, _, rest = line[5:-1].removesuffix(b"\r").decode("ascii").partition(" ")
        yield name, rest


_REGISTRATION = re.compile(
    r"t=(?P<t>[0-9]{1,10}) status=(?P<status>unknown|ok(?= ))"
    r"(?: list1=(?P<list1>[0-5]) list4=(?P<list4>[0-5])"
    r" cma=(?P<cma>other|reg|a4|a5|a6|a8|ab)"
    r" btmc=(?P<btmc>other|reg|wait|connect|sdp|finish|cancel))?")
_PROFILE_MASKS = {"tel", "active", "internal", "boot", "requested", "started"}
_PROFILE = re.compile(
    r"t=(?P<t>[0-9]{1,10}) gpio449=(?P<gpio449>[01?]) status="
    r"(?:(?P<missing>layout|unavailable|changing)|ok"
    r" detected=(?P<detected>[01?]) available=(?P<available>[01?])"
    r" selection=(?P<selection>[01?]) module=(?P<module>[012?])"
    r" tel=(?P<tel>[01]{3}) av=(?P<av>[01?]) component=(?P<component>[01?])"
    r" enabled=(?P<enabled>[01?]) active=(?P<active>[01]{3}) internal=(?P<internal>[01]{3})"
    r" boot=(?P<boot>[01]{3}) requested=(?P<requested>[01]{3}) started=(?P<started>[01]{3}))")


def _profile(match):
    values = match.groupdict()
    result = {"status": values.pop("missing") or "ok"}
    for key, value in values.items():
        if value in (None, "?"):
            result[key] = None
        elif key in _PROFILE_MASKS:
            result[key] = dict(zip(("hfp", "spp", "iap"), (bit == "1" for bit in value)))
        else:
            result[key] = int(value)
    return result


def _records(stream):
    for name, rest in _marker_lines(stream):
        if ((name in ("IVI_READY=0", "IVI_READY=1") and not rest)
                or (name == "IVI_ERROR" and rest in ("code=1", "code=2"))):
            # A new observer can reuse the same surface and frame counters.
            yield "IVI_BOUNDARY", None
            continue
        if name == "SDP_OBSERVER":
            if match := re.fullmatch(r"state=(ready|inactive|unavailable|wrong_image|tracefs|"
                                     r"busy|instance|recording|define|enable|interrupted|cleanup_unknown|unknown)", rest):
                yield name, match[1]
            continue
        if name in ("IAP_ROUTE", "IAP_PROJECTION"):
            pattern = _IAP_ROUTE if name == "IAP_ROUTE" else _IAP_PROJECTION
            if match := pattern.fullmatch(rest):
                yield name, (int(match[1]), match[2])
            continue
        if name == "IAP_CLIENT":
            match = re.fullmatch(r"t=([0-9]{1,10}) state=(ready|list|bluetooth|cleared|closed|"
                                 r"manager_unknown|open_unknown|stream_unknown|close_unknown)", rest)
            if match:
                yield name, (int(match[1]), match[2])
            continue
        if name == "PHONE_LINK":
            if match := _LINK_MARKER.fullmatch(rest):
                scope, state, line = match.groups()
                if (state in _LINK_SUCCESS.values() and
                        (state != _LINK_SUCCESS[scope] or line == "unknown")):
                    continue
                if state == "request" and scope != "paired":
                    continue
                yield name, dict(scope=scope, state=state, line=None if line == "unknown" else int(line))
            continue
        if name == "PHONE_PORT":
            match = re.fullmatch(r"state=(absent|ambiguous|changed|unavailable|configure|timeout|"
                                 r"unexpected|io|restore|clock|confirmed) line=([23]|unknown)", rest)
            if match and (match[1] != "confirmed" or match[2] != "unknown"):
                yield name, {"guest": match[1], "line": None if match[2] == "unknown" else int(match[2])}
            continue
        if name == "RECEIVER_IFACE":
            match = re.fullmatch(r"t=([0-9]{1,10}) ifindex=(unknown|[1-9][0-9]{0,9})", rest)
            if match:
                index = int(match[2]) if match[2].isdigit() else None
                yield name, {"last_s": int(match[1]), "ifindex": _count(index, 1)}
            continue
        if name == "TEL_REG":
            match = _REGISTRATION.fullmatch(rest)
            if match and (match["status"] == "ok") == (match["list1"] is not None):
                fields = match.groupdict()
                for field in ("t", "list1", "list4"):
                    if fields[field] is not None:
                        fields[field] = int(fields[field])
                yield name, fields
            continue
        if name == "TEL_PROFILE":
            if match := _PROFILE.fullmatch(rest):
                yield name, _profile(match)
            continue
        if name == "RX_ENTRIES" and rest == "state=unknown":
            yield name, None
            continue
        pattern = _PATTERNS.get(name)
        if not pattern or not (match := pattern.fullmatch(rest)):
            continue
        if name == "CONNECTED_UDP":
            yield name, {"result": match["result"]}
        else:
            fields = match.groupdict()
            if name == "TEL_OWNER":
                name = _OWNER_KEYS[fields.pop("role")]
            yield name, {k: None if v in (None, "unknown") else int(v) for k, v in fields.items()}


_BCSP_KINDS = ("sync sync_response config config_response unexpected_link early_data out_of_order hq "
               "ack controller_management acl sco other_channel unknown_hci_framing hci_reset "
               "hci_local_version hci_supported_commands hci_local_features hci_buffer_size "
               "hci_controller_address hci_vendor hci_other").split()
_BCSP_RX = re.compile(r"rx=([1-9][0-9]{0,19}) kind=(" + "|".join(_BCSP_KINDS) +
                      r") length=(0|[1-9][0-9]{0,3}) crc=[01] ready=([01])")
_BCSP_DELIVERY = re.compile(r"kind=(credit|reset|event|revision|build|chip|host|dsp|hq) seq=[0-7]")
_MGMT_READ = re.compile(r"read=(revision|build|chip|host) reliable=1")
_DELIVERY_STAGE = {"BCSP_WRITE": "write", "BCSP_MATCH": "match", "BCSP_LOST": "lost"}
_HCI_EVENT = re.compile(r"event=([1-9][0-9]?) opcode=([0-9a-f]{4}) status=(0|[1-9][0-9]{0,2})")
_U64 = r"(0|[1-9][0-9]{0,19})"
_FLOW_COUNTS = ("acl_incoming", "acl_written", "acl_ack",
                "completed_incoming", "completed_written", "completed_ack")
_FLOW = re.compile(" ".join(f"{field}={_U64}" for field in _FLOW_COUNTS)
                   + r" pending=(none|acl|completed|other) depth=([0-9]|[12][0-9]|3[0-2])")
_EPOCH_FIELDS = ("seen", "accepted", "out_of_order", "unreliable", "malformed", "early",
                 "invalid_frames", "forwarded", *_FLOW_COUNTS, "outstanding")
_EPOCH = re.compile(r"end=(disconnect|reset|exit|reconnect) " +
                    " ".join(f"{field}={_U64}" for field in _EPOCH_FIELDS) +
                    r" pending=(none|acl|completed|other) depth=([0-9]|[12][0-9]|3[0-2]) resets=([01])")


def _epoch(match):
    end, *values, pending, depth, resets = match.groups()
    row = dict(zip(_EPOCH_FIELDS, map(int, values)))
    if (max(row.values()) >= 1 << 64 or int(resets) != (end == "reset")
            or row["seen"] != sum(row[k] for k in _EPOCH_FIELDS[1:6])
            or row["forwarded"] > row["accepted"]
            or row["outstanding"] != max(0, row["forwarded"] - row["completed_incoming"])):
        return None
    # An ACK can cross an epoch boundary. Do not require individual rows
    # to balance. A repeated write does not consume another ACL credit.
    return dict(end=end, **row, pending=pending, depth=int(depth), resets=int(resets))


_PEER_END = {
    "BCSP_END": re.compile(f"bytes={_U64} frames={_U64} invalid={_U64} sent={_U64}"),
    "HCI_END": re.compile(f"commands={_U64} events={_U64}"),
    "ACL_END": re.compile(f"to_host={_U64} to_controller={_U64}"),
}
_DISCOVERY_FLAGS = ("inquiry_started target_seen inquiry_finished_without_match "
                    "request_at_guest guest_complete peer_complete echo_reply disconnected").split()
_CHANNEL_ERRORS = ("Malformed Identifier Channel State Mtu Limit Rejected SecurityRequired Unsupported").split()


def _sdp_sample(out, rest):
    if match := re.fullmatch(r"pending=([0-2])", rest):
        out["last_pending_status"] = int(match[1])
    elif match := re.fullmatch(r"(channel_requested|channel_opened|channel_closed)=1", rest):
        out[match[1]] = True
    elif rest.startswith("channel_error=") and rest[14:] in _CHANNEL_ERRORS:
        out["channel_error"] = rest[14:]
    elif match := re.fullmatch(r"service=(hfp|iap2|carplay) count=([0-4])", rest):
        out[match[1] + "_count"] = int(match[2])
    elif match := re.fullmatch(r"service=(hfp|iap2|carplay) refusal=([1-6])", rest):
        out["error_service"] = match[1]
        out["refusal"] = int(match[2])
    elif match := re.fullmatch(r"service=(hfp|iap2|carplay) invalid=(State|Length|Transaction|Response|Count|Continuation)", rest):
        out["error_service"] = match[1]
        out["invalid"] = match[2]


def _eir_sample(out, rest):
    if rest == "invalid=1":
        out["invalid"] = True
    elif match := re.fullmatch(r"denso_spp=([01])", rest):
        out["denso_spp_listed"] = match[1] == "1"
    elif match := re.fullmatch(r"transport_client=([01]) discovery_client=([01]) vehicle_alternate=([01])", rest):
        out.update(transport_client_listed=match[1] == "1", discovery_client_listed=match[2] == "1",
                   vehicle_alternate_listed=match[3] == "1")
    elif match := re.fullmatch(r"standard=([0-9a-f]{4})", rest):
        service = int(match[1], 16)
        if (0x1000 <= service <= 0x1002 or 0x1101 <= service <= 0x1136
                or 0x113a <= service <= 0x113b or 0x1200 <= service <= 0x1206):
            known = out["standard_listed"] or []
            if match[1] not in known:
                out["standard_listed"] = known + [match[1]]
    elif match := re.fullmatch(r"short=(0|[1-9][0-9]{0,2}) complete=([01]) hfp=([01])", rest):
        n = int(match[1])
        if int(match[3]) <= n <= 119:
            out.update(short_count=n, short_complete=bool(int(match[2])),
                       hfp_listed=bool(int(match[3])))
    elif match := re.fullmatch(r"long=(0|[1-9][0-9]?) complete=([01]) iap2=([01]) carplay=([01])", rest):
        n = int(match[1])
        if int(match[3]) + int(match[4]) <= n <= 14:
            out.update(long_count=n, long_complete=bool(int(match[2])),
                       iap2_listed=bool(int(match[3])), carplay_listed=bool(int(match[4])))


def _discovery_sample(out, rest):
    # These are independent observations from a second private controller.
    # Never promote a scan setting, an echo, or a disconnect to a paired state.
    if match := re.fullmatch(r"inquiry_scan=([01]) page_scan=([01])", rest):
        out["last_inquiry_scan"], out["last_page_scan"] = map(int, match.groups())
        if match[1] == match[2]:
            field = "both_on_samples" if match[1] == "1" else "both_off_samples"
            out[field] = (out[field] or 0) + 1
    elif match := re.fullmatch(r"name_reply=1 stock_name=([01])", rest):
        out["stock_name_match"] = match[1] == "1"
    elif match := re.fullmatch(r"status=([1-9][0-9]{0,2})", rest):
        if int(match[1]) <= 255:
            out["peer_error_status"] = int(match[1])
    elif rest.endswith("=1") and rest[:-2] in _DISCOVERY_FLAGS:
        out[rest[:-2]] = True


def _bluetooth(stream):
    """Only the virtual peer's complete diagnostics. The producer samples
    frame kinds and the first 64 events, so silence cannot prove absence."""
    out = dict(transport_connected=None, ready_seen=None, first_hci_reset_rx=None,
               credit_status_zero_seen=None, credit_write_seen=None, credit_match_seen=None,
               credit_lost_seen=None, reset_write_seen=None, reset_match_seen=None, reset_lost_seen=None,
               revision_read_seen=None, revision_write_seen=None, revision_match_seen=None,
               revision_lost_seen=None, build_read_seen=None, build_write_seen=None,
               build_match_seen=None, build_lost_seen=None,
               chip_read_seen=None, chip_write_seen=None, chip_match_seen=None, chip_lost_seen=None,
               host_read_seen=None, host_write_seen=None, host_match_seen=None, host_lost_seen=None,
               dsp_write_seen=None, dsp_match_seen=None, dsp_lost_seen=None,
               hq_write_seen=None, hq_match_seen=None, hq_lost_seen=None,
               dsp_on_seen=None, dsp_off_seen=None, hq_ack_seen=None,
               source_open_seen=None, sink_open_seen=None, dsp_config_samples=None,
               dsp_rejection_seen=None, unmatched_vendor_seen=None,
               reset_status_zero_seen=None, first_nonzero_opcode=None, first_nonzero_status=None,
               frames=None, invalid_frames=None, commands=None, events=None, bcsp_end_seen=None,
               acl_to_host=None, acl_to_controller=None, acl_flow=None,
               hci_end_seen=None, io_error_seen=None)
    discovery = dict.fromkeys(_DISCOVERY_FLAGS)
    discovery.update(last_inquiry_scan=None, last_page_scan=None, both_on_samples=None,
                     both_off_samples=None, stock_name_match=None, peer_error_status=None)
    sdp = dict(channel_requested=None, channel_opened=None, channel_closed=None,
               last_pending_status=None, channel_error=None, error_service=None,
               refusal=None, invalid=None, hfp_count=None, iap2_count=None, carplay_count=None)
    eir = dict(standard_listed=None, short_count=None, short_complete=None, long_count=None, long_complete=None,
               denso_spp_listed=None, transport_client_listed=None, discovery_client_listed=None,
               vehicle_alternate_listed=None,
               hfp_listed=None, iap2_listed=None, carplay_listed=None, invalid=None)
    prompt = dict.fromkeys(("request", "io_requested", "remote_io", "confirmation_requested",
                            "declined", "ended_before_decline", "unsupported_legacy",
                            "request_failed", "command_failed"))
    if stream is None:
        return out, discovery, sdp, eir, prompt
    for name, rest in _marker_lines(stream):
        if name == "PROMPT" and rest.endswith("=1") and rest[:-2] in prompt:
            prompt[rest[:-2]] = True
        elif name == "DISCOVERY":
            _discovery_sample(discovery, rest)
        elif name == "SDP":
            _sdp_sample(sdp, rest)
        elif name == "EIR":
            _eir_sample(eir, rest)
        elif name == "BCSP":
            if rest == "connected=1":
                out["transport_connected"] = True
            elif rest == "io_error=1":
                out["io_error_seen"] = True
            elif match := _BCSP_RX.fullmatch(rest):
                rx, kind, length, ready = match.groups()
                if int(rx) >= 1 << 64 or int(length) > 4095:
                    continue
                if kind == "hci_reset":
                    if length != "3" or ready != "1":
                        continue
                    if out["first_hci_reset_rx"] is None:
                        out["first_hci_reset_rx"] = int(rx)
                out["ready_seen"] = out["ready_seen"] or ready == "1"
        elif name == "DSP":
            if rest == "hq_ack=1":
                out["hq_ack_seen"] = True
            elif match := re.fullmatch("power=([01]) changed=1", rest):
                out["dsp_on_seen" if match[1] == "1" else "dsp_off_seen"] = True
            elif rest == "unmatched_vendor=1":
                out["unmatched_vendor_seen"] = True
            elif match := re.fullmatch("endpoint=(source|sink|configure|invalid) ok=([01])", rest):
                if match[2] == "0":
                    out["dsp_rejection_seen"] = True
                elif match[1] == "configure":
                    out["dsp_config_samples"] = (out["dsp_config_samples"] or 0) + 1
                elif match[1] in ("source", "sink"):
                    out[f"{match[1]}_open_seen"] = True
        elif name == "BCCMD" and (match := _MGMT_READ.fullmatch(rest)):
            out[f"{match[1]}_read_seen"] = True
        elif name in _DELIVERY_STAGE and (match := _BCSP_DELIVERY.fullmatch(rest)):
            # Samples are independent. Sequence numbers repeat after wrap or restart.
            if match[1] != "event":
                out[f"{match[1]}_{_DELIVERY_STAGE[name]}_seen"] = True
        elif name == "HCI" and (match := _HCI_EVENT.fullmatch(rest)):
            event, opcode, status = match.groups()
            if int(event) > 64 or int(status) > 255:
                continue
            if opcode == "0000" and status == "0":
                out["credit_status_zero_seen"] = True
            elif opcode == "0c03":
                out["reset_status_zero_seen"] = out["reset_status_zero_seen"] or status == "0"
            if status != "0" and out["first_nonzero_status"] is None:
                out.update(first_nonzero_opcode=opcode, first_nonzero_status=int(status))
        elif name == "ACL_FLOW" and (match := _FLOW.fullmatch(rest)):
            counts = tuple(map(int, match.groups()[:-2]))
            if (max(counts) < (1 << 64) and min(counts[0:2]) >= counts[2]
                    and min(counts[3:5]) >= counts[5]
                    and (counts[0] or not counts[1]) and (counts[3] or not counts[4])):
                out["acl_flow"] = dict(zip(_FLOW_COUNTS, counts),
                                       pending=match[7], depth=int(match[8]))
        elif name == "ACL_EPOCH" and (match := _EPOCH.fullmatch(rest)):
            row = _epoch(match)
            if row is not None:
                epochs = out.setdefault("acl_epochs", [])
                if len(epochs) < 32:
                    epochs.append(row)
                else:
                    out["additional_epochs"] = True
        elif name in _PEER_END and (match := _PEER_END[name].fullmatch(rest)):
            values = tuple(map(int, match.groups()))
            if max(values) >= 1 << 64:
                continue
            if name == "BCSP_END":
                out.update(bcsp_end_seen=True, frames=values[1], invalid_frames=values[2])
            elif name == "ACL_END":
                out.update(acl_to_host=values[0], acl_to_controller=values[1])
            else:
                out.update(hci_end_seen=True, commands=values[0], events=values[1])
    return out, discovery, sdp, eir, prompt


def _visible_frame_change(previous, row):
    """Compare two healthy 5633 samples in guest time, independent of phone attempts."""
    if (previous is None or row["ms"] <= previous["ms"]
            or row["frames"] < previous["frames"]
            or any(row[k] != previous[k] for k in ("created", "destroyed", "width", "height"))):
        return None
    for sample in (previous, row):
        if (sample["errors"] or not sample["present"] or not sample["stats"]
                or sample["visible"] != 1 or sample["created"] != sample["destroyed"] + 1
                or not 1 <= sample["width"] <= 16384 or not 1 <= sample["height"] <= 16384
                or sample["frames"] > 0xffffffff or sample["created"] > 0xffffffff):
            return None
    return row["frames"] > previous["frames"]


def _serial_evidence(serial):
    last = {}
    rx_fields = _SCHEMAS["RX_ENTRIES"].split()[1:]
    rx = last["RX_ENTRIES"] = dict(first_ms=None, last_ms=None, interrupted=None,
                                    counts=dict.fromkeys(rx_fields), first_seen_ms=dict.fromkeys(rx_fields))
    last["IAP_ROUTE"] = dict.fromkeys(_IAP_ROUTE_STATES)
    last["IAP_PROJECTION"] = dict.fromkeys(_IAP_PROJECTION_STATES)
    order = {"IAP_ROUTE": 0, "IAP_PROJECTION": 0}
    client = last["IAP_CLIENT"] = dict.fromkeys(("last_s", "last_state", "ready_s",
        "first_list_s", "first_bluetooth_s", "cleared_s", "closed_s", "error"))
    control = dict(first_v4_listener_s=None, first_accepted_s=None)
    samples = {name: dict.fromkeys(["last_s", *fields, *(f"first_{p}_s" for p in fields)])
               for name, fields in _PORT_FIELDS.items()}
    created = visible = progressed = previous = None
    # Keep the old boot-wide flags independent. The stricter observation
    # describes only the last pair of samples from this guest surface.
    video = dict(last_guest_ms=None, visible_frames_progressed=None,
                 decoder_output_confirmed=None, scanout_confirmed=None)
    for name, row in _records(serial):
        if name == "RX_ENTRIES":
            # These are library-wide cumulative entry samples. Equal first
            # timestamps do not establish order or a successful return.
            if rx["interrupted"]:
                continue
            if (row is None or any(_count(n) is None for n in row.values())
                    or (rx["last_ms"] is not None and
                        (row["ms"] < rx["last_ms"] or
                         any(row[k] < rx["counts"][k] for k in rx_fields)))):
                rx["interrupted"] = True
                continue
            if rx["first_ms"] is None:
                rx["first_ms"] = row["ms"]
            rx["last_ms"] = row["ms"]
            for k in rx_fields:
                rx["counts"][k] = row[k]
                if row[k] and rx["first_seen_ms"][k] is None:
                    rx["first_seen_ms"][k] = row["ms"]
            continue
        if name in order:
            # Record only observed events. A matched notice alone supplies
            # no evidence of prior states, a physical peer or authorization.
            stamp, state = row
            order[name] += 1
            route, route_order = last[name], order[name]
            if route[state] is None:
                route[state] = dict(count=0, first_s=stamp, first_order=route_order)
            event = route[state]
            event.update(count=event["count"] + 1, last_s=stamp, last_order=route_order)
            continue
        if name == "IAP_CLIENT":
            stamp, state = row
            client.update(last_s=stamp, last_state=state)
            if state.endswith("_unknown"):
                client["error"] = state
            elif state in ("ready", "closed", "cleared"):
                client[state + "_s"] = stamp
            elif (client["ready_s"] is not None and client["ready_s"] <= stamp
                  and client["error"] is None and client["closed_s"] is None):
                first = "first_" + state + "_s"
                if client[first] is None and (state == "list" or client["first_list_s"] is not None):
                    client[first] = stamp
            continue
        if name == "SDP_OBSERVER":
            last[name] = row
            last.pop("SDP_COUNTS", None)
            last.pop("COOP_COUNTS", None)
            last.pop("IAP_PATH", None)
            continue
        if name in ("SDP_COUNTS", "COOP_COUNTS", "IAP_PATH") and last.get("SDP_OBSERVER") != "ready":
            continue
        if name == "PHONE_LINK" and name in last and last[name] != row:
            # One diagnostic per boot. Conflicting complete records are ambiguous.
            last[name] = {}
            continue
        if name in _PORT_FIELDS:
            ports = samples[name]
            ports["last_s"] = row["t"]
            for p in _PORT_FIELDS[name]:
                ports[p] = row[p]
                first = "first_" + p + "_s"
                if row[p] and ports[first] is None:
                    ports[first] = row["t"]
            continue
        if name == "PHONE_SERVICES":
            if row["tcp7000_v4"] and control["first_v4_listener_s"] is None:
                control["first_v4_listener_s"] = row["t"]
            if row["control_accepted"] and control["first_accepted_s"] is None:
                control["first_accepted_s"] = row["t"]
        if name == "IVI_BOUNDARY":
            previous = None
            video.update(last_guest_ms=None, visible_frames_progressed=None)
            continue
        if name != "IVI_SURFACE":
            last[name] = row
            continue
        video.update(last_guest_ms=row["ms"],
                     visible_frames_progressed=_visible_frame_change(previous, row))
        if row["errors"]:
            previous = None
            continue
        created = bool(created or row["created"])
        if row["present"] and row["visible"] != -1:
            visible = bool(visible or row["visible"])
        if not row["present"] or not row["stats"]:
            previous = None
            continue
        # The producer's draw bit already compares two samples of this lifetime.
        if row["draw"]:
            progressed = True
        if (previous and row["created"] == previous["created"]
                and row["destroyed"] == previous["destroyed"] and row["ms"] > previous["ms"]
                and row["frames"] >= previous["frames"]):
            progressed = bool(progressed or row["frames"] > previous["frames"])
        previous = row
    phone = last.get("PHONE_SERVICES", {})
    control.update(last_s=phone.get("t"), last_accepted=phone.get("control_accepted"))
    surface = dict(created_seen=created, frames_progressed=progressed, visible_seen=visible)
    return last, control, surface, samples, video


_BENCH_EVENTS = (
    "controller_ready host_ready guest_discoverable guest_found inquiry_miss connected "
    "comparison_requested comparison_declined comparison_accepted comparison_unavailable "
    "authenticated authentication_incomplete encrypted encryption_incomplete disconnected "
    "listening guest_page guest_disconnect_request guest_sdp guest_rfcomm "
    "sdp_open sdp_close sdp_browse sdp_handsfree sdp_gateway sdp_audio sdp_pnp "
    "sdp_serial sdp_iap_phone sdp_other sdp_attributes sdp_continue sdp_records sdp_empty "
    "sdp_attributes_sent sdp_error sdp_unclassified "
    "sdp_config_sent sdp_config_ok sdp_config_reject sdp_config_unknown_option "
    "sdp_peer_ok sdp_peer_reject "
    "sdp_data sdp_search sdp_search_attributes "
    "sdp_request_unexpected sdp_config_match sdp_config_mismatch sdp_peer_match sdp_peer_mismatch "
    "hf_unavailable hf_closed hf_busy hf_sdp_query hf_sdp_invalid hf_sdp_empty "
    "hf_sdp_found hf_mux_open hf_dlc_rejected hf_dlc_attached hf_cleanup_incomplete "
    "hf_interrupted hf_timeout hf_incomplete hf_yield "
    "followup_connected followup_disconnected "
    "followup_authenticated followup_encrypted followup_authentication_incomplete "
    "followup_encryption_incomplete followup_interrupted followup_incomplete "
    "initial_interrupted peer_interrupted peer_error "
    "handsfree_found handsfree_absent serial_port_found serial_port_absent service_search_incomplete "
    "hfp_registered hfp_rfcomm hfp_slc hfp_rejected hfp_failed hfp_closed "
    "iap_registered iap_rfcomm iap_detect iap_syn iap_link_ack iap_rejected "
    "iap_cap_request iap_cap_complete iap_cap_bluetooth_yes iap_cap_bluetooth_no "
    "iap_cap_wireless_yes iap_cap_wireless_no iap_cap_wifi_send_yes iap_cap_wifi_send_no "
    "iap_cap_wifi_request_yes iap_cap_wifi_request_no iap_cap_updates_yes iap_cap_updates_no "
    "iap_phone_attempt iap_phone_first_request iap_phone_unknown "
    "iap_failed iap_detached iap_closed "
    "iap_reverse_pn iap_reverse_open iap_reverse_rejected iap_reverse_closed "
    "iap_end_remote_disc iap_end_local_ua iap_end_remote_dm iap_end_hf_release "
    "iap_end_mux iap_end_acl iap_end_binding iap_end_service iap_end_host_close "
    "iap_end_dlc iap_end_io iap_end_io_timeout iap_end_drain_timeout iap_end_close_timeout "
    "stopped timeout_unknown controller_error format_error closed_pipe import_error "
    "invalid_packet api_error transport_error callback_error error"
).split()


def _bench_events(stream):
    # Event presence only. Never infer approval from a request, an active
    # link from past authentication, or a negative from a missing line.
    events = dict.fromkeys(_BENCH_EVENTS)
    if stream is not None:
        for name, value in _marker_lines(stream):
            if name == "BENCH" and value.endswith("=1") and value[:-2] in events:
                events[value[:-2]] = True
    return events


def _advertised_features(events):
    """Five fields from one complete virtual exchange. Silence is unknown."""
    keys = ("bluetooth", "wireless", "wifi_send", "wifi_request", "updates")
    unknown = dict.fromkeys(keys)
    if (not events["iap_cap_complete"] or not events["iap_cap_request"]
            or not events["iap_link_ack"] or events["iap_phone_attempt"]):
        return unknown
    result = {}
    for field in keys:
        present = events["iap_cap_" + field + "_yes"]
        absent = events["iap_cap_" + field + "_no"]
        if present == absent:
            return unknown
        result[field] = present is True
    return result


def _media_frames(counts):
    return {f"{service}_{direction}_{field}":
            _count(counts.get(f"media_{service}_{direction}_{field}"), high=(1 << 63) - 1)
            for service in ("rtsp", "event", "screen") for direction in ("in", "out")
            for field in ("syn", "synack", "rst", "fin", "payload_frames", "payload_bytes")}


def summarize(check, counts, status, serial, uart_peer=None, bench_host=None, *, phone_link=None):
    """Combine allowlisted observations without filling missing fields from other probes."""
    last, control, surface, samples, video = _serial_evidence(serial)
    bluetooth, discovery, sdp, eir, prompt = _bluetooth(uart_peer)
    events = _bench_events(bench_host)
    usb = last.get("USB_SUMMARY", {})
    both = None
    if usb.get("sysok") and usb.get("mountsok"):
        both = (usb["source"] == usb["sink"] == usb["distinct"] == 1
                and usb["mounted"] >= 2 and usb["visible"] >= 2)
    else:
        usb = {"uptime": usb.get("uptime")}
    uart = last.get("TEL_OWNER", {})
    proc_tel = last.get("PROC_TEL", {})
    proxy = last.get("TEL_PROXY", {})
    serial_io = last.get("TEL_UART", {})
    sdio = last.get("SDIO", {})
    embedded = last.get("TEL_SDIO_BUS")
    if embedded is None:
        # Legacy counts included the common area. A positive value cannot
        # tell us how many data functions were actually present.
        old = last.get("TEL_SDIOEMB", {})
        count = old.get("functions")
        embedded = dict(entries=count, claimed=old.get("claimed"))
        if count == 0:
            embedded.update(common=0, functions=0)
    return {
        "guest_control": control,
        "controller_exchange": dict(request_forwarded=_count(check.get("controller_sent"), 0, 1),
                                    test_peer_received=_count(check.get("controller_received"), 0, 1),
                                    peer_header_status=_count(check.get("controller_status"), 100, 599),
                                    witness_armed=_count(counts.get("witness_armed"), 0, 1),
                                    guest_request=_count(counts.get("witness_get"), 0, 1),
                                    guest_header_status=_count(counts.get("witness_status"), 100, 599),
                                    ambiguous=_count(counts.get("witness_ambiguous"), 0, 1)),
        "receiver_feed": dict(state=_choice(check.get("feed"), "waiting ready withdrawn"),
                              accepted=_count(counts.get("feed_accepted")),
                              rejected=_count(counts.get("feed_rejected")),
                              withdrawn=_count(counts.get("feed_withdrawn"))),
        "guest_port_samples": samples["PROJECTION_PORTS"],
        "guest_media_established": samples["MEDIA_ESTABLISHED"],
        "media_frames": _media_frames(counts),
        "loopback_controller": _controller(check, counts),
        "udp": dict(guest_6020_out=_count(counts.get("media_udp_out_6020")),
                    guest_6020_in=_count(counts.get("media_udp_in_6020")),
                    guest_to_gateway=_count(counts.get("media_udp_out_gateway")),
                    timing_6020=_count(counts.get("media_udp_out_timing_6020")),
                    timing_other_port=_count(counts.get("media_udp_out_timing_other_port")),
                    timing_other_target=_count(counts.get("media_udp_out_timing_other_target")),
                    host_check=_choice(check.get("udp_check"), "reply_mirrored reply_written inlet_error "
                                      "clock_requested clock_error timeout_unknown stopped_unknown"),
                    protocol=_choice(check.get("udp_protocol"), "rtcp_v2"),
                    relay_requests=_count(check.get("udp_requests")),
                    relay_accepted=_count(check.get("udp_accepted")),
                    unmirrored_at_close=_count(check.get("udp_unmirrored")),
                    host_writes=_count(check.get("udp_writes")),
                    host_mirrors=_count(check.get("udp_mirrors")),
                    guest_matched=last.get("CLOCK_SESSION", {}).get("matched"),
                    guest_requested=last.get("CLOCK_SESSION", {}).get("requested"),
                    guest_virtual_replies=last.get("UDP_CHECK", {}).get("virtual_replies"),
                    guest_result=last.get("CONNECTED_UDP", {}).get("result")),
        "ivi_5633": surface,
        "ivi_5633_observation": video,
        "usb": dict(last_s=usb.get("uptime"), source=usb.get("source"), sink=usb.get("sink"),
                    readonly=usb.get("readonly"), distinct=usb.get("distinct"),
                    both_visible_distinct=both),
        "uart": dict(last_s=uart.get("t"), held_by_ldattach=uart.get("device"),
                     tx=serial_io.get("tx"), rx=serial_io.get("rx")),
        "bluetooth": bluetooth,
        "receiver_interface": last.get("RECEIVER_IFACE", dict.fromkeys(("last_s", "ifindex"))),
        # A connected socket and a broker accept do not identify the two
        # endpoints of one connection, or establish client registration.
        "player_status": dict(last.get("PLAYER_STATUS", {}), player_registered=None),
        "sdp_counters": {"state": last.get("SDP_OBSERVER"), "sample": last.get("SDP_COUNTS")},
        "cooperation_counters": last.get("COOP_COUNTS", dict.fromkeys(_SCHEMAS["COOP_COUNTS"].split())),
        "iap_library_entries": last.get("IAP_PATH", dict.fromkeys(
            key for key in _SCHEMAS["IAP_PATH"].split() if "=" not in key)),
        "iap_client": last["IAP_CLIENT"],
        "iap_route": last["IAP_ROUTE"],
        "iap_projection": last["IAP_PROJECTION"],
        # Registration is a stock broker event, independent of radio teardown.
        # Do not infer a session or a specific phone from a nonzero count.
        "iap_transport": last.get("IAP_TRANSPORT", dict.fromkeys(_SCHEMAS["IAP_TRANSPORT"].split())),
        "receiver_entries": last["RX_ENTRIES"]["counts"],
        "receiver_first_seen_ms": last["RX_ENTRIES"]["first_seen_ms"],
        "receiver_sampling": {k: last["RX_ENTRIES"][k]
                              for k in ("first_ms", "last_ms", "interrupted")},
        "diagnostic_serial": last.get("PHONE_PORT", dict.fromkeys(("guest", "line"))),
        "phone_link": _phone_link(phone_link or {}, last.get("PHONE_LINK", {})),
        "isolated_discovery": discovery,
        "isolated_sdp": sdp,
        "isolated_inquiry": eir,
        "isolated_prompt": prompt,
        "virtual_host_events": events,
        "virtual_advertisement": _advertised_features(events),
        "telephone_registration": last.get("TEL_REG", dict.fromkeys(_REGISTRATION.groupindex)),
        "telephone_profile": last.get("TEL_PROFILE", dict.fromkeys(
            ["status", *(key for key in _PROFILE.groupindex if key != "missing")])),
        "proc_tel": dict(last_s=proc_tel.get("t"), present=proc_tel.get("present"),
                         device=proc_tel.get("device")),
        "tel_proxy": dict(last_s=proxy.get("t"), registered=proxy.get("registered"),
                          children=proxy.get("children"), has_enable=proxy.get("has_enable"),
                          bound=proxy.get("bound")),
        "sdio": dict(functions=sdio.get("functions"), bound=sdio.get("bound"),
                     embedded_entries=embedded.get("entries"), embedded_common=embedded.get("common"),
                     embedded_functions=embedded.get("functions"), claimed=embedded.get("claimed")),
        "linux_shutdown": _shutdown(status),
    }


def _local(path, *, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    if not kind or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("expected a local paired run")
    return path


def _json(path):
    try:
        with _local(path).open("rb") as stream:
            data = stream.read(16385)
        if len(data) <= 16384:
            value = json.loads(data)
            if isinstance(value, dict):
                return value
    except (FileNotFoundError, ValueError, RecursionError):
        pass
    return {}


def _optional_stream(path):
    try:
        return _local(path).open("rb")
    except FileNotFoundError:
        return BytesIO()


def _qnx_boot(folder):
    # Match one sibling from this boot. Validate the child directory before
    # looking up its log, even when an interrupted run left an empty folder.
    peers = [p for p in folder.glob("qnx-stockpair-vmvga.*") if _QNX_GUEST.fullmatch(p.name)]
    if len(peers) != 1:
        return None
    try:
        peer = _local(peers[0], directory=True)
        with _optional_stream(peer / "serial.log") as serial:
            return summarize_qnx(serial)
    except FileNotFoundError:
        return None


def report(tag):
    if not _TAG.fullmatch(tag):
        raise ValueError("invalid local run tag")
    folder = _ROOT
    for part in ("tmp", "qnx-linux-vmvga-runs", "qnx-linux-vmvga." + tag):
        folder = _local(folder / part, directory=True)
    inputs = [_json(folder / name) for name in
              ("controller-check.json", "projection-counts.json", "linux-qemu-shutdown.json")]
    with (_optional_stream(folder / "linux-serial.log") as serial,
          _optional_stream(folder / "uart-peer.log") as uart_peer,
          _optional_stream(folder / "bench-host.log") as bench_host):
        result = summarize(*inputs, serial, uart_peer, bench_host,
                           phone_link=_json(folder / "phone-link-check.json"))
    boot = _qnx_boot(folder)
    if boot is not None:
        result["qnx_boot"] = boot
    check = _paired_check(_json(folder / "receiver-check.json"))
    if check is not None:
        result["paired_receiver_check"] = check
    progress = _paired_progress(_json(folder / "paired-progress.json"))
    if progress is not None:
        result["paired_progress"] = progress
    port = _json(folder / "phone-port-check.json")
    if port.get("scope") == "emulator":
        record = result.get("diagnostic_serial") or {}
        record["host"] = _choice(port.get("state"), "unknown unexpected transport_error confirmed")
        record["bidirectional"] = (True if port.get("connected") is True and
                                    record["host"] == record.get("guest") == "confirmed" else None)
        result["diagnostic_serial"] = record
    return result


def main(argv):
    if len(argv) != 1 or not _TAG.fullmatch(argv[0]):
        print("Usage: a14_projection_report.py <8-character local run tag>", file=sys.stderr)
        return 2
    try:
        summary = report(argv[0])
    except (OSError, ValueError):
        print("Local paired run unavailable or invalid.", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
