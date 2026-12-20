"""Request-only Linux VGA snapshots for a private manual comparison run.

Wait for post-pair.ready and visually confirm the prompt has cleared. Create
one fresh empty post-pair-a.request for post-pair-a.png. Slots b/c/d work
the same way. Only the QMP writer calls serve(), never the control thread.
"""

import os
from pathlib import Path
import re
import stat
import struct
import zlib


RUNS = Path(__file__).resolve().parents[2] / "tmp/qnx-linux-vmvga-runs"
_ORDER = (b"comparison_requested", b"comparison_accepted", b"authenticated", b"encrypted")
_OTHER = frozenset((
    b"iap_registered",
    b"hfp_registered", b"controller_ready", b"host_ready", b"guest_discoverable",
    b"guest_found", b"connected", b"handsfree_found", b"handsfree_absent",
    b"serial_port_found", b"serial_port_absent", b"hfp_rfcomm", b"hfp_slc",
    b"guest_page", b"listening", b"guest_sdp", b"guest_rfcomm",
))
_AFTER = frozenset((
    b"iap_rfcomm", b"iap_detect", b"iap_syn", b"iap_link_ack",
    b"iap_cap_request", b"iap_cap_complete", b"iap_cap_bluetooth_yes", b"iap_cap_bluetooth_no",
    b"iap_cap_wireless_yes", b"iap_cap_wireless_no", b"iap_cap_wifi_send_yes", b"iap_cap_wifi_send_no",
    b"iap_cap_wifi_request_yes", b"iap_cap_wifi_request_no", b"iap_cap_updates_yes", b"iap_cap_updates_no",
    b"iap_rejected", b"iap_failed", b"iap_detached", b"iap_closed",
    b"iap_reverse_pn", b"iap_reverse_open", b"iap_reverse_rejected", b"iap_reverse_closed",
    b"disconnected", b"guest_disconnect_request", b"hfp_closed",
    b"followup_connected", b"followup_disconnected", b"followup_authenticated",
    b"followup_encrypted", b"initial_interrupted", b"followup_interrupted",
    b"peer_interrupted",
    b"sdp_open", b"sdp_close", b"sdp_browse", b"sdp_handsfree", b"sdp_gateway",
    b"sdp_audio", b"sdp_pnp", b"sdp_serial", b"sdp_iap_phone", b"sdp_other", b"sdp_attributes",
    b"sdp_continue", b"sdp_records", b"sdp_empty", b"sdp_attributes_sent",
    b"sdp_error", b"sdp_unclassified",
    b"sdp_config_sent", b"sdp_config_ok", b"sdp_config_reject", b"sdp_config_unknown_option",
    b"sdp_peer_ok", b"sdp_peer_reject",
    b"sdp_data", b"sdp_search", b"sdp_search_attributes",
    b"sdp_request_unexpected", b"sdp_config_match", b"sdp_config_mismatch",
    b"sdp_peer_match", b"sdp_peer_mismatch",
    b"hf_unavailable", b"hf_closed", b"hf_busy", b"hf_sdp_query", b"hf_sdp_invalid",
    b"hf_sdp_empty", b"hf_sdp_found", b"hf_mux_open", b"hf_dlc_rejected", b"hf_dlc_attached",
    b"hf_cleanup_incomplete", b"hf_interrupted", b"hf_timeout", b"hf_incomplete", b"hf_yield",
))
_PNG = b"\x89PNG\r\n\x1a\n"
_WIDTH, _HEIGHT = 800, 480
_MAX_BYTES = 16 << 20
# Multiple SDP channels and their continuation pages can exceed 4 KiB of
# fixed event labels. Bound the file while validating the entire history.
_MAX_EVENTS_BYTES = 64 << 10


class _Reject(Exception):
    pass


def _check(condition):
    if not condition:
        raise _Reject


def _chunk(tag, data=b""):
    return (struct.pack(">I", len(data)) + tag + data
            + struct.pack(">I", zlib.crc32(tag + data)))


def _convert_p6(data):
    stride = _WIDTH * 3
    start = len(data) - stride * _HEIGHT
    # Keep whitespace-valued pixels intact. Only inspect the small QEMU header.
    _check(0 < start <= 64 and re.fullmatch(rb"P6\s+800\s+480\s+255(?:\r\n|\s)", data[:start]))
    rows = b"".join(b"\0" + data[i:i + stride] for i in range(start, len(data), stride))
    header = struct.pack(">IIBBBBB", _WIDTH, _HEIGHT, 8, 2, 0, 0, 0)
    return _PNG + _chunk(b"IHDR", header) + _chunk(b"IDAT", zlib.compress(rows)) + _chunk(b"IEND")


def _validate_png(data):
    """Require a complete, bounded QEMU RGB or RGBA image before publication."""
    _check(data.startswith(_PNG))
    pos = len(_PNG)
    compressed = bytearray()
    stride = 0
    while True:
        _check(pos + 12 <= len(data))
        size, tag = struct.unpack_from(">I4s", data, pos)
        end = pos + 8 + size
        _check(end + 4 <= len(data))
        _check(zlib.crc32(data[pos + 4:end]) == struct.unpack_from(">I", data, end)[0])
        body = data[pos + 8:end]
        if not stride:
            _check(tag == b"IHDR" and size == 13)
            _check(body[:8] == struct.pack(">II", _WIDTH, _HEIGHT))
            _check(body[8:] in (b"\x08\x02\0\0\0", b"\x08\x06\0\0\0"))
            stride = _WIDTH * (3 if body[9] == 2 else 4) + 1
        elif tag == b"IDAT":
            compressed.extend(body)
        elif tag == b"IEND":
            _check(not size and end + 4 == len(data))
            break
        else:
            _check(tag[0] & 32)  # Ancillary PNG chunks only.
        pos = end + 4
    decoder = zlib.decompressobj()
    rows = decoder.decompress(compressed, _HEIGHT * stride + 1)
    _check(decoder.eof and not decoder.unused_data and len(rows) == _HEIGHT * stride)
    _check(all(filter_type <= 4 for filter_type in rows[::stride]))


def _plain(info):
    return not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _file(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    _check(_plain(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return info


def _create(path):
    with path.open("xb") as stream:
        created = os.fstat(stream.fileno())
    info = _file(path)
    _check(info and os.path.samestat(info, created) and info.st_size == 0)
    return info


def _remove(path, owned):
    if owned is not None:
        try:
            if os.path.samestat(path.lstat(), owned):
                path.unlink()
        except OSError:
            pass


class _Gate:
    def __init__(self, run):
        _check(run.parent == RUNS and re.fullmatch(r"qnx-linux-vmvga\.[a-z0-9_]{8}", run.name))
        self.run = run
        self.directory = run.lstat()
        self.log = None
        self.events = ()
        self.ready = run / "post-pair.ready"
        self.owned = None

    def confirmed(self):
        _check(self.run.resolve(strict=True) == self.run and _plain(self.directory)
               and stat.S_ISDIR(self.directory.st_mode)
               and os.path.samestat(self.directory, self.run.lstat()))
        if self.owned is not None:
            marker = _file(self.ready)
            _check(marker and marker.st_size == 0 and os.path.samestat(marker, self.owned))

        path = self.run / "bench-host.log"
        info = _file(path)
        if info is None:
            _check(self.log is None)
            return False
        _check(info.st_size <= _MAX_EVENTS_BYTES and
               (self.log is None or os.path.samestat(info, self.log)))
        with path.open("rb") as source:
            _check(os.path.samestat(info, os.fstat(source.fileno())))
            data = source.read(_MAX_EVENTS_BYTES + 1)
        _check(len(data) <= _MAX_EVENTS_BYTES and (not data or data.endswith(b"\n")))
        events = []
        step = 0
        for line in data.split(b"\n")[:-1]:
            match = re.fullmatch(rb"GR86_BENCH ([a-z_]+)=1\r?", line)
            _check(match)
            event = match[1]
            if event in _AFTER:
                _check(step == len(_ORDER))
            elif event not in _OTHER:
                _check(step < len(_ORDER) and event == _ORDER[step])
                step += 1
            events.append(event)
        _check(tuple(events[:len(self.events)]) == self.events)
        self.log, self.events = info, tuple(events)
        return step == len(_ORDER)

    def capture(self, qmp, request, info, output):
        _check(info.st_size == 0 and info.st_mtime_ns > self.owned.st_mtime_ns)
        pending = self.run / "post-pair.pending"

        def current():
            _check(not qmp.stopping.is_set() and self.confirmed())
            _check(_file(request) == info and _file(output) is None)

        for fmt in ("png", "ppm"):
            current()
            reserved = _create(pending)
            try:
                current()
                stage = _file(pending)
                _check(stage and stage.st_size == 0 and os.path.samestat(stage, reserved))
                ok = qmp.command("screendump", filename=str(pending), format=fmt)
                current()
                stage = _file(pending)
                if fmt == "png" and ok is False:
                    # A build without PNG support may reject the request before
                    # opening the file or remove the unused file on failure.
                    _check(stage is None or (stage.st_size == 0 and os.path.samestat(stage, reserved)))
                    continue
                _check(ok is True and stage and os.path.samestat(stage, reserved))
                _check(0 < stage.st_size <= _MAX_BYTES)
                with pending.open("r+b") as stream:
                    _check(os.path.samestat(os.fstat(stream.fileno()), reserved))
                    data = stream.read(_MAX_BYTES + 1)
                    _check(len(data) == stage.st_size)
                    if data.startswith(b"P6"):
                        data = _convert_p6(data)
                        stream.seek(0)
                        stream.write(data)
                        stream.truncate()
                    _validate_png(data)
                current()
                stage = _file(pending)
                _check(stage and os.path.samestat(stage, reserved) and stage.st_size == len(data))
                os.link(pending, output)  # Never replace another file.
                return
            finally:
                _remove(pending, reserved)


def serve(qmp, run):
    """Consume at most one request per fixed slot. Fail closed without logging."""
    gate = None
    try:
        if qmp.stopping.is_set():
            return
        gate = _Gate(Path(run))
        slots = {gate.run / f"post-pair-{s}.request": gate.run / f"post-pair-{s}.png"
                 for s in "abcd"}
        while slots and not qmp.stopping.is_set():
            confirmed = gate.confirmed()
            if gate.owned is None:
                _check(_file(gate.ready) is None and _file(gate.run / "post-pair.pending") is None)
                _check(all(_file(p) is None for p in (*slots, *slots.values())))
                if confirmed:
                    gate.owned = _create(gate.ready)
            else:
                _check(confirmed)
                for request, output in tuple(slots.items()):
                    if (info := _file(request)) is not None:
                        gate.capture(qmp, request, info, output)
                        del slots[request]
            if qmp.stopping.wait(0.25):
                return
    except (_Reject, OSError, RuntimeError, ValueError, zlib.error):
        return
    finally:
        if gate:
            _remove(gate.ready, gate.owned)
