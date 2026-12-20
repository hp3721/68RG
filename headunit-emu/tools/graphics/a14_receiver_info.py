"""One read-only RTSP /info request on a caller-owned local fixture connection."""

import plistlib
import re


_REQUEST = b"GET /info RTSP/1.0\r\nCSeq: 0\r\n\r\n"
_HEADER_LIMIT = 8192
_BODY_LIMIT = 256 * 1024


def _read_until(peer, buf, limit, delimiter=None):
    while len(buf) < limit:
        chunk = peer.recv(min(4096, limit - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
        if delimiter and delimiter in buf:
            break


def _cseq(values):
    if not values:
        return "missing"
    if len(values) != 1 or not values[0].isdigit():
        return "invalid"
    return "mismatch" if values[0].strip(b"0") else "match"


def _pixel(value):
    return type(value) in (int, float) and 0 < value <= 65535 and value == int(value)


def _summarize(info):
    summary = {}
    displays = info.get("displays")
    if isinstance(displays, list):
        summary["info_displays"] = sum(isinstance(d, dict) for d in displays)
        for display in displays:
            if not isinstance(display, dict):
                continue
            for x, y in (("widthPixels", "heightPixels"), ("width", "height")):
                w, h = display.get(x), display.get(y)
                if _pixel(w) and _pixel(h):
                    summary.update(info_width=int(w), info_height=int(h))
                    break
            if "info_width" in summary:
                break
    for source, field in (("audioFormats", "info_audio_formats"),
                          ("audioLatencies", "info_audio_latencies")):
        roles = info.get(source)
        if isinstance(roles, list):
            summary[field] = sum(isinstance(role, dict) for role in roles)
    return summary


def read_receiver_info(peer) -> dict:
    """Send once on a fresh connected socket with a caller-set finite timeout.

    The caller owns teardown. Only fixed states and numeric aggregates escape.
    An absent CSeq on this single-request connection is recorded separately.
    """
    result = dict(info="unknown", info_status=None, info_cseq="unknown")
    try:
        peer.sendall(_REQUEST)
        data = bytearray()
        _read_until(peer, data, _HEADER_LIMIT, b"\r\n\r\n")
        header, separator, body = bytes(data).partition(b"\r\n\r\n")
        if not separator:
            result["info"] = "header_too_large" if len(data) == _HEADER_LIMIT else "no_header"
            return result
        lines = header.split(b"\r\n")
        status = re.fullmatch(rb"RTSP/1\.0 ([1-5][0-9]{2})(?: [^\r\n]*)?", lines[0])
        if not status:
            result["info"] = "invalid_header"
            return result
        code = int(status[1])
        result["info_status"] = code
        fields = {b"cseq": [], b"content-length": [], b"transfer-encoding": []}
        for line in lines[1:]:
            name, colon, value = line.partition(b":")
            if not colon or not name or name.strip() != name:
                result["info"] = "invalid_header"
                return result
            name = name.lower()
            if name in fields:
                fields[name].append(value.strip(b" \t"))
        result["info_cseq"] = _cseq(fields[b"cseq"])
        if code != 200:
            result["info"] = "denied" if code in (401, 403) else "other_status"
            return result
        if result["info_cseq"] in ("invalid", "mismatch"):
            result["info"] = "bad_cseq"
            return result
        lengths = fields[b"content-length"]
        if len(lengths) != 1 or not lengths[0].isdigit() or fields[b"transfer-encoding"]:
            result["info"] = "invalid_length"
            return result
        digits = lengths[0].lstrip(b"0") or b"0"
        if len(digits) > len(str(_BODY_LIMIT)) or int(digits) > _BODY_LIMIT:
            result["info"] = "body_too_large"
            return result
        size = int(digits)
        if not size:
            result["info"] = "no_body"
            return result
        data = bytearray(body)
        _read_until(peer, data, size)
        if len(data) != size:
            result["info"] = "truncated" if len(data) < size else "invalid_body"
            return result
    except TimeoutError:
        result["info"] = "timeout_unknown"
        return result
    except OSError:
        result["info"] = "transport_error"
        return result

    try:
        info = plistlib.loads(bytes(data))
    except Exception:
        # XML and binary plist decoders can include input text in errors.
        result["info"] = "invalid_body"
        return result
    if not isinstance(info, dict):
        result["info"] = "invalid_body"
        return result
    result.update(info="ok", **_summarize(info))
    return result
