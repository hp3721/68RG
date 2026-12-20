"""Summarize fixed QNX boot observer lines without retaining serial data."""

from collections.abc import Iterable
import re


_IOC = re.compile(
    rb"GR86_TRACE_CANMID ms=([1-9][0-9]{0,9}) event=ioc_resolve attempt=1 "
    rb"status=([a-z_]{1,20}) elapsed_us=(-1|0|[1-9][0-9]{0,9})"
)
_OUTCOMES = {name.encode("ascii"): name for name in (
    "ok", "positive", "negative", "no_status", "other", "system", "invalid",
    "self_missing", "route_unavailable", "route_kind", "send_failed",
    "wait_failed", "reply_timeout", "reply_other",
)}
_SIGN = re.compile(
    rb"GR86_TRACE_(CANMID|STC) ms=([1-9][0-9]{0,9}) "
    rb"event=(canlib_init|can_mask|can_init|meter_init|loop_enter) "
    rb"sign=(-1|[01]) error=(-1|0|[1-9][0-9]{0,2})"
)
_SLM = re.compile(
    rb"GR86_TRACE_PATH t=(?:0|[1-9][0-9]{0,9}) errno=(0|[1-9][0-9]{0,2}) /dev/shmem/slm_complete"
)
_RANK = {None: -1, 0: 0, 1: 1, -1: 2}


def summarize_qnx(stream: Iterable[bytes]) -> dict[str, str | int | bool | None]:
    """Read one line per item. Missing measurements remain unknown.

    Keep the first non-ok status for IOC attempt 1. Prefer negative signs
    over positive signs, and either over zero. Keep the mask error with its
    sign. The SLM flag records any successful observation within this stream.
    """
    result = dict.fromkeys((
        "ioc_resolve", "canlib_init", "can_mask", "can_mask_error",
        "can_init", "meter_init", "loop_enter", "slm_complete_seen",
    ))
    for raw in stream:
        if not isinstance(raw, bytes) or len(raw) > 160 or not raw.startswith(b"GR86_TRACE_"):
            continue
        line = raw.rstrip(b"\r\n")
        if match := _IOC.fullmatch(line):
            ms, status, elapsed = match.groups()
            if int(ms) <= 0xffffffff and int(elapsed) <= 0x7fffffff and status in _OUTCOMES:
                if result["ioc_resolve"] in (None, "ok"):
                    result["ioc_resolve"] = _OUTCOMES[status]
        elif match := _SIGN.fullmatch(line):
            source, ms, event, sign, error = match.groups()
            if int(ms) > 0xffffffff or (source == b"CANMID") != (event == b"canlib_init"):
                continue
            key = event.decode("ascii")
            value, code = int(sign), int(error)
            if key == "can_mask":
                if code > 512 or (value == 0 and code != 0) or (value == 1 and code == 0):
                    continue
            elif code != 0 or (key == "loop_enter" and value != 0):
                # Observer errors, including a missing native symbol, are not stock results.
                continue
            if _RANK[value] > _RANK[result[key]]:
                result[key] = value
                if key == "can_mask":
                    result["can_mask_error"] = code
        elif match := _SLM.fullmatch(line):
            if int(match[1]) <= 512 and result["slm_complete_seen"] is not True:
                result["slm_complete_seen"] = match[1] == b"0"
    return result
