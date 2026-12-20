"""Reduce one ordered A14 diagnostic text stream on stdin to fixed JSON fields.

Service state is the notification argument, logged before delivery. Shortcut
state is independent. Home ID 8 requires a complete Shortcut list followed by
a valid AIR list of matching length. A completed Director transition proves
the scene selection only. None of these signals establishes video playback.
"""

import json
import re
import sys


LIMIT = 16384
UNKNOWN = "unknown"
# A14 carplay_ps 0x5901ca / 0x590647, ShortcutService 0x4cbbb7.
STATES = {"0": "disconnected", "1": "connected"}
END = r"(?=$|[\s,;\]})])"
SERVICE = re.compile(r"\bcarplayservice_?\.state_notification\b")
GET = re.compile(r"\bsettingsserver::getcarplaystateinfo\b")
HANDLER = re.compile(r"\bsettingsserver::carplay_state_notificationhandler\b")
BUTTONS = re.compile(r"\bshortcutservicehandler::onbuttonlistchanged\b")
AIR = re.compile(r"\bnotifybuttonlisthandler\b")
# Director animationFinishHandler (5278) and CarPlayTransitionDatabase (80).
SCENE = re.compile(r"\btransitionlog\s*-\s*groupid:\s*(\w+)\s+sceneid:\s*(\w+)" + END)
SCENES = {("view_mode_carplay", "scenespcp001"): "carplay",
          ("view_mode_home", "homemenufullscene"): "home"}


def _field(line, name, values=r"[01]"):
    """Reject missing, repeated, malformed and out-of-domain fields."""
    if len(re.findall(r"\b" + name + r"\b", line)) != 1:
        return None
    match = re.search(r"\b" + name + r"\s*[:=]\s*(" + values + ")" + END, line)
    return match[1] if match else None


def summarize(lines):
    events = {}
    state = dict.fromkeys(("service_state", "shortcut_state", "shortcut_id8",
                           "home_id8", "last_completed_view", "home_return"), UNKNOWN)
    group = None
    expected = valid_at = None
    in_carplay = False

    def record(label):
        item = events.setdefault(label, {"count": 0, "first_line": pos})
        item["count"] += 1
        item["last_line"] = pos

    for pos, raw in enumerate(lines, 1):
        if raw is None or len(raw) > LIMIT:
            record("skipped_long_line")
            group = expected = valid_at = None
            in_carplay = False
            for key in state:
                if key != "home_return":
                    state[key] = UNKNOWN
            continue
        line = raw.lower()
        if SERVICE.search(line) and "subscri" not in line:
            value = STATES.get(_field(line, "econnectionstate"), UNKNOWN)
            if _field(line, "ret") == "0":
                value = UNKNOWN
                record("notification_failed")
            previous = state["service_state"]
            if UNKNOWN not in (previous, value) and previous != value:
                record("service_to_" + value)
            state["service_state"] = value
            record("service_" + value)

        if GET.search(line):
            value = STATES.get(_field(line, "m_carplaystate"), UNKNOWN)
            state["shortcut_state"] = value
            record("shortcut_read_" + value)
        elif HANDLER.search(line) and re.search(r"\bstatus\s*[:=]", line):
            value = STATES.get(_field(line, "status"), UNKNOWN)
            state["shortcut_state"] = value
            record("shortcut_handler_" + value)

        match = BUTTONS.search(line)
        if match:
            rest = line[match.end():].lstrip(" ,\t")
            if re.match(r"start" + END, rest):
                state["shortcut_id8"] = state["home_id8"] = UNKNOWN
                expected = valid_at = None
                group = []
            elif group == [] and _field(rest, "notifytype") == "0":
                group = [0]  # Type 0 full list. IDs begin after this sentinel.
            elif group and re.match(r"buttoninfo\s*=\s*\{", rest):
                item = _field(rest, "funcid", r"[1-9][0-9]?")
                if item and len(group) <= 32 and int(item) not in group:
                    group.append(int(item))
                else:
                    group = None
            elif group and len(group) > 1 and re.match(r"end" + END, rest):
                expected = len(group) - 1
                value = "present" if 8 in group else "absent"
                state["shortcut_id8"] = value
                record("shortcut_id8_" + value)
                group = None
            else:
                group = None
                expected = None
                state["shortcut_id8"] = state["home_id8"] = UNKNOWN

        if AIR.search(line):
            state["home_id8"] = UNKNOWN
            if "isvalid" in line:
                valid_at = pos if _field(line, "isvalid", "true") else None
            if "notifytype" in line or "length" in line:
                if (valid_at in (pos, pos - 1) and expected is not None
                        and _field(line, "notifytype") == "0"
                        and _field(line, "length", r"[1-9][0-9]?") == str(expected)):
                    state["home_id8"] = state["shortcut_id8"]
                    record("home_id8_" + state["home_id8"])
                else:
                    record("home_id8_unknown")
                valid_at = expected = None

        if "transitionlog" in line:
            scenes = SCENE.findall(line)
            view = SCENES.get(scenes[0], UNKNOWN) if len(scenes) == 1 else UNKNOWN
            state["last_completed_view"] = view
            if view != UNKNOWN:
                record("director_" + view)
            if view == "home" and in_carplay:
                state["home_return"] = "observed"
                record("home_return")
            in_carplay = view == "carplay"

    return {**state, "events": events}


def _stdin(stream):
    while chunk := stream.readline(LIMIT + 1):
        if len(chunk) <= LIMIT:
            yield chunk.decode("utf-8", errors="replace")
        else:
            while chunk and not chunk.endswith(b"\n"):
                chunk = stream.readline(LIMIT + 1)
            yield None


if __name__ == "__main__":
    print(json.dumps(summarize(_stdin(sys.stdin.buffer)), sort_keys=True))
