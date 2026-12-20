"""Count allowlisted CarPlay display events from private dlt-convert text on stdin.

Prints only fixed event names and counts. Do not save converted DLT: it can
contain identifiers from the paired phone.
"""

import json
import re
import sys


EVENTS = {
    "stock_callback_start": re.compile(r"carplayNotifyCB\(\) function_id=4004\b", re.I),
    "stock_callback_end": re.compile(r"carplayNotifyCB\(\) function_id=4005\b", re.I),
    "mode_screen_controller": re.compile(r"screen[^\r\n]{0,80}controller", re.I),
    "mode_screen_accessory": re.compile(r"screen[^\r\n]{0,80}accessory", re.I),
    "video_playback_started": re.compile(r"VideoPlaybackStarted", re.I),
    "video_playback_stopped": re.compile(r"VideoPlaybackStopped", re.I),
    "carplay_view": re.compile(r"VIEW_MODE_CARPLAY"),
    "carplay_view_mode_on": re.compile(r"ModeOn[^\r\n]{0,80}VIEW_MODE_CARPLAY", re.I),
    "carplay_view_mode_off": re.compile(r"ModeOff[^\r\n]{0,80}VIEW_MODE_CARPLAY", re.I),
    "carplay_swf": re.compile(r"VIEW_MODE_CARPLAY\.swf", re.I),
    "carplay_menu_request": re.compile(r"RequestMenu\([^\r\n]{0,24}1\)", re.I),
    "carplay_service_connected": re.compile(
        r"CarPlayService_?\.State_Notification[^\r\n]{0,160}eConnectionState[=: ]+1\b", re.I),
    "carplay_service_disconnected": re.compile(
        r"CarPlayService_?\.State_Notification[^\r\n]{0,160}eConnectionState[=: ]+0\b", re.I),
    "carplay_connection_state_1": re.compile(r"eConnectionState[=: ]+1\b", re.I),
    "carplay_connection_state_0": re.compile(r"eConnectionState[=: ]+0\b", re.I),
    "surface_5633": re.compile(r"(?:surface[ _-]?(?:id)?[=: ]\s*5633|ivi_id=5633)", re.I),
    "screen_status": re.compile(r"CarPlayScreenStatus", re.I),
    "gstreamer_video_out": re.compile(r"GstreamerVideoOut", re.I),
    "wayland_sink": re.compile(r"(?:waylandsink|GstWaylandSink)", re.I),
    "texture_sharing": re.compile(r"TextureSharingImage", re.I),
    "image_available": re.compile(r"ImageAvailableHandler", re.I),
    "video_frame": re.compile(r"video[^\r\n]{0,60}frame|frame[^\r\n]{0,60}video", re.I),
    "surface_5633_frame": re.compile(r"(?:5633[^\r\n]{0,80}frame|frame[^\r\n]{0,80}5633)", re.I),
    "h264_decoder": re.compile(r"(?:avdec_h264|openh264|vaapih264dec)", re.I),
}


def main() -> None:
    counts = {name: 0 for name in EVENTS}
    landmarks = {name: {"first": None, "last": None} for name in (
        "stock_callback_start", "stock_callback_end",
        "mode_screen_controller", "carplay_service_connected",
        "carplay_service_disconnected", "video_playback_started",
        "carplay_view_mode_on")}
    lines = 0
    for line in sys.stdin:
        lines += 1
        for name, pattern in EVENTS.items():
            if pattern.search(line):
                counts[name] += 1
                if name in landmarks:
                    if landmarks[name]["first"] is None:
                        landmarks[name]["first"] = lines
                    landmarks[name]["last"] = lines
    print(json.dumps({"lines": lines, "events": counts,
                      "landmarks": landmarks}, sort_keys=True))


if __name__ == "__main__":
    main()
