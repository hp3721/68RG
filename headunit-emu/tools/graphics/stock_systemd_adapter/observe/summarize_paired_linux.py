"""Summarize private A14 Linux observer artifacts without printing DLT payloads.

Usage: summarize_paired_linux.py RUN_DIR [--dlt-text FILE | --dlt-stdin]
The caller keeps raw/converted DLT files under private GR86 tmp storage.
Only fixed event names, counts, line numbers, and systemd state fields print.
"""

import argparse
import json
from pathlib import Path
import re
import sys


UNITS = (
    "weston.service", "adobeair.service", "ViewManager.service",
    "modemediator.service", "prcm.service", "exfm.service",
    "service_manager.service", "bus_proxy.service", "dlt.service",
    "gr86-dlt-observe.service",
)
FIELDS = {"IsActive", "ActiveState", "SubState", "MainPID", "Result",
          "ExecMainCode", "ExecMainStatus", "ConditionResult", "NRestarts"}
EVENTS = {
    "exfm_boot_factor_attempt": re.compile(r"EXFM_getBootFactor", re.I),
    "exfm_boot_factor_failure": re.compile(r"EXFM_getBootFactor.*fail", re.I),
    "grade_dest_service_start": re.compile(
        r"VehicleParameter Service Start on GradeDest", re.I),
    "grade_dest_initialized_false": re.compile(r"gradeDest\.initialzed:false", re.I),
    "grade_dest_initialized_true": re.compile(r"gradeDest\.initialzed:true", re.I),
    "grade_dest_indata": re.compile(r"GradeDest\.Param_Current_Indata", re.I),
    "air_ready_state": re.compile(r"ReadyState", re.I),
}


def snapshots(directory: Path) -> list[dict]:
    results = []
    for path in sorted(directory.glob("gr86-state-*.txt")):
        text = path.read_text(encoding="utf-8", errors="replace")
        uptime = re.search(r"(?m)^GR86_STATE_UPTIME_SECONDS=(\d+)$", text)
        units = {}
        current = None
        for line in text.splitlines():
            if line.startswith("UNIT="):
                name = line[5:]
                current = name if name in UNITS else None
                if current:
                    units[current] = {}
            elif current and "=" in line:
                key, value = line.split("=", 1)
                if key in FIELDS:
                    if key == "MainPID":
                        units[current]["has_main_pid"] = value.isdigit() and int(value) > 0
                    else:
                        units[current][key] = value[:64]
        results.append({"snapshot": path.name,
                        "uptime_seconds": int(uptime[1]) if uptime else None,
                        "units": units})
    results.sort(key=lambda item: (item["uptime_seconds"] is None,
                                   item["uptime_seconds"] or 0))
    return results


def dlt_events(lines) -> dict:
    events = {name: {"count": 0, "first_line": None, "last_line": None}
              for name in EVENTS}
    for line_number, line in enumerate(lines, 1):
        for name, expression in EVENTS.items():
            if expression.search(line):
                item = events[name]
                item["count"] += 1
                if item["first_line"] is None:
                    item["first_line"] = line_number
                item["last_line"] = line_number
    return events


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", type=Path)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--dlt-text", type=Path)
    source.add_argument("--dlt-stdin", action="store_true")
    args = parser.parse_args()
    if not args.run_dir.is_dir():
        parser.error("run_dir must exist")
    result = {"snapshots": snapshots(args.run_dir)}
    if args.dlt_text:
        if not args.dlt_text.is_file():
            parser.error("converted DLT text must exist")
        with args.dlt_text.open("r", encoding="utf-8", errors="replace") as stream:
            result["dlt_events"] = dlt_events(stream)
    elif args.dlt_stdin:
        result["dlt_events"] = dlt_events(sys.stdin)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
