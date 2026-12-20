"""Send one local request to a running GR86 QNX serial probe."""

import argparse
import json
import os
from pathlib import Path
import re
import sys
import time
import uuid


ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--control-dir", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--command", help="one QNX shell line; avoid secrets because serial is logged")
    action.add_argument("--probe-path", help="read-only QNX endpoint metadata")
    action.add_argument("--probe-process", help="read-only A14 panel component thread state",
                        choices=("ButtonPublisherForFHI", "ButtonDispatcher", "diag_service", "qnx_soft_vup"))
    action.add_argument("--probe-port", type=int, help="read-only QNX socket state for one port")
    action.add_argument("--probe-lpdm", action="store_true",
                        help="run the pinned read-only QNX LPDM procfs helper")
    action.add_argument("--put-text", type=Path,
                        help="LF-only nonsensitive UTF-8 file under GR86/tmp/serial-rpc-files")
    action.add_argument("--stop", action="store_true")
    parser.add_argument("--remote-name", help="safe RAM filename for --put-text")
    args = parser.parse_args()
    control = args.control_dir.resolve()
    try:
        control.relative_to(ROOT / "tmp")
    except ValueError:
        parser.error("control-dir must be under GR86/tmp")
    if not control.is_dir() or control.is_symlink():
        parser.error("control-dir must be an existing real directory")
    session = json.loads((control / "session.json").read_text(encoding="utf-8"))
    if session.get("state") != "ready" or not re.fullmatch(
            r"[0-9a-f]{32}", str(session.get("session", ""))):
        parser.error("QNX serial session is not ready")
    if args.command is not None and (not 0 < len(args.command) <= 4096 or any(
            char in args.command for char in ("\n", "\r", "\0"))):
        parser.error("command must be one line of at most 4096 characters")
    text_body = None
    if args.put_text:
        source = args.put_text.resolve()
        try:
            source.relative_to(ROOT / "tmp" / "serial-rpc-files")
        except ValueError:
            parser.error("put-text source must be under GR86/tmp/serial-rpc-files")
        if source.is_symlink() or not source.is_file():
            parser.error("put-text source must be a real file")
        if not args.remote_name or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", args.remote_name):
            parser.error("put-text requires a safe --remote-name")
        raw = source.read_bytes()
        if not 0 < len(raw) <= 16000 or b"\r" in raw or b"\0" in raw or not raw.endswith(b"\n"):
            parser.error("put-text file must be 1..16000 bytes, LF-only, and end with newline")
        text_body = raw.decode("utf-8")
    elif args.remote_name:
        parser.error("--remote-name applies only to --put-text")
    identifier = uuid.uuid4().hex
    request = {
        "session": session["session"],
        "id": identifier,
        "op": ("stop" if args.stop else "put_text" if args.put_text else
               "probe" if any((args.probe_path is not None,
                               args.probe_process is not None,
                               args.probe_port is not None,
                               args.probe_lpdm)) else "exec"),
    }
    if args.command is not None:
        request["command"] = args.command
    if args.put_text:
        request.update(name=args.remote_name, text=text_body)
    if args.probe_path is not None:
        request.update(kind="path", value=args.probe_path)
    if args.probe_process is not None:
        request.update(kind="process", value=args.probe_process)
    if args.probe_port is not None:
        request.update(kind="port", value=args.probe_port)
    if args.probe_lpdm:
        request.update(kind="procfs_lpdm")
    target = control / f"request-{identifier}.json"
    temporary = control / f".request-{identifier}.tmp"
    temporary.write_text(json.dumps(request, ensure_ascii=True) + "\n", encoding="utf-8")
    os.replace(temporary, target)
    response = control / f"response-{identifier}.json"
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline and not response.exists():
        time.sleep(0.1)
    if not response.exists():
        raise TimeoutError(f"No bounded serial response for {identifier}")
    data = json.loads(response.read_text(encoding="utf-8"))
    response.unlink()
    if data.get("session") != session["session"] or data.get("id") != identifier:
        raise RuntimeError("serial response did not match this request")
    if data.get("output"):
        print(data["output"], end="" if data["output"].endswith("\n") else "\n")
    if data.get("error"):
        print(data["error"], file=sys.stderr)
    return 0 if data.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
