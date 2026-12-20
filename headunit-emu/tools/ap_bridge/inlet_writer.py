"""WSL side of the opt-in, one-frame QEMU controller inlet.

QEMU's private Unix stream accepts BE32 length plus a full Ethernet frame.
This process does not start QEMU, an AP, or any listener.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys


# The bench and combined A14 guests create the same bounded QEMU inlet under
# their respective owned socket directories.
SOCKET_PATTERN = re.compile(
    r"/tmp/gr86-(?:merged(?:-live)?\.[A-Za-z0-9_-]+|"
    r"combined-net\.[A-Za-z0-9]{8})/controller\.sock\Z")


def validate_socket_path(value: str) -> str:
    if not SOCKET_PATTERN.fullmatch(value):
        raise ValueError("expected an owned private QEMU controller socket")
    path = Path(value)
    if str(path.resolve(strict=True)) != value:
        raise ValueError("QEMU socket path may not contain symlinks")
    folder = path.parent.stat()
    item = path.stat()
    if folder.st_uid != os.getuid() or item.st_uid != os.getuid() or \
            not stat.S_ISDIR(folder.st_mode) or not stat.S_ISSOCK(item.st_mode):
        raise ValueError("QEMU socket is not owned by this WSL user")
    return value


def transmit(path: str, frame: bytes, *, timeout: float = 4.0,
             connect=socket.socket) -> None:
    if not isinstance(frame, bytes) or not 64 <= len(frame) <= 1500 or \
            frame[:6] != bytes.fromhex("01005e0000fb") or frame[12:14] != b"\x08\x00":
        raise ValueError("invalid bounded guest Ethernet frame")
    with connect(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(timeout)
        channel.connect(path)
        channel.sendall(struct.pack("!I", len(frame)) + frame)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--send", action="store_true",
                        help="explicitly send one frame to an already-running QEMU inlet")
    args = parser.parse_args()
    try:
        if not args.send:
            raise ValueError("--send is required")
        path = validate_socket_path(args.socket)
        frame = sys.stdin.buffer.read(1501)
        transmit(path, frame)
        return 0
    except (OSError, ValueError) as exc:
        print(f"Controller inlet stopped: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
