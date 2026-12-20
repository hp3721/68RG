"""Run the configured local development provider on private, connected streams.

The launcher sends Windows socket duplicates through a private subprocess
pipe. The service owns no listening port, guest disk or radio. No arguments,
output files or log streams contain any identity material.
"""
import os
from pathlib import Path
import socket
import sys
import threading


def main():
    if (sys.argv[1:] != ["--paired-boot"] or os.name != "nt" or
            os.environ.get("GR86_MERGED_PHONE") != "paired-iphone" or
            os.environ.get("GR86_AIRPLAY_EC") != "1"):
        return 2
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import local_pair_tcp

    channels = []
    stop = threading.Event()
    try:
        for _ in range(4):
            size = int.from_bytes(sys.stdin.buffer.read(2), "big")
            if not 1 <= size <= 4096:
                return 2
            info = sys.stdin.buffer.read(size)
            if len(info) != size:
                return 2
            channels.append(socket.fromshare(info))
        # EOF also retires the service if the supervisor disappears.
        def watch():
            try:
                os.read(sys.stdin.fileno(), 1)
            finally:
                stop.set()
        threading.Thread(target=watch, daemon=True).start()
        local_pair_tcp.serve_live(None, connected=channels, stop_event=stop, duration=420)
        return 0
    finally:
        for stream in channels:
            stream.close()


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        code = 1
    raise SystemExit(code)
