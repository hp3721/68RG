"""One bounded WSL-loopback HTTP reply for an offline A14 controller-route proof."""

import json
import socket
import sys
import time
from pathlib import Path

REQUEST = b"GET /ctrl-int/1/connect HTTP/1.1\r\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def main():
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "--gateway"):
        raise ValueError("Expected port-file, result-file and optional gateway mode")
    port_file, result_file = map(Path, sys.argv[1:3])
    started = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 19703 if len(sys.argv) == 4 else 0))
        listener.listen(1)
        listener.settimeout(90)
        port_file.write_text(str(listener.getsockname()[1]) + "\n", encoding="ascii")
        with listener.accept()[0] as peer:
            print(f"GR86 HTTP fixture accepted at_s={time.monotonic()-started:.1f}", flush=True)
            peer.settimeout(45)
            request = bytearray()
            try:
                while b"\r\n\r\n" not in request and len(request) < 4096:
                    part = peer.recv(1024)
                    if not part:
                        break
                    request.extend(part)
            except socket.timeout:
                print(f"GR86 HTTP fixture timeout bytes={len(request)}", flush=True)
                raise
            if not bytes(request).startswith(REQUEST) or b"\r\n\r\n" not in request:
                raise RuntimeError("Factory controller GET did not match fixture route")
            peer.sendall(RESPONSE)
            print(f"GR86 HTTP fixture replied at_s={time.monotonic()-started:.1f}", flush=True)
    result_file.write_text(json.dumps({"request_line": REQUEST.decode("ascii").strip(),
                                       "response_status": 200, "fixture": True},
                                      indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
