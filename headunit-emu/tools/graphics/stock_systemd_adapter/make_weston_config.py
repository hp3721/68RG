"""Adapt only the physical display sections of stock A14 weston.ini for QEMU."""
from __future__ import annotations

import pathlib
import sys
import hashlib

STOCK_SHA256 = "22286a630430658a9e5cb6ad60d72625041ee563f58e4c77b1a3fd5a7726e4e2"


def adapt(source: str, keep_transmitter: bool = False) -> str:
    lines = source.splitlines(keepends=True)
    if sum(line.strip() == "backend=drm-backend.so" for line in lines) != 1:
        raise ValueError("expected one stock DRM backend line")
    if sum(line.strip() == "modules=transmitter.so" for line in lines) != 1:
        raise ValueError("expected one stock QNX transmitter line")
    if keep_transmitter:
        required = ("output-name=transmitter_1", "server-address=172.16.21.2",
                    "port=65005", "width=1600", "height=480")
        if any(sum(line.strip() == value for line in lines) != 1 for value in required):
            raise ValueError("stock remote output differs from A14")

    output: list[str] = []
    section = ""
    skipped: set[str] = set()
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
            if section == "[output]" or (section == "[remote-output]" and not keep_transmitter):
                skipped.add(section)
        if section == "[output]" or (section == "[remote-output]" and not keep_transmitter):
            continue
        if stripped == "backend=drm-backend.so":
            line = line.replace("drm-backend.so", "wayland-backend.so")
        elif stripped == "modules=transmitter.so" and not keep_transmitter:
            continue
        output.append(line)
    if skipped != ({"[output]"} if keep_transmitter else {"[output]", "[remote-output]"}):
        raise ValueError("stock display sections missing")
    return "".join(output)


if __name__ == "__main__":
    keep = len(sys.argv) == 4 and sys.argv[1] == "--keep-transmitter"
    if len(sys.argv) != (4 if keep else 3):
        raise SystemExit("usage: make_weston_config.py [--keep-transmitter] STOCK OUTPUT")
    source_path, output_path = sys.argv[2:] if keep else sys.argv[1:]
    stock_bytes = pathlib.Path(source_path).read_bytes()
    if keep and hashlib.sha256(stock_bytes).hexdigest() != STOCK_SHA256:
        raise SystemExit("stock A14 weston.ini hash mismatch")
    pathlib.Path(output_path).write_text(adapt(stock_bytes.decode("utf-8"), keep), encoding="utf-8")
