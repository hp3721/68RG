"""Derive a lab-only H.264 capture config from the pinned stock A14 config.

The generated file is mounted read-only in a disposable guest. It replaces
only the video sink line; the original firmware image is never changed.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re


STOCK_VIDEO = re.compile(
    r"(?m)^(gstreamer-video-pipeline[ \t]+)"
    r"h264parse ! mfxdecode live-mode=true ! "
    r"video/x-raw\(memory:DMABuf\),format=BGRA ! "
    r"waylandsink sync=false qos=false use-subsurface=false surface-id=5633"
    r"([ \t]*\r?\n?)$"
)
CAPTURE_PIPELINE = "h264parse ! filesink location=/run/output/carplay.264 sync=false"


def derive(stock: str) -> str:
    if stock.count("\x00") or len(stock) > 1_000_000:
        raise ValueError("stock config is invalid or oversized")
    matches = list(STOCK_VIDEO.finditer(stock))
    if len(matches) != 1:
        raise ValueError("expected one exact stock A14 video pipeline")
    match = matches[0]
    return stock[:match.start()] + match.group(1) + CAPTURE_PIPELINE + \
        match.group(2) + stock[match.end():]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source = args.stock.read_text(encoding="utf-8")
    derived = derive(source)
    with args.output.open("x", encoding="utf-8", newline="") as target:
        target.write(derived)
    print("GR86 lab video capture config prepared")


if __name__ == "__main__":
    main()
