"""Make an A14 emulator-only CarPlay config using software H.264 decode."""

from __future__ import annotations

import argparse
from hashlib import sha256
from pathlib import Path

from prepare_capture_config import STOCK_VIDEO


STOCK_SHA256 = "043cfd6ca1f3be0abfc6b83d03a4fbacb3b6d2eb95ed4aa24d6aad9d83a19729"
SOFTWARE_PIPELINE = (
    "h264parse ! avdec_h264 ! videoconvert ! video/x-raw,format=BGRA ! "
    "waylandsink sync=false qos=false use-subsurface=false surface-id=5633"
)


def derive(stock: bytes) -> bytes:
    if sha256(stock).hexdigest() != STOCK_SHA256:
        raise ValueError("expected the exact stock A14 CarPlay config")
    source = stock.decode("ascii")
    matches = list(STOCK_VIDEO.finditer(source))
    if len(matches) != 1:
        raise ValueError("expected one exact stock A14 video pipeline")
    match = matches[0]
    derived = (
        source[:match.start()]
        + match.group(1)
        + SOFTWARE_PIPELINE
        + match.group(2)
        + source[match.end():]
    ).encode("ascii")
    if len(derived.splitlines()) != len(stock.splitlines()):
        raise ValueError("the derived config changed the line count")
    return derived


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with args.output.open("xb") as target:
        target.write(derive(args.stock.read_bytes()))
    print("GR86 A14 emulator-only software video config prepared")


if __name__ == "__main__":
    main()
