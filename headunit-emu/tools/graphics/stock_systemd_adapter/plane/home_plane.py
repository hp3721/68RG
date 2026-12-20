"""Host side of the optional, one-way Linux QEMU display plane.

Create one file per boot in a private tmpfs directory in the paired namespace.
Keep the file and mapping alive until QEMU and its readers have exited.
"""

from __future__ import annotations

import mmap
import os
from pathlib import Path
import stat
import struct
from typing import NamedTuple


WIDTH, HEIGHT = 1600, 480
STRIDE = WIDTH * 4
BAR_BYTES = 4 * 1024 * 1024
IDENTITY = struct.pack("<8sIII4s", b"GR86PLN1", WIDTH, HEIGHT, STRIDE, b"BGRx")
PIXELS = 64
WORD = struct.Struct("<Q")
PPM_HEADER = b"P6\n1600 480\n255\n"


def prepare(path: Path) -> list[str]:
    """Create an exclusive backing file and return arguments for Linux QEMU."""
    path = path.absolute()
    if "," in str(path):
        raise ValueError("QEMU backing path must not contain commas")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o600)
    try:
        os.posix_fallocate(fd, 0, BAR_BYTES)
        if os.write(fd, IDENTITY) != len(IDENTITY):
            raise OSError("short write of plane identity")
    finally:
        os.close(fd)
    return [
        "-object", f"memory-backend-file,id=homeplane,size={BAR_BYTES},share=on,mem-path={path}",
        "-device", "ivshmem-plain,memdev=homeplane,bus=pci.0,addr=0x1b",
    ]


def open_reader(path: Path) -> mmap.mmap:
    """Map the host view read-only. Use as a context manager."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != BAR_BYTES:
            raise ValueError("expected one 4 MiB plane")
        if os.read(fd, len(IDENTITY)) != IDENTITY:
            raise ValueError("incompatible plane identity")
        return mmap.mmap(fd, BAR_BYTES, access=mmap.ACCESS_READ)
    finally:
        os.close(fd)


class Frame(NamedTuple):
    sequence: int
    guest_ns: int
    bgrx: bytes

    def ppm(self) -> bytes:
        """Return the same packed RGB layout as mini_compositor, without alpha."""
        rgb = bytearray(WIDTH * HEIGHT * 3)
        rgb[0::3], rgb[1::3], rgb[2::3] = self.bgrx[2::4], self.bgrx[1::4], self.bgrx[0::4]
        return PPM_HEADER + rgb


def snapshot(plane: mmap.mmap, previous: int = 0) -> Frame | None:
    """Poll once. Skip incomplete, unchanged or concurrently updated frames.

    This reader assumes the x86-64 host and aligned little-endian sequence
    stores used by home_plane.c. The immutable copy outlives the next write.
    """
    seq = WORD.unpack_from(plane, 24)[0]
    if not seq or seq & 1 or seq == previous:
        return None
    guest_ns = WORD.unpack_from(plane, 32)[0]
    data = plane[PIXELS:PIXELS + STRIDE * HEIGHT]
    if seq != WORD.unpack_from(plane, 24)[0]:
        return None
    return Frame(seq, guest_ns, data)


def classify_ppm(data: bytes) -> str:
    """Reject partial copies. Never infer AIR visibility from nonzero pixels."""
    if len(data) != len(PPM_HEADER) + WIDTH * HEIGHT * 3 or not data.startswith(PPM_HEADER):
        raise ValueError("expected one complete mini_compositor P6 frame")
    nonzero = WIDTH * HEIGHT * 3 - data.count(0, len(PPM_HEADER))
    if not nonzero:
        return "black"
    level = data[len(PPM_HEADER)]
    if nonzero == 27 and 1 <= level <= 8:
        row = bytes([level]) * 9
        if all(data.startswith(row, len(PPM_HEADER) + y * WIDTH * 3) for y in range(3)):
            return "checker_only"
    return "other_rgb"
