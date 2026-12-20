"""Rebuild the portable GR86 lab's synthetic 1 GiB QNX eMMC, offline.

The only payload inputs are the local clean A14 QNX root and bank-1 selector.
All partition records, directory entries and allocation trees are generated.
No prior VM run, process logs, guest data or original disk IDs are inputs.

The QNX6 tree layout is documented in Linux Documentation/filesystems/qnx6.rst
and include/linux/qnx6_fs.h. This writer only describes the four fixed 64 MiB
emulator volumes. It does not accept physical devices or general filesystems.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
from typing import BinaryIO
import uuid

if __package__:
    from . import prepare_qnx_update_card as update
else:
    import prepare_qnx_update_card as update


MIB = 1 << 20
SECTOR = 512
BLOCK = 4096
ROOT = Path(__file__).resolve().parent.parent.parent
ROOT_IMAGE = ROOT / "tmp/a14/QNX_rfs.img"
SELECTOR = ROOT / "tmp/a14/NAVIHVOS_mount_qnxrootfs_1.sh.bin"
ROOT_SHA256 = "dcbd57be3ff5776166e5d52164395faa7a954ad900eb8de8cfb9932bcf7f3e66"
SIZE = 1024 * MIB
EPOCH = 946684800  # Fixed 2000-01-01 UTC for all synthetic filesystem dates.
UNUSED = 0xffffffff


def _id(role: str) -> bytes:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"urn:gr86:emulator:a14:base-v1:{role}").bytes


def _chs(sector: int) -> bytes:
    # Match the 4-head, 32-sector geometry used for this synthetic fixture.
    cylinder, remainder = divmod(min(sector, 1024 * 128 - 1), 128)
    head, index = divmod(remainder, 32)
    return bytes((head, (index + 1) | ((cylinder >> 8) << 6), cylinder & 255))


def _entry(kind: int, start: int, end: int, relative: int = 0) -> bytes:
    lo, hi = start // SECTOR, end // SECTOR
    return struct.pack("<B3sB3sII", 0, _chs(lo), kind, _chs(hi - 1), lo - relative // SECTOR, hi - lo)


def _layout(dst: BinaryIO) -> None:
    extended = 68 * MIB
    mbr = bytearray(SECTOR)
    mbr[440:444] = _id("disk")[:4]
    mbr[446:510] = b"".join((
        _entry(0x83, MIB, 2 * MIB),
        _entry(0x83, 2 * MIB, 3 * MIB),
        _entry(0x0f, extended, SIZE - MIB),
        _entry(0x83, 3 * MIB, 4 * MIB),
    ))
    mbr[510:] = b"\x55\xaa"
    update._write(dst, 0, mbr)
    parts = [(offset * MIB, (offset + size) * MIB) for offset, size in update.OLD_PARTS]
    for index, (start, end) in enumerate(parts):
        sector = extended if index == 0 else start - 65536
        table = bytearray(SECTOR)
        table[446:462] = _entry(0xb3, start, end, sector)
        if index + 1 < len(parts):
            next_start, next_end = parts[index + 1]
            table[462:478] = _entry(0x05, next_start - 65536, next_end, extended)
        table[510:] = b"\x55\xaa"
        update._write(dst, sector, table)


def _node(size: int, pointer: int = UNUSED, indirect: int = 0) -> bytes:
    return struct.pack("<Q16IBB6x", size, pointer, *([UNUSED] * 15), indirect, 1)


def _superblock(role: str, generation: int, with_selector: bool) -> bytes:
    second = generation == 2
    block = bytearray(SECTOR)
    struct.pack_into("<IIQIIIHH16s6I", block, 0,
                     0x68191122, 0, generation, EPOCH, EPOCH, 0x300, 4, 3, _id(role),
                     BLOCK, 2048, 2046 - second, 16380, 16245 - (second and with_selector), 1)
    first = 66 if second else 0
    block[72:472] = b"".join((
        _node(2048 * 128, first + 1, 1), _node(2048, first),
        _node(0), _node(0), _node(BLOCK, 134),
    ))
    struct.pack_into("<I", block, 4, update._crc(block[8:]))
    return bytes(block)


def _inode(mode: int, links: int, size: int, data: int) -> bytes:
    directory = bool(mode & 0o40000)
    return struct.pack("<QII4IHH16IBB26x", size, 0, 0, *([EPOCH] * 4),
                       mode, links, data, *([UNUSED] * 15), 0, 1 if directory else 3)


def _volume(dst: BinaryIO, start_mib: int, role: str, header: bytes,
            selector: bytes = b"", marker: bool = False) -> None:
    start = start_mib * MIB

    def block(number: int, data: bytes) -> None:
        update._require(0 <= number < 16380 and len(data) <= BLOCK, "bad QNX6 extent")
        update._write(dst, start + (number + 3) * BLOCK, data)

    # The local root's common QNX6 reserved area contains the format stub.
    # A synthetic scratch volume has its own start sector and backup-super LBA.
    boot = bytearray(header)
    struct.pack_into("<I", boot, 4, start // SECTOR)
    struct.pack_into("<I", boot, 12, 64 * MIB // SECTOR - 8)
    update._write(dst, start, boot)
    primary = _superblock(role, 1, False)
    update._write(dst, start + 8192, primary)
    update._write(dst, start + 64 * MIB - BLOCK, primary)

    # System blocks 0..131 reserve both snapshots. The initial directory,
    # .boot directory and allocation-group descriptor use 132, 133 and 134.
    bitmap = bytearray(BLOCK)
    bitmap[:16] = b"\xff" * 16
    bitmap[16] = 0x7f
    bitmap[2047] = 0xf0
    bitmap[2048:] = b"\xff" * 2048
    block(0, bitmap)
    indirect = bytearray(b"\xff" * BLOCK)
    struct.pack_into("<64I", indirect, 0, *range(2, 66))
    block(1, indirect)
    boot_inode = _inode(0o40700, 2, BLOCK, 133)
    block(2, _inode(0o40775, 3, BLOCK, 132) + boot_inode)
    root = update._dirent(1, b".") + update._dirent(1, b"..") + update._dirent(2, b".boot")
    block(132, root)
    block(133, update._dirent(2, b".") + update._dirent(1, b".."))
    block(134, bytes(511) + b"\x01")
    if not selector and not marker:
        return

    # The boot volume contains one selector. Data contains only the original
    # empty emulator staging marker. Neither PDM nor log has guest contents.
    name = update.GENERIC if selector else b"gr86-scratch-ready"
    if selector:
        block(135, selector)
    bitmap[16] = 0xef if selector else 0x6f
    bitmap[2047] = 0xf8
    block(66, bitmap)
    struct.pack_into("<I", indirect, 0, 68)
    block(67, indirect)
    record = _inode(0o100777 if selector else 0o100666, 1, len(selector), 135 if selector else UNUSED)
    block(68, _inode(0o40775, 3, BLOCK, 16379) + boot_inode + record)
    block(16379, root + update._dirent(3, name))
    update._write(dst, start + 64 * MIB - BLOCK, _superblock(role, 2, bool(selector)))


def _synthesize(root_image: Path, selector1: Path, dst: BinaryIO) -> None:
    update._require(dst.seek(0, os.SEEK_END) == 0, "card output must be new")
    update._regular(root_image, 600 * MIB)
    selector = update._selector(selector1, update.SELECTOR1_SHA256)
    with root_image.open("rb") as src:
        update._require(update._digest(src) == ROOT_SHA256, "wrong A14 QNX root image")
        header = update._read(src, 0, 8192)
        dst.truncate(SIZE)
        _layout(dst)
        _volume(dst, 69, "boot", header, selector=selector)
        _volume(dst, 739, "data", header, marker=True)
        _volume(dst, 804, "pdm", header)
        _volume(dst, 869, "log", header)
        # Copy only occupied blocks into the sparse p7 allocation. No source
        # bytes are packaged in the Python module.
        zeros = bytes(BLOCK)
        for mb in range(600):
            data = update._read(src, mb * MIB, MIB)
            start = None
            for offset in range(0, MIB + BLOCK, BLOCK):
                if offset < MIB and data[offset:offset + BLOCK] != zeros:
                    if start is None:
                        start = offset
                elif start is not None:
                    update._write(dst, (136 + mb) * MIB + start, data[start:offset])
                    start = None
    update._partitions(dst, update.OLD_PARTS)


def _build(root_image: Path, selector1: Path, dst: BinaryIO) -> dict:
    _synthesize(root_image, selector1, dst)
    digest = update._digest(dst)
    update._require(digest == update.PORTABLE_SOURCE_SHA256, "unexpected synthetic base card")
    return {"card_bytes": SIZE, "sha256": digest}


def _allowed_output(output: Path) -> Path:
    output = output.absolute()
    directory = output.parent
    if directory == update.RAM_STORE:
        update._require(output.suffix == ".img" and directory.resolve(strict=True) == directory,
                        "use a fresh image in the paired RAM store")
        rows = (line.split() for line in Path("/proc/self/mounts").read_text().splitlines())
        update._require(any(row[1:3] == [str(directory), "tmpfs"] for row in rows),
                        "paired QNX RAM store is not tmpfs")
        return output
    runs = ROOT / "tmp/qnx-linux-vmvga-runs"
    update._require(output.name == "card.img" and directory.parent == runs
                    and bool(re.fullmatch(r"input-[0-9a-f]{32}", directory.name))
                    and directory.resolve() == directory, "unexpected GR86 base card path")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    update._require(directory.resolve(strict=True) == directory, "unexpected redirected card directory")
    return output


def _sparse_file(stream: BinaryIO) -> None:
    # Linux files preserve holes automatically. Mark a new NTFS file sparse
    # before extending its logical length on Windows.
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        import msvcrt
        returned = wintypes.DWORD()
        handle = wintypes.HANDLE(msvcrt.get_osfhandle(stream.fileno()))
        control = ctypes.WinDLL("kernel32", use_last_error=True).DeviceIoControl
        if not control(handle, 0x000900C4, None, 0, None, 0, ctypes.byref(returned), None):
            raise ctypes.WinError(ctypes.get_last_error())


def build_card(root_image: Path, selector1: Path, output: Path) -> dict:
    """Create one new base image in a private lab input directory or tmpfs."""
    output = _allowed_output(output)
    stream = output.open("x+b")
    try:
        with stream:
            _sparse_file(stream)
            return _build(root_image, selector1, stream)
    except BaseException:
        output.unlink(missing_ok=True)
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root-image", type=Path, default=ROOT_IMAGE)
    parser.add_argument("--selector1", type=Path, default=SELECTOR)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="new tmp/qnx-linux-vmvga-runs/input-<32hex>/card.img")
    mode.add_argument("--check", action="store_true", help="Linux memory-only reconstruction")
    args = parser.parse_args()
    if args.check:
        if not hasattr(os, "memfd_create"):
            parser.error("run --check under Linux or WSL")
        with os.fdopen(os.memfd_create("gr86-base-check"), "w+b") as stream:
            result = _build(args.root_image, args.selector1, stream)
    else:
        result = build_card(args.root_image, args.selector1, args.output)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
