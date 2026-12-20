"""Validate the private QNX VMware data module against A14's eight roles."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_profile(so):
    """Read only exported data from the newly linked emulator profile."""
    data = so.read_bytes()
    require(data[:6] == b"\x7fELF\x02\x01" and unpack_from("<H", data, 18)[0] == 62,
            "expected x86-64 shared library")
    phoff = unpack_from("<Q", data, 32)[0]
    entsize, count = unpack_from("<HH", data, 54)
    segs = [unpack_from("<IIQQQQQQ", data, phoff + i * entsize) for i in range(count)]
    dynamic = subprocess.check_output(["readelf", "-W", "-d", so], text=True)
    require("(SONAME)" in dynamic and "[libPBM_Manifest.so.1]" in dynamic,
            "incorrect board module SONAME")
    symbols = subprocess.check_output(["readelf", "-W", "--dyn-syms", so], text=True)
    result = {}
    for line in symbols.splitlines():
        cols = line.split()
        if len(cols) != 8 or cols[3:6] != ["OBJECT", "GLOBAL", "DEFAULT"]:
            continue
        address, length, name = int(cols[1], 16), int(cols[2]), cols[7]
        for typ, flags, offset, vaddr, _, filesz, _, _ in segs:
            if typ == 1 and vaddr <= address and address + length <= vaddr + filesz:
                index = offset + address - vaddr
                result[name] = data[index:index + length]
                if name == "manifestArray":
                    require(flags & 2, "the runtime PID fields must remain writable")
                break
    return result


def verify(so, native_names=False):
    stock = Path("tmp/a14/disassembly/16684-libPBM_Manifest.so-75e01a0fee.elf").read_bytes()
    require(sha256(stock).hexdigest() ==
            "75e01a0fee935497427d3194a3566d9615b90dd7d5bfa51c38153bf3bedcf859",
            "unexpected reference board or release")
    fields = read_profile(so)
    for name, start, size in [
            ("restorationInterval", 0x840, 4), ("restorationCount", 0x844, 4),
            ("monitorPoll", 0x848, 4), ("monitorLimit", 0x84c, 4),
            ("monitorInterval", 0x850, 16), ("manifestSize", 0x860, 4)]:
        require(fields.get(name) == stock[start:start + size], "wrong value for " + name)
    require(fields["manifestType"].startswith(b"GR86 A14 emulator board"),
            "missing board identifier")
    expected = bytearray(stock[0x1020:0x20e0])
    overrides = [(0, b"gpu_drv"),
                 (3, b"gpuhighpri1 -c /dev/shmem/loaderfat/vmware/graphics-dual.conf")]
    if not native_names:
        overrides.append((4, b"/usr/local/base/usr/bin/gpuhighpri3"))
    for row, command in overrides:
        start = row * 536
        expected[start:start + 512] = command.ljust(512, b"\0")
    require(fields["manifestArray"] == expected, "unexpected process or timing change")
    print(f"VMware board verified: 8 roles, {len(overrides)} GPU path changes, original deadlines")


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[2:] not in ([], ["--native-names"]):
        raise SystemExit("usage: check_pbm_board.py BOARD [--native-names]")
    verify(Path(sys.argv[1]), len(sys.argv) == 3)
