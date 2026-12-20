"""Record independently reviewed QEMU build hashes for this machine only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
QNX = "tmp/gr86-emmc-batch/pc-vtd-spi/qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-batch-classified-handshake-irq-madt-pc-vtd-spi"
WINDOWS = "tools/qemu-win/runtime/qemu-system-x86_64.exe"
PIN = ROOT / "tmp/a14-home/runtime.local.json"


def verified(name, expected, magic):
    f = ROOT / name
    if f.resolve(strict=True) != f or not f.is_file():
        raise ValueError(f"Unusable build path: {name}")
    if not re.fullmatch("[0-9a-fA-F]{64}", expected):
        raise ValueError("Supply the SHA-256 printed after your verified build")
    with f.open("rb") as src:
        if src.read(len(magic)) != magic:
            raise ValueError(f"Unexpected executable format: {name}")
        src.seek(0)
        h = hashlib.sha256()
        for block in iter(lambda: src.read(4 << 20), b""):
            h.update(block)
        digest = h.hexdigest()
    if digest != expected.lower():
        raise ValueError(f"Build differs from the supplied SHA-256: {name}")
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qnx-sha256", required=True)
    parser.add_argument("--windows-sha256", required=True)
    args = parser.parse_args()
    if os.path.lexists(ROOT / "tmp/qemu_slot.lock") or PIN.resolve() != PIN:
        parser.error("Check the emulator reservation and the local paths")
    record = {
        "qnx": verified(QNX, args.qnx_sha256, b"\x7fELF\x02\x01"),
        "windows": verified(WINDOWS, args.windows_sha256, b"MZ"),
    }
    PIN.parent.mkdir(parents=True, exist_ok=True)
    if not PIN.exists():
        with PIN.open("x", encoding="ascii") as dst:
            json.dump(record, dst, sort_keys=True)
    if json.loads(PIN.read_text("ascii")) != record:
        parser.error("Previous runtime pins differ. Archive the old pin and review the new binaries first.")
    print("Both QEMU rebuilds match the supplied digests. The portable manifest is unchanged.")


if __name__ == "__main__":
    main()
