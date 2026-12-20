"""Build the same card sources for the isolated Linux and Windows QEMU.

The inputs are QEMU 11.1.1. Only apply this to a private source export.
The Windows entry point never edits the provenance tree or an installed QEMU.
"""

from hashlib import sha256
from pathlib import Path
import argparse
import re


LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[2]
BASE = {
    "sd.c": "766d98837ade76862ede71435777c8db46cfd62babc4f8b0b6e2c238502593c7",
    "sdhci.c": "5b2cc5c6ee0fda2cb4189e375df1143269d15a759e3b706278b397b57ffb88ba",
    "meson.build": "2a63186b1c321e152e383d291fa281abed458115459f5d432904cfe1fbf55792",
}


def one(source, before, after):
    if source.count(before) != 1:
        raise ValueError("unexpected QEMU insertion point")
    return source.replace(before, after)


def with_card(sd, sdhci):
    """Return the changed files. QEMU owns the PCI slot and interrupt masks."""
    for name, data in (("sd.c", sd), ("sdhci.c", sdhci)):
        if sha256(data).hexdigest() != BASE[name]:
            raise ValueError(f"expected unmodified QEMU 11.1.1 {name}")
    inputs = {}
    for name in ("card.c", "card.h", "qemu_card.inc", "qemu_irq.inc"):
        path = LAB / name
        if path.resolve() != path:
            raise ValueError("redirected card source")
        inputs[name] = path.read_bytes()
        if not inputs[name].strip() or b"\0" in inputs[name]:
            raise ValueError("invalid card source")
    inputs["sd.c"] = sd + b"\n" + inputs.pop("qemu_card.inc") + b"\n"
    start = b"static bool sdhci_update_irq(SDHCIState *s)\n{\n"
    inputs["sdhci.c"] = one(
        sdhci, start + b"    bool pending = sdhci_slotint(s);",
        b'#include "qemu_irq.inc"\n\n' + start +
        b"    bool pending;\n\n    gr86_lab_update_irq(s);\n"
        b"    pending = sdhci_slotint(s);",
    )
    return inputs


def apply_windows(work):
    if not re.fullmatch(r"tmp/qw\.[a-z0-9_]{8}", work):
        raise ValueError("expected private Windows build directory")
    parent = ROOT / work
    dest = parent / "source/hw/sd"
    if dest.resolve(strict=True) != dest or (parent / "source/.git").exists():
        raise ValueError("expected a private source export")
    # Keep a pristine copy here to support fast incremental relinks.
    original = parent / "stock-sd"
    original.mkdir(exist_ok=True)
    if original.resolve() != original:
        raise ValueError("unexpected original-source path")
    files = {}
    for name, digest in BASE.items():
        path = original / name
        if not path.exists():
            data = (dest / name).read_bytes()
            if sha256(data).hexdigest() != digest:
                raise ValueError(f"unexpected initial {name}")
            with path.open("xb") as out:
                out.write(data)
        data = path.read_bytes()
        if sha256(data).hexdigest() != digest:
            raise ValueError(f"unexpected local {name} backup")
        files[name] = data
    result = with_card(files["sd.c"], files["sdhci.c"])
    result["meson.build"] = one(files["meson.build"], b"files('sd.c', 'core.c')",
                                b"files('sd.c', 'core.c', 'card.c')")
    for name, data in result.items():
        path = dest / name
        if path.resolve() != path or (path.exists() and path.stat().st_nlink != 1):
            raise ValueError("redirected output")
        if not path.exists() or path.read_bytes() != data:
            path.write_bytes(data)
            print("updated", name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work")
    apply_windows(parser.parse_args().work)
