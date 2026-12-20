"""Persist a closed A14 headless stock USB run on this machine only.

QEMU can write only the fresh synthetic card built in container tmpfs.
The Windows supervisor publishes the local checkpoint after both guests
exit successfully. There is no interface to physical storage.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import struct

if __package__:
    from . import a14_update_restart as r
else:
    import a14_update_restart as r


CARD_PATH = Path("/run/gr86-qnx/update-card.img")
DSP_PATH = CARD_PATH.with_name("dsp-flash.img")
DSP_INPUT = Path("/opt/data/restart-dsp.img")
DSP_LEN = 186064
# A14 U.S. LOADING_ADP.KWI after its 340-byte header, independently
# verified by a14_dsp_reference.py. No package bytes are supplied here.
DSP_DIGEST = "6f1a4f189daae5571e26babfc935e5636b905cf79070efe3a1f93743a4b1c84e"


def blocks(card):
    card.seek(0)
    for _ in range(r.CARD // r.CHUNK):
        data = card.read(r.CHUNK)
        r.require(len(data) == r.CHUNK, "Incomplete private card")
        yield data
    r.require(not card.read(1))


def baseline(card, sha):
    """Take fingerprints before applying any earlier run's changes."""
    r.require(r._valid_digest(sha))
    return bytes.fromhex(sha), tuple(hashlib.sha256(b).digest() for b in blocks(card))


def encode(card, reference, out):
    """Build a cumulative checkpoint relative to the pristine expanded card."""
    base, fingerprints = reference
    r.require(len(base) == 32 and len(fingerprints) * r.CHUNK == r.CARD)
    out.write(r.EXPANDED + base)
    previous = 0
    for i, data in enumerate(blocks(card)):
        if hashlib.sha256(data).digest() == fingerprints[i]:
            continue
        start = i * r.CHUNK
        r.extent(start, r.CHUNK, previous, True)
        r.require(out.tell() + 8 + r.CHUNK <= r.MAX, "Private checkpoint exceeds limit")
        out.write(struct.pack("<II", start, r.CHUNK))
        r.require(out.write(data) == r.CHUNK)
        previous = start + r.CHUNK
    r.require(previous, "No QNX changes to save")


def flash_bytes(path):
    """Only the fully programmed original A14 region plus erased tail."""
    r.file_info(path, r.MIB)
    data = path.read_bytes()
    r.require(len(data) == r.MIB
              and hashlib.sha256(data[:DSP_LEN]).hexdigest() == DSP_DIGEST
              and data[DSP_LEN:] == b"\xff" * (r.MIB - DSP_LEN),
              "Unverified or incomplete DSP image")
    return data


def begin(card, dsp):
    # Called only after the launcher checks the tmpfs mount and constructs
    # the expanded card from the pinned stock inputs.
    r.require(card == CARD_PATH)
    r.file_info(card, r.CARD)
    if dsp:
        reload = DSP_INPUT.exists()
        data = flash_bytes(DSP_INPUT) if reload else b"\xff" * r.MIB
        with DSP_PATH.open("xb") as out:
            r.require(out.write(data) == len(data))
        print("GR86_DSP_BACKING=" + ("restored" if reload else "blank"), flush=True)
    card.chmod(0o600)


def close_card(card, reference, run, dsp):
    r.require(card == CARD_PATH and run.parent == Path("/opt/out")
              and re.fullmatch(r"qnx-linux-vmvga\.[a-z0-9_]{8}", run.name))
    r.file_info(card, r.CARD)
    if dsp:
        with (run / "dsp-flash.img").open("xb") as out:
            r.require(out.write(flash_bytes(DSP_PATH)) == r.MIB)
    with card.open("rb") as src, (run / "qnx.delta").open("xb") as out:
        encode(src, reference, out)
        print(f"GR86_CLOSED_UPDATE bytes={out.tell()} dsp={int(dsp)}", flush=True)


def finish(run, linux, dsp):
    """Published metadata is the last operation, never an in-progress marker."""
    r.require(run.parent == r.ROOT / "tmp/qnx-linux-vmvga-runs"
              and run.resolve(strict=True) == run
              and re.fullmatch(r"qnx-linux-vmvga\.[a-z0-9_]{8}", run.name))
    tag = run.name.split(".")[-1]
    r.require(r.linux_folder(linux.name) == linux)
    exit_file = run / "linux-qemu-exit.txt"
    r.require(r.file_info(exit_file) <= 16 and exit_file.read_text().strip() == "0")
    delta = run / "qnx.delta"
    r.require(r.file_info(delta) <= r.MAX)
    sha = r.digest(delta)
    r._validated_delta(delta, sha, expanded=True)
    info = {"linux": linux.name, "session": tag, "delta": sha}
    for name, size in r.LINUX.items():
        r.file_info(linux / name, size)
        info[name] = r.digest(linux / name)
    if dsp:
        data = flash_bytes(run / "dsp-flash.img")
        info["dsp"] = hashlib.sha256(data).hexdigest()
    folder = r.ROOT / "tmp" / ("a14-saved-update." + tag)
    folder.mkdir(mode=0o700)
    r.require(r.saved_location(tag) == folder)
    for name in (["qnx.delta", "dsp-flash.img"] if dsp else ["qnx.delta"]):
        os.rename(run / name, folder / name)
    with r._publish_new(folder / "checkpoint.json") as out:
        out.write(json.dumps(info, sort_keys=True).encode("ascii"))
    print(f"GR86_UPDATE_CHECKPOINT={tag} dsp={int(dsp)}", flush=True)
