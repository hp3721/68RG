"""Cold restart of a closed, isolated A14 USB bench.

Only the synthetic QNX card, Linux data and PDM disks and optional DSP
flash of the isolated bench participate.
This does not make a vehicle backup. The checkpoint belongs to its machine
and must stay in tmp. No guest pathname or updater state is interpreted.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile


# The isolated container mounts only this module at /opt for restore().
ROOT = Path(__file__).resolve().parent.parent.parent
MIB = 1 << 20
CHUNK = 65536
MAX = 128 * MIB
CARD = 2048 * MIB
RANGES = ((69, 64), (1338, 64), (1403, 64), (1468, 64), (1545, 64))
LINUX = {"vdd.img": 512 * MIB, "vde.img": 64 * MIB}
MAGIC = b"GR86-R1\0"
# Expanded p6 displaces all subsequent partitions by 63 MiB. Never
# reinterpret R1 offsets in the expanded image or allow either root.
EXPANDED = b"GR86-R2\0"
BACK_RANGES = (RANGES[0], (134, 64)) + tuple((m + 63, n) for m, n in RANGES[1:])


def require(condition, message="Invalid local A14 restart state"):
    if not condition:
        raise ValueError(message)


def file_info(path, size=None):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1 and (size is None or info.st_size == size),
            "Unrecognized local image")
    return info.st_size


def _stream_digest(src):
    h = hashlib.sha256()
    while buf := src.read(4 * MIB):
        h.update(buf)
    return h.hexdigest()


def digest(path):
    with path.open("rb") as src:
        return _stream_digest(src)


def _valid_digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def saved_location(tag):
    require(isinstance(tag, str) and re.fullmatch("[a-z0-9_]{8}", tag))
    folder = ROOT / "tmp" / ("a14-saved-update." + tag)
    require(folder.resolve(strict=True) == folder and folder.is_dir())
    return folder


def linux_folder(name):
    require(isinstance(name, str) and re.fullmatch(r"stock-linux-pair\.[A-Za-z0-9]{8}", name))
    path = ROOT / "tmp" / name
    require(path.resolve(strict=True) == path and path.is_dir())
    return path


def extent(start, length, previous, expanded=False):
    ranges = BACK_RANGES if expanded else RANGES
    require(type(start) is int and type(length) is int and start >= previous and length > 0
            and not start % CHUNK and not length % CHUNK
            and any(m * MIB <= start and start + length <= (m + n) * MIB for m, n in ranges),
            "Unexpected offset in synthetic card snapshot")


@contextmanager
def _publish_new(dst):
    """Keep the final name absent until all checks and the close succeed."""
    require(dst.parent.resolve(strict=True) == dst.parent)
    if os.path.lexists(dst):
        raise FileExistsError("Checkpoint file already exists")
    out = tempfile.NamedTemporaryFile(dir=dst.parent, prefix=f".{dst.name}.",
                                      suffix=".partial", delete=False)
    pending = Path(out.name)
    try:
        with out:
            yield out
            out.flush()
            os.fsync(out.fileno())
        # Same filesystem, atomic publication with the original "x"
        # semantics. A competing writer's checkpoint cannot be replaced.
        os.link(pending, dst)
    finally:
        pending.unlink(missing_ok=True)


def _write_delta(image, decoded, rows, dst, base_digest):
    require(_valid_digest(base_digest))
    previous = 0
    with _publish_new(dst) as out:
        out.write(MAGIC + bytes.fromhex(base_digest))
        for row in rows:
            if not row["present"]:
                continue
            start, length = row["start"], row["length"]
            extent(start, length, previous)
            require(row["depth"] == 0 and row["data"] and "offset" in row)
            require(out.tell() + 8 + length <= MAX)
            previous = start + length
            image.seek(row["offset"])
            decoded.seek(start)
            out.write(struct.pack("<II", start, length))
            remaining = length
            while remaining:
                count = min(remaining, 4 * MIB)
                data = decoded.read(count)
                require(len(data) == count and data == image.read(count))
                require(out.write(data) == count)
                remaining -= count
        require(previous)


def make_delta(src, dst, base_digest):
    """Import the standalone anonymous QEMU snapshot after QEMU closes it.

    qemu-img does the format parsing. Confirm each raw range against its
    logical readback before storing the range. Never open a backing chain.
    """
    size = file_info(src)
    require(104 <= size <= MAX)
    with ExitStack() as opened:
        raw = opened.enter_context(src.open("rb"))
        header = raw.read(104)
        require(len(header) == 104
                and struct.unpack_from(">4sIQIIQ", header) == (b"QFI\xfb", 3, 0, 0, 16, CARD))
        require(not any(header[72:80]), "Unsupported QCOW2 features or dirty file")
        image = opened.enter_context(os.fdopen(os.memfd_create("gr86-closed"), "w+b"))
        decoded = opened.enter_context(os.fdopen(os.memfd_create("gr86-decoded"), "w+b"))
        image.write(header)
        remaining = size - len(header)
        while remaining:
            data = raw.read(min(remaining, 4 * MIB))
            require(data and image.write(data) == len(data))
            remaining -= len(data)
        require(not raw.read(1))
        image.flush()
        decoded.truncate(CARD)
        args = dict(pass_fds=(image.fileno(), decoded.fileno()), timeout=60, check=True,
                    stdin=subprocess.DEVNULL, capture_output=True)
        name = f"/proc/self/fd/{image.fileno()}"
        subprocess.run(["qemu-img", "check", "-f", "qcow2", name], **args)
        mapping = subprocess.run(["qemu-img", "map", "-f", "qcow2", "--output=json", name], **args)
        subprocess.run(["qemu-img", "convert", "-q", "-n", "--target-is-zero", "-f", "qcow2",
                        "-O", "raw", name, f"/proc/self/fd/{decoded.fileno()}"], **args)
        _write_delta(image, decoded, json.loads(mapping.stdout), dst, base_digest)


def _validated_delta(delta, expected, base_digest=None, *, expanded=None):
    """Index every extent in one immutable snapshot before applying any of it."""
    require(_valid_digest(expected))
    size = file_info(delta)
    pos = len(MAGIC) + 32
    require(pos < size <= MAX)
    with delta.open("rb") as src:
        data = memoryview(src.read(size))
        require(len(data) == size and not src.read(1))
    require(hashlib.sha256(data).hexdigest() == expected, "Checkpoint digest mismatch")
    version = bytes(data[:len(MAGIC)])
    require(version in (MAGIC, EXPANDED))
    if expanded is not None:
        require(expanded == (version == EXPANDED), "Checkpoint geometry mismatch")
    if base_digest is not None:
        require(isinstance(base_digest, str) and re.fullmatch("[0-9a-fA-F]{64}", base_digest)
                and data[len(MAGIC):pos] == bytes.fromhex(base_digest),
                "This checkpoint belongs to a different synthetic disk")
    previous = 0
    writes = []
    while pos < len(data):
        require(pos + 8 <= len(data))
        start, length = struct.unpack_from("<II", data, pos)
        extent(start, length, previous, version == EXPANDED)
        previous = start + length
        pos += 8
        require(pos + length <= len(data))
        writes.append((start, data[pos:pos + length]))
        pos += length
    return writes


def restore(card, base_digest, delta, expected, *, expanded=False):
    """Apply only verified disk writes to a newly constructed RAM fixture."""
    require(base_digest is not None)
    writes = _validated_delta(delta, expected, base_digest, expanded=expanded)
    require(card.seek(0, os.SEEK_END) == CARD)
    for start, data in writes:
        card.seek(start)
        require(card.write(data) == len(data))
    return True


def prepare(tag, disks, base_digest):
    require(_valid_digest(base_digest))
    folder = saved_location(tag)
    run = ROOT / "tmp/qnx-linux-vmvga-runs" / ("qnx-linux-vmvga." + tag)
    require(file_info(run / "linux-qemu-exit.txt") <= 16
            and (run / "linux-qemu-exit.txt").read_text().strip() == "0", "Linux did not close cleanly")
    linux = linux_folder(disks)
    info = {"linux": disks, "session": tag}
    for name, size in LINUX.items():
        file_info(linux / name, size)
        info[name] = digest(linux / name)
    delta = folder / "qnx.delta"
    meta = folder / "checkpoint.json"
    created = None
    try:
        with _publish_new(meta) as out:
            make_delta(folder / "hv-closed.qcow2", delta, base_digest)
            created = delta.lstat()
            info["delta"] = digest(delta)
            out.write(json.dumps(info, sort_keys=True).encode("ascii"))
    except BaseException:
        # Do not strand this invocation's delta if writing the manifest fails.
        # Never remove a pre-existing or concurrently replaced checkpoint.
        if (created is not None and not os.path.lexists(meta) and os.path.lexists(delta)
                and os.path.samestat(created, delta.lstat())):
            delta.unlink()
        raise


def stage(tag, fresh):
    folder = saved_location(tag)
    meta = folder / "checkpoint.json"
    require(file_info(meta) <= 1024)
    info = json.loads(meta.read_bytes())
    require(isinstance(info, dict) and info.get("session") == tag
            and _valid_digest(info.get("delta")))
    old, new = linux_folder(info.get("linux")), linux_folder(fresh)
    require(old != new and not os.path.lexists(new / "whpx-owner"), "Expected a new disk set")
    delta = folder / "qnx.delta"
    _validated_delta(delta, info["delta"])
    flash = folder / "dsp-flash.img"
    if "dsp" in info or os.path.lexists(flash):
        require(_valid_digest(info.get("dsp")))
        file_info(flash, MIB)
        require(digest(flash) == info["dsp"], "Saved DSP flash changed")
    with ExitStack() as opened:
        disks = []
        for name, size in LINUX.items():
            src, dst = old / name, new / name
            file_info(src, size)
            file_info(dst, size)
            require(not src.samefile(dst) and _valid_digest(info.get(name)))
            before = opened.enter_context(src.open("rb"))
            require(_stream_digest(before) == info[name], "Disk contents have changed since shutdown")
            before.seek(0)
            disks.append((before, dst, size, info[name]))
        # Keep the verified originals open. Check write access to the whole
        # fresh set before truncating anything, then retain sparse zero areas.
        targets = [opened.enter_context(dst.open("r+b")) for _, dst, _, _ in disks]
        require(not os.path.lexists(new / "whpx-owner"), "Expected a new disk set")
        empty = bytes(MIB)
        for (before, _, size, expected), after in zip(disks, targets):
            after.truncate(0)
            after.truncate(size)
            for pos in range(0, size, MIB):
                block = before.read(MIB)
                require(len(block) == MIB)
                if block != empty:
                    after.seek(pos)
                    require(after.write(block) == MIB)
            after.seek(0)
            require(_stream_digest(after) == expected, "Staged disk digest mismatch")
    return info["delta"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("disks")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--import-closed", metavar="BASE_SHA256")
    mode.add_argument("--stage", action="store_true")
    args = parser.parse_args()
    if args.stage:
        print(stage(args.tag, args.disks))
    else:
        prepare(args.tag, args.disks, args.import_closed)
