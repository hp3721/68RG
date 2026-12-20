"""Build, check and atomically select a private A14 BlueZ controller."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


# Preserve the lexical path so preflight can reject redirected source trees.
ROOT = Path(__file__).absolute().parents[3]
PEER = "tools/graphics/radio_peer"
WSL = ["wsl.exe", "-d", "Ubuntu", "--"]
CHECKS = [
    b"H4_CREDIT=ok H4_RESET=ok H4_READ_LOCAL_VERSION=ok INQUIRY_TYPE=ok",
    b"H4_BOUNDS=ok CLASSIC_LINK=ok ACL_CREDITS=ok L2CAP_ECHO=both DISCONNECT=ok",
]


class StageError(Exception):
    """Only fixed, path-free diagnostic labels may reach the console."""


def _check(path, *, directory=False):
    info = path.lstat()
    redirected = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    expected = (stat.S_ISDIR(info.st_mode) if directory else
                stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    if redirected or not expected or path.resolve(strict=True) != path:
        raise StageError("unsafe_path")
    return info


def _present(path):
    # A broken link or junction also occupies a profile or reservation name.
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _profile(home):
    destination = home / "controller.json"
    if _present(home):
        _check(home, directory=True)
        if _present(destination):
            _check(destination)
    return destination


def _wsl(root, *command):
    return subprocess.run(
        WSL + list(command), cwd=root, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
        timeout=180, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ).stdout.splitlines()


def _build(root):
    # WSL's automount prefix is configurable. Resolve this exact cwd without
    # accepting an arbitrary path suffix or interpolating a Windows path in sh.
    cwd = _wsl(root, "pwd", "-P")
    if (len(cwd) != 1 or not cwd[0].startswith(b"/") or b"\0" in cwd[0]
            or any(part in (b"", b".", b"..") for part in cwd[0].split(b"/")[1:])):
        raise StageError("wsl_cwd")
    lines = _wsl(root, "bash", PEER + "/build_controller.sh", "--check")
    if len(lines) != 4 or lines[:2] != CHECKS:
        raise StageError("selftests")
    match = re.fullmatch(b"CONTROLLER_PATH=" + re.escape(cwd[0]) +
                         rb"/(tmp/bluez-controller\.[a-zA-Z0-9]{8}/bt-controller)", lines[2])
    if not match:
        raise StageError("build_path")
    relative = match[1]
    if (not re.fullmatch(rb"[0-9a-f]{64}", lines[3][:64])
            or lines[3][64:] != b"  " + cwd[0] + b"/" + relative):
        raise StageError("digest_record")
    return relative.decode("ascii"), lines[3][:64].decode("ascii")


@contextmanager
def _reserve(lock):
    # Same CreateNew exclusion as a14_setup_slot.ps1. On Windows the OS
    # deletes this short-lived reservation on close, including process exit.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_TEMPORARY", 0)
    try:
        fd = os.open(lock, flags, 0o600)
    except FileExistsError:
        raise StageError("slot_busy") from None
    try:
        yield
    finally:
        try:
            if os.name != "nt" and os.path.samestat(os.fstat(fd), lock.lstat()):
                lock.unlink()
        finally:
            os.close(fd)


def _publish(home, profile):
    home.mkdir(exist_ok=True)
    destination = _profile(home)
    pending = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", newline="\n",
                                         dir=home, prefix=".controller-", delete=False) as out:
            pending = Path(out.name)
            json.dump(profile, out, sort_keys=True)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        _check(pending)
        _profile(home)
        os.replace(pending, destination)
        pending = None
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


def _stage(root):
    tmp = root / "tmp"
    home = tmp / "a14-home"
    lock = tmp / "qemu_slot.lock"
    _check(root, directory=True)
    _check(tmp, directory=True)
    if _present(lock):
        raise StageError("slot_busy")
    _profile(home)
    for folder in ("tools", "tools/graphics", PEER, "tmp/hci-reference"):
        _check(root / folder, directory=True)
    for name in ("stage_controller.py", "build_controller.sh", "bluez_peer.c", "test_bluez_acl.py"):
        _check(root / PEER / name)
    _check(tmp / "hci-reference/bluez-5.88.tar.xz")
    with os.scandir(tmp) as items:
        existing = {entry.name.casefold() for entry in items
                    if entry.name.casefold().startswith("bluez-controller.")}
    relative, expected = _build(root)
    binary = root / relative
    if binary.parent.name.casefold() in existing:
        raise StageError("stale_build")
    _check(tmp, directory=True)
    with _reserve(lock):
        _check(binary.parent, directory=True)
        info = _check(binary)
        digest = hashlib.sha256()
        with binary.open("rb") as source:
            if not info.st_size or not os.path.samestat(info, os.fstat(source.fileno())):
                raise StageError("changed_build")
            for chunk in iter(lambda: source.read(128 * 1024), b""):
                digest.update(chunk)
        after = _check(binary)
        if (digest.hexdigest() != expected or not os.path.samestat(info, after)
                or info.st_size != after.st_size or info.st_mtime_ns != after.st_mtime_ns):
            raise StageError("digest_mismatch")
        _publish(home, {"file": relative, "sha256": expected})
    return expected


def main():
    if len(sys.argv) != 1:
        print("GR86_BLUEZ_STAGE=invalid_arguments", file=sys.stderr)
        return 2
    try:
        digest = _stage(ROOT)
    except StageError as error:
        reason = str(error)
    except subprocess.SubprocessError:
        reason = "wsl_failed"
    except (OSError, RuntimeError):
        reason = "local_io_failed"
    else:
        print("GR86_BLUEZ_STAGE=ok sha256=" + digest)
        return 0
    print("GR86_BLUEZ_STAGE=" + reason, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
