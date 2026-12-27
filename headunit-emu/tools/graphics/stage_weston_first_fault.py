"""Create a separate A14 Linux image that observes Weston's first fault.

The production A14 image and active projection profile are never modified.
The guest's stock Weston service stays unchanged. A disposable ptrace helper
attaches after systemd receives Weston's readiness notice.
"""

import hashlib
import json
import re
import secrets
import shutil
import string
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TMP = ROOT / "tmp"
PROFILE_DIR = TMP / "a14-home"
SOURCE_PROFILE = PROFILE_DIR / "iap-projection.json"
OUTPUT_PROFILE = PROFILE_DIR / "weston-first-fault.json"
SOURCE_RE = re.compile(r"tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img\Z")
GUEST_SERVICE = "/etc/systemd/system/gr86-weston-trace.service"
GUEST_WANT = "/etc/systemd/system/multi-user.target.wants/gr86-weston-trace.service"
GUEST_SCRIPT = "/opt/gr86-emulator/weston-trace-attach.sh"
GUEST_OBSERVER = "/opt/gr86-emulator/weston-ptrace-fault"


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def wsl_path(path: Path) -> str:
    result = subprocess.run(
        ["wsl", "--exec", "wslpath", "-a", str(path)],
        check=True, capture_output=True, text=True, cwd=ROOT,
    )
    return result.stdout.strip()


def wsl(*args: str) -> None:
    subprocess.run(["wsl", "--exec", *args], check=True, cwd=ROOT)


def stage() -> None:
    if OUTPUT_PROFILE.exists():
        raise ValueError("A Weston first-fault profile already exists; inspect it before restaging")
    pin = json.loads(SOURCE_PROFILE.read_text(encoding="utf-8"))
    source_rel = pin["linux"]["file"]
    source_sha = pin["linux"]["sha256"]
    if not SOURCE_RE.fullmatch(source_rel) or not re.fullmatch(r"[0-9a-f]{64}", source_sha):
        raise ValueError("Unexpected A14 projection image pin")
    source = ROOT / source_rel
    if not source.is_file() or source.is_symlink() or digest(source) != source_sha:
        raise ValueError("Changed or missing A14 projection image")

    suffix = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(8))
    target_dir = TMP / f"stock-linux-pair.{suffix}"
    target_dir.mkdir(exist_ok=False)
    target = target_dir / "root-air-transmitter.img"
    wsl("cp", "--sparse=always", wsl_path(source), wsl_path(target))
    if target.stat().st_size != source.stat().st_size or digest(target) != source_sha:
        raise ValueError("Disposable image copy differs from pinned base")
    # The normal launcher checks these alongside every derived transmitter
    # image before creating disposable disks. They describe the unchanged
    # Weston configuration, not the optional signal trace.
    for name in ("weston-before.ini", "weston-after.ini"):
        original = source.parent / name
        if not original.is_file() or original.is_symlink():
            raise ValueError(f"Missing transmitter configuration pin: {name}")
        copied = target_dir / name
        shutil.copy2(original, copied)
        if digest(original) != digest(copied):
            raise ValueError(f"Transmitter configuration copy differs: {name}")

    observer = target_dir / "weston-ptrace-fault"
    source_code = ROOT / "tools/graphics/stock_systemd_adapter/observe/weston_ptrace_fault.c"
    subprocess.run(
        ["wsl", "--exec", "gcc", "-static", "-Os", "-Wall", "-Wextra", "-Werror",
         "-std=gnu11", "-o", wsl_path(observer), wsl_path(source_code)],
        check=True, cwd=ROOT,
    )
    # A14 mounts /log before Weston. The unit runs after Weston's Type=notify
    # readiness and never changes the stock service command or dependencies.
    attach = target_dir / "weston-trace-attach.sh"
    attach.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        "pid=\n"
        "for comm in /proc/[0-9]*/comm; do\n"
        "    IFS= read -r name < \"$comm\" || continue\n"
        "    if [ \"$name\" = weston ]; then\n"
        "        pid=${comm#/proc/}; pid=${pid%/comm}; break\n"
        "    fi\n"
        "done\n"
        "if [ -z \"$pid\" ]; then echo GR86_WESTON_ATTACH=no_pid > /dev/ttyS0; exit 1; fi\n"
        "echo GR86_WESTON_ATTACH=starting > /dev/ttyS0\n"
        f"exec {GUEST_OBSERVER} \"$pid\"\n",
        encoding="ascii", newline="\n",
    )
    service = target_dir / "gr86-weston-trace.service"
    service.write_text(
        "[Unit]\nDescription=Isolated Weston signal observer\n"
        "DefaultDependencies=no\nAfter=weston.service\nRequires=weston.service\n"
        "[Service]\nType=simple\nExecStart=/bin/sh " + GUEST_SCRIPT + "\n",
        encoding="ascii", newline="\n",
    )

    for local, guest in ((attach, GUEST_SCRIPT), (observer, GUEST_OBSERVER),
                         (service, GUEST_SERVICE)):
        wsl("/usr/sbin/debugfs", "-w", "-R", f"write {wsl_path(local)} {guest}", wsl_path(target))
        if guest == GUEST_OBSERVER:
            wsl("/usr/sbin/debugfs", "-w", "-R", f"set_inode_field {guest} mode 0100755", wsl_path(target))
        readback = target_dir / (local.name + ".readback")
        wsl("/usr/sbin/debugfs", "-R", f"dump {guest} {wsl_path(readback)}", wsl_path(target))
        if digest(local) != digest(readback):
            raise ValueError(f"Guest readback differs: {guest}")
        readback.unlink()
    wsl("/usr/sbin/debugfs", "-w", "-R", f"symlink {GUEST_WANT} ../gr86-weston-trace.service", wsl_path(target))
    stat = subprocess.run(
        ["wsl", "--exec", "/usr/sbin/debugfs", "-R", f"stat {GUEST_WANT}", wsl_path(target)],
        check=True, capture_output=True, text=True, cwd=ROOT,
    )
    if "Type: symlink" not in stat.stdout:
        raise ValueError("Weston trace service was not enabled")

    profile = {
        "base_sha256": source_sha,
        "linux": {
            "file": target.relative_to(ROOT).as_posix(),
            "sha256": digest(target),
        },
    }
    OUTPUT_PROFILE.write_text(json.dumps(profile, sort_keys=True) + "\n", encoding="utf-8")
    print("Staged separate Weston first-fault image:", target.relative_to(ROOT))
    print("Profile:", OUTPUT_PROFILE.relative_to(ROOT))


if __name__ == "__main__":
    stage()
