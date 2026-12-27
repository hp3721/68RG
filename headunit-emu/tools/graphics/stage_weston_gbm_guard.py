"""Stage emulator-only GBM and IVI adapters for stock CarPlay video.

The paired A14 receiver root is copied and hash-checked first. Weston keeps
its stock executable, modules, service order and CarPlay scene. The GBM guard
is loaded only by Weston. A separate IVI client displays the stock receiver's
decoded surface. Neither adapter belongs in a car package.
"""

import json
import re
import secrets
import shutil
import string
import subprocess
from pathlib import Path

from stage_weston_first_fault import ROOT, TMP, digest, wsl, wsl_path


PROFILE_DIR = TMP / "a14-home"
SOURCE_PROFILE = PROFILE_DIR / "iap-projection.json"
OUTPUT_PROFILE = PROFILE_DIR / "carplay-video-shim.json"
SOURCE_RE = re.compile(r"tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img\Z")
GUEST_LIBRARY = "/opt/gr86-emulator/libgr86-gbm-guard.so"
GUEST_DROPIN = "/etc/systemd/system/weston.service.d/20-gr86-gbm-guard.conf"
GUEST_OVERLAY = "/opt/gr86-emulator/gr86-ivi-video-overlay"
GUEST_UNIT = "/etc/systemd/system/gr86-ivi-video-overlay.service"
GUEST_WANT = "/etc/systemd/system/multi-user.target.wants/gr86-ivi-video-overlay.service"


def debugfs(image: Path, command: str) -> str:
    result = subprocess.run(
        ["wsl", "--exec", "/usr/sbin/debugfs", "-R", command, wsl_path(image)],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    return result.stdout


def stage() -> None:
    if OUTPUT_PROFILE.exists():
        raise ValueError("A CarPlay video shim profile already exists")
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
    for name in ("weston-before.ini", "weston-after.ini"):
        original = source.parent / name
        if not original.is_file() or original.is_symlink():
            raise ValueError(f"Missing Weston configuration pin: {name}")
        copied = target_dir / name
        shutil.copy2(original, copied)
        if digest(original) != digest(copied):
            raise ValueError(f"Weston configuration copy differs: {name}")

    library = target_dir / "libgr86-gbm-guard.so"
    code = ROOT / "tools/graphics/stock_systemd_adapter/observe/weston_gbm_guard.c"
    subprocess.run(
        ["wsl", "--exec", "gcc", "-shared", "-fPIC", "-nostdlib", "-O2", "-Wall",
         "-Wextra", "-Werror", "-Wl,-soname,libgr86-gbm-guard.so", "-o",
         wsl_path(library), wsl_path(code)],
        cwd=ROOT, check=True,
    )
    dynamic = subprocess.run(
        ["wsl", "--exec", "readelf", "-d", wsl_path(library)],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout
    if "(NEEDED)" in dynamic:
        raise ValueError("Guard unexpectedly depends on host libraries")
    dropin = target_dir / "20-gr86-gbm-guard.conf"
    dropin.write_text(
        "[Service]\nEnvironment=LD_PRELOAD=" + GUEST_LIBRARY + "\n",
        encoding="ascii", newline="\n",
    )

    overlay = target_dir / "gr86-ivi-video-overlay"
    generated = ROOT / "tools/graphics/portable/ivi"
    startup = subprocess.run(
        ["wsl", "--exec", "gcc", "-print-file-name=Scrt1.o"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout.strip()
    if not startup.startswith("/") or not startup.endswith("/Scrt1.o"):
        raise ValueError("Missing Linux x86_64 PIE startup object")
    subprocess.run(
        ["wsl", "--exec", "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
         "-fPIE", "-pie", "-nostdlib", startup, "-Wl,--allow-shlib-undefined",
         "-I" + wsl_path(generated),
         wsl_path(ROOT / "tools/graphics/stock_systemd_adapter/plane/ivi_video_overlay.c"),
         wsl_path(generated / "ivi-wm-protocol.c"),
         "-L" + wsl_path(TMP / "a14/disassembly"),
         "-l:5108-libwayland-client.so.0.3.0-4a1aaae2c4.elf",
         "-L" + wsl_path(TMP / "broker-libs"), "-l:libc-2.24.so",
         "-o", wsl_path(overlay)],
        cwd=ROOT, check=True,
    )
    unit = target_dir / "gr86-ivi-video-overlay.service"
    unit.write_text(
        "[Unit]\nDescription=Isolated A14 CarPlay Pixman video display\n"
        "DefaultDependencies=no\nAfter=weston.service\nRequires=weston.service\n"
        "[Service]\nType=simple\nEnvironment=XDG_RUNTIME_DIR=/tmp\n"
        "Environment=WAYLAND_DISPLAY=wayland-0\nExecStart=" + GUEST_OVERLAY + "\n"
        "StandardOutput=tty\nStandardError=tty\nTTYPath=/dev/ttyS0\n",
        encoding="ascii", newline="\n",
    )
    for local, guest in ((library, GUEST_LIBRARY), (dropin, GUEST_DROPIN),
                         (overlay, GUEST_OVERLAY), (unit, GUEST_UNIT)):
        if "Inode:" in debugfs(target, f"stat {guest}"):
            raise ValueError(f"Guest path already exists: {guest}")
        wsl("/usr/sbin/debugfs", "-w", "-R", f"write {wsl_path(local)} {guest}", wsl_path(target))
        if guest == GUEST_OVERLAY:
            wsl("/usr/sbin/debugfs", "-w", "-R", f"set_inode_field {guest} mode 0100755", wsl_path(target))
        readback = target_dir / (local.name + ".readback")
        wsl("/usr/sbin/debugfs", "-R", f"dump {guest} {wsl_path(readback)}", wsl_path(target))
        if digest(local) != digest(readback):
            raise ValueError(f"Guest readback differs: {guest}")
        readback.unlink()
    wsl("/usr/sbin/debugfs", "-w", "-R",
        f"symlink {GUEST_WANT} ../gr86-ivi-video-overlay.service", wsl_path(target))
    if "Type: symlink" not in debugfs(target, f"stat {GUEST_WANT}"):
        raise ValueError("CarPlay video overlay service was not enabled")

    profile = {
        "base_sha256": source_sha,
        "guard_sha256": digest(library),
        "overlay_sha256": digest(overlay),
        "linux": {"file": target.relative_to(ROOT).as_posix(), "sha256": digest(target)},
    }
    OUTPUT_PROFILE.write_text(json.dumps(profile, sort_keys=True) + "\n", encoding="utf-8")
    print("Staged separate CarPlay video shim image:", target.relative_to(ROOT))


if __name__ == "__main__":
    stage()
