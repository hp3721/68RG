"""Build the Linux emulator graphics stack in WSL. No guest or hardware access."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[3]
DEFAULT = "tmp/linux/rb_update_2025_GR86_HU_A_14/TG1CMM/Linux_rfs.img"
STOCK = "c65a522e3da7c5fc62e150cbec83e3f2a51ba82932a7e310a0cafcca5e4a7f78"
WORK = ROOT / "tmp/graphics-deps/video-software"
BASE = "https://archive.debian.org/debian/pool/main/"
# Exact Stretch versions from the immutable amd64 package index used by prepare_mesa.
PACKAGES = (
    ("g/glibc/libc6_2.24-11+deb9u4_amd64.deb", "c4602def4345f4db0e04a6d6164c7aa35656a5a45092dea74e601fa7b90300d2"),
    ("g/glibc/libc6-dev_2.24-11+deb9u4_amd64.deb", "3e7655930adc6ed69ddb1c263ef6fa428590e19479863785adc723367f6bf21d"),
    ("l/linux/linux-libc-dev_4.9.228-1_amd64.deb", "ac6dd89cc5fafd046f185cc46d119180eaa72bb2090c89b3965eadae92d6f5e5"),
    ("g/gst-libav1.0/gstreamer1.0-libav_1.10.4-1_amd64.deb", "135be681f87c662e1e65f48bb9e0966381e708c5a2ae06ae0b200ea8db3d5478"),
    ("f/ffmpeg/ffmpeg_3.2.14.orig.tar.xz", "a0047aa0215538a13d10da2fe48674af574e8e94b7ecf3071bdf1addb056be92"),
)
# Files are derived on the owner's PC. Nothing is copied from a prior installation.
INPUTS = (
    ("/lib64/libc-2.24.so", 0, "e95254b1a3565b7ca44508f90cbcedccf8d4eea353d19f7c9470c560daba7083"),
    ("/lib64/libdl-2.24.so", 0, "d6a69d6afdeec733ffdd1841a9b0cc7a015531de01b1f959505fec2430cd370e"),
    ("/lib64/libipod-iap2-session.so", 0, "3924544edf5f054c824a9502435800c3cd9f088e445b9ec6f59c931850b4f501"),
    ("/lib64/libipod-iap2-interface.so", 1682, "aa682ccbbf833bacdbb0424533fff854a5acad5a1b703520d1d9da1ff1b402f6"),
    ("/lib64/libipod-iap2-linklayer.so", 1706, "520b6949b8067185b62326a87b9a2074ea2abff6d898086343603f6593c81dd0"),
    ("/lib64/libipod-iap2-transport.so", 1670, "be3bf9352fe471c25b6fa1473a73d1fe60fe95c3317960dafe19e568553cf3a8"),
    ("/lib64/libipod-iap2_bluetooth_plugin.so", 1678, "fac3ea5f12b4945866e1b1aeaae665eae6e053459e3f573a6da92f810d9e9738"),
    ("/lib64/libipod-iap2_usb_host_mode_plugin.so", 1648, "d0a28c7e125ae88bbe338503b9e8710ecbddcd2eb9bfe6f8daaf85b29de3c4b1"),
    ("/lib64/libipod-iap2_usb_device_mode_plugin.so", 1711, "b151210224872a27a51b948a6ad2ff68cc2acf16a9fee24ced758871e1c5d3f2"),
    ("/lib64/libipod-iap2_over_carplay_plugin.so", 1710, "1b7d177da52ca0271f01a5bc82bab3adae00906ced2e6cf9b2dbbe870a3c6696"),
    ("/lib64/libcarplay-plugin-core.so", 1647, "b19bc7d3a0a33eeb8b54f35b5b0fb7e1c45e9ef0ae0608588f38bf3ffac9bb90"),
    ("/usr/lib64/libcarplay_composite.so", 5496, "9e41e9749f76c86c61301b1ad547bab9505e40716fc2cf702980205cc8ccc5e4"),
    ("/usr/lib64/libwayland-server.so.0.1.0", 5119, "8b3cd1164abcf5e28b258173db8f4294152219d62d206d7d470337cfef381416"),
    ("/usr/lib64/libwayland-client.so.0.3.0", 5108, "4a1aaae2c4891eba14b97a74d9d2822d37cb6a6c345f3bed471d96e582d0da0e"),
    ("/usr/lib64/libaaam.so", 5130, "26071f406df3c25d7c2ad10e61dd15807bc50a55f930f112d75b6a9e0d5831ac"),
    ("/usr/lib64/libwcm.so", 5078, "66a79069db2eadada3e5646a5fba23eff1d34a8472cad85bbaa02968f6822b9c"),
    ("/usr/lib64/libwccm.so", 5298, "0e67e6943a6e8ce239e120b831b9c2d1b48797b2562b8b15d46841cc598f784c"),
    ("/usr/bin/carplay_ps", 9300, "1d4f94d0b67c84385a3d100739c11b7b3bc5611e97c42d8e35ccc822e8a8dfd0"),
    ("/bin/iPodPlayerCore.out", 16006, "67f05f38f37380ebf78b93e87590fbf1a5a9e86e5a63069ecb8d587705c30dec"),
    ("/etc/pfcfg/carplay.cfg", -1, "043cfd6ca1f3be0abfc6b83d03a4fbacb3b6d2eb95ed4aa24d6aad9d83a19729"),
)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 << 20), b""):
            h.update(block)
    return h.hexdigest()


def confirm(path, pin):
    if path.is_symlink() or not path.is_file() or digest(path) != pin:
        raise SystemExit(f"Missing or changed input: {path.name}")


def run(*args):
    subprocess.run([os.fspath(item) for item in args], check=True)


def unpack_owner(image):
    confirm(image, STOCK)
    with tempfile.TemporaryDirectory(dir=ROOT / "tmp") as temp:
        target = Path(temp) / "dump"
        for source, index, pin in INPUTS:
            name = Path(source).name
            if index < 0:
                paths = [WORK / "carplay-stock.cfg"]
            elif index:
                paths = [ROOT / f"tmp/a14/disassembly/{index}-{name}-{pin[:10]}.elf"]
            else:
                paths = [ROOT / "tmp/broker-libs" / name]
            if index == 1682:
                paths.append(ROOT / "tmp/broker-libs" / name)
            run("debugfs", "-R", f"dump {source} {target}", image)
            confirm(target, pin)
            for path in paths:
                if path.resolve() != path:
                    raise SystemExit("Redirected private output path")
                path.parent.mkdir(parents=True, exist_ok=True)
                if not path.exists():
                    with path.open("xb") as out, target.open("rb") as inp:
                        shutil.copyfileobj(inp, out)
                confirm(path, pin)
            target.unlink()


def fetch(relative, pin):
    path = WORK / Path(relative).name
    if not path.exists():
        with tempfile.TemporaryDirectory(dir=WORK) as temp:
            local = Path(temp) / "download"
            with urllib.request.urlopen(BASE + relative, timeout=120) as src, local.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            confirm(local, pin)
            local.rename(path)
    confirm(path, pin)
    return path


def build_video():
    for relative, pin in PACKAGES:
        archive = fetch(relative, pin)
        if archive.suffix == ".deb":
            dst = "stage" if "gstreamer" in relative else "sysroot"
            run("dpkg-deb", "-x", archive, WORK / dst)
        elif not (WORK / "ffmpeg-3.2.14").exists():
            run("tar", "--no-same-owner", "-C", WORK, "-xJf", archive)
    run("sh", "tools/graphics/build_minimal_h264.sh")
    expected = ROOT / "tools/graphics/stock_systemd_adapter/video-libraries.sha256"
    output = WORK / "video-libraries.local.sha256"
    pins = []
    for line in expected.read_text("ascii").splitlines():
        pin, name = line.split()
        lib = Path(name).name
        if name.startswith("video-plugins/"):
            target = WORK / "stage/usr/lib/x86_64-linux-gnu/gstreamer-1.0" / lib
            confirm(target.resolve(), pin)
        else:
            target = WORK / "minimal24/lib" / lib
            if not target.resolve(strict=True).is_relative_to(WORK / "minimal24/lib"):
                raise SystemExit("Unexpected codec library target")
            info = subprocess.check_output(["readelf", "-dW", target], text=True)
            if f"Library soname: [{lib}]" not in info or "TEXTREL" in info:
                raise SystemExit(f"Wrong codec ABI: {lib}")
            versions = subprocess.check_output(["readelf", "-VW", target], text=True)
            if any(tuple(map(int, v.split("."))) > (2, 24) for v in re.findall(r"GLIBC_(\d+\.\d+)", versions)):
                raise SystemExit(f"Newer glibc required by {lib}")
        pins.append(f"{digest(target)}  {name}\n")
    if len(pins) != 7:
        raise SystemExit("Unexpected video library set")
    output.write_text("".join(pins), encoding="ascii")
    print("Verified six locally built codecs and the pinned GStreamer plugin.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, default=Path(DEFAULT))
    parser.add_argument("--no-video", action="store_true", help="Stock decoder only")
    args = parser.parse_args()
    os.chdir(ROOT)
    if sys.platform != "linux" or re.search(r"[\s,]", str(ROOT)):
        parser.error("Use Ubuntu in a short, space-free workspace")
    image = args.image.absolute()
    if not image.is_relative_to(ROOT / "tmp") or image.resolve() != image:
        parser.error("Supply an unlinked stock image inside tmp")
    if (ROOT / "tmp/qemu_slot.lock").exists() or WORK.resolve() != WORK:
        parser.error("Use an idle workspace without redirected paths")
    WORK.mkdir(parents=True, exist_ok=True)
    unpack_owner(image)
    run(sys.executable, "-B", "tools/graphics/prepare_mesa.py")
    if not args.no_video:
        build_video()
    print("Guest graphics dependencies ready. No VM was launched.")


if __name__ == "__main__":
    main()
