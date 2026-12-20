"""Prepare and package the native WHPX build. Does not launch a VM."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TMP = ROOT / "tmp"
SOURCE = TMP / "qemu-hydra-src/qemu-lf"
HOST = ROOT / "tools/qemu-win/runtime"
PROFILE = TMP / "a14-home"
CACHE = TMP / "windows-build-cache"
PIN = "c3d48b7d1e89604920e5b81b91140c2ad39a1943"
EXE = "qemu-system-x86_64.exe"


def clean(path):
    if path.resolve() != path or not path.is_relative_to(ROOT):
        raise ValueError("Unexpected or redirected build path")
    return path


def idle():
    if os.path.lexists(clean(TMP / "qemu_slot.lock")):
        raise ValueError("Finish the emulator session before staging")


def work(name):
    if not re.fullmatch(r"tmp/qw\.[a-z0-9_]{8}", name):
        raise ValueError("Unexpected build directory")
    base = clean(ROOT / name)
    if not base.is_dir():
        raise FileNotFoundError("Missing build directory")
    return base


def digest(path):
    with clean(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_source():
    ready = clean(SOURCE.parent / "source.ready")
    if ready.read_text("ascii").strip() != "windows-hydra " + PIN:
        raise ValueError("Use qemu/sources.py windows-hydra first")
    edits = json.loads((ROOT / "qemu/windows-hydra.json").read_text("utf-8"))
    for name, entry in edits.items():
        if digest(SOURCE / name) != entry["after"]:
            raise ValueError("Unexpected Windows patch output: " + name)
    for name in ("keycodemapdb", "berkeley-softfloat-3", "berkeley-testfloat-3"):
        if not clean(SOURCE / "subprojects" / name).is_dir():
            raise ValueError("Missing pinned subproject: " + name)


def wheel_url(name, expected):
    package, version, _ = name.split("-", 2)
    with urlopen(f"https://pypi.org/pypi/{package}/{version}/json", timeout=60) as response:
        choices = json.load(response)["urls"]
    urls = [item["url"] for item in choices if item["filename"] == name
            and item["digests"]["sha256"] == expected]
    if len(urls) != 1 or not urls[0].startswith("https://files.pythonhosted.org/"):
        raise ValueError("Unexpected wheel index record: " + name)
    return urls[0]


def fetch(name, size, expected, offline):
    if not re.fullmatch(r"[a-zA-Z0-9_.+~-]+(?:[.]pkg[.]tar[.]zst|[.]whl)", name):
        raise ValueError("Invalid archive name")
    file = clean(CACHE / name)
    if not file.exists():
        if offline:
            raise FileNotFoundError("Not cached: "+name)
        url = (wheel_url(name, expected) if name.endswith(".whl")
               else "https://repo.msys2.org/mingw/mingw64/" + name)
        print("Fetching", name, flush=True)
        with urlopen(url, timeout=120) as response:
            data = response.read(size + 1)
        if len(data) != size or hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("Downloaded archive differs: " + name)
        with file.open("xb") as out:
            out.write(data)
    if file.stat().st_size != size or digest(file) != expected:
        raise ValueError("Cached archive differs: " + name)
    return file


def unpack(base, archive):
    accepted = ("mingw64/lib/", "mingw64/include/", "mingw64/bin/",
                "mingw64/share/glib-2.0/schemas/", "mingw64/share/pkgconfig/")
    data = subprocess.check_output(["zstd", "-qdc", str(archive)])
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        for member in tar:
            name = member.name
            if not member.isfile() or not name.startswith(accepted):
                continue
            if name.endswith(".a") and not name.endswith(".dll.a"):
                continue
            if ".." in name.split("/") or ":" in name or "\\" in name:
                raise ValueError("Unexpected MSYS2 archive entry")
            output = clean(base / name)
            if not output.is_relative_to(base / "mingw64"):
                raise ValueError("Unexpected MSYS2 destination")
            output.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as source:
                content = source.read()
            if output.exists():
                if output.read_bytes() != content:
                    raise ValueError("Conflicting MSYS2 package files")
            else:
                with output.open("xb") as target:
                    target.write(content)


def prepare(base, offline):
    check_source()
    clean(CACHE).mkdir(exist_ok=True)
    wheels = clean(SOURCE / "python/wheels")
    wheels.mkdir(parents=True, exist_ok=True)
    entries = (HERE / "windows-deps.sha256").read_text("ascii").splitlines()
    if len(entries) != 44:
        raise ValueError("Incomplete dependency list")
    for line in entries:
        expected, size, name = line.split()
        if name.endswith(".whl"):
            wheel = clean(wheels / name)
            if not wheel.exists():
                shutil.copyfile(fetch(name, int(size), expected, offline), wheel)
            if digest(wheel) != expected:
                raise ValueError("Unexpected build wheel: " + name)
        else:
            unpack(base, fetch(name, int(size), expected, offline))
    # whpx_runtime expects these boot files beside the build directory.
    bios = clean(base / "source/pc-bios")
    if not bios.exists():
        shutil.copytree(SOURCE / "pc-bios", bios)
    print("Verified patch outputs, 38 MSYS2 packages and six wheels.")


def install(name, expected):
    sys.path.insert(0, str(ROOT / "tools/graphics/sdio_lab"))
    import whpx_runtime as windows

    base = work(name)
    content = clean(base / "build" / EXE).read_bytes()
    if (not content.startswith(b"MZ") or hashlib.sha256(content).hexdigest() != expected
            or b"gr86-apl-north\0" not in content or b"gr86-lab-sdio\0" not in content):
        raise ValueError("Expected the reviewed Windows build with both virtual device models")
    profiles = [clean(PROFILE / item) for item in ("hydra.json", "hydra-north.json")]
    if any(os.path.lexists(path) for path in [clean(HOST), *profiles]):
        raise ValueError("Runtime already present. Use a fresh extraction for another build.")
    clean(PROFILE).mkdir(parents=True, exist_ok=True)
    idle()
    selected = windows.stage(name, expected)
    runtime = clean(ROOT / selected["runtime"])
    if not (runtime / "share/glib-2.0/schemas/gschemas.compiled").is_file():
        raise ValueError("Missing compiled GTK schemas")
    clean(HOST.parent).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=HOST.parent) as folder:
        copy = Path(folder) / "runtime"
        shutil.copytree(runtime, copy)
        if windows.inventory(copy) != selected["hashes"]:
            raise ValueError("Windows runtime copy changed")
        idle()
        copy.rename(HOST)
    for path in profiles:
        with path.open("x", encoding="ascii") as out:
            json.dump(selected, out, indent=2, sort_keys=True)
    for north in (False, True):
        if digest(windows.verify(north=north)) != expected:
            raise ValueError("Windows runtime inventory differs")
    print("Both Windows runtime profiles verified. Windows SHA256", expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("new")
    prep = sub.add_parser("prepare")
    prep.add_argument("work")
    prep.add_argument("--offline", action="store_true")
    build = sub.add_parser("install")
    build.add_argument("work")
    build.add_argument("sha256")
    args = parser.parse_args()
    if os.name != "nt" or sys.version_info < (3, 11):
        parser.error("Run in MSYS2 MINGW64 with native Windows Python 3.11 or newer")
    if re.search(r"[\s,]", str(ROOT)):
        parser.error("Use a short Windows workspace without spaces or commas")
    idle()
    if args.mode == "new":
        check_source()
        temp = Path(tempfile.mkdtemp(prefix="qw.", dir=TMP))
        print(temp.relative_to(ROOT).as_posix(), end="")
    elif args.mode == "prepare":
        prepare(work(args.work), args.offline)
    else:
        install(args.work, args.sha256)


if __name__ == "__main__":
    main()
