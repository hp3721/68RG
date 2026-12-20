"""Private Windows build packaging. No QEMU execution, system installs or service changes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
EXE = "qemu-system-x86_64.exe"
PROFILE = ROOT / "tmp/a14-home/hydra.json"


def digest(path):
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError(f"expected regular file {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(runtime):
    if runtime.resolve(strict=True) != runtime:
        raise ValueError("redirected Windows runtime")
    items = {}
    for path in runtime.rglob("*"):
        if path.resolve() != path or path.is_symlink():
            raise ValueError("redirected runtime entry")
        if path.is_file():
            items[path.relative_to(runtime).as_posix()] = digest(path)
    if EXE not in items or "share/bios-256k.bin" not in items:
        raise ValueError("incomplete Windows runtime")
    return items


def _profile_path(north):
    return PROFILE.with_name("hydra-north.json") if north else PROFILE


def verify(*, north=False):
    file = _profile_path(north)
    if file.resolve(strict=True) != file:
        raise ValueError("redirected profile")
    profile = json.loads(file.read_text(encoding="ascii"))
    if profile.get("board") != "TG1CMM-A14-FHI-VMware":
        raise ValueError("wrong Windows radio profile")
    work = profile["runtime"]
    if not re.fullmatch(r"tmp/qw\.[a-z0-9_]{8}/radio\.[a-z0-9_]{8}", work):
        raise ValueError("unexpected radio runtime")
    path = ROOT / work
    if inventory(path) != profile["hashes"]:
        raise ValueError("unexpected radio build or library")
    if north and b"gr86-apl-north\0" not in (path / EXE).read_bytes():
        raise ValueError("expected the separate North GPIO model")
    return path / EXE


def imports(objdump, target):
    raw = subprocess.check_output([objdump, "-p", target], stderr=subprocess.DEVNULL)
    return set(re.findall(r"^\s*DLL Name:\s*([a-zA-Z0-9+._-]+)\s*$",
                          raw.decode("ascii", "ignore"), flags=re.MULTILINE))


def stage(work, expected):
    if not re.fullmatch(r"tmp/qw\.[a-z0-9_]{8}", work):
        raise ValueError("expected private Windows build")
    base = ROOT / work
    src = base / "build" / EXE
    if base.resolve() != base or digest(src) != expected:
        raise ValueError("unexpected executable")
    # Check the linked build contains the explicit card selector. QEMU's
    # startup and the measured driver exchange are verified separately.
    if b"gr86-lab-sdio\0" not in src.read_bytes():
        raise ValueError("stock QEMU cannot provide the SDIO lab model")
    objdump = Path(shutil.which("objdump.exe")).resolve(strict=True)
    bins = (base / "mingw64/bin", objdump.parent)
    system = Path(os.environ["SystemRoot"]) / "System32"
    pending, seen, missing = [src], {}, set()
    while pending:
        path = pending.pop()
        if path.name.lower() in seen:
            continue
        seen[path.name.lower()] = path
        for name in imports(objdump, path):
            if (system / name).is_file() or name.lower().startswith(("api-ms-", "ext-ms-")):
                continue
            dep = next((p / name for p in bins if (p / name).is_file()), None)
            if dep is None:
                missing.add(name)
            else:
                pending.append(dep)
    if missing:
        raise ValueError("missing dependencies " + ", ".join(sorted(missing)))
    target = Path(tempfile.mkdtemp(dir=base, prefix="radio."))
    for path in seen.values():
        shutil.copyfile(path, target / path.name)
    blobs = base / "source/pc-bios"
    share = target / "share"
    share.mkdir()
    for name in ("bios-256k.bin", "bios.bin", "vgabios-stdvga.bin",
                 "efi-virtio.rom", "pxe-virtio.rom", "kvmvapic.bin",
                 "linuxboot_dma.bin", "multiboot_dma.bin"):
        shutil.copyfile(blobs / name, share / name)
    schemas = base / "mingw64/share/glib-2.0/schemas"
    schema_dir = share / "glib-2.0/schemas"
    schema_dir.mkdir(parents=True)
    for xml in schemas.glob("*.gschema.xml"):
        shutil.copyfile(xml, schema_dir / xml.name)
    env = dict(os.environ, TMP=str(base), TEMP=str(base),
               PATH=os.pathsep.join(str(p) for p in (*bins, system)))
    subprocess.run([bins[0] / "glib-compile-schemas.exe", "--strict", schema_dir],
                   env=env, cwd=base, check=True)
    hashes = inventory(target)
    if hashes[EXE] != expected:
        raise ValueError("executable changed while packaging")
    profile = dict(board="TG1CMM-A14-FHI-VMware",
                   runtime=target.relative_to(ROOT).as_posix(), hashes=hashes)
    print("staged", profile["runtime"], "file_count", len(hashes))
    return profile


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", nargs=2, metavar=("WORK", "SHA256"))
    parser.add_argument("--north", action="store_true")
    args = parser.parse_args()
    if args.stage:
        file = _profile_path(args.north)
        if (ROOT / "tmp/qemu_slot.lock").exists():
            raise SystemExit("cannot stage while a guest is active")
        profile = stage(*args.stage)
        if args.north and b"gr86-apl-north\0" not in (ROOT / profile["runtime"] / EXE).read_bytes():
            raise SystemExit("missing North GPIO model")
        if file.resolve() != file or (ROOT / "tmp/qemu_slot.lock").exists():
            raise SystemExit("cannot update a redirected or active profile")
        with tempfile.NamedTemporaryFile("w", dir=file.parent, encoding="ascii",
                                         delete=False) as out:
            json.dump(profile, out, sort_keys=True, indent=2)
        os.replace(out.name, file)
    print("verified", digest(verify(north=args.north)))
