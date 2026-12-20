"""Prepare pinned, LF-only QEMU exports. No changes to the supplied repositories."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess as sp

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PIN = "c3d48b7d1e89604920e5b81b91140c2ad39a1943"  # v11.1.1
VM = "d5bb723f0f152440daf4e9dbc8c7568f6d40be4c"


def git(directory, *arguments):
    return ["git", "-c", "core.autocrlf=false", "-c", "core.filemode=false",
            "-C", str(directory), *arguments]


def repo(folder, name, url, revision, local=None):
    if local:
        path = Path(local).resolve(strict=True)
    else:
        path = folder / name
        path.mkdir()
        sp.run(git(path, "init", "--bare", "--quiet"), check=True)
        sp.run(git(path, "fetch", "--no-tags", "--depth=1", url, revision), check=True)
    found = sp.check_output(git(path, "rev-parse", "--verify", revision+"^{commit}"))
    if found.decode().strip() != revision:
        raise ValueError("unverified revision for " + name)
    return path


def export(repository, revision, directory, *paths):
    directory.mkdir(parents=True, exist_ok=True)
    with sp.Popen(git(repository, "archive", "--format=tar", revision, *paths),
                  stdout=sp.PIPE) as proc:
        sp.run(["tar", "-xf", "-", "-C", str(directory)], stdin=proc.stdout, check=True)
        if proc.wait():
            raise RuntimeError("git archive failed")


def check(source, profile, side):
    entries = json.loads((HERE / (profile + ".json")).read_text())
    for name, digests in entries.items():
        item = source / name
        observed = hashlib.sha256(item.read_bytes()).hexdigest() if item.exists() else None
        if observed != digests[side]:
            raise ValueError(f"{name} {side} digest mismatch")
    print(f"{side}: {len(entries)} changed paths verified")


def prepare(args):
    qnx = args.profile == "qnx-host"
    output = ROOT / "tmp" / ("qemu-vmvga-emmc-src" if qnx else "qemu-hydra-src")
    if output.exists():
        raise SystemExit(f"{output.name} already exists. Use a fresh extraction to rebuild.")
    cache = output / "upstream"
    cache.mkdir(parents=True)
    src = output / "qemu-lf"
    base = repo(cache, "qemu", "https://github.com/qemu/qemu.git", PIN, args.local_qemu)
    export(base, PIN, src)
    if (src / "VERSION").read_text().strip() != "11.1.1":
        raise ValueError("unexpected QEMU version")
    if qnx:
        vm = repo(cache, "vmvga", "https://github.com/qemus/qemu-vmvga.git",
                  VM, args.local_vmvga)
        export(vm, VM, src, "hw")
    check(src, args.profile, "before")
    patch = str(HERE / (args.profile + ".patch"))
    for opt in (["--check"], []):
        sp.run(git(src, "apply", "--whitespace=nowarn", *opt, patch), check=True)
    check(src, args.profile, "after")
    names = ["keycodemapdb", "berkeley-softfloat-3", "berkeley-testfloat-3"]
    if qnx:
        names.append("dtc")
    for name in names:
        sub = src / "subprojects"
        spec = (sub / (name + ".wrap")).read_text()
        pin = re.search(r"(?m)^revision = ([a-f0-9]{40})$", spec)[1]
        url = re.search(r"(?m)^url = (https://\S+)$", spec)[1]
        local = (base / "subprojects" / name) if args.local_qemu else None
        obj = repo(cache, name, url, pin, local)
        export(obj, pin, sub / name)
        if (sub / "packagefiles" / name).is_dir():
            shutil.copytree(sub / "packagefiles" / name, sub / name, dirs_exist_ok=True)
    (output / "source.ready").write_text(args.profile + " " + PIN + "\n")
    print("Ready:", src.relative_to(ROOT))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("profile", choices=["qnx-host", "windows-hydra"])
    p.add_argument("--local-qemu", help="Git mirror with all four pinned subproject repos")
    p.add_argument("--local-vmvga", help="Git mirror of the pinned VMVGA project")
    prepare(p.parse_args())
