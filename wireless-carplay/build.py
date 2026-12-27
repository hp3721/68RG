"""Build a source-only checkout against an external target sysroot."""

import argparse
import hashlib
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
PKG = HERE / "packaging"
META = "usr/share/wireless-carplay/"
MANIFEST = META + "MANIFEST.sha256"
BINDING = META + "binding"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sums(files):
    return "".join(
        f"{digest(files[path])}  {path}\n" for path in sorted(files)
    ).encode()


def assemble(binaries, sysroot):
    files = (
        "install.sh",
        "uninstall.sh",
        "check-stock.sh",
        "check-services.sh",
        "check-no-holder.sh",
        "MODES.tsv",
        "LINKS.tsv",
    )
    stage = {name: (PKG / name).read_bytes() for name in files}
    payload = {}
    modes = {}
    for line in stage["MODES.tsv"].decode().splitlines():
        mode, name = line.split()
        if name in modes or name.startswith("/") or ".." in Path(name).parts:
            raise ValueError(name)
        modes[name] = int(mode, 8)
        if name in (MANIFEST, BINDING):
            continue
        if name == "usr/bin/gr86-tel.sh":
            # Preserve factory setup. Scope the libraries to proc_tel alone.
            script = (sysroot / "usr/bin/start_tel_service.sh").read_bytes()
            last = b"/usr/bin/proc_tel\n"
            expected = (
                "9f90dd23270929dabfebc361d1e1f45fad5235c45f481ebe4df1dea67fea6625"
            )
            if digest(script) != expected or not script.endswith(last):
                raise ValueError("unexpected TEL launcher")
            payload[name] = script[: -len(last)] + (
                b'LD_LIBRARY_PATH=/usr/lib64 LD_PRELOAD="/usr/lib64/libgr86_tel_shim.so '
                b'/usr/lib64/libcsr-nme-bridge.so" /usr/bin/proc_tel\n'
            )
            continue
        src = PKG / "payload" / name
        if not src.is_file():
            src = binaries / (
                "spnm-ready" if name == "usr/bin/gr86-spnm-ready" else Path(name).name
            )
            if not src.read_bytes().startswith(b"\x7fELF"):
                raise ValueError(name)
        payload[name] = src.read_bytes()
    payload[MANIFEST] = sums(payload)
    payload[BINDING] = f"TG1CMM160 /dev/vda {digest(payload[MANIFEST])}\n".encode()
    stage["INSTALL.sha256"] = sums(payload)
    stage.update({"payload/" + name: data for name, data in payload.items()})
    stage["STAGE.sha256"] = sums(stage)
    return stage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sysroot", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        binaries = Path(work) / "bin"
        subprocess.run(
            ["sh", HERE / "source/build.sh", args.sysroot.resolve(), binaries],
            check=True,
        )
        stage = assemble(binaries, args.sysroot.resolve())
        dest = HERE / "build/wireless-carplay.tar.gz"
        dest.parent.mkdir(exist_ok=True)
        with tarfile.open(dest, "w:gz") as archive:
            for name, content in sorted(stage.items()):
                item = tarfile.TarInfo("wireless-carplay/" + name)
                item.mode = 0o755 if name.endswith(".sh") else 0o644
                item.size = len(content)
                archive.addfile(item, io.BytesIO(content))
        print(digest(dest.read_bytes()), dest)


if __name__ == "__main__":
    main()
