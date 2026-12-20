#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_rootssh.py — build a dealer-USB "Software Update" package that enables
root SSH (port 5657) on a GR86-family head unit, from an EXISTING stock
ALLUPD-NAVI.pkg. No firmware is bundled here; you provide the stock package.

What it does:
  1. parse the ALLUPD-NAVI.pkg header (NAVI/TIFF, sections, per-file offsets,
     versions, HASHLISTEX.DAT CRC32) — no prior tooling assumed;
  2. extract the Linux root ext4 image (NAVILRFS / Linux_rfs.img);
  3. inject: PermitRootLogin sshd_config, an authorized_keys entry, and a
     systemd daemon that re-opens SSH(5657)+ICMP after the runtime firewall
     reload (see payload/);
  4. bump the section versions (all three) + the in-image version string;
  5. recompute the Linux image CRC32 and rebuild the package + dealer zip.

Requirements: Linux or WSL with e2fsprogs (debugfs, e2fsck) and (optionally)
ssh-keygen. Run with `python3 build_rootssh.py --help`.

The stock-updater's gates are CRC32 + header/version only (sign_size==0 keeps
RSA dormant). Physical boot/recovery remain UNVERIFIED: a bad image can brick
the unit.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

BUF = 4 << 20
HASHLIST_CRC_OFFSET = 144     # record CRC32 (big-endian) inside HASHLISTEX.DAT
DEFAULT_MODEL = "TG1CMM"      # A14 US GR86


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def fail(msg):
    print("ERROR:", msg, file=sys.stderr)
    sys.exit(1)


def sha(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _linux_cmd(argv):
    """Wrap a command through WSL when on Windows; direct on Linux."""
    if os.name == "nt":
        return ["wsl.exe", "--exec", *argv]
    return argv


def _linux_path(path: Path) -> str:
    if os.name == "nt":
        p = str(path.resolve())
        drive = p[0].lower()
        assert drive == "c" and " " not in p, f"path must be on C:, no spaces: {p}"
        return "/mnt/c/" + p[3:].replace("\\", "/")
    return str(path.resolve())


def debugfs(image: Path, command: str, write: bool = True) -> str:
    args = _linux_cmd(["env", "E2FSPROGS_FAKE_TIME=1717461873", "/usr/sbin/debugfs"])
    if write:
        args.append("-w")
    args += ["-R", command, _linux_path(image)]
    r = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = r.stdout + r.stderr
    if r.returncode != 0 or re.search(
            r"File not found|already exists|Invalid|Permission denied|Could not|No such",
            out, re.I):
        fail(f"debugfs {command!r}: {out[:400]}")
    return out


def debugfs_try(image: Path, command: str) -> str:
    args = _linux_cmd(["env", "E2FSPROGS_FAKE_TIME=1717461873", "/usr/sbin/debugfs",
                       "-w", "-R", command, _linux_path(image)])
    r = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return r.stdout + r.stderr


# --------------------------------------------------------------------------- #
# pkg header parser (own implementation, big-endian)
# --------------------------------------------------------------------------- #
def _label(buf, off):
    n = struct.unpack_from(">I", buf, off)[0]
    return buf[off + 4: off + 4 + n], off + 4 + n


def parse_header(hdr: bytes):
    hdr_sz = struct.unpack_from(">I", hdr, 0)[0]
    assert hdr[8:12] == b"NAVI", "bad pkg_id (expected NAVI)"
    assert hdr[0x54:0x58] == b"TIFF", "bad TIFF magic"
    sec_cnt = struct.unpack_from(">I", hdr, 0x58)[0]
    starts = struct.unpack_from(f">{sec_cnt}I", hdr, 0x5C)
    sections = []
    for s in starts:
        name, _ = _label(hdr, s)
        vlen = struct.unpack_from(">I", hdr, s + 36)[0]
        version = hdr[s + 40: s + 40 + vlen]
        fcnt = struct.unpack_from(">I", hdr, s + 72)[0]
        files = []
        for i in range(fcnt):
            r = s + 76 + i * 152
            fname, _ = _label(hdr, r)
            length = struct.unpack_from(">Q", hdr, r + 136)[0]
            offset = struct.unpack_from(">Q", hdr, r + 144)[0]
            files.append({"name": fname, "size": length, "offset": offset})
        sections.append({"start": s, "name": name, "version": version, "files": files})
    return hdr_sz, sections


def detect_stock_version(sections):
    """Return the NAVILRFS (Linux) section version; warn if sections disagree."""
    vers = {s["version"] for s in sections if s["version"]}
    if len(vers) > 1:
        print(f"WARNING: sections carry differing versions: "
              f"{[v.decode() for v in vers]}; using NAVILRFS and will bump all.")
    for s in sections:
        if s["name"] == b"NAVILRFS":
            return s["version"]
    return next((s["version"] for s in sections if s["version"]), b"")


def bump_version(v: bytes) -> bytes:
    """Increment the trailing numeric component: TG1CMM160-980 -> TG1CMM160-981."""
    s = v.decode("ascii")
    m = re.search(r"(\d+)$", s)
    if not m:
        fail(f"cannot auto-bump {s!r} (no trailing digits); pass --to-version")
    n = int(m.group(1)) + 1
    return (s[:m.start(1)] + str(n)).encode("ascii")


# --------------------------------------------------------------------------- #
# payload (external files override embedded defaults)
# --------------------------------------------------------------------------- #
HERE = Path(__file__).resolve().parent
PAYLOAD = HERE / "payload"

def load_payload(name: str) -> bytes:
    p = PAYLOAD / name
    if not p.exists():
        fail(f"missing payload file: {p}")
    return p.read_bytes()


def payload_files(pubkey: bytes) -> dict:
    return {
        "/etc/ssh/sshd_config": (load_payload("sshd_config"), 0o644),
        "/home/root/.ssh/authorized_keys": (pubkey, 0o600),
        "/usr/bin/gr86-ssh-firewall.sh": (load_payload("gr86-ssh-firewall.sh"), 0o755),
        "/etc/systemd/system/gr86-ssh-firewall.service":
            (load_payload("gr86-ssh-firewall.service"), 0o644),
    }


# --------------------------------------------------------------------------- #
# image patching
# --------------------------------------------------------------------------- #
def patch_image_version(image: Path, stock: bytes, new: bytes) -> int:
    """Stream-replace every occurrence of `stock` with `new` (same length)."""
    if len(stock) != len(new):
        fail(f"version length must match ({len(stock)} != {len(new)})")
    tmp = image.with_suffix(".patched")
    count = 0
    with image.open("rb") as f, tmp.open("wb") as g:
        tail = b""
        while True:
            chunk = f.read(BUF)
            if not chunk:
                break
            data = tail + chunk
            while stock in data:
                i = data.index(stock)
                g.write(data[:i] + new)
                data = data[i + len(stock):]
                count += 1
            keep_n = len(stock) - 1
            if keep_n and len(data) >= keep_n:
                g.write(data[:-keep_n])
                tail = data[-keep_n:]
            else:
                g.write(data)
                tail = b""
        g.write(tail)
    tmp.replace(image)
    return count


def create_image(out: Path, image: Path, stock_version: bytes, new_version: bytes,
                 pubkey: bytes) -> str:
    if out == image:
        fail("output image path must differ from input image path")
    shutil.copyfile(image, out)

    n = patch_image_version(out, stock_version, new_version)
    if n == 0:
        print("WARNING: in-image version string not found; continuing "
              "(section version still bumped). You may need --image-version-offset.")

    stage = HERE / "build-tmp"
    stage.mkdir(exist_ok=True)
    debugfs(out, "mkdir /home/root/.ssh")
    debugfs(out, "set_inode_field /home/root/.ssh mode 040700")
    for idx, (dest, (data, mode)) in enumerate(sorted(payload_files(pubkey).items())):
        src = stage / f"file-{idx:02d}"
        src.write_bytes(data)
        debugfs_try(out, f"rm {dest}")
        debugfs(out, f"write {_linux_path(src)} {dest}")
        debugfs(out, f"set_inode_field {dest} mode 0100{mode:o}")
        stat = debugfs(out, f"stat {dest}", write=False)
        if f"Mode:  {mode:04o}" not in stat or f"Size: {len(data)}" not in stat:
            fail(f"ext4 metadata mismatch for {dest}")
    debugfs_try(out, "mkdir /etc/systemd/system/multi-user.target.wants")
    debugfs_try(out, "rm /etc/systemd/system/multi-user.target.wants/gr86-ssh-firewall.service")
    debugfs(out, "symlink /etc/systemd/system/multi-user.target.wants/gr86-ssh-firewall.service "
                 "/etc/systemd/system/gr86-ssh-firewall.service")

    check = subprocess.run(_linux_cmd(["/usr/sbin/e2fsck", "-fn", _linux_path(out)]),
                           text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check.returncode != 0:
        fail(f"e2fsck failed: {check.stdout[-500:]}")
    return sha(out)


# --------------------------------------------------------------------------- #
# pkg rebuild (streaming)
# --------------------------------------------------------------------------- #
def move(stream, out, size, crc=False):
    digest = hashlib.sha256()
    checksum = 0
    left = size
    while left:
        chunk = stream.read(min(left, BUF))
        if not chunk:
            fail("truncated package member")
        digest.update(chunk)
        if crc:
            checksum = zlib.crc32(chunk, checksum)
        if out is not None:
            out.write(chunk)
        left -= len(chunk)
    return digest.hexdigest(), checksum & 0xFFFFFFFF


def extract_linux_image(pkg: Path, out: Path):
    """Stream the Linux_rfs.img member out of the pkg."""
    with pkg.open("rb") as src:
        first = src.read(4)
        hdr_sz = int.from_bytes(first, "big")
        header = first + src.read(hdr_sz - 4)
        hdr_sz, sections = parse_header(header)
        for s in sections:
            for f in s["files"]:
                if s["name"] == b"NAVILRFS" and f["name"] == b"Linux_rfs.img":
                    src.seek(f["offset"])
                    with out.open("wb") as dst:
                        move(src, dst, f["size"])
                    return f["size"]
    fail("Linux_rfs.img member not found in package")


def build_package(pkg: Path, out: Path, image: Path, stock_version: bytes,
                  new_version: bytes):
    with pkg.open("rb") as src, out.open("wb") as dst:
        first = src.read(4)
        hdr_sz = int.from_bytes(first, "big")
        header = bytearray(first + src.read(hdr_sz - 4))
        hdr_sz, sections = parse_header(header)
        # bump ALL sections to the same new version (integrated/combination check)
        for s in sections:
            v_off = s["start"] + 40
            if header[v_off:v_off + len(stock_version)] != stock_version:
                fail(f"unexpected {s['name']!r} section version "
                     f"{header[v_off:v_off+len(stock_version)]!r}")
            header[v_off:v_off + len(new_version)] = new_version
        dst.write(header)

        root_crc = None
        image_sha = None
        ordered = []
        for s in sections:
            for f in s["files"]:
                ordered.append((s, f))
        ordered.sort(key=lambda x: x[1]["offset"])
        pos = hdr_sz
        for s, f in ordered:
            if f["offset"] != pos:
                fail(f"member offset drift at {f['name']!r}")
            if s["name"] == b"NAVILRFS" and f["name"] == b"Linux_rfs.img":
                move(src, None, f["size"])            # discard original
                with image.open("rb") as rep:
                    image_sha, root_crc = move(rep, dst, f["size"], crc=True)
            elif s["name"] == b"NAVILRFS" and f["name"] == b"HASHLISTEX.DAT":
                orig = src.read(f["size"])
                assert len(orig) == 176, "unexpected HASHLISTEX.DAT size"
                altered = bytearray(orig)
                struct.pack_into(">I", altered, HASHLIST_CRC_OFFSET, root_crc)
                dst.write(altered)
            else:
                move(src, dst, f["size"])
            pos += f["size"]
        if src.read(1):
            fail("package stream size mismatch")
    return image_sha, root_crc


def build_zip(zip_in: Path, zip_out: Path, pkg: Path, pkg_zip_path: str):
    with zipfile.ZipFile(zip_in) as src, zipfile.ZipFile(
            zip_out, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as dst:
        for info in src.infolist():
            if info.filename == pkg_zip_path:
                dst.write(pkg, pkg_zip_path)
            else:
                dst.writestr(info, src.read(info.filename))
    return sha(zip_out)


def fingerprint(pubkey: bytes) -> str:
    blob = base64.b64decode(pubkey.split()[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def ssh_keygen(key: Path):
    args = _linux_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-C",
                       "gr86-rootssh", "-f", _linux_path(key)])
    r = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        fail(f"ssh-keygen failed: {r.stderr[:300]}")


def resolve_pubkey(args, work: Path):
    """Return (pubkey_bytes, private_key_path_or_None). Auto-generates a
    keypair (persisted under the out-dir) when no key is supplied."""
    if args.pubkey:
        if not args.pubkey.exists():
            fail(f"--pubkey not found: {args.pubkey}")
        return (args.pubkey.read_text("ascii").strip().encode("ascii") + b"\n"), None
    p = PAYLOAD / "authorized_keys"
    if p.exists():
        data = p.read_text("ascii").strip()
        if data and not data.startswith("#"):
            return (data.encode("ascii") + b"\n"), None
    key = work / "gr86_ssh_key"
    pub = Path(str(key) + ".pub")
    if not pub.exists():
        ssh_keygen(key)
    if not pub.exists():
        fail("ssh-keygen did not produce a .pub file")
    return (pub.read_text("ascii").strip().encode("ascii") + b"\n"), key


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pkg", required=True, type=Path,
                    help="stock ALLUPD-NAVI.pkg (input)")
    ap.add_argument("--image", type=Path,
                    help="pre-extracted stock Linux_rfs.img (skips extraction)")
    ap.add_argument("--zip", type=Path,
                    help="stock dealer zip (to wrap output + copy REPRO_MNG.csv)")
    ap.add_argument("--model", default=DEFAULT_MODEL,
                    help=f"model id for zip layout MSOC/<model>/... (default {DEFAULT_MODEL})")
    ap.add_argument("--to-version",
                    help="target section version (e.g. TG1CMM160-981); "
                         "default: auto-bump trailing digits")
    ap.add_argument("--pubkey", type=Path,
                    help="path to authorized_keys content (one pubkey line). "
                         "If omitted: reuse payload/authorized_keys, else "
                         "auto-generate an ed25519 keypair under the out-dir.")
    ap.add_argument("--out-dir", type=Path, default=HERE / "out",
                    help="output directory (default ./out)")
    ap.add_argument("--hashlist-crc-offset", type=int, default=HASHLIST_CRC_OFFSET)
    ap.add_argument("--no-image-version", action="store_true",
                    help="skip patching the in-image version string")
    args = ap.parse_args()

    if not args.pkg.exists():
        fail(f"--pkg not found: {args.pkg}")

    # extract or use provided Linux image
    work = args.out_dir
    work.mkdir(parents=True, exist_ok=True)
    image = work / "Linux_rfs.img"
    if args.image:
        shutil.copyfile(args.image, image)
    else:
        print("[1/5] extracting Linux_rfs.img from package ...")
        extract_linux_image(args.pkg, image)

    # public key (auto-generate + persist under out-dir if none supplied)
    pubkey, privkey = resolve_pubkey(args, work)
    if privkey:
        print(f"      generated SSH key -> {privkey} (keep it, use with -i)")

    # detect + resolve versions
    with args.pkg.open("rb") as f:
        first = f.read(4)
        hdr_sz = int.from_bytes(first, "big")
        header = first + f.read(hdr_sz - 4)
    _, sections = parse_header(header)
    stock_version = detect_stock_version(sections)
    new_version = (args.to_version.encode() if args.to_version
                   else bump_version(stock_version))
    if len(new_version) != len(stock_version):
        fail(f"new version length {len(new_version)} != stock {len(stock_version)}")

    print(f"[2/5] stock version {stock_version.decode()} -> new version {new_version.decode()}")
    patched = work / "Linux_rfs.patched.img"
    if args.no_image_version:
        shutil.copyfile(image, patched)
    else:
        patched = work / "Linux_rfs.patched.img"
        print("[3/5] modifying Linux ext4 image (ssh + firewall daemon) ...")
        image_sha = create_image(patched, image, stock_version, new_version, pubkey)
        print(f"      image sha256 = {image_sha}")

    pkg_out = work / "ALLUPD-NAVI.pkg"
    print("[4/5] rebuilding ALLUPD-NAVI.pkg (streaming ~4.3 GB) ...")
    pkg_image_sha, root_crc = build_package(args.pkg, pkg_out, patched,
                                            stock_version, new_version)
    if not args.no_image_version:
        assert pkg_image_sha == image_sha, "package image differs from patched image"
    print(f"      linux_crc32 = {root_crc:08x}")

    report = {
        "scope": "GR86-family dealer-USB update: enable root SSH (5657)",
        "model": args.model,
        "stock_version": stock_version.decode(),
        "new_version": new_version.decode(),
        "public_key_fingerprint": fingerprint(pubkey),
        "private_key_path": str(privkey) if privkey else None,
        "linux_crc32": f"{root_crc:08x}",
        "linux_sha256": pkg_image_sha,
        "package_sha256": sha(pkg_out),
        "package_bytes": pkg_out.stat().st_size,
    }

    if args.zip:
        print("[5/5] wrapping dealer zip ...")
        zip_out = work / f"rb_update_{args.model}_rootssh.zip"
        pkg_zip_path = f"MSOC/{args.model}/ALLUPD-NAVI.pkg"
        report["zip_sha256"] = build_zip(args.zip, zip_out, pkg_out, pkg_zip_path)
        report["zip_path"] = str(zip_out)
    else:
        print("[5/5] (no --zip; skipping dealer-zip wrapper)")

    (work / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    print("done.")


if __name__ == "__main__":
    main()
