"""Derive the A14 board inputs from the owner's verified ZIP. No external writes."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TMP = ROOT / 'tmp'
A14 = TMP / 'a14'
SYSROOT = TMP / 'linux/rb_update_2025_GR86_HU_A_14/TG1CMM/Linux_rfs.img'
META = json.loads((HERE / 'inputs.json').read_bytes())
FILES = {
    'Linux_rfs.img': SYSROOT,
    'bzImage': TMP / 'gr86-kernel',
    'QNX_rfs.img': A14 / 'QNX_rfs.img',
    'hvImage_abl_emmc.img': A14 / 'hvImage_abl_emmc.img',
    'mount_qnxrootfs_1.sh': A14 / 'NAVIHVOS_mount_qnxrootfs_1.sh.bin',
    'mount_qnxrootfs_2.sh': A14 / 'NAVIHVOS_mount_qnxrootfs_2.sh.bin',
    'bzImage.sign': A14 / 'NAVIHVOS_bzImage.sign.bin',
    **{f'linux.config_{n}{suffix}': A14 / f'NAVIHVOS_linux.config_{n}{suffix}.bin'
       for n in range(1, 7) for suffix in ('', '.sign')},
}
BOARD = {'psm': '16458-psm-67e23cc688.elf',
         'libPSM_Manifest.so': '16687-libPSM_Manifest.so-5b60c1d651.elf',
         'libPBM_Manifest.so': '16684-libPBM_Manifest.so-75e01a0fee.elf'}
sys.path.insert(0, str(ROOT / 'tools'))
from qnx_catalog import QnxImage
from qnx_ifs import expand


def digest(file):
    value = sha256()
    with file.open('rb') as src:
        for block in iter(lambda: src.read(4 << 20), b''):
            value.update(block)
    return value.hexdigest()


def checked(path, expected):
    if not path.is_relative_to(TMP) or path.resolve() != path or path.is_symlink():
        raise ValueError("Output must stay in this extraction's local tmp directory")
    if not path.exists():
        return False
    if not path.is_file() or digest(path) != expected:
        raise ValueError(f"Unexpected existing {path.name}, refusing to change it")
    return True


def install(path, expected, chunks):
    if checked(path, expected):
        return
    path.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
        part = Path(scratch) / 'verified'
        h = sha256()
        with part.open('xb') as out:
            for data in chunks:
                out.write(data)
                h.update(data)
        if h.hexdigest() != expected:
            raise ValueError('Wrong input data for ' + path.name)
        # Publish only a complete file, without replacing another run's output.
        os.link(part, path)
    print('Verified', path.relative_to(ROOT), flush=True)


def blocks(handle, remaining):
    while remaining:
        data = handle.read(min(remaining, 4 << 20))
        if not data:
            raise ValueError('Truncated A14 package')
        remaining -= len(data)
        yield data


def extract(bundle):
    if not bundle.is_file() or bundle.stat().st_size != META['size'] or digest(bundle) != META['sha256']:
        raise ValueError('Expected the original TG1CMM A14 release ZIP matching images/inputs.json')
    print('Release ZIP SHA-256 matched', flush=True)
    if TMP.resolve() != TMP:
        raise ValueError('Redirected scratch directory')
    TMP.mkdir(exist_ok=True)
    with zipfile.ZipFile(bundle, 'r') as archive:
        info, = [i for i in archive.infolist() if i.filename == META['member']]
        if info.file_size != META['member_size']:
            raise ValueError('Wrong TG1CMM member size')
        with archive.open(info) as stream:
            for name, part in sorted(META['inputs'].items(), key=lambda x:x[1]['offset']):
                path = FILES[name]
                if checked(path, part['sha256']):
                    continue
                if stream.seek(part['offset']) != part['offset']:
                    raise ValueError('Cannot locate the verified package entry')
                install(path, part['sha256'], blocks(stream, part['size']))
    # The raw FHI storage loader is an opaque input to QEMU. Do not export its
    # file tree. Only the named board tables and their caller are staged here.
    with QnxImage(FILES['QNX_rfs.img']) as qnx:
        install(TMP/'graphics-qnx-fhi-sd-raw.ifs', META['fhi'], [qnx.read_file(7)])
        for inode in (3, 31):
            image = expand(qnx.read_file(inode), 0)
            install(A14/f'ifs/{inode}.img', META['containers'][str(inode)], [image])
            if inode == 3:
                for name, dest in BOARD.items():
                    spec = META['board'][name]
                    off = spec['offset']
                    install(A14/'disassembly'/dest, spec['sha256'], [image[off:off+spec['size']]])
    raw = subprocess.check_output(['debugfs', '-R', 'cat /hvImage_abl_emmc',
                                   FILES['hvImage_abl_emmc.img']], stderr=subprocess.DEVNULL)
    if sha256(raw).hexdigest() != META['hv_file']:
        raise ValueError("Stock hypervisor image doesn't match A14")
    # The IPK has an envelope after the IFS. Use the stock header's length.
    start = 548
    stored = int.from_bytes(raw[start+36:start+40], 'little')
    if raw[:4] != b'ipk.' or not 1024 < stored <= len(raw)-start:
        raise ValueError("Invalid stock hypervisor container geometry")
    install(A14/'hv-ifs.img', META['containers']['hv'], [expand(raw[:start+stored], start)])
    print('Stock A14 boot inputs verified. Keep tmp/ private.', flush=True)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zip', type=Path, required=True)
    extract(parser.parse_args().zip)
