"""Rebuild the QNX RAM helper using the owner's SDK and clean A14 inputs."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import subprocess as sp
import sys

from stock import ROOT, TMP, A14, META, HERE, digest

GFX = ROOT / 'tools/graphics'
ADAPTER = GFX / 'stock_boot_adapter'
DUAL = GFX / 'dual_wfd'
WFD_COMMIT = '511d94802d64c5159e9d1f9e2ba709e946ad4a61'
SPECS = json.loads((HERE / 'helper.json').read_bytes())


def run(*args):
    sp.run([str(a) for a in args], cwd=ROOT, check=True)


def directory(prefix):
    path = TMP / (prefix + '.' + secrets.token_hex(4))
    if path.resolve() != path:
        raise ValueError('Redirected staging path')
    path.mkdir()
    return path


def read_image(name, offset, length):
    path = A14 / ('hv-ifs.img' if name == 'hv' else 'ifs/'+name+'.img')
    with path.open('rb') as stream:
        stream.seek(offset)
        return stream.read(length)


def checked_data(name, data):
    if sha256(data).hexdigest() != SPECS[name][0]:
        raise ValueError("Unexpected source bytes for " + name)
    return data


def sdk_or_source(name, work):
    _, kind, arg, *fields = SPECS[name]
    if kind == 'sdk':
        return checked_data(name, (work/'sdk'/arg).read_bytes())
    if kind == 'source':
        return checked_data(name, (ROOT/arg).read_bytes())
    if kind == 'ifs':
        return checked_data(name, read_image(arg, *fields))
    raise ValueError('Wrong source category')


def derived(name, work):
    if name == 'base/etc/dlt-guest.conf':
        row = META['board']['dlt.conf']
        data = read_image('3', row['offset'], row['size'])
        if sha256(data).hexdigest() != row['sha256']:
            raise ValueError("Unexpected base DLT configuration")
        return (data.decode('latin1').replace('\r\n', '\n')
                .replace('PersistanceStoragePath = /log/dlt', 'PersistanceStoragePath = /tmp')
                .replace('MessageFilterConfigFile = /etc/', 'MessageFilterConfigFile = /base/base/etc/')
                .replace('# PrintASCII = 1', 'PrintASCII = 1').replace('\n', '\r\n').encode('latin1'))
    if name == 'adapter/graphics-setup-vmvga.sh':
        data = (DUAL/'graphics-setup-vmvga-dual.sh').read_text()
        data = data.replace('GRAPHICS_ROOT=', 'ln -Psf /sbin/screen /sbin/gpuhighpri1\nGRAPHICS_ROOT=', 1)
        data = data.replace('on -C1 /sbin/screen -c "$config" &', 'on -C1 gpuhighpri1 -c "$config"')
        return ''.join(row for row in data.splitlines(keepends=True)
                       if not row.startswith(('pidin -p screen ', 'grep screen '))).encode()
    if name == 'adapter/gpuhighpri3':
        data = (DUAL/'gpuhighpri3-dual').read_text()
        return data.replace('exec /usr/local/base/usr/bin/MIDDraw',
                            'PATH=/usr/local/base/usr/bin:/sbin:/bin:/usr/sbin:/usr/bin:/proc/boot; export PATH\n'
                            'exec gpuhighpri3').encode()
    if name in ('vmware/graphics-display2.conf', 'vmware/graphics-meter.conf'):
        data = sdk_or_source('vmware/graphics.conf', work)
        data = data.replace(b'1280 x 720', b'480 x 272').replace(b'1280x720', b'480x272')
        if name.endswith('display2.conf'):
            data = data.replace(b'begin globals\n', b'begin globals\n    default-display = 2\n')
            data = data.replace(b'display internal', b'display 2').replace(b'display = internal', b'display = 2')
        return data
    if name == 'vmware/libHwWFDvmware-meter.so':
        # The second local VMware display uses port 2. This only affects the
        # emulator's local copy of the hash-pinned VMware SDK display driver.
        data = bytearray(sdk_or_source('vmware/libHwWFDvmware.so', work))
        for pos in (19112, 19162):
            if data[pos] != 1:
                raise ValueError('Unexpected VMware port layout')
            data[pos] = 2
        return data
    return None


def headers(local):
    checkout = TMP / 'openwfd-headers'
    if local is None:
        if not checkout.exists():
            run('git', 'init', '--quiet', '--bare', checkout)
            run('git', '-C', checkout, 'fetch', '--depth=1', '--no-tags',
                'https://github.com/Robin329/OpenWFD.git', WFD_COMMIT)
    else:
        checkout = local.resolve(strict=True)
    dest = TMP / 'openwfd-export'
    if not dest.exists():
        dest.mkdir()
        data = sp.check_output(['git', '-c', 'core.autocrlf=false', '-C', checkout,
                                'archive', WFD_COMMIT, 'khronos_include'])
        sp.run(['tar', '-xf', '-', '-C', dest], input=data, check=True)
    if not (dest/'khronos_include/WF/wfd.h').is_file():
        raise ValueError("OpenWFD headers not present")
    return dest/'khronos_include'


def compile_board(work, sdk, local_headers):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@-]*', sdk):
        raise ValueError('Expected a local Docker image name')
    wf = headers(local_headers)
    run(sys.executable, '-IB', ADAPTER/'prepare_cid_format.py', work)
    run(sys.executable, '-IB', ADAPTER/'read_psm_board.py', work)
    paths = sorted({v[2] for v in SPECS.values() if v[1] == 'sdk'})
    (work/'sdk.files').write_text(''.join(v+'\n' for v in paths))
    run('docker', 'run', '--rm', '--pull', 'never', '--network', 'none', '--read-only',
        '--tmpfs', '/tmp:rw,exec', '--cap-drop', 'ALL', '--security-opt=no-new-privileges',
        '-v', f'{GFX}:/src:ro', '-v', f'{wf}:/wf:ro', '-v', f'{work}:/out:rw',
        '-v', f'{HERE}/build-board.sh:/build-board.sh:ro', sdk, 'bash', '/build-board.sh')
    run(sys.executable, '-IB', ADAPTER/'check_pbm_board.py', work/'libPBM_Manifest.so.1', '--native-names')
    run(sys.executable, '-IB', ADAPTER/'check_psm_board.py', work/'libPSM_Manifest.so.1')


def populate(work):
    tree = work/'tree'
    tree.mkdir()
    hashes = {}
    for name, (reference, kind, *args) in SPECS.items():
        path = tree/name
        if path.resolve() != path or not path.is_relative_to(tree):
            raise ValueError('Unexpected helper member path')
        path.parent.mkdir(parents=True, exist_ok=True)
        if kind == 'selector':
            data = checked_data(name, (A14/'NAVIHVOS_mount_qnxrootfs_1.sh.bin').read_bytes())
        elif kind == 'build':
            data = derived(name, work)
            if data is None:
                data = (work/args[0]).read_bytes()
                if not data.startswith(b'\x7fELF\x02\x01') or data[18:20] != b'\x3e\x00':
                    raise ValueError('Expected an x86-64 QNX build for ' + name)
            else:
                checked_data(name, data)
        else:
            data = sdk_or_source(name, work)
        hashes[name] = sha256(data).hexdigest()
        path.write_bytes(data)
    for option in ('qemu-tg1cmm', 'observe-home-dlt'):
        if (work/option).is_file():
            marker = 'adapter/' + option
            (tree/marker).touch(exist_ok=False)
            hashes[marker] = sha256(b'').hexdigest()
    (work/'built.json').write_text(json.dumps(hashes, indent=2)+'\n')
    image = work/'helper.img'
    with image.open('xb') as f:
        f.truncate(128 << 20)
    run('mkfs.vfat', '-F', '32', '--invariant', image)
    os.environ['MTOOLSRC'] = '/dev/null'
    run('mcopy', '-s', '-i', image, *sorted(tree.iterdir()), '::/')
    verify = work/'verify'
    verify.mkdir()
    run('mcopy', '-s', '-i', image, '::*', verify)
    observed = {p.relative_to(verify).as_posix():digest(p) for p in verify.rglob('*') if p.is_file()}
    if observed != hashes:
        raise ValueError('FAT readback mismatch')
    changed = [p for p, v in hashes.items() if p in SPECS and SPECS[p][0] != v]
    print(f"QNX FAT readback verified for {len(hashes)} files. Locally compiled hashes differing "
          f"from the reference build: {len(changed)}", flush=True)
    return image


def build(sdk, local_headers=None, *, model_fixture=False, qnx_events=False):
    work = directory('stock-boot-trace')
    if model_fixture:
        (work/'qemu-tg1cmm').touch(exist_ok=False)
    if qnx_events:
        (work/'observe-home-dlt').touch(exist_ok=False)
    print('Staging', work.relative_to(ROOT), flush=True)
    compile_board(work, sdk, local_headers)
    return populate(work)


if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sdk-image', required=True)
    p.add_argument('--local-openwfd', type=Path)
    p.add_argument('--model-fixture', action='store_true', help='Use the disposable GR86 receiver model')
    p.add_argument('--qnx-events', action='store_true', help='Count fixed stock DLT labels inside QNX')
    args = p.parse_args()
    print(build(args.sdk_image, args.local_openwfd, model_fixture=args.model_fixture,
                qnx_events=args.qnx_events).relative_to(ROOT))
