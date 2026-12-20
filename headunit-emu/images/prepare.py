"""Rebuild the A14 emulator from a verified stock ZIP and the local QNX SDK."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess as sp
import sys

import board
from stock import ROOT, TMP, A14, SYSROOT, extract, digest

HOME = TMP / 'a14-home'
GFX = ROOT / 'tools/graphics'
LINUX = GFX / 'stock_systemd_adapter'
STATE = HOME / 'stages'
sys.path.insert(0, str(GFX))
from prepare_qnx_base_card import build_card


def idle():
    if os.path.lexists(TMP/'qemu_slot.lock'):
        raise ValueError('Release the emulator slot before staging')


def temp_path(value):
    path = Path(value)
    if not path.is_absolute():
        path = ROOT / path
    if not path.is_relative_to(TMP) or path.resolve(strict=True) != path:
        raise ValueError('Unexpected path outside this workspace')
    return path


def repath(p):
    return str(temp_path(p).relative_to(ROOT))


def record(p):
    path = temp_path(p)
    return {'file': repath(path), 'sha256': digest(path)}


def checkpoint(name, builder):
    idle()
    pin = STATE / (name + '.json')
    if pin.exists():
        ref = json.loads(temp_path(pin).read_bytes())
        path = temp_path(ref['file'])
        if record(path) != ref:
            raise ValueError('Existing stage changed: ' + name)
        print('Verified existing stage', name, flush=True)
        return path
    print('Building', name, flush=True)
    path = temp_path(builder())
    ref = record(path)
    with pin.open('x') as dest:
        json.dump(ref, dest, sort_keys=True)
    return path


def execute(name, *cmd, key=None):
    idle()
    log = STATE / (name + '-' + secrets.token_hex(4) + '.log')
    with log.open('xb') as f:
        ret = sp.run([str(c) for c in cmd], stdout=f, stderr=sp.STDOUT, cwd=ROOT)
    if ret.returncode:
        raise RuntimeError(f'{name} failed. Inspect the local build log at {repath(log)}')
    if key:
        matched, = [s[len(key)+1:] for s in log.read_text(errors='replace').splitlines()
                    if s.startswith(key+'=')]
        return temp_path(matched)


def graphics():
    execute('graphics', sys.executable, '-B', GFX/'portable/prepare_graphics.py', '--image', SYSROOT)
    return TMP/'graphics-deps/video-software/video-libraries.local.sha256'


def initial():
    path = execute('systemd', 'sh', GFX/'prepare_stock_systemd_diag.sh',
                   key='GR86_SYSTEMD_DIAG_READY')
    return execute('display', 'sh', LINUX/'prepare.sh', repath(path),
                   key='GR86_SYSTEMD_HOME_READY')


def diagnostic(initial_root):
    return execute('observe', 'sh', LINUX/'observe/prepare_paired_observe.sh',
                   repath(initial_root), key='GR86_PAIRED_LINUX_OBSERVER_READY')


def transmitter(diag):
    folder = execute('transmitter', 'sh', GFX/'prepare_stock_linux_pair_disks.sh',
                     '--diagnostic-root', repath(diag), '--air-transmitter',
                     key='GR86_LINUX_PAIR_DISKS')
    return folder/'root-air-transmitter.img'


def dual(tx):
    return execute('dual', 'bash', LINUX/'stage_dual_output.sh', repath(tx), digest(tx),
                   key='DUAL_BASE')


def scene(path, profile):
    out = board.directory('stock-linux-pair')
    image = out / 'root-air-transmitter.img'
    for item in ('weston-before.ini', 'weston-after.ini'):
        shutil.copyfile(path.parent/item, out/item)
    (out/'scene-stage.txt').write_text(out.name + '\n')
    sp.run(['cp', '--sparse=always', '--reflink=auto', path, image], check=True)
    if digest(image) != digest(path):
        raise ValueError('Incomplete copy of the dual display image')
    options = ('observe off stock panel observe isolated off' if profile == 'projection'
               else 'software measure stock panel off off off')
    execute(profile, 'bash', LINUX/'stage_scene.sh', repath(out), 'mesa-local', 'rebuild',
            'notify', 'omit', '128', *options.split())
    return image


def card():
    path = TMP/'qnx-linux-vmvga-runs'/('input-'+secrets.token_hex(16))/'card.img'
    build_card(A14/'QNX_rfs.img', A14/'NAVIHVOS_mount_qnxrootfs_1.sh.bin', path)
    return path


def profile_record(helper, fixture, diag, linux):
    return {'board': 'TG1CMM-A14-FHI-VMware', 'controls': 'cid-ser8',
            'helper': record(helper), 'card': record(fixture),
            'diagnostic': record(diag), 'linux': record(linux)}


def save_profile(profile, selected):
    pin = HOME/(profile+'.json')
    if pin.exists():
        if json.loads(temp_path(pin).read_bytes()) != selected:
            raise ValueError('Already have a different local profile. Use a fresh extraction.')
    else:
        with pin.open('x', encoding='ascii') as stream:
            json.dump(selected, stream, indent=2, sort_keys=True)
            stream.write('\n')
    print('Ready:', repath(pin), flush=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--zip', type=Path, required=True, help='Owner-supplied original A14 ZIP')
    cli.add_argument('--sdk-image', default=os.environ.get('GR86_QNX_SDK_IMAGE', 'cerroy/qnx700:1.0'))
    cli.add_argument('--profile', choices=['panel','projection'], default='projection')
    cli.add_argument('--model-fixture', action='store_true', help='Use the disposable GR86 receiver model')
    cli.add_argument('--qnx-events', action='store_true', help='Monitor only fixed QNX event categories')
    cli.add_argument('--local-openwfd', type=Path, help='Existing mirror of pinned OpenWFD')
    cli.add_argument('--stock-only', action='store_true', help='Only verify and derive the clean firmware inputs')
    args = cli.parse_args()
    if sys.platform != 'linux' or not re.fullmatch(r'/mnt/[a-z]/[a-zA-Z0-9_./-]+', str(ROOT)):
        cli.error('Use WSL Ubuntu in a space-free ASCII folder on a mounted Windows drive')
    idle()
    if STATE.resolve() != STATE:
        cli.error('No redirected output directories')
    STATE.mkdir(parents=True, exist_ok=True)
    os.environ.update(TMPDIR=str(TMP), PYTHONDONTWRITEBYTECODE='1')
    extract(args.zip.resolve(strict=True))
    if args.stock_only:
        return
    for tool in ('docker','mcopy','mkfs.vfat','debugfs','qemu-img','gcc','g++','git'):
        if shutil.which(tool) is None:
            cli.error('Required tool missing: ' + tool)
    checkpoint('graphics', graphics)
    fixture = checkpoint('card', card)
    variant = 'helper' + ('-model' if args.model_fixture else '') + ('-events' if args.qnx_events else '')
    helper = checkpoint(variant, lambda:board.build(args.sdk_image, args.local_openwfd,
                        model_fixture=args.model_fixture, qnx_events=args.qnx_events))
    init = checkpoint('display', initial)
    diag = checkpoint('diagnostic', lambda:diagnostic(init))
    tx = checkpoint('transmitter', lambda:transmitter(diag))
    both = checkpoint('dual', lambda:dual(tx))
    linux = checkpoint(args.profile, lambda:scene(both, args.profile))
    save_profile(args.profile, profile_record(helper, fixture, diag, linux))


if __name__ == '__main__':
    main()
