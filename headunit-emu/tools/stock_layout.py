"""Check the A14 root choices and separate data mounts without running firmware."""
import hashlib
import itertools
import json
from pathlib import Path
import re
import subprocess
import zipfile

if __package__:
    from .projection import SEVEN
    from .stock_recovery import ARCHIVE, BUILD, FAMILY, ROOT, SOURCE, check, digest
else:
    from projection import SEVEN
    from stock_recovery import ARCHIVE, BUILD, FAMILY, ROOT, SOURCE, check, digest

CONFIGS = [f'linux.config_{i}' for i in range(1, 7)]
SCRIPTS = [f'mount_qnxrootfs_{i}.sh' for i in (1, 2)]
LINUX = {'Linux rootfs(1)', 'Linux rootfs(2)', 'Linux application data',
         'Linux backup data', 'Linux logging data', 'Linux gracenote data', 'Secure data'}
QNX = {'QNX rootfs(1)', 'QNX rootfs(2)'}


def parse_config(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    roots = re.findall(r'^cmdline\s+"root=/dev/(vd[ab])\s+rootfstype=ext4\b', text, re.M)
    check(len(roots) == 1, 'Expected a single Linux root selection')
    devices = {}
    for i, line in enumerate(lines):
        label = re.fullmatch(r'#\s*p\d+\s*\((ext4|qnx6)\)\s*:\s*(.+)', line)
        if not label:
            continue
        fs, name = label.groups()
        check(name not in devices and (fs == 'qnx6') == (name in QNX), 'Invalid label')
        check(i+2 < len(lines) and lines[i+1] == 'vdev virtio-blk', 'Missing block device')
        host = re.fullmatch(r'hostdev\s+(/dev/\S+)', lines[i+2])
        check(host, 'Missing backing device')
        devices[name] = host[1]
    exposed = set(devices) & QNX
    check(set(devices) - exposed == LINUX and len(exposed) <= 1, 'Unexpected volume set')
    return roots[0], next(iter(exposed), None), devices


def topology(files):
    devices, choices = {}, {}
    for name in CONFIGS:
        root, exposed, mapping = parse_config(files[name])
        for label, dev in mapping.items():
            check(devices.setdefault(label, dev) == dev, 'Inconsistent device across profiles')
        choices[name] = dict(linux_root=root, qnx_exposed_to_guest=exposed)
    pairs = {(v['linux_root'], v['qnx_exposed_to_guest']) for v in choices.values()}
    check(pairs == set(itertools.product(('vda', 'vdb'), QNX | {None})), 'Incomplete profile matrix')
    check(len(set(devices.values())) == len(devices), 'Shared backing device')
    for i, script in enumerate(SCRIPTS, 1):
        mounts = re.findall(r'^\s*mount -tqnx6 -r (/dev/\S+) /mnt2\s*$', files[script], re.M)
        check(mounts == [devices[f'QNX rootfs({i})']], 'QNX mount mismatch')
    return choices


def entries_for(package):
    entries = [e for e in package['entries'] if e['name'] in CONFIGS + SCRIPTS]
    check(len(entries) == len(set(e['name'] for e in entries)) == 8, 'Missing or duplicate layout file')
    return {e['name']: e['sha256'] for e in entries}


def inspect_mounts(image):
    def read(path):
        return subprocess.check_output([SEVEN, 'x', '-so', str(image),
                                        path.replace('/', '\\')]).decode(errors='replace')

    mounts = {}
    for name in ('gracenote', 'data', 'pdm', 'log'):
        script = read(f'usr/bin/blockmount_{name}.sh')
        pairs = set(re.findall(r'^\s*mount -t ext4 .*?(/dev/vd[a-z])\s+(/\S+)', script, re.M))
        check(len(pairs) == 1, f'Ambiguous {name} mount')
        device, path = pairs.pop()
        check(path not in mounts, 'Duplicate mount')
        mounts[path] = device
    check(mounts == {'/data': '/dev/vdd', '/pdm': '/dev/vde', '/log': '/dev/vdf',
                     '/usr/etc/audio/gracenote': '/dev/vdc'}, 'Unexpected guest mounts')
    check('/usr/bin/blockmount_data.sh' in read('lib/systemd/system/mount-data.service'),
          'Data mount service changed')
    registry = '/data/tel/gstreamer-1.0/registry.x86_64.bin'
    check('GST_REGISTRY_1_0=' + registry in read('lib/systemd/system/carplay.service'),
          'CarPlay registry path changed')
    return dict(ext4_mounts=mounts, carplay_registry=registry)


def audit():
    inventory = json.loads((ROOT/'analysis/inventory.json').read_text(encoding='utf-8'))
    base = inventory['US/'+SOURCE]
    check(base['sha256'] == ARCHIVE, 'Inventory reference mismatch')
    pkg = base['packages'][FAMILY]
    hashes = entries_for(pkg)
    builds = set()
    for bundle in inventory.values():
        for package in bundle.get('packages', {}).values():
            if entries_for(package) == hashes:
                builds.add(package['entries'][0]['version'])
    files = {}
    with zipfile.ZipFile(ROOT/'US'/SOURCE) as archive, archive.open(pkg['path']) as stream:
        for e in pkg['entries']:
            check(e['version'] == BUILD, 'Unexpected reference version')
            if e['name'] in hashes:
                stream.seek(e['offset'])
                data = stream.read(e['size'])
                check(hashlib.sha256(data).hexdigest() == hashes[e['name']], 'Layout digest mismatch')
                files[e['name']] = data.decode()
    image = ROOT/'tmp/linux'/Path(SOURCE).stem/FAMILY/'Linux_rfs.img'
    images = sorted(e['name'] for e in pkg['entries'] if e['name'].endswith('.img'))
    check(images == ['Linux_rfs.img', 'QNX_rfs.img', 'hvImage_abl_emmc.img'], 'Image set changed')
    linux = next(e for e in pkg['entries'] if e['name'] == 'Linux_rfs.img')
    check(digest(image) == linux['sha256'], 'Linux disk mismatch')
    return dict(reference=BUILD, package_images=images, profiles=topology(files),
                distinct_linux_root_devices=2, distinct_qnx_root_devices=2,
                separate_data_devices=True, **inspect_mounts(image),
                builds_matching_eight_layout_hashes=sorted(builds),
                scope='Static configuration only. Active roots, retained contents, data cleanup, '
                      'same-version installation and boot recovery remain unknown.')


if __name__ == '__main__':
    print(json.dumps(audit(), indent=2))
