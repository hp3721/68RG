"""Verify stock reference media and reconstruct the TG1CMM Linux image offline.

No output is accepted for installation. Does not analyze or modify the updater.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import tempfile
import zipfile

if __package__:
    from .inventory import ROOT, parse_header
    from .carplay_config import load_image, transform
else:
    from inventory import ROOT, parse_header
    from carplay_config import load_image, transform

SOURCE = 'rb_update_2025_GR86_HU_A_14.zip'
ARCHIVE = 'bc4ddee1bff7a37d3a8d1c6ce2fb754bb2eea20ad7e15ffc59f5bcf32a3058aa'
BUILD = 'TG1CMM160-980'
FAMILY = 'TG1CMM'


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def transfer(stream, size, expected, out=None):
    h = hashlib.sha256()
    while size:
        data = stream.read(min(size,4<<20))
        if not data:
            raise EOFError('Truncated stock reference')
        h.update(data)
        if out is not None:
            out.write(data)
        size -= len(data)
    check(h.hexdigest()==expected,'Stock component digest mismatch')


def extract_reference(bundle, package, target):
    info = bundle.getinfo(package['path'])
    check(info.file_size==package['size'],'Unexpected package size')
    with bundle.open(info) as f:
        first=f.read(4)
        size=int.from_bytes(first,'big')
        check(104<=size<=65536,'Unexpected header')
        entries=parse_header(first+f.read(size-4),info.file_size)
        check(len(entries)==len(package['entries']),'Component count mismatch')
        for actual, expected in zip(entries,package['entries'],strict=True):
            check(actual['version']==BUILD and all(expected[k]==v for k,v in actual.items()),
                  'Wrong build or component layout')
            check(f.tell()==actual['offset'],'Unexpected source position')
            if actual['name']=='Linux_rfs.img':
                with target.open('xb') as output:
                    transfer(f,actual['size'],expected['sha256'],output)
            else:
                transfer(f,actual['size'],expected['sha256'])
        check(not f.read(1),'Unaccounted bytes')
    return entries


def classify(version):
    if not version:
        return 'Installed version unknown'
    version = version.strip().upper()
    if version==BUILD:
        return 'Matches the A14 USB reference label. Same-build recovery is unverified'
    if version in {f'TG1CMM160-{s}70' for s in '5678'}:
        return 'OTA A14 variant. No exact USB source for this version in the local set'
    if version == 'TG1CMM140-780':
        return 'Matches the A12 USB archive label. The A14 patch target is a different build'
    if version in {'TG1CMM150-570', 'TG1CMM150-670', 'TG1CMM150-770', 'TG1CMM150-880'}:
        return 'A13 label listed by Toyota. No exact A13 source in the local set'
    return 'No exact match to the selected A14 USB reference'


def verify(installed=None):
    inventory=json.loads((ROOT/'analysis/inventory.json').read_text(encoding='utf-8'))
    base=inventory['US/'+SOURCE]
    check(base['sha256']==ARCHIVE,'Inventory reference mismatch')
    package=base['packages'][FAMILY]
    archives={region:ROOT/region/SOURCE for region in ('US','CAN')}
    check(not archives['US'].samefile(archives['CAN']),'US/CAN paths reference one file')
    for region, path in archives.items():
        check(path.stat().st_size==base['size'] and digest(path)==ARCHIVE,
              f'Unexpected {region} archive')
    work=ROOT/'tmp'
    bench=work/'linux'/Path(SOURCE).stem/FAMILY/'Linux_rfs.img'
    with tempfile.TemporaryDirectory(dir=work,prefix='stock-check-') as directory:
        image=Path(directory)/'reference.img'
        with zipfile.ZipFile(archives['CAN']) as z:
            names=[i.filename for i in z.infolist() if not i.is_dir()]
            expected=set(base['other_files']) | {p['path'] for p in base['packages'].values()}
            check(len(names)==len(expected) and set(names)==expected,'Unexpected ZIP members')
            for name,sha in base['other_files'].items():
                with z.open(name) as f:
                    transfer(f,z.getinfo(name).file_size,sha)
            rows=csv.reader(z.read('REPRO_MNG.csv').decode('utf-8-sig').splitlines())
            assemblies=[row[0] for row in rows if len(row)>1 and row[1]==FAMILY]
            check(assemblies==package['assemblies'],'Assembly list mismatch')
            entries=extract_reference(z,package,image)
        original=next(e for e in package['entries'] if e['name']=='Linux_rfs.img')
        check(digest(image)==original['sha256']==digest(bench),'Linux image mismatch')
        variant, stock=load_image(image)
        check(variant=='A14','Unexpected CarPlay component build')
        delta=transform(stock)
        check(delta==(work/'voice-lab.cfg').read_bytes(),'Local experiment has drifted')
        check(transform(delta,reverse=True)==stock,'Config undo failed')
        return dict(build=BUILD,installed=classify(installed),family_patterns=assemblies,
                    archives=[p.relative_to(ROOT).as_posix() for p in archives.values()],
                    verified_archive_sha256=ARCHIVE,verified_archive_bytes=base['size'],
                    target_package=package['path'],target_package_bytes=package['size'],
                    target_member_hashes_checked=len(entries),
                    target_sections=sorted({e['section'] for e in entries}),
                    other_checked=sorted(base['other_files']),
                    has_fs_recover=any('FS_RECOVER' in n.upper() for n in
                                      names+[e['name'] for e in entries]),
                    reconstructed_linux_matches_bench=True,linux_sha256=original['sha256'],
                    restored_config_sha256=hashlib.sha256(stock).hexdigest(),
                    candidate_config_sha256=hashlib.sha256(delta).hexdigest(),
                    scope='Local original media and reference files only. No vehicle readback, '
                          'same-build acceptance, boot recovery or custom installation verified.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--installed',help='Optional exact software label from the head unit')
    parser.add_argument('--classify-only', action='store_true',
                        help='compare the displayed label without reading or extracting archives')
    args = parser.parse_args()
    if args.classify_only:
        if not args.installed or not args.installed.strip():
            parser.error('--classify-only requires the Software Version with --installed')
        print(classify(args.installed))
    else:
        print(json.dumps(verify(args.installed),indent=2))
