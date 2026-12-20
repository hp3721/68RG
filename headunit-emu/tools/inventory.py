"""Read the GR86 A12/A14 ZIPs without mounting or executing their contents."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'analysis'


def parse_header(data, size):
    def word(pos):
        return struct.unpack_from('>I', data, pos)[0]

    def label(pos, limit):
        length = word(pos)
        if not 0 < length <= limit:
            raise ValueError('Unexpected string length')
        return data[pos+4:pos+4+length].decode('ascii')

    if label(4, 32) != 'NAVI' or data[84:88] != b'TIFF' or word(88) != 3:
        raise ValueError('Unknown package header')
    cursor = word(0)
    entries = []
    for start in struct.unpack_from('>3I', data, 92):
        section, version = label(start, 32), label(start+36, 32)
        for index in range(word(start+72)):
            pos = start + 76 + index * 152
            length, offset = struct.unpack_from('>QQ', data, pos+136)
            if pos+152 > word(0) or offset != cursor or offset+length > size:
                raise ValueError('Unexpected package layout')
            entries.append(dict(section=section, version=version, name=label(pos, 128),
                                size=length, offset=offset))
            cursor += length
    if cursor != size:
        raise ValueError('Incomplete package coverage')
    return entries


def inspect_package(z, member, save):
    with z.open(member) as source:
        first = source.read(4)
        length = int.from_bytes(first, 'big')
        if not 104 <= length <= 65536:
            raise ValueError('Unexpected header size')
        entries = parse_header(first + source.read(length-4), member.file_size)
        for e in entries:
            digest = hashlib.sha256()
            left = e['size']
            keep = save and e['name'] == 'Linux_rfs.img'
            if keep:
                save.mkdir(exist_ok=True, parents=True)
            target = (save / e['name']).open('xb') if keep else None
            try:
                while left:
                    chunk = source.read(min(left, 4 << 20))
                    if not chunk:
                        raise EOFError(member.filename)
                    if left == e['size']:
                        if chunk[8192:8196] == bytes.fromhex('22111968'):
                            e['magic'] = 'QNX6'
                        if chunk[1080:1082] == b'\x53\xef':
                            e['magic'] = 'ext family'
                        if chunk[514:518] == b'HdrS':
                            e['magic'] = 'x86 Linux boot protocol'
                            e['xloadflags'] = int.from_bytes(chunk[566:568], 'little')
                    digest.update(chunk)
                    if target:
                        target.write(chunk)
                    left -= len(chunk)
            finally:
                if target:
                    target.close()
            e['sha256'] = digest.hexdigest()
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--linux', action='store_true',
                        help='also save the five Linux filesystems in a fresh tmp/linux directory')
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True)
    files = sorted((*ROOT.glob('US/*.zip'), *ROOT.glob('CAN/*.zip')), key=lambda p:p.name)
    if not files:
        raise FileNotFoundError('No US or CAN ZIPs')
    seen = {}
    result = {}
    for p in files:
        key = p.relative_to(ROOT).as_posix()
        print(key, flush=True)
        with p.open('rb') as stream:
            sha = hashlib.file_digest(stream, 'sha256').hexdigest()
        info = result[key] = dict(size=p.stat().st_size, sha256=sha)
        if sha in seen:
            info['duplicate_of'] = seen[sha]
            continue
        seen[sha] = key
        with zipfile.ZipFile(p) as z:
            csv_file, = [m for m in z.namelist() if m.endswith('REPRO_MNG.csv')]
            rows = list(csv.reader(z.read(csv_file).decode('utf-8-sig').splitlines()))
            info['packages'] = {}
            info['other_files'] = {}
            for m in z.infolist():
                if m.is_dir():
                    continue
                if not m.filename.endswith('/ALLUPD-NAVI.pkg'):
                    info['other_files'][m.filename] = hashlib.sha256(z.read(m)).hexdigest()
                    continue
                model = m.filename.split('/')[-2]
                print(model, flush=True)
                if model not in ('T41CMM', 'TG1CMM', 'TJ1CMM'):
                    raise ValueError('Unexpected hardware family')
                save = ROOT/'tmp'/'linux'/p.stem/model if args.linux else None
                info['packages'][model] = dict(path=m.filename, size=m.file_size,
                    assemblies=[r[0] for r in rows if len(r)>1 and r[1] == model],
                    entries=inspect_package(z, m, save))
    (OUT/'inventory.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')


if __name__ == '__main__':
    main()
