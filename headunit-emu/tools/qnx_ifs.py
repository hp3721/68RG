"""Catalog the three nested TG1CMM A14 QNX image filesystems.

Run under Ubuntu with liblzo2 installed. --stage retains raw imagefs files
in tmp/a14/ifs for static inspection. No image path is used as a host path.

Format references:
https://qnx.com/developers/docs/7.0.0/com.qnx.doc.neutrino.building/topic/ipl/ipl_startup_header.html
https://docs.rs/qnx-ifs/latest/qnx_ifs/ucl/index.html
"""
import argparse
import ctypes as c
from hashlib import sha256
import json
import stat
import struct
import sys

if __package__:
    from .qnx_catalog import ROOT, EXPECTED, QnxImage, check
else:
    from qnx_catalog import ROOT, EXPECTED, QnxImage, check


def lzo_decoder():
    decode = c.CDLL('liblzo2.so.2').lzo1x_decompress_safe
    decode.argtypes = [c.c_char_p, c.c_size_t, c.c_char_p, c.POINTER(c.c_size_t), c.c_void_p]
    out = c.create_string_buffer(65536)

    def unpack(src):
        size = c.c_size_t(len(out))
        check(decode(src, len(src), out, c.byref(size), None) == 0, 'Invalid LZO1X block')
        return out.raw[:size.value]
    return unpack


def nrv2b(src):
    """Decode one bounded QNX UCL NRV2B-8 block."""
    i = held = left = 0
    out = bytearray()
    distance = 1

    def byte():
        nonlocal i
        if i >= len(src):
            raise ValueError('Incomplete UCL block')
        i += 1
        return src[i-1]

    def bit():
        nonlocal held, left
        if left == 0:
            held, left = byte(), 8
        left -= 1
        return (held >> left) & 1

    def prefix():
        number = 1
        for _ in range(25):
            number = number * 2 + bit()
            if bit():
                return number
        raise ValueError('UCL prefix too long')

    while True:
        if bit():
            check(len(out) < 65536, 'Oversize UCL literal')
            out.append(byte())
            continue
        code = prefix()
        if code != 2:
            distance = (code-3) * 256 + byte() + 1
            if distance == 1 << 32:
                check(i == len(src), 'Trailing UCL bytes')
                return out
        check(0 < distance <= len(out), 'Invalid UCL distance')
        run = (bit() << 1) | bit()
        if not run:
            run = prefix() + 2
        run += 1 + (distance > 0xd00)
        check(len(out) + run <= 65536, 'Oversize UCL match')
        repeats = (run + distance - 1) // distance
        out.extend((out[-distance:] * repeats)[:run])


def checksum(data):
    return (sys.byteorder == 'little' and len(data) % 4 == 0 and
            sum(memoryview(data).cast('I')) & 0xffffffff == 0)


def expand(data, start):
    check(data[start:start+4] == b'\xeb\x7e\xff\x00', 'Startup signature')
    startup, stored, _, size = struct.unpack_from('<4I', data, start+32)
    check(256 <= startup < stored == len(data)-start and 92 < size <= 128 << 20, 'IFS geometry')
    check(checksum(memoryview(data)[start:]), 'Stored IFS checksum')
    codec = data[start+6] & 12
    check(codec in (8, 12), 'Unexpected IFS compression')
    decode = lzo_decoder() if codec == 8 else nrv2b
    image = bytearray()
    pos = start + startup
    while len(image) < size:
        count = int.from_bytes(data[pos:pos+2], 'big')
        pos += 2
        check(count and pos + count <= len(data)-6, 'Invalid IFS compressed size')
        chunk = decode(data[pos:pos+count])
        check(0 < len(chunk) <= min(65536, size-len(image)), 'Unexpected IFS block size')
        image.extend(chunk)
        pos += count
    check(6 <= len(data)-pos <= 9 and not any(data[pos:-4]), 'Invalid IFS trailer')
    check(checksum(image), 'Uncompressed IFS checksum')
    return image


def catalog(image):
    check(image[:8] == b'imagefs\x04', 'Expected little-endian A14 imagefs')
    size, limit, p = struct.unpack_from('<III', image, 8)
    check(size == len(image) and 92 == p < limit <= size-4, 'IFS directory bounds')
    rows, seen, paths = [], set(), set()
    while p < limit-4:
        length, ino, mode = struct.unpack_from('<H2xII', image, p)
        check(length >= 28 and length % 4 == 0 and p+length <= limit-4, 'IFS record bounds')
        kind = {stat.S_IFDIR: 'dir', stat.S_IFREG: 'file', stat.S_IFLNK: 'symlink'}.get(stat.S_IFMT(mode))
        check(kind and ino and ino not in seen, 'Invalid IFS entry or repeated inode')
        seen.add(ino)
        name_start = p + {'dir': 24, 'symlink': 28, 'file': 32}[kind]
        end = image.find(b'\0', name_start, p+length)
        check(end >= name_start, 'Unterminated IFS name')
        path = '/' + image[name_start:end].decode()
        check(path not in paths and (path == '/') == (ino == 1), 'Invalid IFS path')
        paths.add(path)
        row = dict(inode=ino, path=path, kind=kind, size=0)
        if kind == 'file':
            offset, size = struct.unpack_from('<II', image, p+24)
            check(limit <= offset <= len(image)-4-size, 'IFS file bounds')
            data = memoryview(image)[offset:offset+size]
            row.update(offset=offset, size=size, sha256=sha256(data).hexdigest(),
                       elf=data[:4] == b'\x7fELF')
        elif kind == 'symlink':
            off, n = struct.unpack_from('<HH', image, p+24)
            check(name_start+off == end+1 and name_start+off+n < p+length, 'IFS symlink bounds')
            row['size'] = n
        rows.append(row)
        p += length
    check(p+4 == limit and not any(image[p:limit]), 'IFS directory trailer')
    return sorted(rows, key=lambda r: r['path'])


def stage_image(ino, image):
    folder = ROOT/'tmp/a14/ifs'
    check(folder.resolve() == folder and ino in (3, 7, 31), 'Unexpected IFS destination')
    folder.mkdir(exist_ok=True)
    dest = folder/f'{ino}.img'
    if dest.exists():
        check(dest.resolve() == dest and dest.read_bytes() == image, 'Staged IFS differs')
    else:
        with dest.open('xb') as f:
            f.write(image)


def inspect(stage=False):
    containers = []
    with QnxImage() as q:
        check(sha256(q.disk).hexdigest() == EXPECTED, 'Unexpected QNX image')
        for row in q.catalog():
            if not row['path'].endswith('.ifs'):
                continue
            ino = row['inode']
            raw = q.read_file(ino)
            image = expand(raw, 512 if ino == 7 else 0)
            entries = catalog(image)
            if stage:
                stage_image(ino, image)
            containers.append(dict(inode=ino, path=row['path'], size=len(image),
                                   sha256=sha256(image).hexdigest(), entries=entries))
    check({c['inode'] for c in containers} == {3, 7, 31}, 'Unexpected IFS set')
    return dict(image_sha256=EXPECTED, containers=containers)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', action='store_true', help='Keep decompressed images for offline inspection')
    print(json.dumps(inspect(parser.parse_args().stage), indent=2))
