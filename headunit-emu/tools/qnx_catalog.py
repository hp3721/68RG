"""Read-only A14 QNX6 inventory. Never create host paths from image names.

Format references:
https://github.com/torvalds/linux/blob/master/include/linux/qnx6_fs.h
https://github.com/torvalds/linux/blob/master/fs/qnx6/inode.c
https://github.com/torvalds/linux/blob/master/fs/qnx6/dir.c
"""
import argparse
from hashlib import sha256
import json
import mmap
from pathlib import Path
import stat
import struct

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / 'tmp/a14/QNX_rfs.img'
EXPECTED = 'dcbd57be3ff5776166e5d52164395faa7a954ad900eb8de8cfb9932bcf7f3e66'
DATA = 12288


def check(valid, message):
    if not valid:
        raise ValueError(message)


def superblock(buf):
    check(len(buf) == 512 and buf[:4] == bytes.fromhex('22111968'), 'QNX6 magic')
    crc = 0
    for byte in buf[8:]:
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ (0x04C11DB7 if crc >> 31 else 0)) & 0xffffffff
    check(crc == int.from_bytes(buf[4:8], 'little'), 'QNX6 superblock CRC')
    return int.from_bytes(buf[8:16], 'little')


class QnxImage:
    """Little-endian A14 layout only. Refuse unknown records and sparse blocks."""
    def __init__(self, path=IMAGE, *, allow_long_names=False):
        with Path(path).open('rb') as source:
            self.disk = mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            self._open(allow_long_names)
        except Exception:
            self.disk.close()
            raise

    def _open(self, allow_long_names):
        first = self.disk[8192:8704]
        a = superblock(first)
        self.bs, self.total, _, self.blocks = struct.unpack_from('<4I', first, 48)
        end = DATA + self.blocks * self.bs
        check(self.bs == 4096 and len(self.disk) == end + 4096, 'QNX6 geometry')
        second = self.disk[end:end+512]
        b = superblock(second)
        check(first[48:56] == second[48:56] and first[60:64] == second[60:64],
              'QNX6 inconsistent geometry')
        active = first if a >= b else second
        self.serials = [a, b]
        self.allocated = self.total - int.from_bytes(active[56:60], 'little')
        size, *ptr, depth = struct.unpack_from('<Q16IB', active, 72)
        check(size == 128*self.total and 0 < self.allocated <= self.total, 'QNX6 inode count')
        length, *names, levels = struct.unpack_from('<Q16IB', active, 232)
        check(allow_long_names or not length, 'Expected A14 short names only')
        # Closed lab snapshots can have a sparse long-name file even if most
        # directory entries are short. Resolve only the referenced pages.
        check(not length or (not levels and length <= len(names)*self.bs
                             and not length % self.bs), 'Unsupported QNX6 name table')
        self.long_blocks = names[:length//self.bs]
        self.table = self._contents(size, ptr, depth)
        self._rows = self._walk()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.disk.close()

    def _address(self, block):
        check(0 <= block < self.blocks, 'QNX6 block outside data area')
        return DATA + block*self.bs

    def _contents(self, size, ptr, depth):
        n = self.bs//4
        check(depth <= 5 and size <= self.bs*min(self.blocks, 16*n**depth), 'QNX6 inode size')
        out = bytearray()
        for index in range((size+self.bs-1)//self.bs):
            addr = self._address(ptr[index//n**depth])
            for level in reversed(range(depth)):
                pos = addr + 4*((index//n**level) % n)
                addr = self._address(struct.unpack_from('<I', self.disk, pos)[0])
            out.extend(self.disk[addr:addr+min(size-len(out), self.bs)])
        return bytes(out)

    def _node(self, ino):
        check(1 <= ino <= self.total, 'QNX6 inode out of range')
        size, mode, *ptr, depth = struct.unpack_from('<Q24xH2x16IB', self.table, 128*(ino-1))
        kind = {stat.S_IFDIR: 'dir', stat.S_IFREG: 'file', stat.S_IFLNK: 'symlink'}.get(stat.S_IFMT(mode))
        check(kind, f'Unexpected inode type {ino}')
        return kind, size, ptr, depth

    def _name(self, length, field):
        if length != 255:
            check(0 < length <= 27, 'QNX6 invalid short name length')
            return field[:length].decode()
        page, expected = struct.unpack_from('<3xII', field)
        check(page < len(self.long_blocks), 'QNX6 missing long name')
        pos = self._address(self.long_blocks[page])
        size, = struct.unpack_from('<H', self.disk, pos)
        check(27 < size <= 510, 'QNX6 invalid long name length')
        raw = self.disk[pos + 2:pos + 2 + size]
        check(raw.isascii(), 'Expected A14 ASCII long name')
        checksum = 0
        for byte in raw:
            checksum = ((checksum >> 1) + byte) ^ ((checksum & 1) << 31)
        check(checksum == expected, 'QNX6 long name checksum')
        return raw.decode('ascii')

    def _walk(self):
        queue = [('/', 1, 1)]
        rows, dirs, paths = [], set(), set()
        while queue:
            path, ino, parent = queue.pop()
            check(path not in paths, 'Duplicate QNX6 path')
            paths.add(path)
            kind, size, ptr, depth = self._node(ino)
            rows.append(dict(path=path, inode=ino, size=size, kind=kind))
            if kind != 'dir':
                continue
            check(ino not in dirs and size % 32 == 0, 'Invalid QNX6 directory')
            dirs.add(ino)
            links = {}
            data = self._contents(size, ptr, depth)
            for child, length, field in struct.iter_unpack('<IB27s', data):
                if not child:
                    continue
                name = self._name(length, field)
                check('/' not in name and '\0' not in name, 'Invalid QNX6 name')
                if name in ('.', '..'):
                    check(name not in links, 'Duplicate QNX6 parent link')
                    links[name] = child
                else:
                    queue.append((path.rstrip('/')+'/'+name, child, ino))
            check(links == {'.': ino, '..': parent}, 'Invalid QNX6 parent link')
        check(len({r['inode'] for r in rows}) == self.allocated, 'Inconsistent allocated inode count')
        return sorted(rows, key=lambda r: r['path'])

    def catalog(self):
        return [row.copy() for row in self._rows]

    def read_file(self, inode):
        check(any(r['inode'] == inode and r['kind'] == 'file' for r in self._rows),
              'Expected a reachable regular file')
        return self._contents(*self._node(inode)[1:])


def extract(ino, data):
    folder = ROOT/'tmp/a14/qnx'
    check(folder.resolve() == folder and type(ino) is int and ino > 0, 'Invalid extraction path')
    folder.mkdir(exist_ok=True)
    dest = folder/f'{ino}.bin'
    with dest.open('xb') as out:
        out.write(data)
    return dest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--extract', type=int, action='append', default=[])
    args = parser.parse_args()
    with QnxImage() as q:
        check(sha256(q.disk).hexdigest() == EXPECTED, 'Unexpected A14 image')
        report = dict(image_sha256=EXPECTED, superblock_serials=q.serials,
                      allocated_inodes=q.allocated, entries=q.catalog())
        for row in report['entries']:
            if row['kind'] == 'file':
                row['sha256'] = sha256(q.read_file(row['inode'])).hexdigest()
        for ino in args.extract:
            print(extract(ino, q.read_file(ino)))
        if not args.extract:
            print(json.dumps(report, indent=2))
