#!/bin/sh
# Build a disposable MBR/EBR eMMC geometry for stock A14 numeric paths.
# Geometry is diagnostic, not a claim about the car's physical partition table.
# Bank 1 is explicitly selected; original QNX root bytes are copied unchanged.
# In the A14 io-blk naming observed in QEMU, MBR partition N appears as
# /dev/hda(N-1), while the extended container itself has no block node.
set -eu
root_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root_dir"
source_root=tmp/a14/QNX_rfs.img
test -f "$source_root" && test ! -L "$source_root"
test "$(stat -c %s "$source_root")" -eq 629145600
out=$(mktemp -d "$root_dir/tmp/qnx-emmc-mbr.XXXXXXXX")
card=$out/card.img
truncate -s 1G "$card"
parted -s "$card" mklabel msdos
# p1/p2/p4 are placeholders; p3 is the extended container. Logical p5 is
# QNX /dev/hda4 boot environment, p7 is /dev/hda6 bank-1 root, and
# p9/p10/p11 are /dev/hda8/9/10 scratch. The physical geometry is unknown.
parted -s "$card" mkpart primary 1MiB 2MiB
parted -s "$card" mkpart primary 2MiB 3MiB
parted -s "$card" mkpart extended 68MiB 1023MiB
parted -s "$card" mkpart primary 3MiB 4MiB
parted -s "$card" mkpart logical 69MiB 133MiB
parted -s "$card" mkpart logical 134MiB 135MiB
parted -s "$card" mkpart logical 136MiB 736MiB
parted -s "$card" mkpart logical 737MiB 738MiB
parted -s "$card" mkpart logical 739MiB 803MiB
parted -s "$card" mkpart logical 804MiB 868MiB
parted -s "$card" mkpart logical 869MiB 933MiB
# B3 is a diagnostic QNX Power-Safe partition type. The physical type byte
# cannot be inferred from the USB update package.
for n in 5 6 7 8 9 10 11; do sfdisk --part-type "$card" "$n" b3 >/dev/null; done
sfdisk -J "$card" > "$out/partition-table.json"
python3 - "$source_root" "$card" "$out/partition-table.json" <<'PY'
import hashlib, json, os, sys
source, card, table_path = sys.argv[1:]
table = json.load(open(table_path, encoding='utf-8'))['partitiontable']
assert table['label'] == 'dos', table['label']
parts = table['partitions']
assert len(parts) == 11, len(parts)
assert all(parts[i-1]['node'].endswith(str(i)) for i in range(1,12))
p7 = parts[6]
assert p7['size'] * 512 == os.path.getsize(source)
offset = p7['start'] * 512
h = hashlib.sha256()
with open(source, 'rb') as src, open(card, 'r+b') as dst:
    dst.seek(offset)
    while chunk := src.read(4 * 1024 * 1024):
        h.update(chunk)
        dst.write(chunk)
with open(card, 'rb') as f:
    f.seek(offset)
    h2 = hashlib.sha256()
    for _ in range(os.path.getsize(source) // (4 * 1024 * 1024)):
        h2.update(f.read(4 * 1024 * 1024))
assert h.digest() == h2.digest()
print('A14_EMMC_P7_ROOT_SHA256=' + h.hexdigest())
print('A14_EMMC_P7_START_SECTOR=' + str(p7['start']))
PY
sfdisk -d "$card" > "$out/partition-table.txt"
printf 'GR86_QNX_EMMC_MBR_RUN=%s\n' "$out"
printf 'GR86_QNX_EMMC_MBR_CARD=%s\n' "$card"
