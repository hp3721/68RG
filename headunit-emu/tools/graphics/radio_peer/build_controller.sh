#!/usr/bin/env bash
# Offline WSL build. Keep the verified input and every previous build intact.
set -euo pipefail
umask 077
export LC_ALL=C
if (( $# > 1 )) || [[ $# == 1 && $1 != --check ]]; then
    echo 'usage: build_controller.sh [--check]' >&2
    exit 2
fi

here=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(cd -P -- "$here/../../.." && pwd)
archive=$root/tmp/hci-reference/bluez-5.88.tar.xz
[[ -d "$root/tmp" && ! -L "$root/tmp" && -f "$archive" && ! -L "$archive" ]] ||
    { echo 'Missing local BlueZ 5.88 archive or unsupported path' >&2; exit 1; }
work=$(mktemp -d -- "$root/tmp/bluez-controller.XXXXXXXX")
export TMPDIR=$work
sources=(emulator/btdev.c
    src/shared/{util,queue,crypto,ecc,timeout-mainloop,mainloop,mainloop-notify}.c
    lib/bluetooth/bluetooth.c)

# Hash and extract the same in-memory snapshot. Never restore links, modes,
# ownership, build scripts or other special entries from the archive.
python3 -I -B - "$archive" "$work" "${sources[@]}" <<'PY'
import hashlib
import io
from pathlib import Path
import shutil
import sys
import tarfile

digest = '6952c39eb5f8b0ee712cc50ab3bcff03be17c410dd97ca640f4849d9a1653ba3'
archive, work = map(Path, sys.argv[1:3])
with archive.open('rb') as source:
    data = source.read(2486116 + 1)
if len(data) != 2486116 or hashlib.sha256(data).hexdigest() != digest:
    raise SystemExit('BlueZ 5.88 SHA-256 mismatch')

required = set(sys.argv[3:]) | {'COPYING', 'COPYING.LIB'}
with tarfile.open(fileobj=io.BytesIO(data), mode='r:xz') as tar:
    for entry in tar:
        parts = entry.name.split('/')
        if (parts[0] != 'bluez-5.88' or any(p in ('', '.', '..') for p in parts)
                or '\\' in entry.name or ':' in entry.name
                or not (entry.isdir() or entry.isfile())):
            raise SystemExit('Unexpected BlueZ archive member')
        name = '/'.join(parts[1:])
        if entry.isdir() or (name not in required and not name.endswith('.h')):
            continue
        path = work.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tar.extractfile(entry) as source, path.open('xb') as dest:
            shutil.copyfileobj(source, dest)
        required.discard(name)
if required:
    raise SystemExit('Incomplete BlueZ source selection')
PY

cp -- "$here/bluez_peer.c" "$work/bluez_peer.c"
cd "$work/bluez-5.88"
# Only the disposable, verified 5.88 copy exposes this test configuration.
# Keep btdev's own buffer-size replies, ACL forwarding and completions.
cat >> emulator/btdev.c <<'C'

void gr86_btdev_two_acl(struct btdev *dev)
{
    dev->acl_max_pkt = 2;
}
C
gcc -D_GNU_SOURCE -I. -Ilib -std=gnu11 -O2 -ffunction-sections -fdata-sections \
    -Wl,--gc-sections ../bluez_peer.c "${sources[@]}" -o ../bt-controller.under-test

if [[ ${1:-} == --check ]]; then
    cd "$work"
    unset NOTIFY_SOCKET WATCHDOG_PID WATCHDOG_USEC
    python3 -I -B - "$work/bt-controller.under-test" <<'PY'
import signal
import subprocess
import sys

def deadline(*_):
    raise TimeoutError('H4 pipe check timed out')

signal.signal(signal.SIGALRM, deadline)
with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.DEVNULL) as peer:
    signal.alarm(5)
    try:
        if peer.stdout.read(7) != bytes((4, 0x0f, 4, 0, 1, 0, 0)):
            raise SystemExit('Missing initial H4 command credit')
        def command(opcode, size, params=b'', status=0):
            op = opcode.to_bytes(2, 'little')
            peer.stdin.write(b'\x01' + op + bytes([len(params)]) + params)
            peer.stdin.flush()
            if peer.stdout.read(3) != bytes((4, 0x0e, size)):
                raise SystemExit('Unexpected H4 command-complete header')
            reply = peer.stdout.read(size)
            if len(reply) != size or not reply[0] or reply[1:4] != op + bytes([status]):
                raise SystemExit('Unexpected HCI opcode, credit or status')
            return reply[4:]
        command(0x0c03, 4)
        command(0x1001, 12)
        if command(0x1005, 11) != bytes((192, 0, 72, 1, 0, 1, 0)):
            raise SystemExit('Unexpected standalone controller buffers')
        if command(0x1002, 68)[12] & 0x30 != 0x30 or not command(0x1003, 12)[3] & 0x10:
            raise SystemExit('Missing local inquiry capability')
        if command(0x0c42, 5) != b'\x00':
            raise SystemExit('Unexpected default inquiry scan type')
        command(0x0c43, 4, b'\x01')
        command(0x0c43, 4, b'\x02', status=0x12)
        command(0x0c43, 4, b'', status=0x12)
        if command(0x0c42, 5) != b'\x01':
            raise SystemExit('Unexpected updated inquiry scan type')
        command(0x0c03, 4)
        if command(0x0c42, 5) != b'\x00':
            raise SystemExit('Reset did not restore standard inquiry scan type')
        peer.stdin.close()
        if peer.stdout.read(1) or peer.wait() != 0:
            raise SystemExit('Unexpected controller output or exit status')
    finally:
        signal.alarm(0)
        if peer.poll() is None:
            peer.kill()
print('H4_CREDIT=ok H4_RESET=ok H4_READ_LOCAL_VERSION=ok INQUIRY_TYPE=ok')
PY
    python3 -I -B "$here/test_bluez_acl.py"
fi

mv -- "$work/bt-controller.under-test" "$work/bt-controller"
printf 'CONTROLLER_PATH=%s\n' "$work/bt-controller"
sha256sum "$work/bt-controller"
