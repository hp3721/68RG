"""Private, in-memory paired RFCOMM peer observation from the Windows helper.

This is a Bluetooth connection observation only. It does not prove iAP2/MFi
authentication, supply an owner token, or describe an AP. No address is logged.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import os
import subprocess
import sys


@dataclass(frozen=True, repr=False)
class ObservedPairedPeer:
    address: int


def read_peer(fd: int) -> ObservedPairedPeer:
    payload = bytearray()
    while len(payload) < 8:
        part = os.read(fd, 8 - len(payload))
        if not part:
            raise RuntimeError("missing private paired peer observation")
        payload.extend(part)
    address = int.from_bytes(payload, "little")
    if not 0 < address < 1 << 48 or address == (1 << 48) - 1:
        raise RuntimeError("invalid private paired peer observation")
    return ObservedPairedPeer(address)


@contextmanager
def phone_child(argv, *, cwd, observe: bool, quiet: bool = False):
    """Yield (child, private fd); the child inherits only the added write handle."""
    if not observe:
        with subprocess.Popen(argv, cwd=cwd, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL if quiet else None) as child:
            yield child, None
        return
    if sys.platform != "win32":
        raise RuntimeError("private paired peer pipe requires Windows")
    import msvcrt

    read_fd, write_fd = os.pipe()
    try:
        write_handle = msvcrt.get_osfhandle(write_fd)
        os.set_handle_inheritable(write_handle, True)
        startup = subprocess.STARTUPINFO()
        startup.lpAttributeList = {"handle_list": [write_handle]}
        with subprocess.Popen([*argv, "--peer-handle", str(write_handle)],
                              cwd=cwd, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, startupinfo=startup,
                              stderr=subprocess.DEVNULL if quiet else None,
                              close_fds=True) as child:
            os.close(write_fd)
            write_fd = -1
            yield child, read_fd
    finally:
        if write_fd != -1:
            os.close(write_fd)
        os.close(read_fd)
