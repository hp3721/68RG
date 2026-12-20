"""Verify an established Windows loopback peer without reading the stream."""

import ctypes as ct
import socket
from subprocess import Popen
import sys


_DWORD = ct.c_uint32
_OWNER_PID_CONNECTIONS = 4  # TCP_TABLE_CLASS, iprtrmib.h
_ESTABLISHED = 5
_INSUFFICIENT_BUFFER = 122
_LOOPBACK = socket.htonl(0x7f000001)


class _Row(ct.Structure):
    """MIB_TCPROW_OWNER_PID from tcpmib.h."""
    _fields_ = [(name, _DWORD) for name in
                ("state", "local", "local_port", "remote", "remote_port", "pid")]


class _Table(ct.Structure):
    _fields_ = [("count", _DWORD), ("rows", _Row * 1)]


def _unique_peer(buffer, size, local_port, peer_port, pid):
    start = _Table.rows.offset
    if not start <= size <= len(buffer):
        return False
    count = _DWORD.from_buffer(buffer).value
    if not 0 < count <= (size - start) // ct.sizeof(_Row):
        return False
    rows = (_Row * count).from_buffer(buffer, start)
    # The peer owns the reverse tuple. Compare ports in network byte order.
    source, target = socket.htons(peer_port), socket.htons(local_port)
    found = False
    for row in rows:
        if (row.local_port & 0xffff != source or row.remote_port & 0xffff != target
                or row.local != _LOOPBACK or row.remote != _LOOPBACK):
            continue
        if found or row.state != _ESTABLISHED or row.pid != pid:
            return False
        found = True
    return found


def _owned(local_port, peer_port, pid):
    query = ct.WinDLL("iphlpapi.dll", winmode=0x800).GetExtendedTcpTable  # System32
    query.argtypes = (ct.c_void_p, ct.POINTER(_DWORD), ct.c_int, _DWORD, ct.c_int, _DWORD)
    query.restype = _DWORD
    size = _DWORD()
    capacity = 0
    # IP Helper reports the required size on the first call. Allow for
    # concurrent growth, with a fixed bound on allocation and retries.
    for _ in range(4):
        buffer = ct.create_string_buffer(capacity) if capacity else None
        try:
            result = query(buffer, ct.byref(size), False, socket.AF_INET, _OWNER_PID_CONNECTIONS, 0)
            if result == 0:
                return buffer is not None and _unique_peer(buffer, size.value, local_port, peer_port, pid)
            if result != _INSUFFICIENT_BUFFER or not capacity < size.value <= 16 * 1024 * 1024:
                return False
            capacity = size.value
        finally:
            if buffer is not None:
                ct.memset(buffer, 0, len(buffer))
    return False


def require_peer(sock: socket.socket, process: Popen) -> None:
    """Require the remote end of this exact connection to belong to the live child.

    This is a point-in-time check. Validate each newly connected socket.
    The caller keeps ownership of both the socket and the process.
    """
    if (sys.platform == "win32" and isinstance(process, Popen) and isinstance(sock, socket.socket)
            and sock.family == socket.AF_INET and sock.type == socket.SOCK_STREAM
            and sock.proto in (0, socket.IPPROTO_TCP)):
        try:
            pid = process.pid
            local, peer = sock.getsockname(), sock.getpeername()
            if (local[0] == peer[0] == "127.0.0.1" and local != peer
                    and type(pid) is int and 0 < pid <= 0xffffffff and process.poll() is None
                    and _owned(local[1], peer[1], pid)
                    and sock.getsockname() == local and sock.getpeername() == peer
                    and process.pid == pid and process.poll() is None):
                return
        except (OSError, ValueError, AttributeError, ct.ArgumentError):
            pass
    raise RuntimeError("paired loopback peer unverified")
