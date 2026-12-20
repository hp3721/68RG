"""Read only isolated A14 paired Linux Ethernet capture headers.

Run with a saved eight-character paired-run tag. Output contains only fixed
channel labels, packet counts and relative timings. No capture path, packet
addresses, ephemeral ports, sequence numbers or window sizes are emitted.
The private input stream must be seekable. The CLI opens it unbuffered.
"""

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import struct
import sys


_RUNS = Path(__file__).resolve().parents[3] / "tmp" / "qnx-linux-vmvga-runs"
_QNX = bytes((172, 16, 21, 2))
_LINUX = bytes((172, 16, 21, 3))
_SIDES = {_QNX + _LINUX: "qnx_to_linux", _LINUX + _QNX: "linux_to_qnx"}
# A14 Linux bus_proxy 8938 GetProgramParameter, 0x4c64c5 through 0x4c64fc.
_BUS = range(65432, 65442)
_TCP = (54534, 65005, *_BUS)
_DISCOVERY = 54321
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
_FIN, _SYN, _RST, _ACK = 1, 2, 4, 16
_MASK = (1 << 32) - 1


def _covers(ack, end):
    """Compare two TCP positions within a half sequence space, including wrap."""
    return ((ack - end) & _MASK) < (1 << 31)


@dataclass
class _Span:
    count: int = 0
    first: int | None = None
    last: int | None = None

    def add(self, now):
        if not self.count:
            self.first = now
        self.last = now
        self.count += 1

    def report(self):
        if not self.count:
            return {"count": 0}
        return {"count": self.count, "first_s": self.first / 1e9, "last_s": self.last / 1e9}


@dataclass
class _Stream:
    # A reciprocal pair of TCP connections must keep independent ACK/window state.
    origin: int | None = None
    next_seq: int | None = None
    zero: bool = False
    fin: bool = False
    seen: dict = field(default_factory=dict)
    pending: dict = field(default_factory=dict)


@dataclass
class _Direction:
    times: dict = field(default_factory=dict)
    acked: int = 0
    max_ack: int | None = None
    max_repeat: int | None = None
    unacked: int = 0

    def hit(self, label, now):
        self.times.setdefault(label, _Span()).add(now)

    def acknowledge(self, stream, ack, now):
        for key, sent in list(stream.pending.items()):
            if _covers(ack, (key[0] + key[1]) & _MASK):
                del stream.pending[key]
                self.unacked -= 1
                self.acked += 1
                self.max_ack = max(self.max_ack or 0, now - sent)

    def data(self, stream, seq, size, now):
        self.hit("data", now)
        key = (seq, size)
        if key in stream.seen:
            self.hit("repeat", now)
            self.max_repeat = max(self.max_repeat or 0, now - stream.seen[key])
        else:
            stream.seen[key] = stream.pending[key] = now
            self.unacked += 1
        end = (seq + size) & _MASK
        if stream.next_seq is None or _covers(end, stream.next_seq):
            stream.next_seq = end

    def report(self):
        out = {key: span.report() for key, span in self.times.items()}
        out["acked_unique"] = self.acked
        out["unacked_unique"] = self.unacked
        if self.max_ack is not None:
            out["max_ack_ms"] = self.max_ack / 1e6
        if self.max_repeat is not None:
            out["max_repeat_ms"] = self.max_repeat / 1e6
        return out


def _tcp(packet, now, streams, counts):
    """Accumulate one selected TCP observation. Never include packet fields in output."""
    port, side, flow, seq, ack, flags, size, zero = packet
    idx = int(side == "linux_to_qnx")
    dirs = counts.setdefault(port, (_Direction(), _Direction()))
    here, there = dirs[idx], dirs[1 - idx]
    pair = streams.setdefault(flow, (_Stream(), _Stream()))
    current, peer = pair[idx], pair[1 - idx]
    if flags & _SYN:
        # A repeated SYN uses the original positions. A fresh one may reuse a tuple.
        if not flags & _ACK and (current.origin != seq or current.fin or peer.fin):
            pair = streams[flow] = (_Stream(), _Stream())
            current, peer = pair[idx], pair[1 - idx]
        current.origin = seq
        current.next_seq = (seq + 1) & _MASK
        here.hit("syn_ack" if flags & _ACK else "syn", now)
    if flags & _RST:
        here.hit("reset", now)
        streams.pop(flow, None)
        return
    if flags & _FIN:
        here.hit("fin", now)
        current.fin = True
        if current.zero:
            here.hit("fin_while_closed", now)
            current.zero = False
    if flags & _ACK:
        there.acknowledge(peer, ack, now)
        if port in _BUS and not flags & (_SYN | _FIN) and not current.fin:
            if zero:
                here.hit("zero_window", now)
                if not current.zero:
                    here.hit("window_closed", now)
            elif current.zero:
                here.hit("window_reopened", now)
            current.zero = zero
            if not size and peer.zero and current.next_seq == (seq + 1) & _MASK:
                here.hit("persist_probe", now)
    if size:
        if peer.fin:
            here.hit("data_after_peer_fin", now)
        here.data(current, (seq + int(bool(flags & _SYN))) & _MASK, size, now)


def _selected(fp, size):
    """Ethernet II, unfragmented IPv4 only. Seek across all unneeded fields."""
    if size < 42:
        return
    fp.seek(12, 1)
    if fp.read(2) != b"\x08\x00":
        return
    ip = fp.read(20)
    ip_len = (ip[0] & 15) * 4
    total = int.from_bytes(ip[2:4], "big")
    side = _SIDES.get(ip[12:20])
    if (ip[0] >> 4 != 4 or ip_len < 20 or not side or ip[9] not in (6, 17)
            or int.from_bytes(ip[6:8], "big") & 0x3FFF
            or total < ip_len + 8 or size < 14 + total):
        return
    fp.seek(ip_len - 20, 1)
    src, dst = struct.unpack(">HH", fp.read(4))
    if ip[9] == 17:
        if _DISCOVERY in (src, dst):
            return _DISCOVERY, side
        return
    if src in _TCP and dst in _TCP and src != dst:
        return
    port = dst if dst in _TCP else src if src in _TCP else None
    if port is None or total < ip_len + 20:
        return
    seq, ack, offset, flags = struct.unpack(">IIBB", fp.read(10))
    length = (offset >> 4) * 4
    if length < 20 or total < ip_len + length:
        return
    zero = port in _BUS and fp.read(2) == b"\0\0"
    flow = (src, dst) if side == "qnx_to_linux" else (dst, src)
    return port, side, flow, seq, ack, flags, total - ip_len - length, zero


def summarize(fp):
    """Take one bounded snapshot of a seekable classic PCAP, ignoring an unfinished tail."""
    limit = fp.seek(0, 2)
    fp.seek(0)
    header = fp.read(24)
    fmt = _MAGIC.get(header[:4])
    if len(header) != 24 or not fmt:
        raise ValueError("expected classic PCAP")
    endian, scale = fmt
    major, minor, _, _, snap, link = struct.unpack(endian + "HHIIII", header[4:])
    if (major, minor) != (2, 4) or link != 1 or not snap:
        raise ValueError("expected Ethernet PCAP 2.4")
    discovery = {name: _Span() for name in _SIDES.values()}
    streams, counts = {}, {}
    origin = None
    record = struct.Struct(endian + "IIII")
    partial = False
    while fp.tell() + record.size <= limit:
        sec, sub, size, wire = record.unpack(fp.read(record.size))
        end = fp.tell() + size
        if size > snap or size > wire or sub * scale >= 10**9:
            raise ValueError("invalid capture record")
        if end > limit:
            partial = True
            break
        now = sec * 10**9 + sub * scale
        if origin is None:
            origin = now
        packet = _selected(fp, size)
        fp.seek(end)
        if not packet:
            continue
        if packet[0] == _DISCOVERY:
            discovery[packet[1]].add(now - origin)
        else:
            _tcp(packet, now - origin, streams, counts)
    return {
        "partial_tail": partial or fp.tell() < limit,
        "udp_54321": {k: v.report() for k, v in discovery.items()},
        "tcp": {str(port): {name: stats.report() for name, stats in zip(_SIDES.values(), pair)}
                for port, pair in sorted(counts.items())},
    }


def summarize_run(tag):
    if not re.fullmatch(r"[a-z0-9_]{8}", tag):
        raise ValueError("expected an eight-character isolated paired-run tag")
    path = _RUNS / ("qnx-linux-vmvga." + tag) / "linux-link.pcap"
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError("expected regular isolated capture")
    with path.open("rb", buffering=0) as fp:
        return summarize(fp)


def main(argv):
    if len(argv) != 1:
        print("usage: busproxy_timing.py RUN_TAG", file=sys.stderr)
        return 2
    try:
        report = summarize_run(argv[0])
    except (OSError, ValueError, RuntimeError, IndexError, struct.error):
        print("Invalid or unavailable isolated paired capture.", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
