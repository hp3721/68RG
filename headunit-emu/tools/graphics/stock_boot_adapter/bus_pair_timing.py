"""Compare two finished local A14 interguest BusProxy captures offline.

Pass the control tag first. Only fixed aggregate labels and relative timing
leave this module. No packet body, raw endpoint or absolute clock is reported.
"""
from collections import defaultdict, deque
import json
import re
import struct
import sys
from typing import NamedTuple

if __package__:
    from . import busproxy_timing as bt
else:
    import busproxy_timing as bt


_L, _Q = "linux_to_qnx", "qnx_to_linux"
_OTHER = {_L: _Q, _Q: _L}
_LABELS = {p: ("primary" if not i else f"retry_{i}") for i, p in enumerate(bt._BUS)}
_TAG = re.compile(r"[a-z0-9_]{8}")
_PCAP_LIMIT = 256 * 1024 * 1024
_HEADER_LIMIT = 200_000
_NS = 1_000_000_000


class _Header(NamedTuple):
    seq: int
    ack: int
    flags: int
    size: int
    window: int
    offset: int


class _Event(NamedTuple):
    linux: int
    qnx: int
    origin: str
    side: str
    header: _Header


def _bus_header(fp, size):
    """Stop at the TCP window field. The caller seeks to the next record."""
    if size < 54:
        return
    fp.seek(12, 1)
    if fp.read(2) != b"\x08\x00":
        return
    ip = fp.read(20)
    ihl = (ip[0] & 15) * 4
    total = int.from_bytes(ip[2:4], "big")
    side = bt._SIDES.get(ip[12:20])
    if (not side or ip[0] >> 4 != 4 or ip[9] != 6 or ihl < 20
            or int.from_bytes(ip[6:8], "big") & 0x3FFF
            or total < ihl + 20 or 14 + total > size):
        return
    fp.seek(ihl - 20, 1)
    src, dst = struct.unpack(">HH", fp.read(4))
    if dst in bt._BUS and src not in bt._TCP:
        port, client, origin = dst, src, side
    elif src in bt._BUS and dst not in bt._TCP:
        port, client, origin = src, dst, _OTHER[side]
    else:
        return
    seq, ack, off, flags, window = struct.unpack(">IIBBH", fp.read(12))
    length = (off >> 4) * 4
    if length >= 20 and total >= ihl + length:
        return port, (origin, client, side), _Header(
            seq, ack, flags, total - ihl - length, window, length)


def _capture(fp):
    limit = fp.seek(0, 2)
    if not 24 <= limit <= _PCAP_LIMIT:
        raise ValueError("invalid size")
    fp.seek(0)
    header = fp.read(24)
    fmt = bt._MAGIC.get(header[:4])
    if not fmt or len(header) != 24:
        raise ValueError("expected classic pcap")
    endian, scale = fmt
    major, minor, _, _, snap, link = struct.unpack(endian + "HHIIII", header[4:])
    if (major, minor, link) != (2, 4, 1) or not snap:
        raise ValueError("expected Ethernet pcap")
    rec = struct.Struct(endian + "IIII")
    streams = defaultdict(lambda: defaultdict(list))
    count = 0
    start = None
    while fp.tell() < limit:
        if limit - fp.tell() < rec.size:
            raise ValueError("incomplete record header")
        sec, fraction, size, wire = rec.unpack(fp.read(rec.size))
        end = fp.tell() + size
        if end > limit or size > snap or size > wire or fraction * scale >= _NS:
            raise ValueError("incomplete or invalid record")
        now = sec * _NS + fraction * scale
        if start is None:
            start = now
        item = _bus_header(fp, size)
        fp.seek(end)
        if item:
            port, key, fields = item
            count += 1
            if count > _HEADER_LIMIT:
                raise ValueError("too many selected records")
            streams[port][key].append((now - start, fields))
    return streams


def _match(left, right):
    """Match in order within each connection and direction, including repeats."""
    if left.keys() != right.keys():
        return None
    events = []
    for key, samples in left.items():
        other = right[key]
        if len(samples) != len(other):
            return None
        origin, _, side = key
        for (linux, a), (qnx, b) in zip(samples, other):
            if a != b:
                return None
            events.append(_Event(linux, qnx, origin, side, a))
    return sorted(events, key=lambda ev: (ev.linux, ev.qnx))


def _ack_samples(events):
    """Use advancing Linux data and its first covering ACK on the same stream."""
    syns = {side: {ev.header.seq for ev in events if ev.origin == ev.side == side
                   and ev.header.flags & bt._SYN and not ev.header.flags & bt._ACK}
            for side in (_L, _Q)}
    if any(len(values) != 1 for values in syns.values()):
        return []
    start = (next(iter(syns[_L])) + 1) & bt._MASK
    high = 0
    pending = deque()
    samples = []
    for ev in events:
        h = ev.header
        if ev.origin != _L or h.flags & bt._SYN:
            continue
        if ev.side == _L and h.size:
            end = ((h.seq - start) & bt._MASK) + h.size
            if high < end < 1 << 31:
                pending.append((end, ev))
                high = end
        elif ev.side == _Q and h.flags & bt._ACK:
            covered = (h.ack - start) & bt._MASK
            while pending and pending[0][0] <= covered < 1 << 31:
                _, sent = pending.popleft()
                if ev.qnx >= sent.qnx:
                    samples.append((sent, ev))
    return samples


def _stats(values):
    ordered = sorted(values)
    n = len(ordered)
    if not n:
        return {"count": 0}
    return {"count": n, "p50_ms": round(ordered[n // 2] / 1e6, 3),
            "p95_ms": round(ordered[n * 95 // 100] / 1e6, 3),
            "over_30ms": sum(v > 30_000_000 for v in ordered)}


def _excess(events, side, rate):
    """Subtract the local minimum in a centered one-second Linux-clock window."""
    series = [ev for ev in events if ev.side == side]
    delays = [(ev.qnx / rate - ev.linux) * (1 if side == _L else -1)
              for ev in series]
    minima = deque()
    right = 0
    excess, acks = [], []
    merged = 0
    for i, ev in enumerate(series):
        while right < len(series) and series[right].linux <= ev.linux + _NS // 2:
            while minima and delays[minima[-1]] >= delays[right]:
                minima.pop()
            minima.append(right)
            right += 1
        while series[minima[0]].linux < ev.linux - _NS // 2:
            minima.popleft()
        extra = delays[i] - delays[minima[0]]
        excess.append(extra)
        h = ev.header
        if ev.origin != side and not h.size and h.flags & bt._ACK and not h.flags & bt._SYN:
            acks.append(extra)
        if i:
            dl = ev.linux - series[i - 1].linux
            dq = (ev.qnx - series[i - 1].qnx) / rate
            departure, arrival = (dl, dq) if side == _L else (dq, dl)
            if departure > 15_000_000 and 0 <= arrival <= 500_000:
                merged += 1
    return {"excess": _stats(excess), "ack_only_excess": _stats(acks),
            "compressed_gaps": merged}


def _channel(left, right):
    observed = [(t, side, h.flags) for (_, _, side), rows in left.items() for t, h in rows]
    fins = {side: min((t for t, src, flags in observed if src == side and flags & bt._FIN),
                      default=None) for side in (_L, _Q)}
    cutoff = min((t for t, _, flags in observed if flags & (bt._FIN | bt._RST)), default=None)
    result = {
        "linux_headers": len(observed),
        "qnx_headers": sum(len(v) for v in right.values()),
        "linux_fin_s": None if fins[_L] is None else fins[_L] / _NS,
        "qnx_fin_s": None if fins[_Q] is None else fins[_Q] / _NS,
        "first_reset_s": min((t / _NS for t, _, f in observed if f & bt._RST), default=None),
        "last_activity_s": max((t / _NS for t, _, _ in observed), default=None),
    }
    events = _match(left, right)
    if events is None:
        return dict(result, status="header_mismatch")
    before = [ev for ev in events if cutoff is None or ev.linux < cutoff]
    if len({(origin, client) for origin, client, _ in left}) != 2:
        return dict(result, status="ambiguous_or_incomplete_pair")
    samples = _ack_samples(before)
    if len(samples) < 2:
        return dict(result, status="insufficient_acks")
    first, last = samples[0][0], samples[-1][0]
    if last.linux <= first.linux or last.qnx <= first.qnx:
        return dict(result, status="insufficient_clock_span")
    rate = (last.qnx - first.qnx) / (last.linux - first.linux)
    end = cutoff if cutoff is not None else before[-1].linux
    tail = [(a, b) for a, b in samples if a.linux >= end - 2 * _NS]
    result.update(status="matched", qnx_clock_ratio=round(rate, 6),
                  linux_clock_span_s=round((last.linux - first.linux) / _NS, 6),
                  linux_to_qnx=_excess(before, _L, rate),
                  qnx_to_linux=_excess(before, _Q, rate),
                  last_two_seconds={
                      "linux_to_ack": _stats([b.linux - a.linux for a, b in tail]),
                      "qnx_local_to_ack": _stats([(b.qnx - a.qnx) / rate for a, b in tail])})
    return result


def summarize(linux, qnx):
    left, right = _capture(linux), _capture(qnx)
    if not left or not right:
        raise ValueError("missing interguest BusProxy traffic")
    return {_LABELS[port]: _channel(left.get(port, {}), right.get(port, {}))
            for port in sorted(left.keys() | right.keys())}


def _regular(path):
    if (path.resolve(strict=True) != path or not path.is_file()
            or path.stat().st_nlink != 1 or not path.stat().st_size):
        raise ValueError("expected regular completed file")
    return path


def _paths(tag):
    if not _TAG.fullmatch(tag):
        raise ValueError("expected paired run")
    run = bt._RUNS / ("qnx-linux-vmvga." + tag)
    if run.resolve(strict=True) != run or not run.is_dir():
        raise ValueError("unexpected run directory")
    for marker in ("linux-qemu-exit.txt", "qnx-runner-exit.txt"):
        _regular(run / marker)
    peers = list(run.glob("qnx-stockpair-vmvga.*"))
    if (len(peers) != 1 or not re.fullmatch(r"qnx-stockpair-vmvga\.[a-z0-9_]{8}", peers[0].name)
            or peers[0].resolve(strict=True) != peers[0] or not peers[0].is_dir()):
        raise ValueError("ambiguous peer")
    return _regular(run / "linux-link.pcap"), _regular(peers[0] / "qnx-link.pcap")


def compare_runs(control, trial):
    if control == trial:
        raise ValueError("expected distinct runs")
    # Validate both exit markers in both runs before opening any capture.
    inputs = _paths(control), _paths(trial)
    results = {}
    for label, (linux, qnx) in zip(("control", "trial"), inputs):
        with linux.open("rb", buffering=0) as lf, qnx.open("rb", buffering=0) as qf:
            results[label] = summarize(lf, qf)
    return results


def _primary_change(results):
    """Only compare paired primary samples. Differences are trial minus control."""
    pair = [results[label].get("primary", {}) for label in ("control", "trial")]
    if any(item.get("status") != "matched" for item in pair):
        return {"status": "unavailable"}
    first = []
    for item in pair:
        fin = item["linux_fin_s"]
        first.append(fin is not None and all(t is None or fin < t for t in
                                             (item["qnx_fin_s"], item["first_reset_s"])))
    change = {"status": "matched", "linux_first_close_in_both": all(first)}
    for side in (_L, _Q):
        for metric in ("excess", "ack_only_excess"):
            a, b = [item[side][metric].get("p95_ms") for item in pair]
            if a is not None and b is not None:
                change[f"{side}_{metric}_p95_delta_ms"] = round(b - a, 3)
    return change


def main(argv):
    if len(argv) != 2:
        print("usage: bus_pair_timing.py CONTROL_TAG TRIAL_TAG", file=sys.stderr)
        return 2
    try:
        report = compare_runs(*argv)
    except (OSError, ValueError, RuntimeError, IndexError, struct.error):
        print("Expected two completed, distinct, valid isolated capture pairs.", file=sys.stderr)
        return 1
    report["primary_change"] = _primary_change(report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
