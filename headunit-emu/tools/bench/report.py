"""Compare in-guest discovery requests and the separate isolated QEMU link."""
from pathlib import Path
import json
import re
import struct
import sys


def dns_name(msg, cursor):
    labels = []
    visited = set()
    resume = None
    while cursor < len(msg) and cursor not in visited:
        visited.add(cursor)
        length = msg[cursor]
        if not length:
            return tuple(labels), resume or cursor+1
        if length & 192 == 192 and cursor+1 < len(msg):
            resume = resume or cursor + 2
            cursor = ((length & 63) << 8) + msg[cursor+1]
            continue
        if length > 63 or cursor+1+length > len(msg):
            break
        labels.append(msg[cursor+1:cursor+1+length].lower())
        cursor += 1+length
    raise ValueError('Invalid DNS name')


def count_questions(path, peer=None, *, detail=False):
    data = path.read_bytes()
    if data[:4] != b'\xd4\xc3\xb2\xa1' or data[20:24] != b'\x01\0\0\0':
        raise ValueError('Expected little-endian Ethernet pcap')
    pos = 24
    observed = bytearray()
    counts = dict(frames=0, mdns_questions=0, control=0, carplay=0)
    first = {}
    ports = set()
    families = set()
    ipv4 = {}
    while pos < len(data):
        if pos+16 > len(data):
            raise ValueError('Truncated record header')
        sec, usec, size, original = struct.unpack_from('<4I', data, pos)
        pos += 16
        frame = data[pos:pos+size]
        if len(frame) != size or size < 14 or size != original:
            raise ValueError('Truncated frame')
        pos += size
        if peer:
            observed.extend(struct.pack('!I',size))
            observed.extend(frame)
        counts['frames'] += 1
        # QEMU plain Ethernet. IPv6 extension headers are outside this check.
        if len(frame)>=34 and frame[12:14] == b'\x08\x00' and frame[23] == 17:
            udp = 14 + 4 * (frame[14] & 15)
            family = 'IPv4'
            address = '.'.join(map(str,frame[26:30]))
        elif len(frame)>=54 and frame[12:14] == b'\x86\xdd' and frame[20] == 17:
            udp = 54
            family = 'IPv6'
        else:
            continue
        if frame[udp+2:udp+4] != b'\x14\xe9':
            continue
        msg = frame[udp+8:udp+int.from_bytes(frame[udp+4:udp+6],'big')]
        if len(msg)<12:
            continue
        response = bool(msg[2]&128)
        questions, answers, authority, additional = struct.unpack_from('!4H',msg,4)
        if not response:
            counts['mdns_questions'] += questions
        cursor = 12
        for _ in range(questions):
            labels, cursor = dns_name(msg, cursor)
            if cursor+4 > len(msg):
                raise ValueError('Truncated question')
            rrtype, cls = struct.unpack_from('!HH', msg, cursor)
            cursor += 4
            if not response and rrtype == 12 and cls & 0x7fff == 1 and labels[1:] == (b'_tcp', b'local'):
                key = {b'_gr86-test':'control', b'_carplay-ctrl':'carplay'}.get(labels[0])
                if key:
                    counts[key] += 1
                    first.setdefault(key, sec*1000000+usec)
                    if key == 'carplay':
                        families.add(family)
                        if detail and family=='IPv4':
                            ipv4.setdefault(address,dict(carplay=0,srv=0))['carplay'] += 1
        if detail and response:
            for _ in range(answers+authority+additional):
                labels, cursor = dns_name(msg,cursor)
                if cursor+10 > len(msg):
                    raise ValueError('Truncated resource record')
                kind, cls, ttl, length = struct.unpack_from('!HHIH',msg,cursor)
                cursor += 10
                if cursor+length > len(msg):
                    raise ValueError('Truncated resource data')
                if (kind==33 and cls & 0x7fff == 1 and ttl and length>=7 and
                        labels==(b'carplay',b'_airplay',b'_tcp',b'local')):
                    _, end = dns_name(msg,cursor+6)
                    if end != cursor+length:
                        raise ValueError('Invalid SRV target')
                    ports.add(struct.unpack_from('!H',msg,cursor+4)[0])
                    if family=='IPv4':
                        ipv4.setdefault(address,dict(carplay=0,srv=0))['srv'] += 1
                cursor += length
    if detail:
        counts['carplay_families'] = sorted(families)
        counts['airplay_srv_ports'] = sorted(ports)
        counts['by_ipv4_source'] = ipv4
        counts['first_carplay_ms_after_control'] = (
            round((first['carplay']-first['control'])/1000) if len(first)==2 else None)
    if peer:
        counts['peer_matches_pcap'] = bool(observed) and observed == peer.read_bytes()
    return counts


def discovery(lines):
    # DLT and syscall lines can interleave on serial output. Require a complete
    # successful mDNS send before giving credit for a browse in the guest.
    def sent(label):
        for line in lines:
            m = re.search(r'sendto\(\d+, "([^"]+)", (\d+), 0, .*?htons\(5353\).*?\) = (\d+)$',line)
            if (m and m[2] == m[3] and label+r'\4_tcp\5local\0\0\f' in m[1]
                    and ('224.0.0.251' in line or 'ff02::fb' in line)):
                return True
        return False
    trace = '\n'.join(lines)
    return dict(control_browse=sent('_gr86-test'), carplay_control_browse=sent('_carplay-ctrl'),
                airplay_registered='Registered Bonjour CarPlay._airplay._tcp.local.' in trace,
                waiting_for_stc='stc registered, wait start' in trace,
                stc_wait_ended='stc callback fin' in trace,
                stc_wait_timeout='error pthread_cond_timedwait rt=110' in trace,
                stc_confirmation_failed='error fail with STC Confirmd' in trace,
                stc_read_failed='error Get_ConstantData_stc' in trace)


def report(folder):
    result = {}
    modes = []
    if (folder/'baseline.log').exists():
        modes.extend(('baseline','production'))
    if (folder/'reconnect.log').exists():
        modes.append('reconnect')
    if (folder/'rollback.log').exists():
        modes.append('rollback')
    if not modes or (folder/'empty.log').exists():
        modes.extend(('empty','stock','lab','reference','discovery'))
    for mode in modes:
        lines = (folder / (mode + '.log')).read_text(errors='replace').splitlines()
        checks = [s for s in lines if s.startswith(('GR86 ', 'PASS CarPlay'))]
        profile = 'discovery' if mode=='empty' else mode
        if 'GR86 BENCH PASS' not in checks or not any(s.startswith('GR86 '+profile+' ') for s in checks):
            raise ValueError('Incomplete guest test for '+mode)
        peer = folder/(mode+'.frames') if mode!='empty' else None
        if mode=='rollback':
            events = [
                'GR86 trial config matches candidate bytes=10218',
                'GR86 trial config_read=1 control_plugin_open=1 running_at_7s=1 stopped_by_bench=1',
                'GR86 restored original inode and all 10166 bytes',
                'GR86 rollback config_read=1 control_plugin_open=1 running_at_22s=1 stopped_by_bench=1',
                'GR86 stock configuration unchanged after restart']
            if [s for s in checks if s in events]!=events:
                raise ValueError('Incomplete rollback sequence')
            lines=lines[lines.index(events[2])+1:]
        observed = discovery(lines)
        observed['tcp_listen_ports'] = sorted({int(m[1]) for s in checks
            if s in lines and (m:=re.fullmatch(r'GR86 listening tcp6? port=(\d+)',s))})
        result[mode] = dict(profile=profile, guest=checks, observed_in_guest=observed,
                            isolated_link=count_questions(folder/(mode+'.pcap'),peer,detail=True))
    return result


def verify_link(results):
    # Empty hub is the historical failure control. QEMU versions may differ.
    for name in results:
        if name == 'empty':
            continue
        link = results[name]['isolated_link']
        if not link['peer_matches_pcap'] or not link['control']:
            raise ValueError(f'{name}: no independently verified mDNS control')
        if name not in ('stock','lab') and not link['carplay']:
            raise ValueError(f'{name}: missing CarPlay control-service query')
        if name=='rollback' and not results[name]['observed_in_guest']['carplay_control_browse']:
            raise ValueError('Missing post-rollback guest CarPlay discovery')
        if name in ('baseline','production','reconnect','rollback'):
            ports = results[name]['observed_in_guest']['tcp_listen_ports']
            if not set(ports).intersection(link['airplay_srv_ports']):
                raise ValueError(f'{name}: no listening port matching AirPlay SRV')
            if name!='baseline' and 'GR86 STC process present=1 status=0' not in results[name]['guest']:
                raise ValueError('STC exited during local bus test')
        if name=='reconnect':
            for address in ('192.0.2.1','192.0.2.2'):
                traffic = link['by_ipv4_source'].get(address,{})
                if not traffic.get('carplay') or not traffic.get('srv'):
                    raise ValueError(f'{address}: missing CarPlay browse or AirPlay announcement')


if __name__ == '__main__':
    results = report(Path(sys.argv[1]))
    print(json.dumps(results, indent=2))
    verify_link(results)
