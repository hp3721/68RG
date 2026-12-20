"""Synthetic Bonjour fixture for the private QEMU socketpair. No host sockets."""
from struct import pack, unpack_from
from pathlib import Path
import json
import hashlib
import re
import sys

MAC = bytes.fromhex('020000000011')
HOST = bytes([192,0,2,11])
GUEST = bytes([192,0,2,1])
GROUP = bytes([224,0,0,251])
SERVICE = b'\x0d_carplay-ctrl\x04_tcp\x05local\0'
PORT = 19701
INITIAL = 860001


def checksum(data):
    data += b'\0' * (len(data)%2)
    total = sum(unpack_from('!'+str(len(data)//2)+'H',data))
    while total>>16:
        total = (total&65535)+(total>>16)
    return total^65535


def label(text):
    return bytes([len(text)]) + text


def announcement(ip=HOST,other_phone=False,alternate=False,port=PORT):
    def rr(name,typ,value):
        return name+pack('!HHIH',typ,1 if typ==12 else 32769,120,len(value))+value
    service=label(b'OtherFixture' if alternate else b'GR86Fixture')+SERVICE
    host=label(b'fixture')+b'\x05local\0'
    identity=b'id=02:00:00:00:00:12' if other_phone else b'id=02:00:00:00:00:11'
    txt=label(identity)+label(b'srcvers=280.33.12.1')
    message=(pack('!6H',0,0x8400,0,1,0,3)+rr(SERVICE,12,service)+
             rr(service,33,pack('!HHH',0,0,port+int(alternate))+host)+rr(service,16,txt)+rr(host,1,ip))
    size=len(message)+8
    udp=pack('!4H',5353,5353,size,0)+message
    check=checksum(ip+GROUP+pack('!BBH',0,17,size)+udp)
    udp=udp[:6]+pack('!H',check or 65535)+message
    header=pack('!BBHHHBBH',69,0,20+size,1,0,255,17,0)+ip+GROUP
    header=header[:10]+pack('!H',checksum(header))+header[12:]
    return bytes.fromhex('01005e0000fb')+MAC+b'\x08\x00'+header+udp


def respond(frame, guest=GUEST, host=HOST, other_phone=False, alternate=False):
    if (len(frame)>=42 and frame[12:22]==bytes.fromhex('08060001080006040001')
            and frame[28:32]==guest and frame[38:42]==host):
        return (frame[6:12]+MAC+bytes.fromhex('08060001080006040002')+
                MAC+host+frame[6:12]+guest)
    if (len(frame)>=54 and frame[12:15]==bytes.fromhex('080045') and frame[23]==17
            and frame[26:34]==guest+GROUP and frame[36:38]==pack('!H',5353)
            and not frame[44]&128 and SERVICE in frame[54:]):
        return announcement(host,other_phone or alternate,alternate)
    if syn(frame,guest,host):
        return accept(frame,guest,host)
    return None


def tcp(frame,guest=GUEST,host=HOST):
    if (len(frame)<54 or frame[:6]!=MAC or frame[12:14]!=b'\x08\x00'
            or frame[23]!=6 or frame[26:34]!=guest+host):
        return None
    start=14+4*(frame[14]&15)
    end=14+int.from_bytes(frame[16:18],'big')
    if start>=34 and start+20<=end<=len(frame) and frame[start+2:start+4]==pack('!H',PORT):
        return frame[start:end]
    return None


def syn(frame,guest=GUEST,host=HOST):
    segment=tcp(frame,guest,host)
    return bool(segment and segment[13]&0x12==2)


def accept(frame,guest=GUEST,host=HOST):
    # One local test listener. Accept only a SYN to our fixture address.
    if not syn(frame,guest,host):
        raise ValueError('Unexpected request')
    port,_,sequence=unpack_from('!HHI',tcp(frame,guest,host))
    return _reply(frame,guest,host,port,INITIAL,sequence+1,0x5012)


def delivery_ack(frame,guest,host,status=None):
    """Respond only to a complete GET from the isolated receiver."""
    segment=tcp(frame,guest,host)
    if not segment or segment[13] not in (0x10,0x11,0x18,0x19):
        return None
    port,_,sequence,ack=unpack_from('!HHII',segment)
    offset=4*(segment[12]>>4)
    payload=segment[offset:]
    if (ack!=INITIAL+1 or offset<20 or
            not payload.startswith(b'GET /ctrl-int/1/connect HTTP/1.1\r\n') or
            not payload.endswith(b'\r\n\r\n')):
        return None
    # A final retransmission can carry FIN, consuming one sequence number.
    end=sequence+len(payload)+(segment[13]&1)
    if status is None:
        return _reply(frame,guest,host,port,ack,end,0x5010)
    return _reply(frame,guest,host,port,ack,end,0x5019,http_response(status))


def http_response(status):
    if status not in (200,503):
        raise ValueError('Unknown fixture response')
    reason=b'200 OK' if status==200 else b'503 Service Unavailable'
    return b'HTTP/1.1 '+reason+b'\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'


def finish_close(frame,guest,host,port,client_end,status):
    segment=tcp(frame,guest,host)
    end=INITIAL+2+len(http_response(status))
    if (segment and segment[13]==0x11 and 4*(segment[12]>>4)==len(segment)
            and unpack_from('!HHII',segment)==(port,PORT,client_end,end)):
        return _reply(frame,guest,host,port,end,client_end+1,0x5010)
    return None


def _reply(frame,guest,host,port,sequence,ack,flags,payload=b"",*,source=PORT):
    segment=pack('!HHIIHHHH',source,port,sequence,ack&0xffffffff,flags,4096,0,0)+payload
    check=checksum(host+guest+pack('!BBH',0,6,len(segment))+segment)
    segment=segment[:16]+pack('!H',check)+segment[18:]
    header=pack('!BBHHHBBH',69,0,40+len(payload),2,0,64,6,0)+host+guest
    header=header[:10]+pack('!H',checksum(header))+header[12:]
    return frame[6:12]+MAC+b'\x08\x00'+header+segment


def verify(folder, lease=None, *, stack=False, application=False, lifecycle=False, boot_fixture=False, boot_services=False, boot_wake=False, delivery=False, session=False, handoff=False, identification=False, subscription=False, selection=False, correlation=False, other_phone=False, adapter=False, wrong_first=False, unifi=False, templates=False, startup=False, joined=False, status=None, transport=False, options=False, channel=False, outgoing=False, wire=False, network_resume=False, network_restart=False, lab_peer=False, shared=False):
    if shared and not lab_peer:
        raise ValueError("Shared library test requires full lab handoff")
    if lab_peer and not network_restart:
        raise ValueError("Lab peer requires the full network restart run")
    if network_restart and not network_resume:
        raise ValueError("Service restart requires the AP reuse test")
    if network_resume and not wire:
        raise ValueError("Network reuse requires the complete A14 wire test")
    if wire and not outgoing:
        raise ValueError("Wire identification requires outbound Bluetooth")
    if outgoing and not channel:
        raise ValueError("Outbound Bluetooth requires the channel handoff profile")
    if channel and not options:
        raise ValueError("Channel test requires the full OPTIONS exchange")
    mode='lease' if lease else 'controller'
    guest,host=GUEST,HOST
    data=(folder/(mode+'.pcap')).read_bytes()
    if data[:4]!=b'\xd4\xc3\xb2\xa1' or data[20:24]!=b'\x01\0\0\0':
        raise ValueError('Expected Ethernet PCAP')
    guest_frames=bytearray()
    counts={'answers':0,'arp_replies':0,'syn':0,'syn_ack':0,'connect_request':False}
    pending=None
    established=None
    expected_ack=None
    response_end=close_ack=None
    request_count=0
    transport=transport or options
    if transport:
        if status!=200:
            raise ValueError('Inbound test requires a successful control result')
        if __package__:
            from .transport import ReturnLink
        else:
            from transport import ReturnLink
        flow=ReturnLink(options)
        owed=[]
        inbound=None
    if status is not None:
        if status not in (200,503) or not lease or other_phone:
            raise ValueError('Unexpected control response profile')
        joined=True
        counts.update(response_status=status,receiver_ack=False,receiver_close=False,fixture_close=False)
    if joined:
        startup=wrong_first=True
    if templates or startup:
        unifi=True
    if unifi:
        adapter=True
    if wrong_first:
        counts['earlier_instance']=0
    blocked=adapter and other_phone
    if other_phone or adapter:
        correlation=True
    if correlation:
        selection=True
    if selection:
        subscription=True
    if subscription:
        identification=True
    if identification:
        handoff=True
    if handoff:
        session=True
    if session:
        delivery=boot_services=True
    if delivery:
        stack=True
        counts['tcp_payload_ack']=False
    pos=24
    while pos<len(data):
        size,original=unpack_from('<II',data,pos+8)
        pos+=16
        frame=data[pos:pos+size]
        if len(frame)!=size or size!=original or size<14:
            raise ValueError('Truncated frame')
        pos+=size
        if blocked and frame[6:12]!=MAC and (
                (frame[12:14]==b'\x08\x00' and len(frame)>=34 and frame[23]==6) or
                (frame[12:14]==b'\x86\xdd' and len(frame)>=54 and frame[20]==6)):
            raise ValueError('Unexpected TCP from guest with nonselected device')
        if lease and not lease.bound:
            if frame[6:12]!=MAC:
                guest_frames.extend(pack('!I',size)+frame)
            lease.observe(frame)
            if lease.bound:
                guest,host=lease.server,lease.bound
            continue
        if transport:
            if frame[6:12]==MAC:
                if owed:
                    if frame!=owed.pop(0):
                        raise ValueError('Unexpected return link packet')
                    continue
            else:
                replies=flow.handle(frame,host)
                if replies is not None:
                    if owed:
                        raise ValueError('Missing return link reply')
                    guest_frames.extend(pack('!I',size)+frame)
                    owed.extend(replies)
                    continue
        if frame[6:12]==MAC:
            if wrong_first and frame==announcement(host,True,True):
                if counts['answers']:
                    raise ValueError('Wrong announcement order')
                counts['earlier_instance']+=1
            elif frame==announcement(host,other_phone):
                counts['answers']+=1
            elif frame[12:14]==b'\x08\x06':
                counts['arp_replies']+=1
            elif delivery and frame==expected_ack:
                counts['tcp_payload_ack']=True
                if status:
                    if response_end or frame[54:]!=http_response(status):
                        raise ValueError('Unexpected HTTP response payload')
                    response_end=unpack_from('!I',frame,42)[0]
                expected_ack=None
            elif status and frame==close_ack:
                close_ack=None
                counts['fixture_close']=True
                if transport:
                    owed.append(flow.start(inbound,host))
            elif pending and frame==accept(pending,guest,host):
                counts['syn_ack']+=1
                port,_,seq=unpack_from('!HHI',tcp(pending,guest,host))
                established=(port,(seq+1)&0xffffffff,INITIAL+1)
                pending=None
            else:
                raise ValueError('Unexpected fixture traffic')
        else:
            guest_frames.extend(pack('!I',size)+frame)
            if wrong_first and len(frame)>=54 and frame[12:14]==b'\x08\x00' and frame[23]==6:
                if not counts['answers'] or not tcp(frame,guest,host):
                    raise ValueError('TCP outside the selected endpoint')
            if syn(frame,guest,host):
                if delivery and expected_ack:
                    raise ValueError('Missing payload ACK before next connection')
                established=None
                if not counts['answers']:
                    raise ValueError('Unexpected early connection')
                counts['syn']+=1
                pending=frame
            elif established and tcp(frame,guest,host):
                segment=tcp(frame,guest,host)
                port,_,seq,ack=unpack_from('!HHII',segment)
                payload=segment[4*(segment[12]>>4):]
                if status and response_end is not None:
                    if (port!=established[0] or seq!=response_end or payload or
                            segment[13] not in (0x10,0x11) or
                            ack!=INITIAL+2+len(http_response(status))):
                        raise ValueError('Unexpected receiver response acknowledgment')
                    counts['receiver_ack']=True
                    if segment[13]==0x11:
                        if transport: inbound=frame
                        close_ack=finish_close(frame,guest,host,port,response_end,status)
                        counts['receiver_close']=close_ack is not None
                    continue
                if (port,seq,ack)==established and segment[13]&16 and payload:
                    line=payload.split(b'\r\n',1)[0]
                    if line in (b'GET /ctrl-int/1/connect HTTP/1.1',b'POST /ctrl-int/1/connect HTTP/1.1'):
                        request_count+=1
                        counts['connect_request']=True
                        if delivery:
                            expected_ack=delivery_ack(frame,guest,host,status)
                            if not expected_ack:
                                raise ValueError('Incomplete fixture request')
                            counts['tcp_payload_ack']=False
    counts['guest_matches_peer']=guest_frames==(folder/(mode+'.frames')).read_bytes()
    log=(folder/(mode+'.log')).read_bytes()
    if transport:
        matches=re.findall(rb'GR86 transport wlan0 index=(\d+) type=2 lo index=(\d+) type=1 checked=1\r?\n',log)
        counts['inbound_close']=flow.done and not owed
        if options:
            counts['receiver_options']=flow.complete
        counts['stock_transport']=(log.count(b'GR86 transport ')==len(matches)==1
            and int(matches[0][0])>0 and int(matches[0][1])>0 and matches[0][0]!=matches[0][1])
    profile=b'lease' if lease else b'production'
    if lease:
        counts['lease_ack']=bool(lease.bound)
        counts['dhcp_service']=b'GR86 stock DHCP running=1 lease_file=1' in log
    trace=b'GR86 receiver trace fixture_added=1 full_request_write='+ (b'0' if blocked else b'1')
    if blocked:
        if any(counts[k] for k in ('syn','syn_ack','connect_request','tcp_payload_ack')):
            raise ValueError('Unexpected delivery in rejection run')
        for k in ('syn','syn_ack','connect_request','tcp_payload_ack','arp_replies'):
            del counts[k]
        counts['no_guest_tcp']=True
    if session:
        marks=(b'GR86 session fixture broker verified',b'GR86 session fixture local reply validated once',
               b'GR86 session fixture DNS-SD result=1',
               b'GR86 session fixture watching receiver',
               trace,
               b'GR86 session fixture connecting, simulated wired takeover released setup',
               b'GR86 session fixture broker released')
        if handoff:
            counts['dhcp_after_trigger']=bool(lease and lease.discovery_after_trigger)
            marks=(marks[0],b'GR86 handoff simulated AP, interface and DHCP verified twice before lease',
                   marks[1],b'GR86 handoff releasing synthetic DHCP client',*marks[2:])
        if identification:
            marks=(marks[0],b'GR86 registration rejected five conflicting or unsupported descriptions',
                   b'GR86 A14 registration private IPC frames=7 plus one wireless, Bluetooth identical',
                   b'GR86 A14 setup IDs verified TX 5703 RX 5702 4e0d',
                   b'GR86 A14 identification body verified, Bluetooth preserved, only wireless added',
                   *marks[1:])
            size=207 if correlation else 205
            counts['identification_sizes']=log.count(
                b'GR86 ID gen=0 calc=0 size=169 fill=0 end=169 bt=1 wireless=0')==1 and log.count(
                b'GR86 ID gen=0 calc=0 size=203 fill=0 end=203 bt=1 wireless=1')==1 and log.count(
                f'GR86 ID gen=0 calc=0 size={size} fill=0 end={size} bt=1 wireless=1'.encode())==2
        if subscription:
            # Require the service path within the same attempt, before the
            # network client is released and up to the wired cancellation.
            sequence=list(marks)
            before=sequence.index(b'GR86 handoff simulated AP, interface and DHCP verified twice before lease')
            sequence[before:before]=[b'GR86 private subscription lists verified for device 7',
                                     b'GR86 private service dispatched availability and Wi-Fi request']
            sequence.insert(sequence.index(b'GR86 session fixture local reply validated once'),
                            b'GR86 private service validated Wi-Fi reply for device 7')
            sequence.insert(-2,b'GR86 private subscription removed after cancellation')
            marks=tuple(sequence)
        if selection:
            sequence=list(marks)
            sequence.insert(sequence.index(b'GR86 A14 registration private IPC frames=7 plus one wireless, Bluetooth identical'),
                            b'GR86 registration selected Bluetooth transport 4, five other selectors rejected')
            sequence.insert(sequence.index(b'GR86 private subscription lists verified for device 7'),
                            b'GR86 private device list selected Bluetooth 7 alongside USB 8')
            marks=tuple(sequence)
        if correlation:
            sequence=list(marks)
            ids=sequence.index(b'GR86 A14 setup IDs verified TX 5703 RX 5702 4e0d')
            sequence[ids]+=b' 4e0e'
            sequence.insert(sequence.index(b'GR86 handoff simulated AP, interface and DHCP verified twice before lease'),
                            b'GR86 stock transport notification matched paired Bluetooth fixture')
            sequence.insert(sequence.index(b'GR86 handoff releasing synthetic DHCP client'),
                            b'GR86 interface-scoped controller browse started')
            sequence.insert(sequence.index(b'GR86 session fixture DNS-SD result=1'),
                            b'GR86 DNS-SD controller ID matched paired transport on selected interface')
            marks=tuple(sequence)
            opposite={
                b'GR86 DNS-SD controller ID matched paired transport on selected interface':
                    b'GR86 DNS-SD controller did not match paired transport',
                b'GR86 session fixture DNS-SD result=1':b'GR86 session fixture DNS-SD result=-1',
                b'GR86 session fixture watching receiver':
                    b'GR86 observing independent receiver with unmatched controller',
                b'GR86 session fixture connecting, simulated wired takeover released setup':
                    b'GR86 unmatched controller stayed in discovery until cancellation',
            }
            if other_phone:
                marks=tuple(opposite.get(m,m) for m in marks)
            forbidden=opposite.keys() if other_phone else opposite.values()
            counts['unmatched_held' if other_phone else 'paired_correlated']=not any(m in log for m in forbidden)
        if unifi:
            i=marks.index(b'GR86 handoff simulated AP, interface and DHCP verified twice before lease')
            marker=b'GR86 UniFi synthetic profile matched guest wpa_passphrase and reference, six changes rejected'
            marks=(*marks[:i],marker,*marks[i:])
            counts['unifi_profile']=log.count(marker)==1
            if startup:
                first=b'GR86 CSR startup beacon staged bytes=195'
                second=b'GR86 CSR startup probe staged bytes=189 premature replies=0 checks=3'
                closed=b'GR86 CSR startup released remaining=0 settings cleared'
                marks=(*marks[:i],first,marker,second,*marks[i+1:])
                j=marks.index(b'GR86 private subscription removed after cancellation')+1
                marks=(*marks[:j],closed,*marks[j:])
                counts['sequential_startup']=all(log.count(m)==1 for m in (first,second,closed))
            if templates:
                pair=b'GR86 paired CSR templates and UniFi profile verified once, three mismatches rejected'
                marks=(*marks[:i],pair,*marks[i:])
                counts['paired_templates']=log.count(pair)==1
        if adapter:
            decision=b'0' if blocked else b'1'
            marker=b'GR86 selection adapter '
            expected,unexpected=(b'withheld',b'forwarded') if blocked else (b'forwarded',b'withheld')
            counts['device_adapter']=(log.count(marker+b'registered=1')==1 and
                log.count(marker+b'initializing OEM discovery')==1 and
                log.count(marker+b'update length=')==1+int(wrong_first) and
                log.count(marker+expected+b' update')==1 and log.count(marker+unexpected)==int(wrong_first))
            owner=b'GR86 owner receiver ID matched='+decision+b' forward='+decision
            if wrong_first:
                i=marks.index(b'GR86 handoff releasing synthetic DHCP client')+1
                marks=(*marks[:i],b'GR86 owner receiver ID matched=0 forward=0',
                       b'GR86 first unmatched update processed, continuing discovery',*marks[i:])
                counts['recovery_order']=0<=log.find(marker+b'withheld')<log.find(marker+b'forwarded')
            i=marks.index(trace)
            marks=(*marks[:i],owner,*marks[i:])
        if joined:
            if __package__:
                from .check_owner import check_incoming
            else:
                from check_owner import check_incoming
            lines=log.decode(errors='replace').splitlines()
            check_incoming([line for line in lines if not line.startswith('GR86 owner receiver ID ')], joined=True, channel=channel, outgoing=outgoing, wire=wire)
            detached = b"GR86 outgoing disconnected=2 " if outgoing else b"GR86 incoming disconnected=2 "
            # Distinguish the private simulated subscription from the stock
            # route held open by the listener for its entire duration.
            replace={
                b'GR86 session fixture broker verified': b'GR86 joined network borrowed live route',
                b'GR86 session fixture broker released': b'GR86 joined network returned live route',
                b'GR86 private subscription lists verified for device 7': b'GR86 joined subscription lists verified for live route',
                b'GR86 private device list selected Bluetooth 7 alongside USB 8': b'GR86 joined private list selected live Bluetooth route alongside USB',
                b'GR86 private service validated Wi-Fi reply for device 7': b'GR86 joined service validated Wi-Fi reply for live route',
            }
            if channel:
                replace.update({
                    b'GR86 session fixture broker released': b'GR86 joined network retired live route',
                    b'GR86 private subscription removed after cancellation': b'GR86 joined subscription ended after channel cleanup',
                    b'GR86 session fixture connecting, simulated wired takeover released setup': b'GR86 joined same attempt released once',
                })
            if any(m in log for m in replace):
                raise ValueError('Unexpected standalone service marker')
            if status:
                native=0 if status==200 else 200000+status
                if status!=200:
                    replace[b'GR86 session fixture connecting, simulated wired takeover released setup']=(
                        b'GR86 session fixture control failure cleaned up')
                i=marks.index(trace)+1
                completion=[f'GR86 control native result={native} selected=1 active=0'.encode()]
                if status!=200:
                    completion.append(b'GR86 control failed attempt released once')
                marks=(*marks[:i],*completion,*marks[i:])
                counts['native_result']=(log.count(b'GR86 control native result=')==1 and
                    log.count(b'GR86 control failed attempt released once')==int(status!=200) and
                    log.count(b'GR86 session fixture control failure cleaned up')==int(status!=200))
                counts['single_control_request']=counts['syn']==counts['syn_ack']==request_count==1
            joined_marks=[replace.get(m,m) for m in marks]
            joined_marks.insert(joined_marks.index(replace[b'GR86 private device list selected Bluetooth 7 alongside USB 8']),
                                b'GR86 joined active Bluetooth route mirrored generation=2')
            marks=(b'GR86 joined isolated handoff with player',
                   b'GR86 joined application registered before Bluetooth waits=',
                   b'GR86 owner attempt=1 idle=1',b'GR86 routes association=2 matched=1',*joined_marks,
                   b'GR86 listener sync attempt=2 observed',detached)
            if channel:
                # One attempt spans network discovery and the synthetic
                # receiver callback. Verify the control result stayed inactive.
                i=joined_marks.index(b'GR86 joined subscription ended after channel cleanup')
                joined_marks[i:i]=[b'GR86 joined mock receiver selected the live discovery attempt',
                                   b'GR86 listener sync attempt=2 observed',detached,
                                   b'GR86 channel player Bluetooth disconnected',
                                   b'GR86 channel simulated receiver active after Bluetooth detach',
                                   b'GR86 channel registration submitted selector=5',
                                   b'GR86 channel simulated receiver finalized=1']
                marks=(*marks[:4],*joined_marks,b'GR86 observer selector=5 detach_matched=1',
                       b'GR86 owner attempt=3 idle=1')
                if wire:
                    sequence = (b'GR86 outgoing connected=2 ', b'GR86 wire identification=2 bytes=1859',
                                b'GR86 joined network borrowed live route',
                                b'GR86 joined service validated Wi-Fi reply for live route',
                                b'GR86 joined mock receiver selected the live discovery attempt',
                                detached, b'GR86 channel registration submitted selector=5',
                                b'GR86 wire identification=3 bytes=1817')
                    order = [log.find(key) for key in sequence]
                    counts['wire_before_handoff'] = (order[0] >= 0 and order == sorted(order)
                                                    and all(log.count(key) == 1 for key in sequence))
                if network_resume:
                    events = (b'GR86 Linux DHCP bound, wrong process, output, generation and interface rejected, radio pending',
                              b'GR86 handoff simulated AP, interface and DHCP verified twice before lease',
                              b'GR86 joined service validated Wi-Fi reply for live route',
                              b'GR86 handoff releasing synthetic DHCP client',
                              b'GR86 DNS-SD controller ID matched paired transport on selected interface',
                              b'GR86 Linux DHCP after ACK new attempt ready, radio pending, closed observer rejected',
                              b'GR86 joined mock receiver selected the live discovery attempt')
                    offsets = [log.find(key) for key in events]
                    counts['linux_network_reuse'] = (offsets[0] >= 0 and offsets == sorted(offsets)
                                                    and all(log.count(key) == 1 for key in events)
                                                    and counts['lease_ack'] and counts['dhcp_after_trigger'])
                    if network_restart:
                        stages = (b'GR86 stock DHCP running=1 lease_file=1',
                                  b'GR86 Linux restart cold observer confirmed leased server',
                                  b'GR86 Linux restart exited server rejected despite retained log',
                                  b'GR86 Linux restart new server ready, old output and old sample rejected',
                                  b'GR86 BENCH PASS')
                        order = [log.find(key) for key in stages]
                        counts['linux_dhcp_restart'] = (order[0] > offsets[-1] and order == sorted(order)
                                                       and all(log.count(key)==1 for key in stages))
                if lab_peer:
                    sequence = [b'GR86 wire identification=1 bytes=1817',
                                b'GR86 lab peer attempt=1 body=1817 verified=1 native_auth=0',
                                b'GR86 outgoing disconnected=1 ',
                                b'GR86 wire identification=2 bytes=1859',
                                b'GR86 lab reconnect previous_signature=rejected fresh_signature=verified',
                                b'GR86 lab peer attempt=2 body=1859 verified=1 native_auth=0',
                                b'GR86 joined network borrowed live route',
                                b'GR86 joined service validated Wi-Fi reply for live route',
                                b'GR86 channel simulated receiver finalized=1',
                                b'GR86 wire identification=3 bytes=1817']
                    positions=[log.find(item) for item in sequence]
                    counts['lab_peer_proof'] = (positions[0]>=0 and positions==sorted(positions)
                        and all(log.count(item)==1 for item in sequence)
                        and log.count(b'GR86 lab device certificate_pinned=1 signature_verified=1')==2
                        and log.count(b'GR86 lab device changed_certificate=rejected changed_signature=rejected changed_nonce=rejected')==2
                        and log.count(b'GR86 lab device PASS verifier=A14 protocol=lab-only')==2
                        and b'GR86 lab peer rejected' not in log)
                if shared:
                    name = 'libgr86_carplay.so.1'
                    binary = folder / name
                    if not binary.is_file():
                        raise ValueError('Missing A14 library')
                    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
                    tag = b'GR86 shared listener api=6 sha256=' + digest.encode()
                    stages = (b'GR86 shared guest library mounted read-only', tag,
                              b'GR86 listener verified live service',
                              b'GR86 wire identification=2 bytes=1859')
                    order = [log.find(item) for item in stages]
                    counts['shared_library'] = (order[0]>=0 and order==sorted(order)
                        and all(log.count(item)==1 for item in stages)
                        and log.count(b'GR86 shared listener api=')==1)
                counts['channel_handoff']=(log.count(b'GR86 joined same attempt released once')==1
                    and log.count(b'GR86 joined mock receiver selected the live discovery attempt')==1
                    and log.count(b'GR86 channel simulated receiver finalized=1')==1
                    and log.count(b'GR86 observer selector=5 detach_matched=1')==1
                    and b'GR86 control failed attempt released once' not in log
                    and b'GR86 joined network returned live route' not in log)
            counts['live_bluetooth_route']=log.count(b'GR86 owner receiver ID ')==2
        offsets=[log.find(marker) for marker in marks]
        counts['coordinator']=offsets[0]>=0 and offsets==sorted(offsets) and all(log.count(m)==1 for m in marks)
    if boot_wake or boot_services:
        boot_fixture=boot_wake
        counts['startup_wake']=b'GR86 synthetic startup wake reason' in log
        counts['startup_phase_2']=bool(re.search(
            rb'GR86 manager exfm_init_failure=[01] loop=1 first=1 second=1 shutdown=0 ',log))
        counts['phase_at_launch']=b'GR86 phase observation stage=app-launch phase=1 ' in log
    if boot_services:
        lifecycle=True
        counts['private_boot_record']=b'GR86 PRCM private boot input' in log
        counts['exfm_link']=b'GR86 manager exfm_init_failure=0 loop=1' in log
    if lifecycle or boot_fixture:
        application=True
        counts['carplay_record_matches']=b'GR86 generated CarPlay record matches fixture=1' in log
        counts['lifecycle_services']=all(s in log for s in (
            b'GR86 synthetic boot metadata, EXFM absent' if boot_fixture else b'GR86 lifecycle /usr/bin/exfm ready_bytes=',
            b'GR86 lifecycle /usr/bin/srm ready_bytes=',
            b'GR86 lifecycle /usr/bin/prcm ready_bytes=60320',
            b'GR86 lifecycle exfm=0 srm=1 prcm=1' if boot_fixture else b'GR86 lifecycle exfm=1 srm=1 prcm=1'))
    if application:
        profile=b'boot-fixture' if boot_fixture else b'lifecycle' if lifecycle else b'application'
        if boot_services: profile=b'boot-services'
        if boot_wake: profile=b'boot-wake'
        if session: profile=b'session'
        if handoff: profile=b'handoff'
        # Console lines can have a prefix from another guest process.
        counts['phase_mapped']=bool(re.search(rb'GR86 application phase_mappings=[1-9][0-9]*\b',log))
        counts['local_dbus']=all(s in log for s in (
            b'GR86 local D-Bus socket present',b'GR86 local D-Bus running=1'))
        counts['application_alive']=b'GR86 application active=1 trace_active=1' in log
        counts['application_registered']=bool(re.search(
            rb'GR86 application active=1 trace_active=1 status=\d+ connections=\d+ register=1 ',log))
        counts['routing_alive']=b'GR86 routing active=1 trace_active=1' in log
    request_marker=(trace if session
                    else b'GET /ctrl-int/1/connect HTTP/1.1')
    if stack or application:
        markers=(b'GR86 broker ready=1 socket=1',b'GR86 virtual USB root hub=1',
                 b'GR86 player active before discovery',request_marker,
                 b'GR86 player executable_active=1 trace_active=1',b'GR86 player register=1 ',
                 b'GR86 player broker clean_shutdown=1')
        times=[log.find(marker) for marker in markers]
        counts['player_and_broker']=bool(lease) and times[0]>=0 and times==sorted(times)
    counts['stock_receiver_trace']=all(marker in log for marker in (
        b'GR86 mounted read-only',request_marker,b'GR86 '+profile+b' config_read=1 control_plugin_open=1',
        b'GR86 STC process present=1 status=0')) and (session or b"Adding CarPlayController 'GR86Fixture'" in log)
    counts['guest_passed']=b'GR86 BENCH PASS' in log and b'GR86 BENCH FAIL' not in log
    print(json.dumps(counts,indent=2))
    if not all(counts.values()):
        raise ValueError('Missing evidence for '+', '.join(k for k,v in counts.items() if not v))


if __name__=='__main__':
    verify(Path(sys.argv[1]))
