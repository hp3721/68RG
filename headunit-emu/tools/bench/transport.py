"""One inbound TCP conversation on the isolated A14 Ethernet fixture."""
from struct import pack, unpack_from
if __package__:
    from .report import dns_name
    from . import controller as ctrl
else:
    from report import dns_name
    import controller as ctrl

PORT, SOURCE, FIRST = 7000, 48601, 860701
GUEST = bytes([10,0,0,1])
OPTIONS=b'OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n'
SERVICE = (b'carplay',b'_airplay',b'_tcp',b'local')


def advertised(frame):
    if (len(frame)<54 or frame[12:15]!=b'\x08\x00\x45' or frame[23]!=17 or
            frame[26:34]!=GUEST+ctrl.GROUP or frame[34:38]!=pack('!HH',5353,5353)
            or frame[44:46]!=b'\x84\x00'):
        return False
    end=34+int.from_bytes(frame[38:40],'big')
    if end>len(frame) or end<54:
        raise ValueError('Incomplete mDNS packet')
    msg=frame[42:end]
    q,a,ns,ar=unpack_from('!4H',msg,4)
    pos=12
    for _ in range(q):
        _,pos=dns_name(msg,pos)
        pos+=4
    found=False
    for _ in range(a+ns+ar):
        labels,pos=dns_name(msg,pos)
        if pos+10>len(msg):
            raise ValueError('Incomplete resource header')
        kind,cls,ttl,n=unpack_from('!HHIH',msg,pos)
        pos+=10
        if pos+n>len(msg):
            raise ValueError('Incomplete resource data')
        if labels==SERVICE and kind==33 and cls&32767==1 and ttl and n>=7:
            target,last=dns_name(msg,pos+6)
            if (last==pos+n and target==(b'gr86-lab',b'local') and
                    msg[pos+4:pos+6]==pack('!H',PORT)):
                found=True
        pos+=n
    return found


class ReturnLink:
    """Use only the lab receiver's advertised service, after control close."""
    def __init__(self,options=False):
        self.request=OPTIONS if options else b''
        self.response=b''
        self.complete=False
        self.mac=None
        self.sent=False
        self.next=None
        self.done=False

    def start(self,frame,host):
        if not self.mac or self.sent or frame[6:12]!=self.mac:
            raise ValueError('Missing or inconsistent receiver SRV')
        self.sent=True
        return ctrl._reply(frame,GUEST,host,PORT,FIRST,0,0x5002,source=SOURCE)

    def handle(self,frame,host):
        if advertised(frame):
            self.mac=frame[6:12]
        if (len(frame)<54 or frame[12:15]!=b'\x08\x00\x45' or frame[23]!=6 or
                frame[34:38]!=pack('!HH',PORT,SOURCE)):
            return None
        seg=frame[34:14+int.from_bytes(frame[16:18],'big')]
        if (not self.sent or self.done or frame[:12]!=ctrl.MAC+self.mac or
                frame[26:34]!=GUEST+host or len(seg)<20 or not 20<=4*(seg[12]>>4)<=len(seg)
                or len(seg)+20!=int.from_bytes(frame[16:18],'big')):
            raise ValueError('Unexpected return link frame')
        payload=seg[4*(seg[12]>>4):]
        seq,ack=unpack_from('!II',seg,4)
        def message(flags,offset=1,body=b''):
            return ctrl._reply(frame,GUEST,host,PORT,FIRST+offset,self.next,flags,body,source=SOURCE)
        if self.next is None and seg[13]==0x12 and ack==FIRST+1 and not payload:
            self.next=(seq+1)&0xffffffff
            first=message(0x5018,body=self.request) if self.request else message(0x5011)
            return (message(0x5010),first)
        end=1+len(self.request)
        # The stock listener can emit an empty keepalive while OPTIONS
        # is still being serviced. ACK the current receive edge unchanged.
        if (self.request and self.next is not None and not self.complete and
                not payload and seg[13]==0x10 and ack==FIRST+end and
                seq==(self.next-1)&0xffffffff):
            return (message(0x5010,end),)
        if self.request and not self.complete and seq==self.next and ack==FIRST+end:
            if seg[13] not in (0x10,0x18) or len(self.response)+len(payload)>4096:
                raise ValueError('Unexpected OPTIONS response')
            if not payload:
                return ()
            self.response+=payload
            self.next=(seq+len(payload))&0xffffffff
            if b'\r\n\r\n' not in self.response:
                return (message(0x5010,end),)
            header,body=self.response.split(b'\r\n\r\n',1)
            lines=header.split(b'\r\n')
            if (body or lines[0]!=b'RTSP/1.0 200 OK' or lines.count(b'CSeq: 1')!=1 or
                    not any(line.startswith(b'Public: ') and b'OPTIONS' in line for line in lines)):
                raise ValueError('Unexpected lab OPTIONS reply')
            self.complete=True
            return (message(0x5011,end),)
        if not payload and seq==self.next and ack==FIRST+end+1 and (not self.request or self.complete):
            if seg[13]==0x10:
                return ()
            if seg[13]==0x11:
                self.next=(seq+1)&0xffffffff
                self.done=True
                return (message(0x5010,end+1),)
        raise ValueError('Unexpected inbound TCP sequence')


def peer(lease,options=False):
    flow=ReturnLink(options)
    def respond(frame):
        if lease.bound:
            replies=flow.handle(frame,lease.bound)
            if replies is not None:
                return replies
        response=lease.respond(frame)
        if response and lease.close and response==ctrl.finish_close(
                frame,GUEST,lease.bound,*lease.close,200):
            return (response,flow.start(frame,lease.bound))
        return response
    return respond
