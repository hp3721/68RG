"""Verify the factory player's three consecutive, offline device lifetimes."""
from pathlib import Path
import sys


def check_owner(lines, *, channel=False, joined=False):
    events = ['mounted read-only', 'broker ready=1 socket=1', 'virtual USB root hub=1']
    for attempt in range(1, 4):
        events.extend([
            f'owner attempt={attempt} idle=1',
            'gateway verified stock broker peer', 'gateway received iAP2 detection bytes=6',
            'gateway returned detection', 'gateway SYN bytes=26 version=1 sessions=2 checksums=2',
            'gateway returned SYN ACK', 'gateway verified link ACK bytes=9',
            f'owner attempt={attempt} added=0 link=1 removed=0',
        ])
        if channel and attempt==2:
            events.insert(-1,'channel player Bluetooth disconnected')
            events.extend([
                'channel private registration frames=11 wireless=1 tx=2 rx=5',
                'channel simulated receiver active after Bluetooth detach',
                'channel idle before submission', 'channel guarded stale and duplicate operations rejected',
                'channel registration submitted selector=5',
                'channel connect=1 bluetooth=0 queued=0', 'channel verified stock broker peer',
                'channel first packet bytes=6 detection=1 syn=0', 'channel returned detection',
                'channel SYN record bytes=26',
                'gateway SYN bytes=26 version=1 sessions=2 checksums=2',
                'gateway returned SYN ACK', 'gateway verified link ACK bytes=9',
                'channel removal=0', 'channel broker disconnected=1',
                'channel link=1 listener retained=1' if joined else 'channel link=1 closed=1',
                'channel simulated receiver finalized=1',
            ])
    events.extend([
        'owner trial=0 path=1 rc=0', 'owner trial=1 path=2 rc=0',
        'owner transport=4 legacy=1/1 bt=1/1 id=1/1 wireless=0/0 tx=2 rx=4',
        'owner trial=0 path=1 rc=0', 'owner player release=0',
        'owner trace attempt=1 wireless=0 tx=1 rx=2', 'owner removal matched=1',
        'owner trace attempt=2 wireless=1 tx=2 rx=5', 'owner removal matched=2',
        'owner trace attempt=3 wireless=0 tx=1 rx=2', 'owner removal matched=3',
        'player list tag=84 original=1 added=1 present=0',
        'player list tag=85 original=2 added=3 present=0',
        'player full ID preserved baseline=1817 extended=1859 TX=1 RX=3 wireless=1',
        'player full ID preserved baseline=1817 extended=1859 TX=1 RX=3 wireless=1',
        'owner stock extended stock verified Bluetooth and configuration unchanged',
        'player register=1 config=3 identification=3 callbacks=3 bluetooth=3 wireless=1 complete=3',
        'player broker clean_shutdown=1', 'BENCH PASS',
    ])
    if channel:
        events.insert(events.index('player list tag=84 original=1 added=1 present=0'),
                      'channel private registration matched player trace')
        events.insert(events.index('player register=1 config=3 identification=3 callbacks=3 bluetooth=3 wireless=1 complete=3'),
                      'channel player retained=1')
    markers = ('channel ', 'owner ', 'gateway ', 'mounted ', 'broker ready=', 'virtual USB root hub=',
               'player list ', 'player full ID ', 'player register=', 'player broker ', 'BENCH ', 'process ')
    actual = [line[5:] for line in lines if line.startswith('GR86 ') and line[5:].startswith(markers)]
    for i, event in enumerate(events):
        got = actual[i] if i < len(actual) else 'end of log'
        if got != event:
            raise ValueError(f'Expected {event!r}, got {got!r}')
    if len(actual) != len(events):
        raise ValueError('Unexpected extra event after completion')


def check_listener(lines, *, routes=False, withdrawn=False, joined=False, channel=False):
    check_owner(lines, channel=channel, joined=joined)
    state = 'service tag=7 length=272'
    cycle = [state, 'service tag=1 length=552', state, 'service tag=2 length=12', state]
    count = 3 if routes else 2
    service = cycle * count
    if joined or channel:
        # The combined A14 guest also emitted its second informational
        # notice before the list. Keep the list, detach and all three
        # state notifications mandatory for every individual connection.
        history = [line[len('GR86 listener '):] for line in lines
                   if line.startswith('GR86 listener service tag=')]
        early = [state, state, cycle[1], cycle[3], state]
        if len(history) != count * 5 or any(history[i:i+5] not in (cycle, early)
                                           for i in range(0, len(history), 5)):
            raise ValueError('Invalid joined broker event sequence')
        service = history
    expected = [
        'private state subscription callbacks reply and revocation passed',
        'verified live service',
        *(f'sync attempt={i+1} observed' for i in range(count)),
        *service,
        f'lists={count} states={3*count} detach={count} candidates={count} queries={2 if withdrawn else 1}',
        'closed=1',
        'requested=0 ready=0', 'requested=1 ready=1', f'requested={int(withdrawn or not routes)} ready=0',
    ]
    prefix = 'GR86 listener '
    actual = [line[len(prefix):] for line in lines if line.startswith(prefix)]
    if expected != actual:
        raise ValueError(f'Unexpected listener event sequence {actual!r}')
    boundaries = [
        'GR86 listener verified live service',
        'GR86 owner attempt=1 idle=1',
        'GR86 listener sync attempt=1 observed',
        'GR86 owner attempt=2 idle=1',
        'GR86 listener sync attempt=2 observed',
    ]
    if routes:
        boundaries += ['GR86 owner attempt=3 idle=1', 'GR86 listener sync attempt=3 observed',
                       'GR86 listener closed=1']
    else:
        boundaries += ['GR86 listener closed=1', 'GR86 owner attempt=3 idle=1']
    positions = [lines.index(marker) for marker in boundaries]
    if positions != sorted(positions):
        raise ValueError('Listener lifetime does not match player attempts')


def check_routes(lines, *, withdrawn=False, joined=False, channel=False):
    check_listener(lines, routes=True, withdrawn=withdrawn, joined=joined, channel=channel)
    expected = [
        *(f'association={i} matched={int(not withdrawn or i != 3)} other=0 local=0 stale=0 wrong_route=0' for i in range(1, 4)),
        *(f'list={i} fields=0,0,0 lengths=0,7' for i in range(1, 4)),
        'label_varies=0 distinct=1',
        *(f'registration={i} name=0 config=0 bt_local=1' for i in range(1, 4)),
    ]
    prefix = 'GR86 routes '
    observed = [line[len(prefix):] for line in lines if line.startswith(prefix)]
    if observed != expected:
        raise ValueError(f'Unexpected route evidence {observed!r}')


def check_telephone(lines, *, withdrawn=False, joined=False, channel=False):
    check_routes(lines, withdrawn=withdrawn, joined=joined, channel=channel)
    expected = ['telephone reply=1 op=128 status=0']
    for i in range(1, 4):
        expected.append(f'owner attempt={i} idle=1')
        if i == 1:
            expected.append('telephone native open=0')
        expected.extend([
            f'telephone dispatch={2*i-1} type=1 app=16 event=1 live={int(not withdrawn or i != 3)} rc=0',
            'gateway verified link ACK bytes=9',
            f'telephone reply={2*i} op=16 status=0',
            f'routes association={i} matched={int(not withdrawn or i != 3)} other=0 local=0 stale=0 wrong_route=0',
            f'telephone dispatch={2*i} type=1 app=16 event=0 live=0 rc=0',
            f'telephone reply={2*i+1} op=32 status=0',
            f'owner attempt={i} added=0 link=1 removed=0',
        ])
        if channel and i==2:
            expected.append('gateway verified link ACK bytes=9')
    expected.append('telephone setup=7 reads=14 opens=1 dispatches=6 replies=7 live=0')
    markers = ('telephone ', 'owner attempt=', 'gateway verified link ACK', 'routes association=')
    observed = [line[5:] for line in lines if line.startswith('GR86 ') and line[5:].startswith(markers)]
    if observed != expected:
        raise ValueError(f'Unexpected telephone lifecycle {observed!r}')


def check_incoming(lines, *, joined=False, channel=False, outgoing=False, wire=False, missing=False):
    if missing and not wire:
        raise ValueError("Missing-device control requires identification")
    if wire and (not outgoing or (joined != channel) or (joined and missing)):
        raise ValueError("Identification requires the dedicated outgoing profile")
    check_telephone(lines, joined=joined, channel=channel)
    expected = ['manager slot=1 op=128 bytes=14 wire_sequence=0']
    direction = 'outgoing' if outgoing else 'incoming'
    detail = ' wrong_peer=0' if outgoing else ''
    for i, number in enumerate((1, 2, 3) if outgoing else (7, 8, 7), 1):
        body = 1859 if i == 2 else 1817
        frame = body + 16
        chunks = 189 if i == 2 else 185
        control = [
            f'wire attempt={i} control=10 types=0,2 versions=1,1',
            f'wire frame=0 length={frame} flags=64 control=1',
            f'wire identification={i} bytes={body}',
            f'wire transport={i} tx={frame} blocks={chunks} rx=25 credits=4',
        ] if wire else []
        tx,blocks,credits,rx = (41+frame,5+chunks,8,57) if wire else (41,5,4,32)
        if missing and i == 2:
            control.extend([
                'missing selected=2 bus_absent=1 request=1',
                'missing header=0 length=9 ack=1',
                'missing observation=quiet',
            ])
            tx += 9
            blocks += 1
            credits += 2
            rx += 16
        expected.extend([
            f'owner attempt={i} idle=1',
            f'{direction} connected={i} number={number}{detail} duplicate=0',
            f'manager slot={2*i} op=16 bytes=161 wire_sequence=0',
            f'telephone dispatch={2*i-1} type=1 app=16 event=1 live=1 rc=0',
            'gateway received iAP2 detection bytes=6',
            f'{direction} forwarded={i} bytes=6 fragments=2 stale=0',
            'gateway returned detection',
            'gateway SYN bytes=26 version=1 sessions=2 checksums=2',
            f'{direction} forwarded={i} bytes=26 fragments=2 stale=0',
            'gateway returned SYN ACK',
            'gateway verified link ACK bytes=9',
            *control,
            f'{direction} transport={i} tx_bytes={tx} tx_blocks={blocks} rx_credits={credits} pending=0',
            f'{direction} disconnected={i} chunks={credits} bytes={rx} stale=0',
            f'manager slot={2*i+1} op=32 bytes=161 wire_sequence=0',
            f'telephone dispatch={2*i} type=1 app=16 event=0 live=0 rc=0',
            f'owner attempt={i} added=0 link=1 removed=0',
        ])
        if channel and i==2:
            expected.extend(['gateway SYN bytes=26 version=1 sessions=2 checksums=2',
                             'gateway returned SYN ACK', 'gateway verified link ACK bytes=9'])
    if channel:
        check_observer(lines)
    if wire:
        if joined:
            expected.append("wire listener received=3")
        expected.extend([
            'wire comparison=1 stock=1 extended=1',
            'wire comparison=2 stock=1 extended=1',
            f'wire role=broker opens_seen=1 config={int(missing)} device={int(missing)}',
            'wire role=player opens_seen=1 config=0 device=0',
        ])
    markers = ('wire ', 'missing ', 'manager slot=', 'manager queue ', 'manager frame ', 'incoming ', 'outgoing ', 'owner attempt=', 'telephone dispatch=', 'gateway received ',
               'gateway returned ', 'gateway SYN ', 'gateway verified link ACK')
    observed = [line[5:] for line in lines if line.startswith('GR86 ') and line[5:].startswith(markers)]
    if observed != expected:
        raise ValueError(f'Unexpected {direction} link sequence {observed!r}')


def check_observer(lines):
    # The observer buffers notices to avoid interleaved serial writes.
    # Its report follows the receiver callback and precedes the third phone.
    start = ['owner attempt=2 added=0 link=1 removed=0', 'observer checkpoint=B events=0',
             'channel private registration frames=11 wireless=1 tx=2 rx=5',
             'channel simulated receiver finalized=1']
    end = ['observer selector=5 detach_matched=1', 'observer checkpoint=E events=5',
           'owner attempt=3 idle=1']
    actual = [line[5:] for line in lines if line.startswith('GR86 ') and
              (line.startswith('GR86 observer ') or line[5:] in start + end)]
    for tags in ((7, 1, 7, 2, 7), (7, 7, 1, 2, 7)):
        events = [f'observer event={i} tag={tag} candidate=0' for i, tag in enumerate(tags, 1)]
        if actual == start + events + end:
            return
    raise ValueError(f'Unexpected CarPlay observer events {actual!r}')


def check_withdraw(lines):
    check_telephone(lines, withdrawn=True)


def check_kernel_bus(lines):
    check_first_request(lines)
    markers = [line for line in lines if line.startswith("GR86 kernel bus ")]
    if markers != [
        'GR86 kernel bus stage=initial adapters=0 nodes=0 selected=0',
        'GR86 kernel bus module=i2c_dev state=live loader_failed=0',
        'GR86 kernel bus stage=factory adapters=0 nodes=0 selected=0',
        'GR86 kernel bus module=i2c_designware_pci state=live loader_failed=0',
        'GR86 kernel bus stage=pci adapters=0 nodes=0 selected=0',
        'GR86 kernel bus role=broker device_opens=1 missing=1',
        'GR86 kernel bus role=player device_opens=0 missing=0',
    ]:
        raise ValueError('Unexpected A14 I2C setup or broker open result')


def check_first_request(lines, pair=False):
    check_telephone(lines)
    required = [
        'GR86 outgoing connected=2 ', 'GR86 serial detection exchange=2 validated=6 remaining=serial',
        'GR86 outgoing forwarded=2 bytes=6 ', 'GR86 gateway SYN bytes=26 ',
        'GR86 serial SYN ACK bytes=', 'GR86 gateway verified link ACK bytes=9',
        'GR86 outgoing forwarded=2 bytes=16 ', 'GR86 serial request type=',
        'GR86 serial broker ', 'GR86 outgoing disconnected=2 ', 'GR86 outgoing connected=3 ',
        'GR86 player broker clean_shutdown=1', 'GR86 wire role=broker opens_seen=1 ',
        'GR86 wire role=player opens_seen=1 ', 'GR86 BENCH PASS']
    pos = 0
    for prefix in required:
        while pos < len(lines) and not lines[pos].startswith(prefix):
            pos += 1
        if pos == len(lines):
            raise ValueError(f'Missing first-request step {prefix}')
        pos += 1
    requests = [line for line in lines if line.startswith('GR86 serial request type=')]
    if len(requests) != 1 or requests[0] not in [
            f'GR86 serial request type={kind} bytes=16 bus_absent=1 forwarded=1'
            for kind in ('aa00', '1d00')]:
        raise ValueError('Expected exactly one phone control request')
    if 'type=aa00' in requests[0]:
        events = [s for s in lines if s.startswith(('GR86 serial broker ', 'GR86 wire role='))]
        if pair:
            signature='GR86 serial phone signature_request=aa02 bytes=52 forwarded=1' in lines
            expected=['GR86 serial broker header_length=627 ack=1 withheld=0']
            if signature:
                signature_events = [event for event in events if event.startswith(
                    'GR86 serial broker signature_frame=') and event.endswith(' delivered=1')]
                if len(signature_events) != 1:
                    raise ValueError('Expected one A14 signature response frame')
                try:
                    signature_length = int(signature_events[0].split('signature_frame=')[1].split()[0])
                except ValueError as error:
                    raise ValueError('Invalid A14 signature frame length') from error
                if not 20 <= signature_length <= 148:
                    raise ValueError('A14 signature frame outside bounded length')
                expected.append(signature_events[0])
            expected.extend(['GR86 wire role=broker opens_seen=1 config=1 device=0',
                             'GR86 wire role=player opens_seen=1 config=0 device=0'])
            if events != expected or \
                    'GR86 serial certificate frame=627 delivered=1' not in lines or \
                    f'Local signer served certificate_requests=1 signature_requests={int(signature)}' not in lines or \
                    (signature and 'GR86 outgoing disconnected=2 chunks=10 bytes=109 stale=0' not in lines):
                raise ValueError('Unexpected A14 certificate response through local pair bridge')
            return
        if events != ['GR86 serial broker header_length=9 ack=1 withheld=1',
                      'GR86 serial broker quiet_ms=1100',
                      'GR86 wire role=broker opens_seen=1 config=1 device=1',
                      'GR86 wire role=player opens_seen=1 config=0 device=0']:
            raise ValueError('Unexpected result on guest without accessory device')


def check_full_pair(lines):
    """Keep the established owner checks while allowing bounded later frames."""
    check_telephone(lines)
    required = [
        'GR86 serial detection exchange=2 validated=6 remaining=serial',
        'GR86 serial request type=aa00 bytes=16 bus_absent=1 forwarded=1',
        'GR86 serial certificate frame=627 delivered=1',
        'GR86 serial phone signature_request=aa02 bytes=52 forwarded=1',
        'GR86 serial broker signature_frame=',
        'GR86 serial relay post_signature phone=',
        'GR86 outgoing disconnected=2 ',
        'GR86 player broker clean_shutdown=1',
        'GR86 wire role=broker opens_seen=1 config=1 device=0',
        'GR86 wire role=player opens_seen=1 config=0 device=0',
        'GR86 BENCH PASS',
    ]
    pos = 0
    for prefix in required:
        while pos < len(lines) and not lines[pos].startswith(prefix):
            pos += 1
        if pos == len(lines):
            raise ValueError(f'Missing full-pair step {prefix}')
        pos += 1
    responses = [line for line in lines if line.startswith(
        'GR86 serial broker signature_frame=')]
    if len(responses) != 1 or not responses[0].endswith(' delivered=1'):
        raise ValueError('Expected one signed A14 response')
    try:
        length = int(responses[0].split('signature_frame=')[1].split()[0])
    except ValueError as error:
        raise ValueError('Invalid A14 signature frame length') from error
    if not 20 <= length <= 148 or \
            'Local signer served certificate_requests=1 signature_requests=1' not in lines:
        raise ValueError('Unexpected local signer use in full-pair run')


if __name__ == '__main__':
    mode = sys.argv[2] if len(sys.argv) > 2 else 'owner'
    validate = {'serial-kernel': check_kernel_bus, 'serial-first': check_first_request,
                'serial-first-pair': lambda lines: check_first_request(lines,pair=True),
                'serial-full-pair': check_full_pair,
                'wire-missing': lambda lines: check_incoming(lines,outgoing=True,wire=True,missing=True),
                'wire-id': lambda lines: check_incoming(lines,outgoing=True,wire=True),
                'channel-outgoing': lambda lines: check_incoming(lines,channel=True,outgoing=True),
                'channel-incoming': lambda lines: check_incoming(lines,channel=True),
                'channel-player': lambda lines: check_owner(lines,channel=True), 'owner': check_owner, 'listener': check_listener, 'routes': check_routes,
                'incoming': check_incoming, 'telephone': check_telephone, 'withdraw': check_withdraw}[mode]
    validate(Path(sys.argv[1]).read_text().splitlines())
