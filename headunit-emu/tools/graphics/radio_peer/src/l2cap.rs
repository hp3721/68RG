//! One outbound Classic SDP channel for the isolated controller pair.
//! Bluetooth Core 6.1, Vol 3, Part A, §§3–5. The caller owns ACL reassembly
//! and the attempt deadline. Input and output PDUs include a Basic header.
//! https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-61/out/en/host/logical-link-control-and-adaptation-protocol-specification.html

const SIGNAL: u16 = 1;
const SDP: u16 = 1;
const LOCAL: u16 = 0x0040;
const DEFAULT_MTU: u16 = 672;
const MIN_MTU: u16 = 48;
const MAX_COMMANDS: usize = 16;

// The caller already used 1 for its Echo request. Peer IDs are independent.
const CONNECT: u8 = 2;
const CONFIGURE: u8 = 3;
const DISCONNECT: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    Identifier,
    Channel,
    State,
    Mtu,
    Limit,
    Rejected,
    SecurityRequired,
    Unsupported,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Events {
    /// Send in order before acting on an open or close transition.
    pub tx: Vec<Vec<u8>>,
    pub opened: bool,
    pub closed: bool,
    /// Core Vol 3 Part A, tables 4.6 and 4.7. Only a later successful
    /// response to CONNECT can advance this channel to configuration.
    pub pending: Option<u16>,
    /// One complete inbound SDP SDU, without either transport header.
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    New,
    Connecting,
    Pending,
    Configuring,
    Open,
    Closing,
    Closed,
}

pub struct Link {
    state: State,
    peer: u16,
    // Each direction becomes known only after its own configuration exchange.
    rx_mtu: Option<u16>,
    tx_mtu: Option<u16>,
}

fn word(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn basic(cid: u16, payload: &[u8]) -> Vec<u8> {
    let mut pdu = Vec::with_capacity(4 + payload.len());
    pdu.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    pdu.extend_from_slice(&cid.to_le_bytes());
    pdu.extend_from_slice(payload);
    pdu
}

fn signal(code: u8, id: u8, fields: &[u16], extra: &[u8]) -> Vec<u8> {
    let size = fields.len() * 2 + extra.len();
    let mut command = Vec::with_capacity(4 + size);
    command.extend_from_slice(&[code, id]);
    command.extend_from_slice(&(size as u16).to_le_bytes());
    for field in fields {
        command.extend_from_slice(&field.to_le_bytes());
    }
    command.extend_from_slice(extra);
    basic(SIGNAL, &command)
}

fn mtu_option(mtu: u16) -> [u8; 4] {
    let [lo, hi] = mtu.to_le_bytes();
    [1, 2, lo, hi]
}

fn options(mut bytes: &[u8]) -> Result<u16, Error> {
    let mut mtu = None;
    let mut basic_mode = false;
    let mut flush = false;
    while !bytes.is_empty() {
        let &[kind, len, ref rest @ ..] = bytes else {
            return Err(Error::Malformed);
        };
        if rest.len() < len as usize {
            return Err(Error::Malformed);
        }
        let (value, next) = rest.split_at(len as usize);
        bytes = next;
        match kind & 0x7f {
            1 if len == 2 && mtu.is_none() => {
                let size = word(value);
                if size < MIN_MTU {
                    return Err(Error::Mtu);
                }
                mtu = Some(size);
            }
            2 if len == 2 && !flush => {
                if word(value) != 0xffff {
                    return Err(Error::Unsupported);
                }
                flush = true;
            }
            4 if len == 9 && !basic_mode => {
                if value[0] != 0 {
                    return Err(Error::Unsupported);
                }
                basic_mode = true;
            }
            1 | 2 | 4 => return Err(Error::Malformed),
            _ if kind & 0x80 != 0 => {} // Unknown hint, Core §5.
            _ => return Err(Error::Unsupported),
        }
    }
    Ok(mtu.unwrap_or(DEFAULT_MTU))
}

impl Link {
    pub fn new() -> Self {
        Self {
            state: State::New,
            peer: 0,
            rx_mtu: None,
            tx_mtu: None,
        }
    }

    /// Call once after Echo. Subsequent calls produce no packet.
    pub fn open(&mut self) -> Vec<u8> {
        if self.state != State::New {
            return Vec::new();
        }
        self.state = State::Connecting;
        signal(0x02, CONNECT, &[SDP, LOCAL], &[])
    }

    pub fn data(&self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        if self.state != State::Open {
            return Err(Error::State);
        }
        if bytes.len() > self.tx_mtu.ok_or(Error::State)? as usize {
            return Err(Error::Mtu);
        }
        Ok(basic(self.peer, bytes))
    }

    pub fn close(&mut self) -> Result<Vec<u8>, Error> {
        if !matches!(self.state, State::Open | State::Configuring) {
            return Err(Error::State);
        }
        self.state = State::Closing;
        Ok(signal(0x06, DISCONNECT, &[self.peer, LOCAL], &[]))
    }

    /// Inbound errors terminate this attempt. Never expose partial responses
    /// or an open transition from an invalid compound signaling packet.
    pub fn receive(&mut self, pdu: &[u8]) -> Result<Events, Error> {
        let result = self.process(pdu);
        if result.is_err() {
            self.state = State::Closed;
        }
        result
    }

    fn process(&mut self, pdu: &[u8]) -> Result<Events, Error> {
        if self.state == State::Closed {
            return Err(Error::State);
        }
        if pdu.len() < 4 || word(pdu) as usize != pdu.len() - 4 {
            return Err(Error::Malformed);
        }
        let mut events = Events::default();
        let mut bytes = &pdu[4..];
        match word(&pdu[2..]) {
            LOCAL => {
                if self.state != State::Open {
                    return Err(Error::State);
                }
                if bytes.len() > self.rx_mtu.ok_or(Error::State)? as usize {
                    return Err(Error::Mtu);
                }
                events.data = Some(bytes.to_vec());
                return Ok(events);
            }
            SIGNAL if bytes.is_empty() => return Err(Error::Malformed),
            SIGNAL if bytes.len() > DEFAULT_MTU as usize => return Err(Error::Limit),
            SIGNAL => {}
            _ => return Err(Error::Channel),
        }
        // The peer can include its own configuration request with a connection
        // response. It cannot yet acknowledge the request queued by that PDU.
        let config_sent = self.state == State::Configuring && self.rx_mtu.is_none();
        for _ in 0..MAX_COMMANDS {
            if bytes.len() < 4 {
                return Err(Error::Malformed);
            }
            let (header, rest) = bytes.split_at(4);
            let len = word(&header[2..]) as usize;
            if len > rest.len() {
                return Err(Error::Malformed);
            }
            if !config_sent && matches!([header[0], header[1]], [0x05, _] | [0x01, CONFIGURE]) {
                return Err(Error::State);
            }
            let (body, next) = rest.split_at(len);
            self.command(header[0], header[1], body, &mut events)?;
            if next.is_empty() {
                return Ok(events);
            }
            bytes = next;
        }
        Err(Error::Limit)
    }

    fn command(&mut self, code: u8, id: u8, body: &[u8], out: &mut Events) -> Result<(), Error> {
        if id == 0 {
            return Err(Error::Identifier);
        }
        match code {
            0x01 => {
                let (expected, dcid, scid) = match self.state {
                    State::Connecting | State::Pending => (CONNECT, 0, LOCAL),
                    State::Configuring if self.rx_mtu.is_none() => (CONFIGURE, self.peer, 0),
                    State::Closing => (DISCONNECT, self.peer, LOCAL),
                    _ => return Err(Error::State),
                };
                if id != expected {
                    return Err(Error::Identifier);
                }
                return Err(match body {
                    [0, 0] | [1, 0, _, _] => Error::Rejected,
                    [2, 0, a, b, c, d] => {
                        if u16::from_le_bytes([*a, *b]) != dcid
                            || u16::from_le_bytes([*c, *d]) != scid
                        {
                            Error::Channel
                        } else {
                            Error::Rejected
                        }
                    }
                    _ => Error::Malformed,
                });
            }
            0x03 => {
                if id != CONNECT {
                    return Err(Error::Identifier);
                }
                if !matches!(self.state, State::Connecting | State::Pending) {
                    return Err(Error::State);
                }
                if body.len() != 8 {
                    return Err(Error::Malformed);
                }
                // Core §4.3 permits invalid CIDs on non-success responses.
                match (word(&body[4..]), word(&body[6..])) {
                    (0, _) => {}
                    (1, status @ 0..=2) => {
                        self.state = State::Pending;
                        out.pending = Some(status);
                        return Ok(());
                    }
                    (3, _) => return Err(Error::SecurityRequired),
                    _ => return Err(Error::Rejected),
                }
                if word(body) < 0x0040 || word(&body[2..]) != LOCAL {
                    return Err(Error::Channel);
                }
                self.peer = word(body);
                self.state = State::Configuring;
                out.tx.push(signal(
                    0x04,
                    CONFIGURE,
                    &[self.peer, 0],
                    &mtu_option(DEFAULT_MTU),
                ));
            }
            0x04 | 0x05 => {
                if self.state != State::Configuring {
                    return Err(Error::State);
                }
                let minimum = if code == 0x04 { 4 } else { 6 };
                if body.len() < minimum {
                    return Err(Error::Malformed);
                }
                if word(body) != LOCAL {
                    return Err(Error::Channel);
                }
                if word(&body[2..]) != 0 {
                    return Err(Error::Unsupported); // No continuation or reserved flags.
                }
                if code == 0x04 {
                    if self.tx_mtu.is_some() {
                        return Err(Error::State);
                    }
                    let mtu = options(&body[4..])?.min(DEFAULT_MTU);
                    self.tx_mtu = Some(mtu);
                    // The response SCID is local to the original requester.
                    out.tx
                        .push(signal(0x05, id, &[self.peer, 0, 0], &mtu_option(mtu)));
                } else {
                    if id != CONFIGURE {
                        return Err(Error::Identifier);
                    }
                    if self.rx_mtu.is_some() {
                        return Err(Error::State);
                    }
                    if word(&body[4..]) != 0 {
                        return Err(Error::Rejected);
                    }
                    let mtu = options(&body[6..])?;
                    if mtu > DEFAULT_MTU {
                        return Err(Error::Mtu);
                    }
                    self.rx_mtu = Some(mtu);
                }
                if self.rx_mtu.is_some() && self.tx_mtu.is_some() {
                    self.state = State::Open;
                    out.opened = true;
                }
            }
            0x06 | 0x07 => {
                if body.len() != 4 {
                    return Err(Error::Malformed);
                }
                if code == 0x06 {
                    if !matches!(
                        self.state,
                        State::Configuring | State::Open | State::Closing
                    ) {
                        return Err(Error::State);
                    }
                    if word(body) != LOCAL || word(&body[2..]) != self.peer {
                        return Err(Error::Channel);
                    }
                    out.tx.push(signal(0x07, id, &[], body));
                } else {
                    if id != DISCONNECT {
                        return Err(Error::Identifier);
                    }
                    if self.state != State::Closing {
                        return Err(Error::State);
                    }
                    if word(body) != self.peer || word(&body[2..]) != LOCAL {
                        return Err(Error::Channel);
                    }
                }
                self.state = State::Closed;
                out.opened = false;
                out.closed = true;
            }
            0x08 => out.tx.push(signal(0x09, id, &[], body)),
            0x0a => {
                if body.len() != 2 {
                    return Err(Error::Malformed);
                }
                // Only the Fixed Channels feature, and only signaling CID 1.
                let info = word(body);
                out.tx.push(match info {
                    2 => signal(0x0b, id, &[info, 0], &0x80u32.to_le_bytes()),
                    3 => signal(0x0b, id, &[info, 0], &2u64.to_le_bytes()),
                    _ => signal(0x0b, id, &[info, 1], &[]),
                });
            }
            _ => return Err(Error::Unsupported),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Distinct CIDs make accidental SCID/DCID reversal visible.
    const PEER: u16 = 0x1234;
    const CONNECTED: &[u8] = &[12, 0, 1, 0, 3, 2, 8, 0, 0x34, 0x12, 64, 0, 0, 0, 0, 0];
    const CFG_REQ: &[u8] = &[8, 0, 1, 0, 4, 19, 4, 0, 64, 0, 0, 0];
    const CFG_RSP: &[u8] = &[10, 0, 1, 0, 5, 3, 6, 0, 64, 0, 0, 0, 0, 0];

    fn starting() -> Link {
        let mut link = Link::new();
        assert_eq!(link.open(), [8, 0, 1, 0, 2, 2, 4, 0, 1, 0, 64, 0]);
        link
    }

    fn configuring() -> Link {
        let mut link = starting();
        let event = link.receive(CONNECTED).unwrap();
        assert_eq!(
            event.tx,
            [vec![
                12, 0, 1, 0, 4, 3, 8, 0, 0x34, 0x12, 0, 0, 1, 2, 0xa0, 2
            ]]
        );
        assert!(!event.opened);
        link
    }

    fn established() -> Link {
        let mut link = configuring();
        assert!(!link.receive(CFG_REQ).unwrap().opened);
        assert!(link.receive(CFG_RSP).unwrap().opened);
        link
    }

    #[test]
    fn crossing_configuration_and_payload_direction() {
        for peer_first in [true, false] {
            let mut link = configuring();
            let (first, last) = if peer_first {
                (CFG_REQ, CFG_RSP)
            } else {
                (CFG_RSP, CFG_REQ)
            };
            let a = link.receive(first).unwrap();
            assert!(!a.opened);
            assert_eq!(link.data(&[1]), Err(Error::State));
            let b = link.receive(last).unwrap();
            assert!(b.opened);
            let (req, rsp) = if peer_first { (a, b) } else { (b, a) };
            assert!(rsp.tx.is_empty());
            assert_eq!(
                req.tx,
                [vec![
                    14, 0, 1, 0, 5, 19, 10, 0, 0x34, 0x12, 0, 0, 0, 0, 1, 2, 0xa0, 2
                ]]
            );
            assert_eq!(link.data(&[2, 3]).unwrap(), [2, 0, 0x34, 0x12, 2, 3]);
            let e = link.receive(&[3, 0, 64, 0, 1, 2, 3]).unwrap();
            assert_eq!(e.data, Some(vec![1, 2, 3]));
            assert!(!e.opened && !e.closed && e.tx.is_empty());
        }
    }

    #[test]
    fn compound_commands_preserve_order_and_allow_independent_ids() {
        let mut link = starting();
        let req = signal(4, CONFIGURE, &[LOCAL, 0], &[]);
        let all = [&CONNECTED[4..], &req[4..]].concat();
        let e = link.receive(&basic(SIGNAL, &all)).unwrap();
        assert!(!e.opened);
        assert_eq!(e.tx.len(), 2);
        assert_eq!(&e.tx[0][4..6], &[4, CONFIGURE]);
        assert_eq!(&e.tx[1][4..6], &[5, CONFIGURE]);
        assert!(link.receive(CFG_RSP).unwrap().opened);

        let both = [&CFG_RSP[4..], &req[4..]].concat();
        assert!(configuring().receive(&basic(SIGNAL, &both)).unwrap().opened);
        let premature = [&CONNECTED[4..], &both].concat();
        assert_eq!(
            starting().receive(&basic(SIGNAL, &premature)),
            Err(Error::State)
        );
    }

    #[test]
    fn command_reject_matches_the_outstanding_request() {
        for (id, fields, error) in [
            (CONFIGURE, &[0][..], Error::Rejected),
            (CONNECT, &[0], Error::Identifier),
            (CONFIGURE, &[1], Error::Malformed),
            (CONFIGURE, &[2, PEER, 0], Error::Rejected),
            (CONFIGURE, &[2, 0, PEER], Error::Channel),
        ] {
            assert_eq!(
                configuring().receive(&signal(1, id, fields, &[])),
                Err(error)
            );
        }
    }

    #[test]
    fn directional_limits_and_basic_options() {
        let mut link = configuring();
        let opts = [
            0xfe, 1, 4, // unrecognized hint
            1, 2, 48, 0, 2, 2, 0xff, 0xff, // MTU and default flush
            4, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, // Basic mode
        ];
        let e = link.receive(&signal(4, 7, &[LOCAL, 0], &opts)).unwrap();
        assert_eq!(&e.tx[0][14..], &[1, 2, 48, 0]);
        let rsp = signal(5, CONFIGURE, &[LOCAL, 0, 0], &mtu_option(123));
        assert!(link.receive(&rsp).unwrap().opened);
        assert!(link.data(&[0; 48]).is_ok());
        assert_eq!(link.data(&[0; 49]), Err(Error::Mtu));
        assert!(link.receive(&basic(LOCAL, &[0; 123])).is_ok());
        assert_eq!(link.receive(&basic(LOCAL, &[0; 124])), Err(Error::Mtu));
    }

    #[test]
    fn large_peer_mtu_is_capped_without_expanding_local_buffers() {
        let mut link = configuring();
        link.receive(CFG_RSP).unwrap();
        let req = signal(4, 8, &[LOCAL, 0], &mtu_option(65535));
        let e = link.receive(&req).unwrap();
        assert_eq!(&e.tx[0][14..], &[1, 2, 0xa0, 2]);
        assert!(link.data(&[0; 672]).is_ok());
        assert_eq!(link.data(&[0; 673]), Err(Error::Mtu));
    }

    #[test]
    fn pending_waits_for_the_server_without_transmitting() {
        let mut link = starting();
        for status in [0, 1, 2] {
            let pending = signal(3, CONNECT, &[0, 0, 1, status], &[]);
            assert_eq!(
                link.receive(&pending),
                Ok(Events {
                    pending: Some(status),
                    ..Default::default()
                })
            );
            assert_eq!(link.data(&[1]), Err(Error::State));
        }
        assert_eq!(link.receive(CONNECTED).unwrap().tx.len(), 1);
        for status in 0..=2 {
            let mut link = starting();
            link.receive(&signal(3, CONNECT, &[0, 0, 1, status], &[]))
                .unwrap();
            let rsp = signal(3, CONNECT, &[0, 0, 3, 0], &[]);
            assert_eq!(link.receive(&rsp), Err(Error::SecurityRequired));
            assert_eq!(link.receive(CONNECTED), Err(Error::State));
            assert!(link.open().is_empty());
        }
        for result in [2, 4, 6, 7] {
            let rsp = signal(3, CONNECT, &[0, 0, result, 0], &[]);
            assert_eq!(starting().receive(&rsp), Err(Error::Rejected));
        }
    }

    #[test]
    fn public_info_and_echo_do_not_open_a_channel() {
        let mut link = Link::new();
        for (kind, response) in [
            (1, vec![1, 0, 1, 0]), // connectionless reception unsupported
            (2, vec![2, 0, 0, 0, 128, 0, 0, 0]),
            (3, vec![3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]),
            (8, vec![8, 0, 1, 0]),
        ] {
            let e = link.receive(&signal(10, 1, &[kind], &[])).unwrap();
            assert_eq!(e.tx, [signal(11, 1, &[], &response)]);
            assert!(!e.opened);
        }
        let e = link.receive(&signal(8, 77, &[], &[9, 8, 7])).unwrap();
        assert_eq!(e.tx, [vec![7, 0, 1, 0, 9, 77, 3, 0, 9, 8, 7]]);
        assert_eq!(link.data(&[1]), Err(Error::State));
        assert_eq!(link.close(), Err(Error::State));
        assert!(!link.open().is_empty());
    }

    #[test]
    fn local_remote_and_crossed_disconnects() {
        let mut link = established();
        let req = link.close().unwrap();
        assert_eq!(req, [8, 0, 1, 0, 6, 4, 4, 0, 0x34, 0x12, 64, 0]);
        assert_eq!(link.data(&[0]), Err(Error::State));
        let e = link.receive(&signal(7, 4, &[PEER, LOCAL], &[])).unwrap();
        assert!(e.closed && e.tx.is_empty());
        assert_eq!(link.close(), Err(Error::State));
        for crossed in [false, true] {
            let mut link = established();
            if crossed {
                link.close().unwrap();
            }
            let req = signal(6, 9, &[LOCAL, PEER], &[]);
            let e = link.receive(&req).unwrap();
            assert!(e.closed && !e.opened);
            assert_eq!(e.tx, [signal(7, 9, &[LOCAL, PEER], &[])]);
            assert_eq!(link.data(&[0]), Err(Error::State));
        }
    }

    #[test]
    fn mismatched_transactions_never_progress() {
        for (id, remote, local) in [
            (0, PEER, LOCAL),
            (1, PEER, LOCAL),
            (2, 63, LOCAL),
            (2, PEER, 65),
        ] {
            assert!(starting()
                .receive(&signal(3, id, &[remote, local, 0, 0], &[]))
                .is_err());
        }
        for bad in [
            signal(4, 0, &[LOCAL, 0], &[]),
            signal(4, 1, &[PEER, 0], &[]),
            signal(4, 1, &[LOCAL, 1], &[]),
            signal(5, 3, &[PEER, 0, 0], &[]),
            signal(5, 2, &[LOCAL, 0, 0], &[]),
            signal(5, 3, &[LOCAL, 0, 2], &[]),
            signal(1, 3, &[0], &[]),
            signal(2, 3, &[1, PEER], &[]),
            basic(LOCAL, &[1]),
        ] {
            assert!(configuring().receive(&bad).is_err());
        }
        assert!(established().receive(&basic(PEER, &[1])).is_err());
        assert!(established()
            .receive(&signal(6, 7, &[PEER, LOCAL], &[]))
            .is_err());
        for bad in [
            signal(7, 4, &[LOCAL, PEER], &[]),
            signal(7, 5, &[PEER, LOCAL], &[]),
        ] {
            let mut link = established();
            link.close().unwrap();
            assert!(link.receive(&bad).is_err());
        }
    }

    #[test]
    fn malformed_options_unsupported_modes_and_truncations_are_terminal() {
        for opts in [
            &[1][..],
            &[1, 2, 48],
            &[1, 2, 47, 0],
            &[1, 2, 48, 0, 1, 2, 48, 0],
            &[4, 9, 3, 0, 0, 0, 0, 0, 0, 0, 0],
            &[0x7f, 0],
            &[0x80, 3, 1],
        ] {
            assert!(configuring()
                .receive(&signal(4, 9, &[LOCAL, 0], opts))
                .is_err());
        }
        for cut in 0..CONNECTED.len() {
            assert!(starting().receive(&CONNECTED[..cut]).is_err());
        }
        for n in 0..8 {
            assert!(starting()
                .receive(&signal(3, 2, &[], &CONNECTED[8..8 + n]))
                .is_err());
        }
        let mut link = configuring();
        link.receive(CFG_REQ).unwrap();
        let truncated = [&CFG_RSP[4..], &[8, 9, 3, 0, 0]].concat();
        assert_eq!(
            link.receive(&basic(SIGNAL, &truncated)),
            Err(Error::Malformed)
        );
        assert_eq!(link.data(&[1]), Err(Error::State));
    }

    #[test]
    fn bounded_signaling() {
        let echo = [8, 8, 0, 0];
        let batch = basic(SIGNAL, &echo.repeat(MAX_COMMANDS + 1));
        assert_eq!(starting().receive(&batch), Err(Error::Limit));
        let oversized = signal(8, 5, &[], &[1; 669]);
        assert_eq!(starting().receive(&oversized), Err(Error::Limit));
    }
}
