//! BCSP UART byte framing only. The caller owns sequencing and link state.
//!
//! Wire references
//! - [Linux v4.9 BCSP header and CRC](https://github.com/torvalds/linux/blob/v4.9/drivers/bluetooth/hci_bcsp.c#L225-L265)
//! - [BlueZ 5.66 SYNC](https://github.com/bluez/bluez/blob/5.66/tools/hciattach.c#L282)
//! - [Optional SLIP flow escapes, Core 5.4 Vol 4 Part D §10.1](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-54/out/en/host-controller-interface/three-wire-uart-transport-layer.html)

const END: u8 = 0xc0;
const ESC: u8 = 0xdb;
const MAX_PAYLOAD: usize = 0xfff;
const MAX_FRAME: usize = 4 + MAX_PAYLOAD + 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub channel: u8,
    pub reliable: bool,
    pub seq: u8,
    pub ack: u8,
    pub crc: bool,
    pub payload: Vec<u8>,
}

fn checksum(a: u8, b: u8, c: u8) -> u8 {
    !a.wrapping_add(b).wrapping_add(c)
}

// Feed each unescaped octet least-significant bit first. Shifting the
// register left puts the result directly in BCSP transmission order.
fn crc(bytes: impl Iterator<Item = u8>) -> [u8; 2] {
    let mut state = 0xffffu16;
    for byte in bytes {
        state ^= u16::from(byte.reverse_bits()) << 8;
        for _ in 0..8 {
            let feedback = if state & 0x8000 != 0 { 0x1021 } else { 0 };
            state = (state << 1) ^ feedback;
        }
    }
    state.to_be_bytes()
}

/// Native Linux BCSP transmits XON and XOFF literally. It only accepts
/// DC and DD following ESC (hci_bcsp.c, bcsp_unslip_one_byte).
pub fn encode(p: &Packet) -> Option<Vec<u8>> {
    let len = p.payload.len();
    if len > MAX_PAYLOAD || p.channel > 15 || p.seq > 7 || p.ack > 7 {
        return None;
    }
    let a = p.seq | (p.ack << 3) | ((p.crc as u8) << 6) | ((p.reliable as u8) << 7);
    let b = p.channel | ((len as u8) << 4);
    let c = (len >> 4) as u8;
    let header = [a, b, c, checksum(a, b, c)];
    let body = header.into_iter().chain(p.payload.iter().copied());
    let trailer = p.crc.then(|| crc(body.clone()));
    let mut out = Vec::with_capacity(2 + 2 * (len + 6));
    out.push(END);
    for byte in body.chain(trailer.into_iter().flatten()) {
        match byte {
            END => out.extend([ESC, 0xdc]),
            ESC => out.extend([ESC, 0xdd]),
            _ => out.push(byte),
        }
    }
    out.push(END);
    Some(out)
}

fn unpack(frame: &[u8]) -> Result<Packet, ()> {
    let &[a, b, c, check, ..] = frame else {
        return Err(());
    };
    let has_crc = a & 0x40 != 0;
    let end = 4 + (usize::from(c) << 4) + usize::from(b >> 4);
    if check != checksum(a, b, c) || frame.len() != end + 2 * usize::from(has_crc) {
        return Err(());
    }
    if has_crc && crc(frame[..end].iter().copied()) != frame[end..] {
        return Err(());
    }
    Ok(Packet {
        channel: b & 15,
        reliable: a & 0x80 != 0,
        seq: a & 7,
        ack: (a >> 3) & 7,
        crc: has_crc,
        payload: frame[4..end].to_vec(),
    })
}

#[derive(Default)]
pub struct Decoder {
    active: bool,
    escaped: bool,
    frame: Vec<u8>,
}

impl Decoder {
    /// A delimiter may end one frame and begin another. Report damaged
    /// frames once and ignore unsynchronized input until the next delimiter.
    pub fn push(&mut self, byte: u8) -> Option<Result<Packet, ()>> {
        if byte == END {
            let result = if self.escaped {
                Some(Err(()))
            } else if self.frame.is_empty() {
                None
            } else {
                Some(unpack(&self.frame))
            };
            self.active = true;
            self.escaped = false;
            self.frame.clear();
            return result;
        }
        if !self.active {
            return None;
        }
        let decoded = match (self.escaped, byte) {
            (false, ESC) => {
                self.escaped = true;
                return None;
            }
            (false, b) => Some(b),
            (true, 0xdc) => Some(END),
            (true, 0xdd) => Some(ESC),
            (true, 0xde) => Some(0x11),
            (true, 0xdf) => Some(0x13),
            (true, _) => None,
        };
        self.escaped = false;
        if let Some(b) = decoded.filter(|_| self.frame.len() < MAX_FRAME) {
            self.frame.push(b);
            None
        } else {
            self.frame.clear();
            self.active = false;
            Some(Err(()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNC: &[u8] = &[END, 0, 0x41, 0, 0xbe, 0xda, 0xdc, 0xed, 0xed, END];

    fn sync() -> Packet {
        Packet {
            channel: 1,
            reliable: false,
            seq: 0,
            ack: 0,
            crc: false,
            payload: vec![0xda, 0xdc, 0xed, 0xed],
        }
    }

    fn collect(wire: &[u8]) -> Vec<Result<Packet, ()>> {
        let mut rx = Decoder::default();
        wire.iter().filter_map(|&b| rx.push(b)).collect()
    }

    #[test]
    fn bluez_sync_and_shared_delimiters() {
        assert_eq!(encode(&sync()).unwrap(), SYNC);
        let stream = [&[0x78, ESC, END][..], SYNC, &SYNC[1..], &[END, END]].concat();
        assert_eq!(collect(&stream), [Ok(sync()), Ok(sync())]);
    }

    #[test]
    fn sequence_ack_and_length_have_distinct_bit_fields() {
        let p = Packet {
            channel: 6,
            reliable: true,
            seq: 1,
            ack: 6,
            crc: false,
            payload: (0..18).collect(),
        };
        let wire = encode(&p).unwrap();
        assert_eq!(&wire[..5], &[END, 0xb1, 0x26, 1, 0x27]);
        assert_eq!(collect(&wire), [Ok(p)]);
    }

    #[test]
    fn escaped_crc_frame_split_at_every_boundary() {
        let p = Packet {
            channel: 5,
            reliable: true,
            seq: 3,
            ack: 3,
            crc: true,
            payload: vec![END, ESC, 0x11, 0x13],
        };
        // Independent reflected 0x8408 calculation, reversed for the wire.
        let wire = [
            END, ESC, 0xdd, 0x45, 0, 0xdf, ESC, 0xdc, ESC, 0xdd, 0x11, 0x13, 0x63, 0xfd, END,
        ];
        assert_eq!(encode(&p).unwrap(), wire);
        for split in 0..wire.len() {
            let mut rx = Decoder::default();
            assert!(wire[..split].iter().all(|&b| rx.push(b).is_none()));
            let rest: Vec<_> = wire[split..].iter().filter_map(|&b| rx.push(b)).collect();
            assert_eq!(rest, [Ok(p.clone())]);
        }
        let flow = [&wire[..10], &[ESC, 0xde, ESC, 0xdf], &wire[12..]].concat();
        assert_eq!(collect(&flow), [Ok(p)]);
    }

    #[test]
    fn crc_covers_header_and_payload_and_is_escaped() {
        let p = Packet {
            channel: 5,
            reliable: true,
            crc: true,
            payload: vec![0x32],
            ..sync()
        };
        let wire = [END, ESC, 0xdc, 0x15, 0, 0x2a, 0x32, ESC, 0xdd, 0x58, END];
        assert_eq!(encode(&p).unwrap(), wire);
        assert_eq!(collect(&wire), [Ok(p)]);
        let mut changed = wire;
        changed[3] += 1;
        changed[5] -= 1; // different channel with valid header checksum
        assert_eq!(collect(&changed), [Err(())]);
        for pos in [6, 9] {
            let mut changed = wire;
            changed[pos] ^= 1;
            assert_eq!(collect(&changed), [Err(())]);
        }
    }

    #[test]
    fn bad_frames_fail_once_and_resynchronize() {
        let bad: &[&[u8]] = &[
            &[END, 0, 0, END],                         // short header
            &[END, 0, 0, 0, 0xfe, END],                // header checksum
            &[END, 0, 0x10, 0, 0xef, END],             // short payload
            &[END, 0, 0, 0, 0xff, 1, END],             // undeclared byte
            &[END, 0x40, 0, 0, 0xbf, END],             // missing CRC
            &[END, 0x40, 0, 0, 0xbf, 0x1a, 0x57, END], // swapped CRC
            &[END, ESC, END],
            &[END, ESC, 0, 1, 2, 3, END],
        ];
        for &frame in bad {
            assert_eq!(
                collect(&[frame, &SYNC[1..]].concat()),
                [Err(()), Ok(sync())]
            );
        }
    }

    #[test]
    fn field_and_storage_bounds() {
        let mut p = Packet {
            channel: 15,
            reliable: true,
            seq: 7,
            ack: 7,
            crc: true,
            payload: vec![END; MAX_PAYLOAD],
        };
        let wire = encode(&p).unwrap();
        assert!(wire.len() <= 2 * MAX_FRAME + 2);
        assert_eq!(collect(&wire), [Ok(p.clone())]);
        p.payload.push(0);
        assert!(encode(&p).is_none());
        assert!(encode(&Packet { seq: 8, ..sync() }).is_none());
        assert!(encode(&Packet { ack: 8, ..sync() }).is_none());
        assert!(encode(&Packet {
            channel: 16,
            ..sync()
        })
        .is_none());

        let mut oversized = wire[..wire.len() - 1].to_vec();
        oversized.extend([0u8; 8192]);
        oversized.extend(SYNC);
        assert_eq!(collect(&oversized), [Err(()), Ok(sync())]);
    }

    #[test]
    fn zero_length_ack_with_and_without_crc() {
        for crc in [false, true] {
            let p = Packet {
                channel: 0,
                payload: vec![],
                crc,
                ..sync()
            };
            let wire = encode(&p).unwrap();
            if crc {
                assert_eq!(wire, [END, 0x40, 0, 0, 0xbf, 0x57, 0x1a, END]);
            } else {
                assert_eq!(wire, [END, 0, 0, 0, 0xff, END]);
            }
            assert_eq!(collect(&wire), [Ok(p)]);
        }
    }
}
