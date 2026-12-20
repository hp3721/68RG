//! Local endpoint allocations for CSR DSPM startup. This models control
//! state only. There is no PCM backend in this virtual peripheral yet.
//! See analysis/graphics/a14-dspm-activation.md for the A14 dispatch sites.

const SOURCE: u16 = 0x2001;
const SINK: u16 = 0xa001;
const SELECTOR: u8 = 0xd5; // complete packet on logical channel 0x15

#[derive(Default, Debug, PartialEq)]
pub struct Endpoints {
    source: bool,
    sink: bool,
    settings: [Option<u32>; 3],
}

pub struct Reply {
    pub kind: &'static str,
    pub ok: bool,
    pub event: Vec<u8>,
}

impl Endpoints {
    fn configure(&mut self, selector: u16, value: u32) -> bool {
        // Only the observed startup profile is implemented. Leave other
        // rates and functions unsupported instead of accepting all writes.
        let i = match (selector, value) {
            (0x0202, 1) => 0,
            (0x0200, 16000) => 1,
            (0x0700, 1) => 2,
            _ => return false,
        };
        self.settings[i] = Some(value);
        true
    }

    pub fn request(&mut self, packet: &[u8]) -> Option<Reply> {
        // HCI vendor command, parameter bytes, vendor selector, DSP opcode,
        // number of argument bytes, transaction ID, then LE16 words.
        let [0, 0xfc, n, SELECTOR, lo, hi, bytes, 0, seq_lo, seq_hi, tail @ ..] = packet else {
            return None;
        };
        if usize::from(*n) != packet.len() - 3
            || usize::from(*bytes) != tail.len()
            || tail.len() % 2 != 0
        {
            return None;
        }
        let op = u16::from_le_bytes([*lo, *hi]);
        let words: Vec<_> = tail
            .chunks_exact(2)
            .map(|w| u16::from_le_bytes([w[0], w[1]]))
            .collect();
        let (kind, ok, handle) = match (op, words.as_slice()) {
            (1, [2, 0, 0]) if !self.source => {
                self.source = true;
                ("source", true, Some(SOURCE))
            }
            (2, [2, 0, 0]) if !self.sink => {
                self.sink = true;
                ("sink", true, Some(SINK))
            }
            (3, [SOURCE]) if self.source => {
                self.source = false;
                ("close_source", true, None)
            }
            (4, [SINK]) if self.sink => {
                self.sink = false;
                self.settings = [None; 3];
                ("close_sink", true, None)
            }
            (5, [SINK, key, low, high]) if self.sink => {
                let ok = self.configure(*key, u32::from(*low) | u32::from(*high) << 16);
                ("configure", ok, None)
            }
            (1..=5, _) => ("invalid", false, None),
            _ => return None,
        };
        let args = if handle.is_some() { 4 } else { 2 };
        let mut event = vec![
            0xff,
            7 + args,
            SELECTOR,
            *lo,
            *hi | 0x40,
            args,
            0,
            *seq_lo,
            *seq_hi,
            u8::from(!ok),
            0,
        ];
        if let Some(id) = handle {
            event.extend_from_slice(&id.to_le_bytes());
        }
        Some(Reply { kind, ok, event })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(op: u8, args: &[u16]) -> Vec<u8> {
        let size = (args.len() * 2) as u8;
        let mut data = vec![0, 0xfc, 7 + size, SELECTOR, op, 0, size, 0, 0x56, 0x12];
        for word in args {
            data.extend_from_slice(&word.to_le_bytes());
        }
        data
    }

    #[test]
    fn configure_uses_an_open_sink_and_keeps_the_requested_values() {
        let mut ep = Endpoints::default();
        let rate = cmd(5, &[SINK, 0x200, 16000, 0]);
        assert!(!ep.request(&rate).unwrap().ok);
        for (op, id) in [(1, SOURCE), (2, SINK)] {
            let msg = cmd(op, &[2, 0, 0]);
            let reply = ep.request(&msg).unwrap();
            assert!(reply.ok);
            assert_eq!(
                &reply.event[..11],
                &[0xff, 11, SELECTOR, op, 0x40, 4, 0, 0x56, 0x12, 0, 0]
            );
            assert_eq!(reply.event[11..], id.to_le_bytes());
            assert!(!ep.request(&msg).unwrap().ok);
        }
        for (selector, val) in [(0x202, 1), (0x200, 16000), (0x700, 1)] {
            let reply = ep.request(&cmd(5, &[SINK, selector, val, 0])).unwrap();
            assert!(reply.ok);
            assert_eq!(
                reply.event,
                [0xff, 9, SELECTOR, 5, 0x40, 2, 0, 0x56, 0x12, 0, 0]
            );
        }
        assert!(!ep.request(&cmd(5, &[SINK, 0x200, 1, 0])).unwrap().ok);
        assert_eq!(ep.settings, [Some(1), Some(16000), Some(1)]);
        assert!(ep.request(&cmd(3, &[SOURCE])).unwrap().ok);
        assert!(ep.request(&cmd(4, &[SINK])).unwrap().ok);
        assert_eq!(ep, Endpoints::default());
    }

    #[test]
    fn ignore_unrelated_and_incomplete_commands() {
        let mut ep = Endpoints::default();
        let input = cmd(1, &[2, 0, 0]);
        for n in 0..input.len() {
            assert!(ep.request(&input[..n]).is_none());
        }
        for i in [0, 1, 2, 3, 5, 6, 7] {
            let mut msg = input.clone();
            msg[i] ^= 0x40;
            assert!(ep.request(&msg).is_none());
        }
        assert_eq!(ep, Endpoints::default());
    }
}
