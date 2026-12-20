//! One fresh, pipe-only BlueZ initiator. Exercise the normal pairing path
//! only until numeric comparison is requested. No positive confirmation
//! command, pairing value, stored peer, key or physical transport.
use std::io::{self, Write};

#[derive(Default, Debug, Eq, PartialEq)]
enum State {
    #[default]
    Idle,
    Request,
    Fresh,
    Capability,
    Confirmation,
    Declining,
    End,
}

#[derive(Default)]
pub struct Prompt {
    state: State,
    expected: Option<u16>,
    credit: bool,
    pending: Option<u16>,
}

impl Prompt {
    pub fn begin(&mut self, handle: u16, out: &mut impl Write) -> io::Result<()> {
        if self.state != State::Idle || handle > 0x0eff {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.state = State::Request;
        self.expected = Some(0x0411);
        super::discovery::send_command(out, 0x0411, &handle.to_le_bytes())?;
        eprintln!("GR86_PROMPT request=1");
        Ok(())
    }

    // An event can precede command completion in btdev. Never consume
    // another command credit before the outstanding local command returns.
    pub fn event(
        &mut self,
        handle: u16,
        target: &[u8; 6],
        data: &[u8],
        out: &mut impl Write,
    ) -> io::Result<bool> {
        if self.state == State::End || self.state == State::Idle {
            return Ok(false);
        }
        match data {
            [15, 4, status, credit, 0x11, 4] if self.expected == Some(0x0411) => {
                if *status != 0 || *credit == 0 {
                    self.state = State::End;
                    eprintln!("GR86_PROMPT request_failed=1");
                    return Ok(*credit != 0);
                }
                self.state = State::Fresh;
                self.expected = None;
                self.credit = true;
            }
            [14, 10, n, op @ (0x0c | 0x2b | 0x2d), 4, status, addr @ ..]
                if addr == target && self.expected == Some(u16::from_le_bytes([*op, 4])) =>
            {
                self.expected = None;
                self.credit = *n > 0;
                if *status != 0 || !self.credit {
                    self.state = State::End;
                    eprintln!("GR86_PROMPT command_failed=1");
                    return Ok(self.credit);
                }
                if *op == 0x2d {
                    eprintln!("GR86_PROMPT declined=1");
                    self.state = State::End;
                    return Ok(true);
                }
            }
            [0x17, 6, addr @ ..] if addr == target && self.state == State::Fresh => {
                // This ephemeral host has no stored pairing.
                self.pending = Some(0x040c);
                self.state = State::Capability;
            }
            [0x31, 6, addr @ ..] if addr == target && self.state == State::Capability => {
                self.pending = Some(0x042b);
                self.state = State::Confirmation;
                eprintln!("GR86_PROMPT io_requested=1");
            }
            [0x32, 9, fields @ ..] if fields.len() == 9 && fields[..6] == *target => {
                eprintln!("GR86_PROMPT remote_io=1");
            }
            [0x33, 10, fields @ ..]
                if fields.len() == 10
                    && fields[..6] == *target
                    && self.state == State::Confirmation
                    && self.pending.is_none() =>
            {
                // The remaining four octets are intentionally never decoded.
                eprintln!("GR86_PROMPT confirmation_requested=1");
                self.pending = Some(0x042d); // User Confirmation Request Negative Reply
                self.state = State::Declining;
            }
            [6, 3, _, lo, hi] if u16::from_le_bytes([*lo, *hi]) == handle => {
                if self.state != State::Declining {
                    eprintln!("GR86_PROMPT ended_before_decline=1");
                    self.state = State::End;
                    return Ok(self.credit);
                }
            }
            [0x16, 6, addr @ ..] if addr == target => {
                self.state = State::End;
                eprintln!("GR86_PROMPT unsupported_legacy=1");
                return Ok(self.credit);
            }
            _ => return Ok(false),
        }
        if self.credit && self.expected.is_none() {
            if let Some(op) = self.pending.take() {
                let mut args = target.to_vec();
                if op == 0x042b {
                    // Simulated DisplayYesNo, no OOB data, dedicated bonding
                    // with authenticated numeric comparison required.
                    args.extend_from_slice(&[1, 0, 3]);
                }
                self.expected = Some(op);
                self.credit = false;
                super::discovery::send_command(out, op, &args)?;
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_dialog_declines_once_even_with_interleaved_events() {
        let mut prompt = Prompt::default();
        let target = [9; 6];
        let mut out = Vec::new();
        prompt.begin(3, &mut out).unwrap();
        assert_eq!(out, [1, 1, 0x11, 4, 2, 3, 0]);
        assert!(prompt.begin(3, &mut out).is_err());
        out.clear();
        let mut step = |data: &[u8]| {
            let close = prompt.event(3, &target, data, &mut out).unwrap();
            (close, std::mem::take(&mut out))
        };
        let addr = [9; 6];
        let event = |code| [&[code, 6][..], &addr].concat();
        let done = |code| [&[14, 10, 1, code, 4, 0][..], &addr].concat();
        let empty = (false, vec![]);
        assert_eq!(step(&event(0x31)), empty);
        assert_eq!(step(&[15, 4, 0, 1, 0x11, 4]), empty);
        assert_eq!(step(&[0x17, 6, 1, 2, 3, 4, 5, 6]), empty);
        assert_eq!(
            step(&event(0x17)).1,
            [&[1, 1, 0x0c, 4, 6][..], &addr].concat()
        );
        assert_eq!(step(&event(0x31)), empty);
        assert_eq!(
            step(&done(0x0c)).1,
            [&[1, 1, 0x2b, 4, 9][..], &addr, &[1, 0, 3]].concat()
        );
        let confirmation = [&[0x33, 10][..], &addr, &[0; 4]].concat();
        assert_eq!(step(&confirmation[..11]), empty);
        assert_eq!(step(&confirmation), empty);
        assert_eq!(
            step(&done(0x2b)).1,
            [&[1, 1, 0x2d, 4, 6][..], &addr].concat()
        );
        assert_eq!(step(&confirmation), empty);
        assert_eq!(step(&done(0x2d)), (true, vec![]));
        assert_eq!(step(&event(0x17)), empty);
    }
}
