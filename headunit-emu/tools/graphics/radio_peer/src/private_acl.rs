//! Flow control and fragmentation at the synthetic BlueZ endpoint only.
//! The guest's own HCI connection and ACL packet boundaries remain untouched.
use crate::h4;
use std::collections::VecDeque;
use std::io::{self, Write};

const MAX_PDU: usize = 4 + 672; // L2CAP Basic Mode header and default MTU
const MAX_QUEUED: usize = 16;

pub struct Channel {
    handle: u16,
    mtu: usize,
    credits: u16,
    outstanding: u16,
    pending: VecDeque<Vec<u8>>,
    written: u64,
    rx_started_at: u64,
    rx: Vec<u8>,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn pdu_len(data: &[u8]) -> io::Result<usize> {
    let [lo, hi, ..] = data else {
        return Err(invalid());
    };
    let total = usize::from(u16::from_le_bytes([*lo, *hi])) + 4;
    if total > MAX_PDU {
        return Err(invalid());
    }
    Ok(total)
}

impl Channel {
    pub fn new(handle: u16, mtu: u16, credits: u16) -> io::Result<Self> {
        if handle > 0x0eff || !(4..=4091).contains(&mtu) || credits == 0 {
            return Err(invalid());
        }
        Ok(Self {
            handle,
            mtu: usize::from(mtu),
            credits,
            outstanding: 0,
            pending: VecDeque::new(),
            written: 0,
            rx_started_at: 0,
            rx: Vec::new(),
        })
    }

    /// Return the FIFO position of the last fragment, even if still queued.
    pub fn send(&mut self, data: &[u8], out: &mut impl Write) -> io::Result<u64> {
        if pdu_len(data)? != data.len()
            || self.pending.len() + data.len().div_ceil(self.mtu) > MAX_QUEUED
        {
            return Err(invalid());
        }
        for (i, bytes) in data.chunks(self.mtu).enumerate() {
            let flags = if i == 0 { 0x2000 } else { 0x1000 };
            let mut packet = (self.handle | flags).to_le_bytes().to_vec();
            packet.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            packet.extend_from_slice(bytes);
            self.pending.push_back(packet);
        }
        self.flush(out)?;
        Ok(self.written + self.pending.len() as u64)
    }

    pub fn received_after(&self, position: u64) -> bool {
        self.rx_started_at >= position
    }

    pub fn completed(&mut self, handle: u16, count: u16, out: &mut impl Write) -> io::Result<()> {
        if handle != self.handle || count > self.outstanding {
            return Err(invalid());
        }
        self.outstanding -= count;
        self.flush(out)
    }

    fn flush(&mut self, out: &mut impl Write) -> io::Result<()> {
        while self.outstanding < self.credits {
            let Some(packet) = self.pending.pop_front() else {
                break;
            };
            out.write_all(&[1])?; // second, entirely private endpoint
            h4::write(out, true, &packet)?;
            self.written += 1;
            self.outstanding += 1;
        }
        Ok(())
    }

    pub fn receive(&mut self, data: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if !h4::acl_valid(data) || data.len() == 4 || data.len() > self.mtu + 4 {
            return Err(invalid());
        }
        let header = u16::from_le_bytes([data[0], data[1]]);
        if header & 0xfff != self.handle {
            return Err(invalid());
        }
        match header >> 12 {
            // A credit can arrive and release more writes during reassembly.
            2 if self.rx.is_empty() && data.len() >= 8 => self.rx_started_at = self.written,
            1 if !self.rx.is_empty() => (),
            _ => return Err(invalid()),
        }
        self.rx.extend_from_slice(&data[4..]);
        let length = pdu_len(&self.rx)?;
        if self.rx.len() > length {
            return Err(invalid());
        }
        Ok((self.rx.len() == length).then(|| std::mem::take(&mut self.rx)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_real_credit_limits_fragments() {
        let mut c = Channel::new(12, 6, 1).unwrap();
        let mut wire = Vec::new();
        let pdu = [4, 0, 1, 0, 8, 1, 0, 0];
        c.send(&pdu, &mut wire).unwrap();
        assert_eq!(wire, [1, 2, 12, 32, 6, 0, 4, 0, 1, 0, 8, 1]);
        assert!(c.receive(&wire[2..]).unwrap().is_none());
        wire.clear();
        assert!(c.completed(12, 2, &mut wire).is_err());
        assert!(c.completed(13, 1, &mut wire).is_err());
        assert!(wire.is_empty());
        c.completed(12, 1, &mut wire).unwrap();
        assert_eq!(wire, [1, 2, 12, 16, 2, 0, 0, 0]);
        assert_eq!(c.receive(&wire[2..]).unwrap().unwrap(), pdu);
        assert!(c.receive(&wire[2..]).is_err());
    }

    #[test]
    fn invalid_fragments_and_oversized_pdus_are_rejected() {
        for packet in [
            &[12u8, 16, 1, 0, 0][..],
            &[12, 32, 3, 0, 1, 0, 0],
            &[12, 32, 5, 0, 0, 0, 1, 0, 0],
            &[12, 32, 4, 0, 161, 2, 1, 0],
            &[12, 96, 4, 0, 0, 0, 1, 0],
            &[13, 32, 4, 0, 0, 0, 1, 0],
        ] {
            assert!(Channel::new(12, 192, 1).unwrap().receive(packet).is_err());
        }
        assert!(Channel::new(0xf00, 192, 1).is_err());
        assert!(Channel::new(12, 192, 0).is_err());
        let mut c = Channel::new(12, 192, 1).unwrap();
        let first = [12, 32, 4, 0, 4, 0, 1, 0];
        assert!(c.receive(&first).unwrap().is_none());
        assert!(c.receive(&first).is_err());
    }
}
