//! Read-only service presence checks on the isolated virtual link.
//! Only a matched SDP response can establish a count, including zero.
use crate::{
    l2cap,
    private_acl::Channel,
    sdp::{Progress, Search, Service},
};
use std::io::{self, Write};

const SEARCHES: [(Service, &str, u16); 3] = [
    (Service::HandsFree, "hfp", 0x1000),
    (Service::Iap2, "iap2", 0x2000),
    (Service::CarPlay, "carplay", 0x3000),
];

pub struct Probe {
    acl: Channel,
    link: l2cap::Link,
    index: usize,
    current: Option<Search>,
    request_end: u64,
    echoed: bool,
}

impl Probe {
    pub fn new(handle: u16, mtu: u16, credits: u16) -> io::Result<Self> {
        Ok(Self {
            acl: Channel::new(handle, mtu, credits)?,
            link: l2cap::Link::new(),
            index: 0,
            current: None,
            request_end: 0,
            echoed: false,
        })
    }

    pub fn echo(&mut self, out: &mut impl Write) -> io::Result<()> {
        self.acl.send(&[4, 0, 1, 0, 8, 1, 0, 0], out)?;
        Ok(())
    }

    pub fn completed(&mut self, handle: u16, count: u16, out: &mut impl Write) -> io::Result<()> {
        self.acl.completed(handle, count, out)
    }

    // true asks discovery to disconnect the ACL. A rejected channel or an
    // invalid response is terminal for this one test, not for A14's radio.
    pub fn receive(&mut self, data: &[u8], out: &mut impl Write) -> io::Result<bool> {
        let Some(pdu) = self.acl.receive(data)? else {
            return Ok(false);
        };
        if !self.echoed && pdu == [4, 0, 1, 0, 9, 1, 0, 0] {
            self.echoed = true;
            eprintln!("GR86_DISCOVERY echo_reply=1");
            self.acl.send(&self.link.open(), out)?;
            eprintln!("GR86_SDP channel_requested=1");
            return Ok(false);
        }
        let events = match self.link.receive(&pdu) {
            Ok(events) => events,
            Err(reason) => {
                eprintln!("GR86_SDP channel_error={reason:?}");
                return Ok(true);
            }
        };
        if let Some(status) = events.pending {
            eprintln!("GR86_SDP pending={status}");
        }
        for bytes in events.tx {
            self.acl.send(&bytes, out)?;
        }
        if events.closed {
            eprintln!("GR86_SDP channel_closed=1");
            return Ok(true);
        }
        if events.opened {
            if !self.echoed || self.current.is_some() || self.index != 0 || events.data.is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            eprintln!("GR86_SDP channel_opened=1");
        } else if let Some(bytes) = events.data {
            let Some(search) = &mut self.current else {
                return Ok(true);
            };
            let (_, label, _) = SEARCHES[self.index];
            if !self.acl.received_after(self.request_end) {
                eprintln!("GR86_SDP service={label} invalid=State");
                return Ok(true);
            }
            match search.accept(&bytes) {
                Ok(Progress::Continue) => (),
                Ok(Progress::Complete(n)) => {
                    eprintln!("GR86_SDP service={label} count={n}");
                    self.current = None;
                    self.index += 1;
                }
                Ok(Progress::RemoteError(code)) => {
                    eprintln!("GR86_SDP service={label} refusal={code}");
                    return Ok(true);
                }
                Err(reason) => {
                    eprintln!("GR86_SDP service={label} invalid={reason:?}");
                    return Ok(true);
                }
            }
        } else {
            return Ok(false);
        }
        let Some(&(service, _, tid)) = SEARCHES.get(self.index) else {
            let request = self.link.close().map_err(|_| io::ErrorKind::InvalidData)?;
            self.acl.send(&request, out)?;
            return Ok(false);
        };
        let request = self
            .current
            .get_or_insert_with(|| Search::new(service, tid))
            .request()
            .ok_or(io::ErrorKind::InvalidData)?;
        let frame = self
            .link
            .data(&request)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        self.request_end = self.acl.send(&frame, out)?;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acl(cid: u16, body: &[u8]) -> Vec<u8> {
        let mut frame = vec![12, 0x20, (body.len() + 4) as u8, 0, body.len() as u8, 0];
        frame.extend_from_slice(&cid.to_le_bytes());
        frame.extend_from_slice(body);
        frame
    }

    fn first_search(mtu: u16) -> Probe {
        let mut probe = Probe::new(12, mtu, 1).unwrap();
        let mut tx = Vec::new();
        probe.echo(&mut tx).unwrap();
        assert_eq!(&tx[2..], acl(1, &[8, 1, 0, 0]));
        tx.clear();
        // The response cannot release credit on behalf of a controller.
        assert!(!probe.receive(&acl(1, &[9, 1, 0, 0]), &mut tx).unwrap());
        assert!(tx.is_empty());
        probe.completed(12, 1, &mut tx).unwrap();
        assert_eq!(&tx[2..], acl(1, &[2, 2, 4, 0, 1, 0, 64, 0]));
        tx.clear();
        for input in [
            &[3, 2, 8, 0, 65, 0, 64, 0, 0, 0, 0, 0][..],
            &[4, 24, 4, 0, 64, 0, 0, 0],
            &[5, 3, 6, 0, 64, 0, 0, 0, 0, 0],
        ] {
            probe.completed(12, 1, &mut tx).unwrap();
            assert!(!probe.receive(&acl(1, input), &mut tx).unwrap());
        }
        // Config request, response and HFP search share the same channel.
        assert!(tx.ends_with(&acl(65, &[2, 16, 0, 0, 8, 53, 3, 25, 17, 30, 0, 4, 0])));
        probe
    }

    #[test]
    fn response_requires_a_written_request_but_not_its_completion() {
        let mut probe = first_search(192);
        let mut tx = Vec::new();
        let empty = |tid| acl(64, &[3, tid, 0, 0, 5, 0, 0, 0, 0, 0]);
        // The first request was written, but its credit is still outstanding.
        assert!(!probe.receive(&empty(16), &mut tx).unwrap());
        assert_eq!(probe.index, 1);
        assert!(tx.is_empty()); // second request queued behind the first
        assert!(probe.receive(&empty(32), &mut tx).unwrap());
        assert_eq!(probe.index, 1);
    }

    #[test]
    fn response_cannot_start_before_the_last_request_fragment() {
        let mut probe = first_search(18);
        let mut tx = Vec::new();
        assert!(!probe
            .receive(&acl(64, &[3, 16, 0, 0, 5, 0, 0, 0, 0, 0]), &mut tx)
            .unwrap());
        probe.completed(12, 1, &mut tx).unwrap();
        // The response starts between the two writes of a 31-byte request.
        assert_eq!(tx.len(), 6 + 18);
        tx.clear();
        assert!(!probe
            .receive(&[12, 32, 6, 0, 10, 0, 64, 0, 3, 32], &mut tx)
            .unwrap());
        probe.completed(12, 1, &mut tx).unwrap();
        assert_eq!(tx.len(), 6 + 13);
        assert!(probe
            .receive(&[12, 16, 8, 0, 0, 0, 5, 0, 0, 0, 0, 0], &mut tx)
            .unwrap());
        assert_eq!(probe.index, 1);
    }

    #[test]
    fn single_credit_echo_to_sdp_and_disconnect() {
        let mut probe = first_search(192);
        let mut tx = Vec::new();
        for tid in [16, 32, 48] {
            tx.clear();
            probe.completed(12, 1, &mut tx).unwrap();
            assert!(!probe
                .receive(&acl(64, &[3, tid, 0, 0, 5, 0, 0, 0, 0, 0]), &mut tx)
                .unwrap());
            if tid != 48 {
                assert_eq!(&tx[8..13], &[65, 0, 2, tid + 16, 0]);
            }
        }
        assert_eq!(&tx[2..], acl(1, &[6, 4, 4, 0, 65, 0, 64, 0]));
        tx.clear();
        probe.completed(12, 1, &mut tx).unwrap();
        assert!(probe
            .receive(&acl(1, &[7, 4, 4, 0, 65, 0, 64, 0]), &mut tx)
            .unwrap());
        assert!(tx.is_empty());
    }
}
