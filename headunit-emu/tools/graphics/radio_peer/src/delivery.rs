//! End-to-end transport counts. A UART write alone is not a guest ACK.
use crate::{bcsp::Packet, h4, link::Link};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Totals {
    acl: u64,
    completed: u64,
}

impl Totals {
    fn observe(&mut self, channel: u8, payload: &[u8]) {
        match (channel, payload) {
            (6, _) => self.acl += 1,
            // HCI Number Of Completed Packets. Only sum counts. Never
            // retain or log a connection handle or any part of an ACL.
            (5, [0x13, len, n, pairs @ ..])
                if usize::from(*len) == 1 + pairs.len() && pairs.len() == 4 * usize::from(*n) =>
            {
                self.completed += pairs
                    .chunks_exact(4)
                    .map(|item| u64::from(u16::from_le_bytes([item[2], item[3]])))
                    .sum::<u64>();
            }
            _ => {}
        }
    }
}

// Scalar baselines keep the existing whole-run totals independent. The private
// controller supports one Classic ACL at a time. No handle or address is kept.
#[derive(Default)]
struct Epoch {
    incoming: Totals,
    written: Totals,
    matched: Totals,
    seen: u64,
    accepted: u64,
    out_of_order: u64,
    unreliable: u64,
    malformed: u64,
    early: u64,
    invalid_frames: u64,
    forwarded: u64,
}

#[derive(Default)]
pub struct Delivery {
    pub sent: u64,
    incoming: Totals,
    written: Totals,
    matched: Totals,
    epoch: Option<Epoch>,
}

impl Delivery {
    fn begin(&mut self) -> &mut Epoch {
        self.epoch.get_or_insert_with(|| Epoch {
            incoming: self.incoming,
            written: self.written,
            matched: self.matched,
            ..Epoch::default()
        })
    }

    // Take the boundary on controller ingress, before the disconnect event
    // itself can enter the BCSP queue and obscure an earlier pending packet.
    pub fn controller_boundary(&mut self, data: &[u8], link: &Link) -> Option<String> {
        match data {
            [0x03, 11, 0, .., 1, _] if data.len() == 13 => {
                let previous = self.finish("reconnect", link.queue_state());
                self.begin();
                previous
            }
            [0x05, 4, 0, _, _, _] => self.finish("disconnect", link.queue_state()),
            [0x0e, 4, _, 3, 12, 0] => self.finish("reset", link.queue_state()),
            _ => None,
        }
    }

    pub fn guest_acl(&mut self, packet: &Packet, disposition: &str) {
        if packet.channel != 6 {
            return;
        }
        // Also retain evidence if the first observable frame follows a BCSP
        // restart on a still-connected controller. Each frame gets one bucket.
        let e = self.begin();
        e.seen += 1;
        if !h4::acl_valid(&packet.payload) {
            e.malformed += 1;
        } else if disposition == "early_data" {
            e.early += 1;
        } else if !packet.reliable {
            e.unreliable += 1;
        } else if disposition == "out_of_order" {
            e.out_of_order += 1;
        } else if disposition == "acl" {
            e.accepted += 1;
        }
    }

    pub fn invalid_frame(&mut self) {
        // A damaged BCSP frame cannot safely be attributed to channel 6.
        if let Some(e) = &mut self.epoch {
            e.invalid_frames += 1;
        }
    }

    pub fn forwarded(&mut self) {
        self.begin().forwarded += 1;
    }

    pub fn incoming(&mut self, channel: u8, payload: &[u8]) {
        if channel == 6 {
            self.begin();
        }
        self.incoming.observe(channel, payload)
    }

    pub fn write(&mut self, packet: &Packet) {
        self.sent += 1;
        if packet.reliable {
            self.written.observe(packet.channel, &packet.payload);
        }
    }

    pub fn ack(&mut self, packet: &Packet) {
        self.matched.observe(packet.channel, &packet.payload)
    }

    pub fn finish(&mut self, end: &'static str, (pending, depth): (&str, usize)) -> Option<String> {
        let e = self.epoch.take()?;
        let completed = self.incoming.completed - e.incoming.completed;
        // HCI submissions for which the controller has not reported completion.
        // BCSP acknowledgements and repeated UART writes do not return HCI credits.
        let outstanding = e.forwarded.saturating_sub(completed);
        let resets = u8::from(end == "reset");
        Some(format!(
            "GR86_ACL_EPOCH end={end} seen={} accepted={} out_of_order={} unreliable={} malformed={} early={} invalid_frames={} forwarded={} \
             acl_incoming={} acl_written={} acl_ack={} completed_incoming={completed} completed_written={} completed_ack={} \
             outstanding={outstanding} pending={pending} depth={depth} resets={resets}",
            e.seen, e.accepted, e.out_of_order, e.unreliable, e.malformed, e.early,
            e.invalid_frames, e.forwarded, self.incoming.acl - e.incoming.acl,
            self.written.acl - e.written.acl, self.matched.acl - e.matched.acl,
            self.written.completed - e.written.completed, self.matched.completed - e.matched.completed
        ))
    }

    pub fn report(&self, link: &Link) {
        let (pending, depth) = link.queue_state();
        eprintln!(
            "GR86_ACL_FLOW acl_incoming={} acl_written={} acl_ack={} completed_incoming={} completed_written={} completed_ack={} pending={} depth={}",
            self.incoming.acl, self.written.acl, self.matched.acl, self.incoming.completed,
            self.written.completed, self.matched.completed, pending, depth
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONNECT: [u8; 13] = [3, 11, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    const DISCONNECT: [u8; 6] = [5, 4, 0, 9, 0, 0x13];

    fn acl() -> Packet {
        Packet {
            channel: 6,
            reliable: true,
            crc: false,
            seq: 0,
            ack: 0,
            payload: vec![9, 0x20, 1, 0, 0],
        }
    }

    #[test]
    fn three_acl_then_reconnect_keeps_run_totals_and_isolates_each_epoch() {
        let mut d = Delivery::default();
        let link = Link::default();
        let packet = acl();
        let credit = Packet {
            channel: 5,
            payload: vec![0x13, 5, 1, 9, 0, 1, 0],
            ..acl()
        };
        for _ in 0..2 {
            assert!(d.controller_boundary(&CONNECT, &link).is_none());
            for _ in 0..3 {
                d.guest_acl(&packet, "acl");
                d.forwarded();
                for p in [&credit, &packet] {
                    d.incoming(p.channel, &p.payload);
                    d.write(p);
                    d.ack(p);
                }
            }
            assert_eq!(
                d.controller_boundary(&DISCONNECT, &link).unwrap(),
                "GR86_ACL_EPOCH end=disconnect seen=3 accepted=3 out_of_order=0 unreliable=0 malformed=0 early=0 invalid_frames=0 forwarded=3 \
                 acl_incoming=3 acl_written=3 acl_ack=3 completed_incoming=3 completed_written=3 completed_ack=3 \
                 outstanding=0 pending=none depth=0 resets=0"
            );
            assert!(d.finish("exit", link.queue_state()).is_none());
        }
        assert_eq!(d.incoming, Totals { acl: 6, completed: 6 });
        assert_eq!(d.incoming, d.written);
        assert_eq!(d.incoming, d.matched);
    }

    #[test]
    fn guest_dispositions_and_retransmit_remain_separate_from_credits() {
        let mut d = Delivery::default();
        let mut p = acl();
        d.guest_acl(&p, "early_data");
        d.invalid_frame();
        d.guest_acl(&p, "out_of_order");
        d.guest_acl(&p, "acl");
        d.forwarded();
        d.incoming(p.channel, &p.payload);
        d.write(&p);
        d.write(&p); // Retry of the same unacknowledged controller ACL.
        p.reliable = false;
        d.guest_acl(&p, "other_channel");
        p.reliable = true;
        p.payload.pop();
        d.guest_acl(&p, "acl");
        p.channel = 5;
        d.guest_acl(&p, "hci_other");
        assert_eq!(
            d.finish("reset", ("acl", 2)).unwrap(),
            "GR86_ACL_EPOCH end=reset seen=5 accepted=1 out_of_order=1 unreliable=1 malformed=1 early=1 invalid_frames=1 forwarded=1 \
             acl_incoming=1 acl_written=2 acl_ack=0 completed_incoming=0 completed_written=0 completed_ack=0 \
             outstanding=1 pending=acl depth=2 resets=1"
        );
    }

    #[test]
    fn only_complete_successful_boundaries_end_an_active_epoch() {
        let mut d = Delivery::default();
        let link = Link::default();
        let mut failed = CONNECT;
        failed[2] = 1;
        let mut sync_connection = CONNECT;
        sync_connection[11] = 0;
        for data in [&CONNECT[..12], &failed, &sync_connection] {
            assert!(d.controller_boundary(data, &link).is_none());
            assert!(d.epoch.is_none());
        }
        d.guest_acl(&acl(), "acl"); // An ACL without a prior observed connect.
        for data in [&DISCONNECT[..5], &[5, 4, 1, 9, 0, 0], &[14, 4, 1, 3, 12, 1]] {
            assert!(d.controller_boundary(data, &link).is_none());
        }
        let previous = d.controller_boundary(&CONNECT, &link).unwrap();
        assert!(previous.starts_with("GR86_ACL_EPOCH end=reconnect seen=1 accepted=1 "));
        assert!(previous.contains(" forwarded=0 "));
        let reset = d.controller_boundary(&[14, 4, 1, 3, 12, 0], &link).unwrap();
        assert!(reset.starts_with("GR86_ACL_EPOCH end=reset seen=0 "));
        d.incoming(6, &acl().payload);
        let exit = d.finish("exit", link.queue_state()).unwrap();
        assert!(exit.starts_with("GR86_ACL_EPOCH end=exit seen=0 "));
        assert!(exit.contains(" acl_incoming=1 acl_written=0 acl_ack=0 "));
    }

    #[test]
    fn sum_completed_packets_without_conflating_writes_and_guest_acks() {
        let mut delivery = Delivery::default();
        let packet = Packet {
            channel: 5,
            reliable: true,
            crc: false,
            seq: 1,
            ack: 2,
            payload: vec![0x13, 9, 2, 0xcd, 0xab, 1, 0, 0x17, 0x00, 2, 1],
        };
        delivery.incoming(5, &packet.payload);
        delivery.incoming(5, &packet.payload[..7]); // malformed length
        delivery.incoming(5, &[0x13, 5, 2, 0, 0, 7, 0]); // malformed pair count
        delivery.incoming(6, &packet.payload); // no event parsing for ACL
        assert_eq!(
            delivery.incoming,
            Totals {
                acl: 1,
                completed: 259
            }
        );
        delivery.write(&packet);
        assert_eq!(
            delivery.written,
            Totals {
                acl: 0,
                completed: 259
            }
        );
        assert_eq!(delivery.matched, Totals::default());
        delivery.ack(&packet);
        assert_eq!(delivery.written, delivery.matched);
    }
}
