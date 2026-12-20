//! Controller-side BCSP link establishment. Constants and channel semantics
//! follow BlueZ tools/hciattach.c and Linux drivers/bluetooth/hci_bcsp.c.
//! No wall-clock inference. Only a valid link message changes the link state.
use crate::bcsp::Packet;

const SYNC: [u8; 4] = [0xda, 0xdc, 0xed, 0xed];
const SYNC_RSP: [u8; 4] = [0xac, 0xaf, 0xef, 0xee];
const CONFIG: [u8; 4] = [0xad, 0xef, 0xac, 0xed];
const CONFIG_RSP: [u8; 4] = [0xde, 0xad, 0xd0, 0xd0];
// HCI Command Status, one command credit, no associated command.
const CREDIT: [u8; 6] = [0x0f, 4, 0, 1, 0, 0];

pub fn delivery_kind(packet: &Packet) -> &'static str {
    if packet.channel == 6 {
        return "acl";
    }
    if packet.channel == 3 {
        return "hq";
    }
    if packet.channel == 2 {
        return crate::management::name(&packet.payload).unwrap_or("management");
    }
    match packet.payload.as_slice() {
        p if p == CREDIT => "credit",
        [0x0e, 4, _, 3, 12, 0] => "reset",
        _ => "event",
    }
}

#[derive(Default)]
pub struct Link {
    sent_sync: bool,
    synchronized: bool,
    pending_config: bool,
    configured: bool,
    expected: u8,
    tx: u8,
    unacked: Option<Packet>,
    queued: std::collections::VecDeque<(u8, Vec<u8>)>,
    crc: bool,
    // The backend persists across BCSP link re-establishment.
    backend_ready: bool,
}

fn control(bytes: [u8; 4], crc: bool) -> Packet {
    Packet {
        channel: 1,
        reliable: false,
        seq: 0,
        ack: 0,
        crc,
        payload: bytes.to_vec(),
    }
}

impl Link {
    pub fn ready(&self) -> bool {
        self.configured
    }

    pub fn pending(&self) -> Option<&Packet> {
        self.unacked.as_ref()
    }

    pub fn queue_depth(&self) -> usize {
        self.queued.len()
    }

    /// Include the type of the one in-flight frame separately from the FIFO.
    /// This small snapshot remains valid when a new SYNC clears both.
    pub fn queue_state(&self) -> (&'static str, usize) {
        let pending = match self.pending() {
            Some(packet) if packet.channel == 6 => "acl",
            Some(packet) if packet.channel == 5 && packet.payload.first() == Some(&0x13) => {
                "completed"
            }
            Some(_) => "other",
            None => "none",
        };
        (pending, self.queue_depth())
    }

    pub fn acknowledges(&self, packet: &Packet) -> bool {
        self.pending().is_some() && packet.channel != 1 && packet.ack == self.tx
    }

    // Keep one reliable packet outstanding. ACK is the next sequence
    // expected by the other side, modulo 8. Never infer delivery from time.
    fn send_next(&mut self, out: &mut Vec<Packet>) {
        if self.unacked.is_some() || !self.ready() {
            return;
        }
        if let Some((channel, payload)) = self.queued.pop_front() {
            let reply = Packet {
                channel,
                reliable: true,
                seq: self.tx,
                ack: self.expected,
                crc: self.crc,
                payload,
            };
            self.tx = (self.tx + 1) & 7;
            self.unacked = Some(reply.clone());
            out.push(reply);
        }
    }

    pub fn controller_event(&mut self, event: Vec<u8>, out: &mut Vec<Packet>) -> bool {
        if event.len() < 2 || event.len() != 2 + usize::from(event[1]) || self.queued.len() >= 32 {
            return false;
        }
        if event == CREDIT {
            self.backend_ready = true;
            if !self.ready() {
                return true;
            }
        } else if !self.ready() {
            return false;
        }
        self.queued.push_back((5, event));
        self.send_next(out);
        true
    }

    pub fn controller_acl(&mut self, data: Vec<u8>, out: &mut Vec<Packet>) -> bool {
        if !self.ready() || self.queued.len() >= 32 || !crate::h4::acl_valid(&data) {
            return false;
        }
        self.queued.push_back((6, data));
        self.send_next(out);
        true
    }

    pub fn management_reply(&mut self, data: Vec<u8>, out: &mut Vec<Packet>) -> bool {
        if !self.ready() || self.queued.len() >= 32 || crate::management::name(&data).is_none() {
            return false;
        }
        self.queued.push_back((2, data));
        self.send_next(out);
        true
    }

    pub fn power_notice(&mut self, data: Vec<u8>, out: &mut Vec<Packet>) -> bool {
        if !self.ready() || self.queued.len() >= 32 || !crate::management::hq_power(&data) {
            return false;
        }
        self.queued.push_back((3, data));
        self.send_next(out);
        true
    }

    pub fn receive(&mut self, packet: &Packet, out: &mut Vec<Packet>) -> &'static str {
        if self.acknowledges(packet) {
            self.unacked = None;
        }
        if packet.channel == 1 && !packet.reliable {
            let data = packet.payload.as_slice();
            if data == SYNC {
                if self.ready() {
                    *self = Self {
                        backend_ready: self.backend_ready,
                        ..Self::default()
                    };
                }
                // A14 sends CONFIG as soon as it sees SYNC_RSP. Send
                // our own SYNC first, never after accepting its CONFIG.
                if !self.synchronized {
                    self.sent_sync = true;
                    out.push(control(SYNC, packet.crc));
                }
                out.push(control(SYNC_RSP, packet.crc));
                return "sync";
            }
            if data == SYNC_RSP && self.sent_sync && !self.synchronized {
                self.synchronized = true;
                out.push(control(CONFIG, packet.crc));
                if self.pending_config {
                    out.push(control(CONFIG_RSP, packet.crc));
                    self.pending_config = false;
                }
                return "sync_response";
            }
            if data == CONFIG && self.sent_sync {
                if self.synchronized {
                    let mut reply = control(CONFIG_RSP, packet.crc);
                    reply.ack = self.expected;
                    out.push(reply);
                } else {
                    self.pending_config = true;
                }
                return "config";
            }
            if data == CONFIG_RSP && self.synchronized {
                let was_ready = self.ready();
                self.configured = true;
                self.crc = packet.crc;
                if !was_ready && self.backend_ready {
                    self.queued.push_back((5, CREDIT.to_vec()));
                    self.send_next(out);
                }
                return "config_response";
            }
            return "unexpected_link";
        }
        if !self.ready() {
            return "early_data";
        }
        if packet.reliable {
            let accepted = self.expected == packet.seq;
            if accepted {
                self.expected = (self.expected + 1) & 7;
            }
            if !accepted {
                if let Some(pending) = self.unacked.as_ref() {
                    let mut repeat = pending.clone();
                    repeat.ack = self.expected;
                    out.push(repeat);
                    return "out_of_order";
                }
            }
            // BCSP delivery acknowledgment only. It is not an HCI completion.
            out.push(Packet {
                channel: 0,
                reliable: false,
                seq: 0,
                ack: self.expected,
                crc: packet.crc,
                payload: Vec::new(),
            });
            if !accepted {
                self.send_next(out);
                return "out_of_order";
            }
        }
        self.send_next(out);
        match packet.channel {
            0 => "ack",
            2 => "controller_management",
            3 if packet.reliable => "hq",
            5 if packet.reliable => command_kind(&packet.payload),
            6 if packet.reliable => "acl",
            7 => "sco",
            _ => "other_channel",
        }
    }
}

fn command_kind(command: &[u8]) -> &'static str {
    if command.len() < 3 || command.len() != usize::from(command[2]) + 3 {
        return "unknown_hci_framing";
    }
    match u16::from_le_bytes([command[0], command[1]]) {
        0x0c03 => "hci_reset",
        0x1001 => "hci_local_version",
        0x1002 => "hci_supported_commands",
        0x1003 => "hci_local_features",
        0x1005 => "hci_buffer_size",
        0x1009 => "hci_controller_address",
        0xfc00..=0xffff => "hci_vendor",
        _ => "hci_other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_in_both_orders() {
        for config_first in [true, false] {
            let mut link = Link::default();
            let mut out = Vec::new();
            link.receive(&control(CONFIG_RSP, true), &mut out);
            assert!(out.is_empty());
            link.receive(&control(SYNC, true), &mut out);
            assert_eq!(out[0].payload, SYNC);
            assert_eq!(out[1].payload, SYNC_RSP);
            for msg in if config_first {
                [CONFIG, SYNC_RSP]
            } else {
                [SYNC_RSP, CONFIG]
            } {
                link.receive(&control(msg, true), &mut out);
            }
            assert!(!link.ready());
            assert_eq!(out.len(), 4);
            assert_eq!(out[2].payload, CONFIG);
            assert_eq!(out[3].payload, CONFIG_RSP);
            link.receive(&control(CONFIG_RSP, true), &mut out);
            assert!(link.ready());
            let cmd = Packet {
                channel: 5,
                reliable: true,
                seq: 0,
                ack: 0,
                crc: true,
                payload: vec![3, 12, 0],
            };
            out.clear();
            assert_eq!(link.receive(&cmd, &mut out), "hci_reset");
            assert_eq!(link.receive(&cmd, &mut out), "out_of_order");
            assert_eq!(out.len(), 2);
            assert!(out
                .iter()
                .all(|p| p.channel == 0 && p.ack == 1 && p.payload.is_empty()));
            out.clear();
            link.receive(&control(SYNC_RSP, true), &mut out);
            assert!(out.is_empty());
            link.receive(&control(CONFIG, true), &mut out);
            assert_eq!(out[0].ack, 1);
            link.receive(&control(SYNC, true), &mut out);
            assert!(!link.ready());
        }
    }

    #[test]
    fn answering_our_configuration_is_sufficient() {
        let mut link = Link::default();
        let mut out = Vec::new();
        for msg in [SYNC, SYNC_RSP, CONFIG_RSP] {
            link.receive(&control(msg, false), &mut out);
        }
        assert!(link.ready());
        assert!(out.iter().all(|p| !p.crc));
    }

    #[test]
    fn credit_needs_controller_and_link_ready_once_per_link() {
        for early in [true, false] {
            let mut link = Link::default();
            let mut out = Vec::new();
            if early {
                assert!(link.controller_event(CREDIT.to_vec(), &mut out));
                assert!(out.is_empty());
            }
            for cycle in 0..2 {
                for msg in [SYNC, SYNC_RSP, CONFIG, CONFIG_RSP, CONFIG_RSP] {
                    link.receive(&control(msg, true), &mut out);
                }
                if cycle == 0 && !early {
                    assert!(link.pending().is_none());
                    assert!(link.controller_event(CREDIT.to_vec(), &mut out));
                }
                assert_eq!(out.iter().filter(|p| p.reliable).count(), 1);
                let sent = link.pending().unwrap().clone();
                assert_eq!(delivery_kind(&sent), "credit");
                assert_eq!(sent.seq, 0);
                out.clear();
                let mut ack = Packet {
                    channel: 0,
                    reliable: false,
                    seq: 0,
                    ack: 0,
                    crc: true,
                    payload: vec![],
                };
                assert!(!link.acknowledges(&ack));
                link.receive(&ack, &mut out);
                assert_eq!(link.pending(), Some(&sent));
                ack.ack = 1;
                assert!(link.acknowledges(&ack));
                link.receive(&ack, &mut out);
                assert!(link.pending().is_none() && out.is_empty());
            }
        }
    }

    #[test]
    fn duplicate_with_fresh_ack_releases_the_next_event() {
        let mut link = Link::default();
        let mut out = Vec::new();
        for msg in [SYNC, SYNC_RSP, CONFIG_RSP] {
            link.receive(&control(msg, true), &mut out);
        }
        let mut reset = Packet {
            channel: 5,
            reliable: true,
            seq: 0,
            ack: 0,
            crc: true,
            payload: vec![3, 12, 0],
        };
        link.receive(&reset, &mut out);
        assert!(link.controller_event(CREDIT.to_vec(), &mut out));
        assert!(link.controller_event(vec![0x0e, 4, 1, 3, 12, 0], &mut out));
        out.clear();
        reset.ack = 1;
        assert_eq!(link.receive(&reset, &mut out), "out_of_order");
        assert_eq!(out.iter().filter(|p| p.reliable).count(), 1);
        assert_eq!(delivery_kind(link.pending().unwrap()), "reset");
    }

    #[test]
    fn acl_uses_reliable_channel_six_and_does_not_steal_event_credit() {
        let mut link = Link::default();
        let mut out = Vec::new();
        let acl = vec![1, 0x20, 2, 0, 0xc0, 0xdb];
        assert!(!link.controller_acl(acl.clone(), &mut out));
        for msg in [SYNC, SYNC_RSP, CONFIG_RSP] {
            link.receive(&control(msg, true), &mut out);
        }
        out.clear();
        assert!(link.controller_event(CREDIT.to_vec(), &mut out));
        assert!(!link.controller_acl(acl[..5].to_vec(), &mut out));
        assert!(link.controller_acl(acl.clone(), &mut out));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].channel, 5);
        let rx = Packet {
            channel: 6,
            reliable: true,
            seq: 0,
            ack: 1,
            crc: true,
            payload: acl.clone(),
        };
        assert_eq!(link.receive(&rx, &mut out), "acl");
        let sent = link.pending().unwrap();
        assert_eq!(
            (sent.channel, sent.seq, sent.ack, sent.reliable),
            (6, 1, 1, true)
        );
        assert_eq!(sent.payload, acl);
        assert_eq!(link.receive(&rx, &mut out), "out_of_order");
    }

    #[test]
    fn snapshot_retains_pending_kind_and_waiting_depth_across_sync() {
        let mut link = Link::default();
        let mut out = Vec::new();
        for msg in [SYNC, SYNC_RSP, CONFIG_RSP] {
            link.receive(&control(msg, true), &mut out);
        }
        assert!(link.controller_event(vec![0x13, 5, 1, 0, 0, 1, 0], &mut out));
        assert!(link.controller_acl(vec![0, 0, 1, 0, 0], &mut out));
        let before = link.queue_state();
        link.receive(&control(SYNC, true), &mut out);
        assert_eq!(before, ("completed", 1));
        assert_eq!(link.queue_state(), ("none", 0));
    }

    #[test]
    fn management_and_hci_share_reliable_sequence() {
        let mut link = Link::default();
        let mut out = Vec::new();
        link.controller_event(CREDIT.to_vec(), &mut out);
        for msg in [SYNC, SYNC_RSP, CONFIG_RSP] {
            link.receive(&control(msg, true), &mut out);
        }
        assert_eq!(link.pending().unwrap().seq, 0);
        out.clear();
        for (i, selector) in [0x2836u16, 0x2819u16].iter().enumerate() {
            let mut data = vec![0u8; 18];
            data[2] = 9;
            data[6..8].copy_from_slice(&selector.to_le_bytes());
            let request = Packet {
                channel: 2,
                reliable: true,
                seq: i as u8,
                ack: 1,
                crc: true,
                payload: data,
            };
            assert_eq!(link.receive(&request, &mut out), "controller_management");
            let reply = crate::management::read(&request.payload).unwrap();
            assert!(link.management_reply(reply, &mut out));
        }
        assert_eq!(out.iter().filter(|p| p.reliable).count(), 1);
        let sent = link.pending().unwrap();
        assert_eq!(
            (sent.channel, sent.seq, delivery_kind(sent)),
            (2, 1, "revision")
        );
        link.receive(
            &Packet {
                channel: 0,
                reliable: false,
                seq: 0,
                ack: 2,
                crc: true,
                payload: Vec::new(),
            },
            &mut out,
        );
        let second = link.pending().unwrap();
        assert_eq!(
            (second.channel, second.seq, delivery_kind(second)),
            (2, 2, "build")
        );
    }

    #[test]
    fn events_preserve_credit_and_wrap() {
        let mut link = Link::default();
        let mut out = Vec::new();
        let event = [0x0e, 4, 1, 3, 12, 0];
        assert!(!link.controller_event(event.to_vec(), &mut out));
        for msg in [SYNC, SYNC_RSP, CONFIG_RSP] {
            link.receive(&control(msg, true), &mut out);
        }
        out.clear();
        assert!(!link.controller_event(vec![0x0e, 4, 0], &mut out));
        for _ in 0..10 {
            assert!(link.controller_event(event.to_vec(), &mut out));
        }
        for i in 0..10 {
            assert_eq!(out.len(), 1);
            let sent = out.remove(0);
            assert_eq!(sent.seq, i & 7);
            assert!(sent.reliable && sent.crc);
            assert_eq!(sent.channel, 5);
            assert_eq!(sent.payload, event);
            let mut ack = Packet {
                channel: 0,
                reliable: false,
                seq: 0,
                ack: i & 7,
                crc: true,
                payload: vec![],
            };
            link.receive(&ack, &mut out);
            assert!(out.is_empty());
            ack.ack = (i + 1) & 7;
            link.receive(&ack, &mut out);
        }
        assert!(out.is_empty() && link.unacked.is_none());
    }
}
