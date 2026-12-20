//! The second end of a private, in-process BlueZ pair. No physical transport.
//! This probe starts on a successful scan-enable transition and only contacts
//! its private test controller. It enables normal Secure Simple Pairing
//! capability for the virtual host, without starting or approving a pairing.
use crate::h4::{self, ControllerPacket};
use crate::services::Probe;
use std::io::{self, Write};

#[derive(Default, PartialEq, Debug)]
enum Stage {
    #[default]
    Waiting,
    Inquiry,
    Name,
    Page,
    Echo(u16),
    Services(u16),
    Prompt(u16),
    Closing(u16),
    Done,
}

#[derive(Default)]
pub struct Check {
    stage: Stage,
    scan_pending: Option<u8>,
    scan: u8,
    target: Option<[u8; 6]>,
    local_credit: bool,
    peer_ssp: bool,
    // Page_Scan_Repetition_Mode from this controller's actual inquiry.
    repetition: Option<u8>,
    services: bool,
    buffers: Option<(u16, u16)>,
    probe: Option<Probe>,
    prompt: Option<crate::prompt::Prompt>,
}

pub(crate) fn send_command(out: &mut impl Write, op: u16, args: &[u8]) -> io::Result<()> {
    let mut cmd = op.to_le_bytes().to_vec();
    cmd.push(u8::try_from(args.len()).map_err(|_| io::ErrorKind::InvalidInput)?);
    cmd.extend_from_slice(args);
    out.write_all(&[1])?;
    h4::write(out, false, &cmd)
}

fn echo_request(out: &mut impl Write, handle: u16) -> io::Result<()> {
    // Connection-oriented Classic signaling channel, one empty Echo Request.
    let mut packet = (handle | 0x2000).to_le_bytes().to_vec();
    packet.extend_from_slice(&[8, 0, 4, 0, 1, 0, 8, 1, 0, 0]);
    out.write_all(&[1])?;
    h4::write(out, true, &packet)
}

impl Check {
    pub fn new(services: bool) -> Self {
        Self {
            services,
            ..Self::default()
        }
    }

    pub fn prompt_only() -> Self {
        Self {
            prompt: Some(crate::prompt::Prompt::default()),
            ..Self::new(true)
        }
    }

    pub fn guest_command(&mut self, packet: &[u8]) {
        if let [0x1a, 0x0c, 1, value @ 0..=3] = packet {
            self.scan_pending = Some(*value);
        }
        let policy = match packet {
            [0x0d, 0x08, 4, _, _, lo, hi] => Some(("link", [*lo, *hi])),
            [0x0f, 0x08, 2, lo, hi] => Some(("default", [*lo, *hi])),
            _ => None,
        };
        if let Some((scope, bytes)) = policy {
            let v = u16::from_le_bytes(bytes);
            eprintln!(
                "GR86_RADIO_POLICY scope={scope} switch={} hold={} sniff={} bit3={} reserved_high={}",
                v & 1, (v >> 1) & 1, (v >> 2) & 1, (v >> 3) & 1, u8::from(v > 15)
            );
        }
    }

    pub fn guest_event(&mut self, packet: &[u8], out: &mut impl Write) -> io::Result<()> {
        match packet {
            [0x23, 13, 0, _, _, 1, 1..=255, host, _, _, _, _, _, _, _] => {
                eprintln!("GR86_RADIO_HOST page=1 ssp={}", host & 1);
            }
            [14, 12, _, 1, 0x10, 0, version, _, _, lmp, _, _, _, _] => {
                eprintln!("GR86_RADIO_VERSION hci={version} lmp={lmp}");
            }
            [14, 10, _, 9, 16, 0, addr @ ..] if addr.len() == 6 => {
                self.target = addr.try_into().ok();
            }
            [14, 4, _, 0x1a, 0x0c, status] => {
                if let (Some(value), 0) = (self.scan_pending.take(), *status) {
                    self.scan = value;
                    eprintln!(
                        "GR86_DISCOVERY inquiry_scan={} page_scan={}",
                        value & 1,
                        value >> 1
                    );
                }
            }
            [4, 10, ..] if self.stage == Stage::Page => {
                eprintln!("GR86_DISCOVERY request_at_guest=1");
            }
            [3, 11, 0, ..]
                if matches!(
                    self.stage,
                    Stage::Page | Stage::Echo(_) | Stage::Services(_) | Stage::Prompt(_)
                ) =>
            {
                eprintln!("GR86_DISCOVERY guest_complete=1");
            }
            _ => {}
        }
        self.start_once(out)
    }

    fn start_once(&mut self, out: &mut impl Write) -> io::Result<()> {
        if self.stage == Stage::Waiting
            && self.scan == 3
            && self.target.is_some()
            && self.local_credit
        {
            // GIAC, one result. Duration is a controller inquiry parameter.
            send_command(out, 0x0401, &[0x33, 0x8b, 0x9e, 4, 1])?;
            self.stage = Stage::Inquiry;
            eprintln!("GR86_DISCOVERY inquiry_started=1");
        }
        Ok(())
    }

    pub fn peer_packet(
        &mut self,
        packet: ControllerPacket,
        out: &mut impl Write,
    ) -> io::Result<()> {
        match packet {
            ControllerPacket::Event(data) => self.peer_event(&data, out),
            ControllerPacket::Acl(data) => self.peer_acl(&data, out),
        }
    }

    fn peer_event(&mut self, data: &[u8], out: &mut impl Write) -> io::Result<()> {
        if data == [15, 4, 0, 1, 0, 0] {
            if self.services && self.buffers.is_none() {
                // Read Buffer Size from the private controller. No guessed
                // MTU or ACL credit, even for a two-packet negotiation.
                return send_command(out, 0x1005, &[]);
            }
            self.local_credit = true;
            return self.start_once(out);
        }
        if let [14, 11, credit, 5, 16, 0, lo, hi, _, cl, ch, _, _] = data {
            if self.services && *credit > 0 && self.buffers.is_none() {
                self.buffers = Some((
                    u16::from_le_bytes([*lo, *hi]),
                    u16::from_le_bytes([*cl, *ch]),
                ));
                // Give the private test host a non-personal local name.
                let mut name = [0u8; 248];
                name[..10].copy_from_slice(b"GR86 Bench");
                return send_command(out, 0x0c13, &name);
            }
        }
        if self.services && self.buffers.is_some() && !self.local_credit {
            match data {
                [14, 4, 1, 0x13, 0x0c, 0] => return send_command(out, 0x0c56, &[1]),
                [14, 4, 1, 0x56, 0x0c, 0] => {
                    self.peer_ssp = true;
                    return send_command(out, 0x0c45, &[2]);
                }
                [14, 4, 1, 0x45, 0x0c, 0] if self.peer_ssp => {
                    self.local_credit = true;
                    return self.start_once(out);
                }
                _ => (),
            }
        }
        if let (Some(probe), [19, 5, 1, lo, hi, cl, ch]) = (&mut self.probe, data) {
            return probe.completed(
                u16::from_le_bytes([*lo, *hi]),
                u16::from_le_bytes([*cl, *ch]),
                out,
            );
        }
        let Some(target) = self.target else {
            return Ok(());
        };
        match (&self.stage, data) {
            (Stage::Inquiry, [0x2f, 255, 1, fields @ ..])
                if fields.len() == 254 && fields[..6] == target && fields[6] <= 2 =>
            {
                self.repetition = Some(fields[6]);
                eprintln!("GR86_DISCOVERY target_seen=1");
                match crate::eir::Services::parse(&fields[14..]) {
                    Some(services) => services.report(),
                    None => eprintln!("GR86_EIR invalid=1"),
                }
            }
            (Stage::Inquiry, [2 | 0x22, 15, 1, fields @ ..])
                if fields.len() == 14 && fields[..6] == target && fields[6] <= 2 =>
            {
                self.repetition = Some(fields[6]);
                eprintln!("GR86_DISCOVERY target_seen=1");
            }
            (Stage::Inquiry, [1, 1, 0]) if self.repetition.is_some() && self.scan == 3 => {
                let mut args = target.to_vec();
                let repetition = self.repetition.ok_or(io::ErrorKind::InvalidData)?;
                args.extend_from_slice(&[repetition, 0, 0, 0]);
                send_command(out, 0x0419, &args)?;
                self.stage = Stage::Name;
            }
            (Stage::Name, [7, 255, 0, fields @ ..])
                if fields.len() == 254 && fields[..6] == target =>
            {
                let name = fields[6..].split(|b| *b == 0).next().unwrap_or_default();
                let expected = name == b"TOYOTA GR 86";
                eprintln!(
                    "GR86_DISCOVERY name_reply=1 stock_name={}",
                    u8::from(expected)
                );
                if !expected || self.scan != 3 {
                    self.stage = Stage::Done;
                    return Ok(());
                }
                let mut args = target.to_vec();
                let repetition = self.repetition.ok_or(io::ErrorKind::InvalidData)?;
                args.extend_from_slice(&[0x18, 0xcc, repetition, 0, 0, 0, 1]);
                send_command(out, 0x0405, &args)?;
                self.stage = Stage::Page;
            }
            (Stage::Page, [3, 11, 0, lo, hi, fields @ ..])
                if fields.len() == 8 && fields[..6] == target && fields[6] == 1 =>
            {
                let handle = u16::from_le_bytes([*lo, *hi]);
                if handle > 0x0eff {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                eprintln!("GR86_DISCOVERY peer_complete=1");
                if let Some(prompt) = self.prompt.as_mut() {
                    prompt.begin(handle, out)?;
                    self.stage = Stage::Prompt(handle);
                } else if self.services {
                    let (mtu, credits) = self.buffers.ok_or(io::ErrorKind::InvalidData)?;
                    let mut probe = Probe::new(handle, mtu, credits)?;
                    probe.echo(out)?;
                    self.probe = Some(probe);
                    self.stage = Stage::Services(handle);
                } else {
                    echo_request(out, handle)?;
                    self.stage = Stage::Echo(handle);
                }
            }
            (
                Stage::Closing(handle)
                | Stage::Services(handle)
                | Stage::Echo(handle)
                | Stage::Prompt(handle),
                [5, 4, 0, lo, hi, _],
            ) if *handle == u16::from_le_bytes([*lo, *hi]) => {
                eprintln!("GR86_DISCOVERY disconnected=1");
                self.probe = None;
                self.stage = Stage::Done;
            }
            (Stage::Prompt(handle), _) => {
                let handle = *handle;
                let prompt = self.prompt.as_mut().ok_or(io::ErrorKind::InvalidData)?;
                if prompt.event(handle, &target, data, out)? {
                    self.disconnect(handle, out)?;
                }
            }
            (Stage::Inquiry, [1, 1, 0]) => {
                eprintln!("GR86_DISCOVERY inquiry_finished_without_match=1");
                self.stage = Stage::Done;
            }
            (_, [15, 4, status, _, _, _] | [3, 11, status, ..] | [7, 255, status, ..])
                if *status != 0 =>
            {
                eprintln!("GR86_DISCOVERY status={status}");
                self.stage = Stage::Done;
            }
            _ => {}
        }
        Ok(())
    }

    fn peer_acl(&mut self, data: &[u8], out: &mut impl Write) -> io::Result<()> {
        if let Stage::Services(handle) = self.stage {
            let probe = self.probe.as_mut().ok_or(io::ErrorKind::InvalidData)?;
            return if probe.receive(data, out)? {
                self.disconnect(handle, out)
            } else {
                Ok(())
            };
        }
        let Stage::Echo(handle) = self.stage else {
            return Ok(());
        };
        if !h4::acl_valid(data) || u16::from_le_bytes([data[0], data[1]]) & 0xfff != handle {
            return Ok(());
        }
        if data[4..] == [4, 0, 1, 0, 9, 1, 0, 0] {
            eprintln!("GR86_DISCOVERY echo_reply=1");
            self.disconnect(handle, out)?;
        }
        Ok(())
    }

    fn disconnect(&mut self, handle: u16, out: &mut impl Write) -> io::Result<()> {
        let [lo, hi] = handle.to_le_bytes();
        send_command(out, 0x0406, &[lo, hi, 0x13])?;
        self.stage = Stage::Closing(handle);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn initial() -> Check {
        let mut check = Check::default();
        let mut sink = Vec::new();
        check.peer_event(&[15, 4, 0, 1, 0, 0], &mut sink).unwrap();
        check
            .guest_event(&[14, 10, 1, 9, 16, 0, 1, 2, 3, 4, 5, 6], &mut sink)
            .unwrap();
        assert!(sink.is_empty());
        check
    }

    #[test]
    fn service_check_reads_controller_buffer_before_inquiry() {
        let mut check = Check::new(true);
        let mut tx = Vec::new();
        check.peer_event(&[15, 4, 0, 1, 0, 0], &mut tx).unwrap();
        assert_eq!(tx, [1, 1, 5, 16, 0]);
        tx.clear();
        check
            .guest_event(&[14, 10, 1, 9, 16, 0, 1, 2, 3, 4, 5, 6], &mut tx)
            .unwrap();
        check.guest_command(&[26, 12, 1, 3]);
        check.guest_event(&[14, 4, 1, 26, 12, 0], &mut tx).unwrap();
        assert!(tx.is_empty());
        check
            .peer_event(&[14, 11, 1, 5, 16, 0, 192, 0, 0, 1, 0, 0, 0], &mut tx)
            .unwrap();
        assert_eq!(check.buffers, Some((192, 1)));
        assert_eq!(&tx[..5], &[1, 1, 0x13, 0x0c, 248]);
        tx.clear();
        check
            .peer_event(&[14, 4, 1, 0x13, 0x0c, 0], &mut tx)
            .unwrap();
        assert_eq!(tx, [1, 1, 0x56, 0x0c, 1, 1]);
        tx.clear();
        check
            .peer_event(&[14, 4, 1, 0x56, 0x0c, 0x12], &mut tx)
            .unwrap();
        check
            .peer_event(&[14, 4, 1, 0x45, 0x0c, 0], &mut tx)
            .unwrap();
        assert!(tx.is_empty() && !check.peer_ssp);
        check
            .peer_event(&[14, 4, 1, 0x56, 0x0c, 0], &mut tx)
            .unwrap();
        assert_eq!(tx, [1, 1, 0x45, 0x0c, 1, 2]);
        tx.clear();
        check
            .peer_event(&[14, 4, 1, 0x45, 0x0c, 0], &mut tx)
            .unwrap();
        assert_eq!(check.stage, Stage::Inquiry);
        assert_eq!(tx, [1, 1, 1, 4, 5, 0x33, 0x8b, 0x9e, 4, 1]);
    }

    #[test]
    fn wait_for_the_complete_enable_command_before_discovery() {
        let mut check = initial();
        let mut tx = Vec::new();
        for (mode, status) in [(1, 0), (2, 0), (3, 1)] {
            check.guest_command(&[26, 12, 1, mode]);
            check
                .guest_event(&[14, 4, 1, 26, 12, status], &mut tx)
                .unwrap();
            assert!(tx.is_empty());
        }
        check.guest_command(&[26, 12, 1, 3]);
        check.guest_event(&[14, 4, 1, 26, 12, 0], &mut tx).unwrap();
        assert_eq!(tx, [1, 1, 1, 4, 5, 0x33, 0x8b, 0x9e, 4, 1]);
        tx.clear();
        check
            .peer_event(
                &[2, 15, 1, 0, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0, 0, 0],
                &mut tx,
            )
            .unwrap();
        check.peer_event(&[1, 1, 0], &mut tx).unwrap();
        assert!(tx.is_empty());
        assert_eq!(check.stage, Stage::Done);
    }

    #[test]
    fn page_uses_target_inquiry_repetition_only() {
        for mode in [0u8, 1, 2, 3, 255] {
            let mut check = Check {
                stage: Stage::Inquiry,
                target: Some([5; 6]),
                scan: 3,
                ..Check::default()
            };
            let mut tx = Vec::new();
            let mut result = [0u8; 257];
            result[..3].copy_from_slice(&[0x2f, 255, 1]);
            result[3..9].fill(5);
            result[9] = mode;
            check.peer_event(&result, &mut tx).unwrap();
            check.peer_event(&[1, 1, 0], &mut tx).unwrap();
            if mode > 2 {
                assert_eq!(check.stage, Stage::Done);
                assert!(tx.is_empty());
                continue;
            }
            assert_eq!(&tx[11..], &[mode, 0, 0, 0]);
            tx.clear();
            result[..3].copy_from_slice(&[7, 255, 0]);
            result[9..21].copy_from_slice(b"TOYOTA GR 86");
            check.peer_event(&result, &mut tx).unwrap();
            assert_eq!(&tx[11..], &[0x18, 0xcc, mode, 0, 0, 0, 1]);
        }
    }

    #[test]
    fn only_accept_the_matched_echo_on_the_new_handle() {
        let mut check = initial();
        let mut tx = Vec::new();
        check.stage = Stage::Echo(12);
        for bad in [
            vec![],
            vec![13, 32, 8, 0, 4, 0, 1, 0, 9, 1, 0, 0],
            vec![12, 32, 8, 0, 4, 0, 1, 0, 9, 2, 0, 0],
        ] {
            check.peer_acl(&bad, &mut tx).unwrap();
            assert!(tx.is_empty());
        }
        check
            .peer_acl(&[12, 32, 8, 0, 4, 0, 1, 0, 9, 1, 0, 0], &mut tx)
            .unwrap();
        assert_eq!(check.stage, Stage::Closing(12));
        assert_eq!(tx, [1, 1, 6, 4, 3, 12, 0, 0x13]);
        check.peer_event(&[5, 4, 0, 12, 0, 0x13], &mut tx).unwrap();
        assert_eq!(check.stage, Stage::Done);
    }
}
