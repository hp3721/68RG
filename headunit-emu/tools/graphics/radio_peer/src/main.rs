//! Single-boot UART peripheral for the isolated A14 Windows QEMU.
//! stdout carries the listener port then, only in virtual-controller
//! mode, a private H4 command pipe. Diagnostics never contain packets.
mod audio;
mod bcsp;
mod completion;
mod delivery;
mod discovery;
mod eir;
mod h4;
mod l2cap;
mod link;
mod management;
mod private_acl;
mod prompt;
mod sdp;
mod services;

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::mpsc::{sync_channel, SyncSender};

enum Input {
    Serial(Vec<u8>),
    Controller(h4::ControllerPacket),
    TestPeer(h4::ControllerPacket),
    Eof,
    Error,
}

fn read_uart(mut stream: TcpStream, tx: SyncSender<Input>) {
    let mut buf = [0u8; 4096];
    loop {
        let message = match stream.read(&mut buf) {
            Ok(0) => Input::Eof,
            Ok(n) => Input::Serial(buf[..n].to_vec()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Input::Eof,
            Err(_) => Input::Error,
        };
        let done = matches!(message, Input::Eof | Input::Error);
        if tx.send(message).is_err() || done {
            break;
        }
    }
}

fn read_controller(tx: SyncSender<Input>, dual: bool) {
    let mut input = io::stdin().lock();
    loop {
        let mut endpoint = [0];
        if dual && (input.read_exact(&mut endpoint).is_err() || endpoint[0] > 1) {
            break;
        }
        let Ok(data) = h4::read(&mut input) else {
            break;
        };
        let item = if endpoint[0] == 0 {
            Input::Controller(data)
        } else {
            Input::TestPeer(data)
        };
        if tx.send(item).is_err() {
            return;
        }
    }
    let _ = tx.send(Input::Error);
}

fn send_replies(
    uart: &mut TcpStream,
    replies: &mut Vec<bcsp::Packet>,
    delivery: &mut delivery::Delivery,
) -> io::Result<()> {
    for reply in replies.drain(..) {
        let wire = bcsp::encode(&reply).ok_or(io::ErrorKind::InvalidData)?;
        uart.write_all(&wire)?;
        delivery.write(&reply);
        if reply.reliable && delivery.sent <= 128 {
            eprintln!(
                "GR86_BCSP_WRITE kind={} seq={}",
                link::delivery_kind(&reply),
                reply.seq
            );
        }
    }
    Ok(())
}

fn command_complete(data: &[u8]) -> Option<(u16, u8)> {
    match data {
        [0x0e, _, _, low, high, status, ..] | [0x0f, _, status, _, low, high] => {
            Some((u16::from_le_bytes([*low, *high]), *status))
        }
        _ => None,
    }
}

fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (controller, dual, services) = match args.as_slice() {
        [] => (false, false, false),
        [mode] if mode == "--virtual-controller" => (true, false, false),
        [mode, opt] if mode == "--virtual-controller" && opt == "--discovery-check" => {
            (true, true, false)
        }
        [mode, opt, service]
            if mode == "--virtual-controller"
                && opt == "--discovery-check"
                && matches!(service.as_str(), "--service-check" | "--prompt-check") =>
        {
            (true, true, true)
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut check = if args.last().is_some_and(|s| s == "--prompt-check") {
        discovery::Check::prompt_only()
    } else {
        discovery::Check::new(services)
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    println!("{}", listener.local_addr()?.port());
    io::stdout().flush()?;
    let (mut uart, addr) = listener.accept()?;
    drop(listener);
    if !addr.ip().is_loopback() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    uart.set_nodelay(true)?;
    eprintln!("GR86_BCSP connected=1");
    let mut decoder = bcsp::Decoder::default();
    let mut link = link::Link::default();
    let mut dsp = management::DspPower::default();
    let mut endpoints = audio::Endpoints::default();
    let mut replies = Vec::new();
    let (mut bytes, mut frames, mut errors) = (0u64, 0u64, 0u64);
    let mut delivery = delivery::Delivery::default();
    let (mut commands, mut events) = (0u64, 0u64);
    let (mut acl_to_host, mut acl_to_controller) = (0u64, 0u64);
    let (tx, rx) = sync_channel(32);
    let stream = uart.try_clone()?;
    if controller {
        let event_tx = tx.clone();
        std::thread::spawn(move || read_controller(event_tx, dual));
    }
    std::thread::spawn(move || read_uart(stream, tx));
    let result = (|| -> io::Result<()> {
        for input in rx {
            let buf = match input {
                Input::Eof => break,
                Input::Error => return Err(io::ErrorKind::BrokenPipe.into()),
                Input::Serial(buf) => buf,
                Input::TestPeer(packet) => {
                    check.peer_packet(packet, &mut io::stdout().lock())?;
                    continue;
                }
                Input::Controller(h4::ControllerPacket::Acl(data)) => {
                    delivery.incoming(6, &data);
                    if !link.controller_acl(data, &mut replies) {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    acl_to_host += 1;
                    send_replies(&mut uart, &mut replies, &mut delivery)?;
                    continue;
                }
                Input::Controller(h4::ControllerPacket::Event(data)) => {
                    if let Some(summary) = delivery.controller_boundary(&data, &link) {
                        eprintln!("{summary}");
                    }
                    delivery.incoming(5, &data);
                    if dual {
                        completion::report(&data);
                        check.guest_event(&data, &mut io::stdout().lock())?;
                    }
                    events += 1;
                    if events <= 64 {
                        if let Some((opcode, status)) = command_complete(&data) {
                            eprintln!(
                                "GR86_HCI event={events} opcode={opcode:04x} status={status}"
                            );
                        } else {
                            eprintln!("GR86_HCI event={events} additional=1");
                        }
                    }
                    if !link.controller_event(data, &mut replies) {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    send_replies(&mut uart, &mut replies, &mut delivery)?;
                    continue;
                }
            };
            bytes += buf.len() as u64;
            for byte in &buf {
                let Some(frame) = decoder.push(*byte) else {
                    continue;
                };
                let Ok(packet) = frame else {
                    errors += 1;
                    delivery.invalid_frame();
                    if errors == 1 {
                        eprintln!("GR86_BCSP invalid_frame=1");
                    }
                    continue;
                };
                frames += 1;
                let was_ready = link.ready();
                let prior_queue = link.queue_state();
                let prior = link.pending().map(|p| (link::delivery_kind(p), p.seq));
                let retires = link.acknowledges(&packet);
                if retires {
                    if let Some(pending) = link.pending() {
                        delivery.ack(pending);
                    }
                }
                let event = link.receive(&packet, &mut replies);
                if controller {
                    delivery.guest_acl(&packet, event);
                }
                if was_ready && !link.ready() {
                    if let Some(summary) = delivery.finish("reset", prior_queue) {
                        eprintln!("{summary}");
                    }
                    dsp = management::DspPower::default();
                    endpoints = audio::Endpoints::default();
                }
                let dsp_change =
                    if controller && event == "controller_management" && packet.reliable {
                        dsp.set(&packet.payload)
                    } else {
                        None
                    };
                if let Some((response, notice)) = dsp_change {
                    if notice.is_some() {
                        endpoints = audio::Endpoints::default();
                    }
                    if frames <= 128 {
                        eprintln!(
                            "GR86_DSP power={} changed={}",
                            response[10],
                            u8::from(notice.is_some())
                        );
                    }
                    if !link.management_reply(response, &mut replies) {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    if let Some(notice) = notice {
                        if !link.power_notice(notice, &mut replies) {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                    }
                } else if controller && event == "hq" {
                    let matched = dsp.acknowledge(&packet.payload);
                    if frames <= 128 {
                        eprintln!("GR86_DSP hq_ack={}", u8::from(matched));
                    }
                } else if controller && event == "controller_management" {
                    let response = packet
                        .reliable
                        .then(|| management::read(&packet.payload))
                        .flatten();
                    let kind = response
                        .as_deref()
                        .and_then(management::name)
                        .unwrap_or("unsupported");
                    if frames <= 128 {
                        eprintln!(
                            "GR86_BCCMD read={kind} reliable={}",
                            u8::from(packet.reliable)
                        );
                        if response.is_none() {
                            // Unknown command header only. No sequence, arguments or values.
                            let d = &packet.payload;
                            if d.len() >= 10
                                && u16::from_le_bytes([d[2], d[3]]) as usize * 2 == d.len()
                            {
                                let op = u16::from_le_bytes([d[0], d[1]]);
                                let selector = u16::from_le_bytes([d[6], d[7]]);
                                if matches!(op, 0 | 2) {
                                    eprintln!("GR86_BCCMD op={op} selector={selector:04x}");
                                }
                            }
                        }
                    }
                    if let Some(data) = response {
                        if !link.management_reply(data, &mut replies) {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                    }
                }
                if let Some((kind, seq)) = prior {
                    if retires && frames <= 128 {
                        eprintln!("GR86_BCSP_MATCH kind={kind} seq={seq}");
                    } else if was_ready && !link.ready() {
                        eprintln!("GR86_BCSP_LOST kind={kind} seq={seq}");
                    }
                }
                if frames <= 32 || link.ready() != was_ready {
                    eprintln!(
                        "GR86_BCSP rx={frames} kind={event} length={} crc={} ready={}",
                        packet.payload.len(),
                        u8::from(packet.crc),
                        u8::from(link.ready())
                    );
                }
                if controller && event == "hci_vendor" && dsp.enabled() {
                    if let Some(reply) = endpoints.request(&packet.payload) {
                        if frames <= 192 {
                            eprintln!("GR86_DSP endpoint={} ok={}", reply.kind, u8::from(reply.ok));
                        }
                        if !link.controller_event(reply.event, &mut replies) {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        send_replies(&mut uart, &mut replies, &mut delivery)?;
                        continue;
                    }
                    if frames <= 192 {
                        eprintln!("GR86_DSP unmatched_vendor=1");
                    }
                }
                send_replies(&mut uart, &mut replies, &mut delivery)?;
                if controller && (event.starts_with("hci_") || event == "acl") {
                    let acl = event == "acl";
                    let mut output = io::stdout().lock();
                    if dual {
                        if !acl {
                            check.guest_command(&packet.payload);
                        }
                        output.write_all(&[0])?;
                    }
                    h4::write(&mut output, acl, &packet.payload)?;
                    if acl {
                        delivery.forwarded();
                        acl_to_controller += 1;
                    } else {
                        commands += 1;
                    }
                }
            }
        }
        Ok(())
    })();
    eprintln!(
        "GR86_BCSP_END bytes={bytes} frames={frames} invalid={errors} sent={}",
        delivery.sent
    );
    if controller {
        if let Some(summary) = delivery.finish("exit", link.queue_state()) {
            eprintln!("{summary}");
        }
        delivery.report(&link);
        eprintln!("GR86_HCI_END commands={commands} events={events}");
        eprintln!("GR86_ACL_END to_host={acl_to_host} to_controller={acl_to_controller}");
    }
    result
}

fn main() {
    if run().is_err() {
        eprintln!("GR86_BCSP io_error=1");
        std::process::exit(1);
    }
}
