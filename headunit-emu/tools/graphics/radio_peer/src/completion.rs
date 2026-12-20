//! Passive completion markers for the private discovery fixture.

use std::io::{self, Write};

/// Observe one complete controller HCI event, excluding the H4 packet type.
pub fn report(data: &[u8]) {
    report_to(data, io::stderr());
}

fn report_to(data: &[u8], mut out: impl Write) {
    let [event, len, params @ ..] = data else {
        return;
    };
    if params.len() != usize::from(*len) {
        return;
    }
    let kind = match (*event, *len) {
        (0x07, 255) => "remote_name",
        (0x0b, 11) => "remote_features",
        (0x23, 13) => "remote_extended_features",
        (0x0c, 8) => "remote_version",
        (0x12, 8) => "role_change",
        (0x3d, 14) => {
            // This notification has no status field. Its first byte is private.
            let _ = writeln!(out, "GR86_RADIO_EVENT kind=remote_host_features status=na");
            return;
        }
        _ => return,
    };
    // Diagnostic output must never interrupt the fixture on a closed stderr.
    let _ = writeln!(out, "GR86_RADIO_EVENT kind={kind} status={}", params[0]);
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENTS: [(u8, u8, &str); 6] = [
        (0x07, 255, "remote_name"),
        (0x0b, 11, "remote_features"),
        (0x23, 13, "remote_extended_features"),
        (0x0c, 8, "remote_version"),
        (0x3d, 14, "remote_host_features"),
        (0x12, 8, "role_change"),
    ];

    fn output(data: &[u8]) -> String {
        let mut out = Vec::new();
        report_to(data, &mut out);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn only_the_label_and_applicable_status_are_emitted() {
        for (event, len, kind) in EVENTS {
            for status in [0u8, 18, 255] {
                let mut data = vec![0xa5; 2 + usize::from(len)];
                data[..3].copy_from_slice(&[event, len, status]);
                let value = if event == 0x3d {
                    "na".to_owned()
                } else {
                    status.to_string()
                };
                let expected = format!("GR86_RADIO_EVENT kind={kind} status={value}\n");
                assert_eq!(output(&data), expected);
                data[3..].fill(0);
                assert_eq!(output(&data), expected);
            }
        }
    }

    #[test]
    fn reject_truncation_trailing_data_h4_and_incorrect_headers() {
        for (event, len, _) in EVENTS {
            let mut data = vec![0; 2 + usize::from(len)];
            data[..2].copy_from_slice(&[event, len]);
            for end in 0..data.len() {
                assert!(output(&data[..end]).is_empty());
            }
            data[1] -= 1;
            assert!(output(&data).is_empty());
            data[1] = len;
            data.push(0);
            assert!(output(&data).is_empty());
            data.pop();
            data.insert(0, 0x04);
            assert!(output(&data).is_empty());
        }
    }

    #[test]
    fn only_exact_event_and_parameter_length_pairs_are_allowed() {
        let mut data = [0u8; 257];
        for event in 0..=u8::MAX {
            for len in 0..=u8::MAX {
                data[..2].copy_from_slice(&[event, len]);
                let allowed = EVENTS.iter().any(|&(e, l, _)| (event, len) == (e, l));
                assert_eq!(!output(&data[..2 + usize::from(len)]).is_empty(), allowed);
            }
        }
    }

    #[test]
    fn closed_output_is_nonfatal() {
        for (event, len, _) in EVENTS {
            let mut data = vec![0; 2 + usize::from(len)];
            data[..2].copy_from_slice(&[event, len]);
            report_to(&data, &mut [][..]);
        }
    }
}
