//! Read the UUID lists received in the private controller's Extended
//! Inquiry Result. No names, addresses or manufacturer data are retained.
use crate::sdp::Service;

#[derive(Debug, Default, PartialEq, Eq)]
struct List {
    seen: bool,
    complete: bool,
    count: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Services {
    short: List,
    long: List,
    hands_free: bool,
    standard: Vec<u16>,
    iap2: bool,
    carplay: bool,
    transport_client: bool,
    discovery_client: bool,
    vehicle_alternate: bool,
    denso_spp: bool,
}

// SDP elements are big endian with a one-byte type. EIR UUID lists are
// little endian without element tags. Do not search opaque field contents.
fn has(field: &[u8], service: Service) -> bool {
    let expected = &service.element()[1..];
    field
        .chunks_exact(expected.len())
        .any(|v| v.iter().rev().eq(expected))
}

fn has_long(field: &[u8], id: u128) -> bool {
    field.chunks_exact(16).any(|v| v == id.to_le_bytes())
}

impl Services {
    pub fn parse(mut bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 240 {
            return None;
        }
        let mut found = Self::default();
        while let Some((&len, tail)) = bytes.split_first() {
            if len == 0 {
                return tail.iter().all(|b| *b == 0).then_some(found);
            }
            let (&kind, value) = tail.get(..usize::from(len))?.split_first()?;
            bytes = &tail[usize::from(len)..];
            let (width, list) = match kind {
                2 | 3 => (2, &mut found.short),
                6 | 7 => (16, &mut found.long),
                _ => continue,
            };
            if list.seen || value.len() % width != 0 {
                return None;
            }
            list.seen = true;
            list.complete = kind & 1 != 0;
            list.count = value.len() / width;
            if width == 2 {
                found.hands_free = has(value, Service::HandsFree);
                found.standard = value
                    .chunks_exact(2)
                    .map(|v| u16::from_le_bytes([v[0], v[1]]))
                    .filter(|id| {
                        matches!(id, 0x1000..=0x1002 | 0x1101..=0x1136 |
                                                    0x113a..=0x113b | 0x1200..=0x1206)
                    })
                    .collect();
            } else {
                found.iap2 = has(value, Service::Iap2);
                found.carplay = has(value, Service::CarPlay);
                // Keep the exact constants distinct. The iAP class observed in
                // A14's outbound service search differs from the accessory ID.
                found.transport_client = has_long(value, 0x00000000_deca_fade_deca_deafdecacafe);
                found.discovery_client = has_long(value, 0x2d8d2466_e14d_451c_88bc_7301abea291a);
                found.vehicle_alternate = has_long(value, 0xec884348_cd41_40a2_9727_575d50bf1fd3);
                // A14 btmc_req_spp_register_service constructs this service
                // class, independently of Apple's transport and discovery.
                found.denso_spp = has_long(value, 0xdae3e193_1de6_45cc_96f4_0ba1070b55f8);
            }
        }
        Some(found)
    }

    pub fn report(&self) {
        for service in &self.standard {
            eprintln!("GR86_EIR standard={service:04x}");
        }
        if self.long.seen {
            eprintln!("GR86_EIR denso_spp={}", self.denso_spp as u8);
            eprintln!(
                "GR86_EIR transport_client={} discovery_client={} vehicle_alternate={}",
                self.transport_client as u8,
                self.discovery_client as u8,
                self.vehicle_alternate as u8
            );
        }
        eprintln!(
            "GR86_EIR short={} complete={} hfp={}",
            self.short.count, self.short.complete as u8, self.hands_free as u8
        );
        eprintln!(
            "GR86_EIR long={} complete={} iap2={} carplay={}",
            self.long.count, self.long.complete as u8, self.iap2 as u8, self.carplay as u8
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_only_uuid_lists_in_wire_order() {
        let mut bytes = vec![3, 3, 0x1e, 0x11, 17, 6];
        bytes.extend(Service::Iap2.element()[1..].iter().rev());
        bytes.extend([17, 0xff]);
        bytes.extend(Service::CarPlay.element()[1..].iter().rev());
        bytes.resize(240, 0);
        let view = Services::parse(&bytes).unwrap();
        assert!(view.hands_free && view.iap2 && !view.carplay);
        assert_eq!(view.standard, [0x111e]);
        assert!(view.short.complete && !view.long.complete);
        assert_eq!((view.short.count, view.long.count), (1, 1));
    }

    #[test]
    fn distinguish_service_direction_and_endian_candidates() {
        let mut wire = vec![33, 7];
        wire.extend(0x00000000_deca_fade_deca_deafdecacafe_u128.to_le_bytes());
        wire.extend(0xec884348_cd41_40a2_9727_575d50bf1fd3_u128.to_le_bytes());
        wire.resize(240, 0);
        let v = Services::parse(&wire).unwrap();
        assert!(v.transport_client && v.vehicle_alternate);
        assert!(!v.iap2 && !v.discovery_client && !v.carplay);
    }

    #[test]
    fn denso_spp_advertisement_is_not_an_apple_service() {
        let mut wire = vec![
            17, 7, 0xf8, 0x55, 0x0b, 0x07, 0xa1, 0x0b, 0xf4, 0x96, 0xcc, 0x45, 0xe6, 0x1d, 0x93,
            0xe1, 0xe3, 0xda,
        ];
        wire.resize(240, 0);
        let s = Services::parse(&wire).unwrap();
        assert!(s.denso_spp);
        assert!(!s.iap2 && !s.carplay && !s.vehicle_alternate && !s.transport_client);
    }

    #[test]
    fn no_partial_or_ambiguous_evidence() {
        for prefix in [&[2, 3, 0][..], &[1, 2, 1, 3], &[250, 0], &[0, 1], &[16, 7]] {
            let mut wire = [0u8; 240];
            wire[..prefix.len()].copy_from_slice(prefix);
            assert!(Services::parse(&wire).is_none());
        }
        assert!(Services::parse(&[0; 239]).is_none());
        assert_eq!(Services::parse(&[0; 240]), Some(Services::default()));
    }
}
