//! Identification, host placement and DSP power of a virtual BCSP peripheral.
//! BlueZ 5.66 tools/parser/csr.c and 5.44 tools/csr.h name the registers.
//! This device has no persistent controller storage, hardware or user data.

const ANALOG_REVISION: u16 = 0x2836;
const BUILD_ID: u16 = 0x2819;
const CHIP_VERSION: u16 = 0x281a;
// The only supported hardware layout query. One word, default store.
// BlueZ 5.44 tools/csr.h calls the boolean ONCHIP_HCI_CLIENT.
const ONCHIP_QUERY: [u8; 6] = [0xcc, 3, 1, 0, 0, 0];
const VIRTUAL_CHIP_VERSION: u16 = 1;
const VIRTUAL_REVISION: u16 = 1;
const VIRTUAL_BUILD: u16 = 1;

pub fn name(data: &[u8]) -> Option<&'static str> {
    if data.len() != 18 || data[2..4] != [9, 0] {
        return None;
    }
    match u16::from_le_bytes([data[6], data[7]]) {
        ANALOG_REVISION => Some("revision"),
        BUILD_ID => Some("build"),
        CHIP_VERSION => Some("chip"),
        0x7003 if data[10..16] == ONCHIP_QUERY => Some("host"),
        0x487e if data[..2] == [1, 0] => Some("dsp"),
        _ => None,
    }
}

// This models the power register and change notification only. It has no
// samples, codecs or audio routes. DSPM sees the register response on 2
// and separately subscribes to power transitions on HQ (channel 3).
#[derive(Default)]
pub struct DspPower {
    enabled: bool,
    next: u16,
    pending: Option<u16>,
}

pub fn hq_power(data: &[u8]) -> bool {
    data.len() == 18 && data[2..4] == [9, 0] && data[6..10] == [4, 8, 0, 0]
}

impl DspPower {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn set(&mut self, request: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        if request.len() != 18
            || request[..4] != [2, 0, 9, 0]
            || request[6..10] != [0x7e, 0x48, 0, 0]
            || request[10] > 1
            || request[11] != 0
        {
            return None;
        }
        let mut response = vec![0; 18];
        response[0] = 1;
        response[2] = 9;
        response[4..8].copy_from_slice(&request[4..8]);
        response[10] = request[10];
        let enabled = request[10] != 0;
        if self.enabled == enabled {
            return Some((response, None));
        }
        self.enabled = enabled;
        let mut notice = vec![0; 18];
        notice[2] = 9;
        notice[4..6].copy_from_slice(&self.next.to_le_bytes());
        notice[6..8].copy_from_slice(&0x0804u16.to_le_bytes());
        notice[10] = u8::from(self.enabled);
        self.pending = Some(self.next);
        self.next = self.next.wrapping_add(1);
        Some((response, Some(notice)))
    }

    pub fn acknowledge(&mut self, data: &[u8]) -> bool {
        if !hq_power(data)
            || data[..2] != [1, 0]
            || self.pending != Some(u16::from_le_bytes([data[4], data[5]]))
        {
            return false;
        }
        self.pending = None;
        true
    }
}

pub fn read(request: &[u8]) -> Option<Vec<u8>> {
    name(request)?;
    if request[..2] != [0, 0] || request[8..10] != [0, 0] {
        return None;
    }
    // GET_RSP, nine 16-bit words. Echo only sequence and variable ID.
    let mut response = vec![0; 18];
    response[0] = 1;
    response[2] = 9;
    response[4..8].copy_from_slice(&request[4..8]);
    match u16::from_le_bytes([request[6], request[7]]) {
        ANALOG_REVISION => response[10..12].copy_from_slice(&VIRTUAL_REVISION.to_le_bytes()),
        BUILD_ID => response[10..12].copy_from_slice(&VIRTUAL_BUILD.to_le_bytes()),
        CHIP_VERSION => response[10..12].copy_from_slice(&VIRTUAL_CHIP_VERSION.to_le_bytes()),
        // The HCI client runs in the A14 guest. False at offset 16.
        0x7003 => response[10..16].copy_from_slice(&ONCHIP_QUERY),
        _ => return None,
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsp_power_changes_only_on_one_word_write_and_matches_hq_on_its_own_channel() {
        let mut dsp = DspPower::default();
        let mut req = [2, 0, 9, 0, 3, 0, 0x7e, 0x48, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        for i in [0, 1, 2, 3, 6, 7, 8, 9, 10, 11] {
            let mut bad = req;
            bad[i] ^= 2;
            assert!(dsp.set(&bad).is_none());
        }
        assert!(read(&req).is_none());
        for state in [1, 0, 1] {
            req[10] = state;
            let (response, change) = dsp.set(&req).unwrap();
            let mut event = change.unwrap();
            assert_eq!(name(&response), Some("dsp"));
            assert_eq!(response[4..8], req[4..8]);
            assert_eq!(event[10], state);
            assert!(dsp.set(&req).unwrap().1.is_none());
            assert!(!dsp.acknowledge(&response));
            assert!(!dsp.acknowledge(&event));
            event[0] = 1;
            event[4] ^= 1;
            assert!(!dsp.acknowledge(&event));
            event[4] ^= 1;
            assert!(dsp.acknowledge(&event));
            assert!(!dsp.acknowledge(&event));
        }
    }

    #[test]
    fn reads_only_the_three_version_words() {
        for selector in [ANALOG_REVISION, BUILD_ID, CHIP_VERSION] {
            let mut req = [0u8; 18];
            req[2] = 9;
            req[4..6].copy_from_slice(&[42, 35]);
            req[6..8].copy_from_slice(&selector.to_le_bytes());
            req[10..].fill(0xaa);
            let resp = read(&req).unwrap();
            assert_eq!(&resp[..4], &[1, 0, 9, 0]);
            assert_eq!(resp[4..8], req[4..8]);
            assert_eq!(&resp[8..12], &[0, 0, 1, 0]);
            assert_eq!(resp[12..], [0; 6]);
            for i in [0, 1, 2, 3, 6, 7, 8, 9] {
                let mut bad = req;
                bad[i] ^= 2;
                assert!(read(&bad).is_none());
            }
            for i in 0..req.len() {
                assert!(read(&req[..i]).is_none());
            }
        }
    }

    #[test]
    fn only_external_host_layout_is_exposed() {
        let req = [
            0, 0, 9, 0, 0x17, 0, 3, 0x70, 0, 0, 0xcc, 3, 1, 0, 0, 0, 0xff, 0xff,
        ];
        let response = read(&req).unwrap();
        assert_eq!(
            response,
            [1, 0, 9, 0, 0x17, 0, 3, 0x70, 0, 0, 0xcc, 3, 1, 0, 0, 0, 0, 0]
        );
        assert_eq!(name(&response), Some("host"));
        for i in [0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
            let mut bad = req;
            bad[i] ^= 2;
            assert!(read(&bad).is_none());
        }
    }
}
