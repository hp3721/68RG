//! One read-only SDP Service Search on a private, established L2CAP channel.
//! Bluetooth Core, Vol 3 Part B sections 4.1-4.5. The caller owns the channel,
//! reassembly, timeout and the one-outstanding-request limit across searches.
//! Each input or output is exactly one SDP PDU, without an L2CAP header.

use std::fmt;

// Four matches suffice for this presence check. A partial response must
// advance the count, bounding each search to four requests. Even with a
// full continuation field, every request and response fits a 48-byte MTU.
const MAX_RECORDS: u16 = 4;
const MAX_STATE: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    HandsFree,
    Iap2,
    CarPlay,
}

impl Service {
    pub(crate) fn element(self) -> &'static [u8] {
        // Handsfree is SIG Assigned Numbers 0x111E. The two vendor UUIDs
        // are tentative accessory/vehicle candidates from BlueZ issue 963.
        // A match says only that a record contains the requested UUID.
        // https://github.com/bluez/bluez/issues/963
        match self {
            Self::HandsFree => &[0x19, 0x11, 0x1e],
            Self::Iap2 => &[
                0x1c, 0, 0, 0, 0, 0xde, 0xca, 0xfa, 0xde, 0xde, 0xca, 0xde, 0xaf, 0xde, 0xca, 0xca,
                0xff,
            ],
            Self::CarPlay => &[
                0x1c, 0xd3, 0x1f, 0xbf, 0x50, 0x5d, 0x57, 0x27, 0x97, 0xa2, 0x40, 0x41, 0xcd, 0x48,
                0x43, 0x88, 0xec,
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Continue,
    /// Number returned within the requested limit. Only this variant gives
    /// a count, including the explicit no-match case Complete(0).
    Complete(u16),
    RemoteError(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    State,
    Length,
    Transaction,
    Response,
    Count,
    Continuation,
}

#[derive(Debug, PartialEq, Eq)]
enum Phase {
    Ready,
    Waiting,
    Done,
}

#[derive(PartialEq, Eq)]
pub struct Search {
    service: Service,
    phase: Phase,
    transaction: u16,
    total: Option<u16>,
    received: u16,
    continuation: Vec<u8>,
}

// Keep opaque server state out of any enclosing discovery diagnostics.
impl fmt::Debug for Search {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Search")
            .field("service", &self.service)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl Search {
    pub fn new(service: Service, first_transaction: u16) -> Self {
        Self {
            service,
            phase: Phase::Ready,
            transaction: first_transaction,
            total: None,
            received: 0,
            continuation: Vec::new(),
        }
    }

    /// Emit exactly one request initially and after each Continue.
    pub fn request(&mut self) -> Option<Vec<u8>> {
        if self.phase != Phase::Ready {
            return None;
        }
        self.phase = Phase::Waiting;
        let element = self.service.element();
        let len = 2 + element.len() + 2 + 1 + self.continuation.len();
        let mut request = Vec::with_capacity(5 + len);
        request.push(0x02);
        request.extend(self.transaction.to_be_bytes());
        request.extend((len as u16).to_be_bytes());
        request.extend([0x35, element.len() as u8]);
        request.extend_from_slice(element);
        request.extend(MAX_RECORDS.to_be_bytes());
        request.push(self.continuation.len() as u8);
        request.append(&mut self.continuation);
        Some(request)
    }

    /// A malformed or unexpected response ends this search with unknown
    /// availability. The caller should filter the L2CAP channel first.
    pub fn accept(&mut self, pdu: &[u8]) -> Result<Progress, Error> {
        if std::mem::replace(&mut self.phase, Phase::Done) != Phase::Waiting {
            return Err(Error::State);
        }
        let [id, a, b, hi, lo, params @ ..] = pdu else {
            return Err(Error::Length);
        };
        if u16::from_be_bytes([*a, *b]) != self.transaction {
            return Err(Error::Transaction);
        }
        if usize::from(u16::from_be_bytes([*hi, *lo])) != params.len() {
            return Err(Error::Length);
        }
        match id {
            0x01 => {
                return match params {
                    [0, code @ 1..=6] => Ok(Progress::RemoteError(u16::from(*code))),
                    _ => Err(Error::Response),
                };
            }
            0x03 => {}
            _ => return Err(Error::Response),
        }
        let [a, b, c, d, records @ ..] = params else {
            return Err(Error::Length);
        };
        let total = u16::from_be_bytes([*a, *b]);
        let current = u16::from_be_bytes([*c, *d]);
        if total > MAX_RECORDS
            || self.total.is_some_and(|old| old != total)
            || current > total.saturating_sub(self.received)
        {
            return Err(Error::Count);
        }

        // Check the space for all 32-bit handles without decoding or
        // retaining any of them. The remaining bytes must be exactly one
        // counted continuation field.
        let tail = records
            .get(4 * usize::from(current)..)
            .ok_or(Error::Length)?;
        let (length, state) = tail.split_first().ok_or(Error::Length)?;
        if state.len() > MAX_STATE || state.len() != usize::from(*length) {
            return Err(Error::Continuation);
        }
        self.received += current;
        if state.is_empty() {
            return if self.received == total {
                Ok(Progress::Complete(total))
            } else {
                Err(Error::Count)
            };
        }
        if current == 0 || self.received == total {
            return Err(Error::Continuation);
        }
        self.total = Some(total);
        self.continuation.extend_from_slice(state);
        self.transaction = self.transaction.wrapping_add(1);
        self.phase = Phase::Ready;
        Ok(Progress::Continue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pdu(id: u8, tid: u16, params: &[u8]) -> Vec<u8> {
        let mut bytes = vec![id];
        bytes.extend(tid.to_be_bytes());
        bytes.extend((params.len() as u16).to_be_bytes());
        bytes.extend_from_slice(params);
        bytes
    }

    fn page(tid: u16, total: u16, current: u16, state: &[u8]) -> Vec<u8> {
        let mut data = total.to_be_bytes().to_vec();
        data.extend(current.to_be_bytes());
        for index in 0..current {
            data.extend([0, 1, tid as u8, index as u8]);
        }
        data.push(state.len() as u8);
        data.extend_from_slice(state);
        pdu(3, tid, &data)
    }

    fn waiting() -> Search {
        let mut search = Search::new(Service::HandsFree, 0x1234);
        assert!(search.request().is_some());
        search
    }

    #[test]
    fn request_is_a_single_uuid_search_in_network_byte_order() {
        let mut baseline = Search::new(Service::HandsFree, 0x1234);
        assert_eq!(
            baseline.request().unwrap(),
            [2, 0x12, 0x34, 0, 8, 0x35, 3, 0x19, 0x11, 0x1e, 0, 4, 0]
        );
        for (service, uuid) in [
            (Service::Iap2, 0x00000000_deca_fade_deca_deafdecacaff_u128),
            (
                Service::CarPlay,
                0xd31fbf50_5d57_2797_a240_41cd484388ec_u128,
            ),
        ] {
            let req = Search::new(service, 0x1234).request().unwrap();
            assert_eq!(req[..8], [2, 0x12, 0x34, 0, 22, 0x35, 17, 0x1c]);
            assert_eq!(req[8..24], uuid.to_be_bytes());
            assert_eq!(req[24..], [0, 4, 0]);
        }
    }

    #[test]
    fn one_outstanding_transaction_and_explicit_zero_or_count() {
        for count in 0..=MAX_RECORDS {
            let mut search = waiting();
            assert!(search.request().is_none());
            let reply = page(0x1234, count, count, &[]);
            assert_eq!(search.accept(&reply), Ok(Progress::Complete(count)));
            assert!(search.request().is_none());
            assert_eq!(search.accept(&reply), Err(Error::State));
        }
        let mut early = Search::new(Service::HandsFree, 0);
        assert_eq!(early.accept(&page(0, 0, 0, &[])), Err(Error::State));
        assert!(early.request().is_none());
    }

    #[test]
    fn bounded_pages_reissue_the_same_search_with_new_tid_and_opaque_state() {
        let mut search = Search::new(Service::CarPlay, 0xfffe);
        let first = search.request().unwrap();
        for (i, &tid) in [0xfffe, 0xffff, 0].iter().enumerate() {
            let state = [200 + i as u8; MAX_STATE];
            assert_eq!(
                search.accept(&page(tid, 4, 1, &state)),
                Ok(Progress::Continue)
            );
            assert!(!format!("{search:?}").contains(&state[0].to_string()));
            let request = search.request().unwrap();
            assert_eq!(request.len(), 43);
            assert_eq!(request[0], 2);
            assert_eq!(request[1..3], tid.wrapping_add(1).to_be_bytes());
            assert_eq!(request[3..5], [0, 38]);
            assert_eq!(request[5..26], first[5..26]);
            assert_eq!(request[26], 16);
            assert_eq!(request[27..], state);
            assert!(search.request().is_none());
        }
        assert_eq!(
            search.accept(&page(1, 4, 1, &[])),
            Ok(Progress::Complete(4))
        );
        assert!(search.request().is_none());
    }

    #[test]
    fn stale_transaction_wrong_kind_and_duplicate_are_terminal() {
        for bad in [page(0x3412, 0, 0, &[]), pdu(1, 0x1235, &[0, 2])] {
            let mut search = waiting();
            assert_eq!(search.accept(&bad), Err(Error::Transaction));
            assert!(search.request().is_none());
        }
        for kind in [0, 2, 4, 5, 6, 7, 255] {
            assert_eq!(
                waiting().accept(&pdu(kind, 0x1234, &[0; 5])),
                Err(Error::Response)
            );
        }
        let mut search = waiting();
        let first = page(0x1234, 2, 1, &[7]);
        assert_eq!(search.accept(&first), Ok(Progress::Continue));
        assert!(search.request().is_some());
        assert_eq!(search.accept(&first), Err(Error::Transaction));
        assert!(search.request().is_none());
    }

    #[test]
    fn short_extra_or_inconsistent_parameters_are_rejected() {
        let good = page(0x1234, 2, 2, &[]);
        for n in 0..good.len() {
            assert_eq!(waiting().accept(&good[..n]), Err(Error::Length));
            if n >= 5 {
                let short = pdu(3, 0x1234, &good[5..n]);
                assert!(waiting().accept(&short).is_err());
            }
        }
        let mut trailing = good;
        trailing.push(0);
        assert_eq!(waiting().accept(&trailing), Err(Error::Length));
        let mut bad = page(0x1234, 2, 1, &[1, 2]);
        bad[13] = 1;
        assert_eq!(waiting().accept(&bad), Err(Error::Continuation));
    }

    #[test]
    fn rejects_invalid_count_and_nonadvancing_or_oversize_continuation() {
        for bad in [
            page(0x1234, 5, 1, &[1]),
            page(0x1234, 0, 1, &[]),
            page(0x1234, 2, 1, &[]),
            pdu(3, 0x1234, &[0, 2, 255, 255, 0]),
        ] {
            assert_eq!(waiting().accept(&bad), Err(Error::Count));
        }
        for bad in [
            page(0x1234, 2, 0, &[1]),
            page(0x1234, 1, 1, &[1]),
            page(0x1234, 2, 1, &[0; 17]),
        ] {
            assert_eq!(waiting().accept(&bad), Err(Error::Continuation));
        }
        for bad in [page(0x1235, 0, 0, &[]), page(0x1235, 2, 2, &[])] {
            let mut search = waiting();
            assert_eq!(
                search.accept(&page(0x1234, 2, 1, &[1])),
                Ok(Progress::Continue)
            );
            assert!(search.request().is_some());
            assert_eq!(search.accept(&bad), Err(Error::Count));
            assert!(search.request().is_none());
        }
    }

    #[test]
    fn remote_status_is_distinct_from_zero_matches() {
        for status in 1..=6 {
            let mut search = waiting();
            assert_eq!(
                search.accept(&pdu(1, 0x1234, &[0, status])),
                Ok(Progress::RemoteError(u16::from(status)))
            );
            assert!(search.request().is_none());
        }
        for malformed in [vec![], vec![0], vec![0, 0], vec![0, 7], vec![0, 1, 0]] {
            assert_eq!(
                waiting().accept(&pdu(1, 0x1234, &malformed)),
                Err(Error::Response)
            );
        }
    }
}
