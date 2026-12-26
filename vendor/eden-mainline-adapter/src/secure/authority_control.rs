//! Bounded routing envelope for signed authority messages on admitted control paths.
//!
//! The envelope handles framing and peer attribution. Passing these checks
//! never grants a vote, a lease, or a roster change.

use super::authority::{BALLOT_BYTES, LEASE_REQUEST_BYTES, LeaseRequest, MemberId};
use super::roster_limits::{MAX_CERTIFICATE_VOTES, MAX_ROOM_MEMBERS};

pub const HEADER_BYTES: usize = 8;
pub const PAYLOAD_MAX: usize = 512;
pub const REQUEST: u8 = 1;
pub const LEASE_VOTE: u8 = 2;
pub const LEASE_CERTIFICATE: u8 = 3;
pub const TRANSITION_PROPOSAL: u8 = 4;
pub const TRANSITION_VOTE: u8 = 5;
pub const TRANSITION_CERTIFICATE: u8 = 6;
pub const SUCCESSOR_ATTACHED: u8 = 7;
pub const PRIOR_COHORT: u8 = 8;
pub const REACHABILITY_COLLECTION: u8 = 9;
pub const REACHABILITY_REPORT: u8 = 10;
pub const PLANNED_PREPARE: u8 = 11;
pub const PLANNED_READY: u8 = 12;
pub const PLANNED_INSTALLED: u8 = 13;
pub const PLANNED_RETIRE: u8 = 14;
pub(super) const TRANSITION_INSTALLED: u8 = 15;
pub const PRIVATE_TRANSFER_VOTE: u8 = 16;
pub const PRIVATE_TRANSFER_CERTIFICATE: u8 = 17;
pub const PLANNED_ABORT: u8 = 18;
pub const PLANNED_REACHABILITY_COLLECTION: u8 = 19;
const MAGIC: &[u8; 4] = b"EDAE";

fn version(kind: u8) -> u8 {
    if kind < REACHABILITY_COLLECTION { 1 } else { 2 }
}
const REFERENCE_BYTES: usize = 32;
const VOTER_BYTES: usize = 48;

#[derive(Debug, PartialEq, Eq)]
pub struct Message<'a> {
    kind: u8,
    body: &'a [u8],
}

/// Framing only. The scoped decoder must still validate the body and sender.
pub(super) fn header_kind(wire: &[u8]) -> Option<u8> {
    if !(HEADER_BYTES..=PAYLOAD_MAX).contains(&wire.len())
        || &wire[..4] != MAGIC
        || wire[4] != version(wire[5])
        || wire[6..8] != [0; 2]
    {
        return None;
    }
    Some(wire[5])
}

impl<'a> Message<'a> {
    pub fn decode(wire: &'a [u8]) -> Option<Self> {
        let kind = header_kind(wire)?;
        let body = &wire[HEADER_BYTES..];
        valid_body(kind, body).then_some(Self { kind, body })
    }

    pub fn encode(kind: u8, body: &[u8], wire: &mut [u8]) -> Option<usize> {
        if !valid_body(kind, body) {
            return None;
        }
        let length = HEADER_BYTES + body.len();
        let wire = wire.get_mut(..length)?;
        wire[..4].copy_from_slice(MAGIC);
        wire[4] = version(kind);
        wire[5..8].copy_from_slice(&[kind, 0, 0]);
        wire[HEADER_BYTES..].copy_from_slice(body);
        Some(length)
    }

    pub fn kind(&self) -> u8 {
        self.kind
    }

    pub fn body(&self) -> &'a [u8] {
        self.body
    }

    /// A proposal or single ballot must arrive from its own signer. A
    /// certificate can contain other members' votes, but each still needs
    /// verification against the bound request and committed cohort.
    pub(super) fn matches_sender(
        &self, room: [u8; 16], sender: MemberId, sender_is_coordinator: bool,
    ) -> bool {
        match self.kind {
            PRIOR_COHORT | PRIVATE_TRANSFER_CERTIFICATE | PLANNED_ABORT => sender_is_coordinator,
            PLANNED_PREPARE | PLANNED_RETIRE => sender_is_coordinator && self.body[..16] == room,
            PLANNED_READY | PLANNED_INSTALLED | TRANSITION_INSTALLED => !sender_is_coordinator,
            REACHABILITY_COLLECTION | PLANNED_REACHABILITY_COLLECTION => sender_is_coordinator
                && super::reachability::Collection::decode(self.body).is_some_and(|scope| scope.room == room),
            REACHABILITY_REPORT => !sender_is_coordinator
                && super::reachability::Report::decode(self.body).is_some_and(|report| report.room() == room),
            REQUEST => LeaseRequest::decode(self.body)
                .is_some_and(|request| request.room == room && request.coordinator == sender),
            PRIVATE_TRANSFER_VOTE => !sender_is_coordinator
                && self.body[REFERENCE_BYTES..REFERENCE_BYTES + 16] == sender,
            LEASE_VOTE | TRANSITION_VOTE => {
                self.body[REFERENCE_BYTES..REFERENCE_BYTES + 16] == sender
            }
            _ => true,
        }
    }
}

pub fn lease_reference(request: &LeaseRequest) -> [u8; 32] {
    request.digest()
}

fn valid_body(kind: u8, body: &[u8]) -> bool {
    match kind {
        REQUEST => body.len() == LEASE_REQUEST_BYTES && LeaseRequest::decode(body).is_some(),
        LEASE_VOTE | TRANSITION_VOTE | PRIVATE_TRANSFER_VOTE => {
            body.len() == REFERENCE_BYTES + BALLOT_BYTES
                && body[REFERENCE_BYTES..REFERENCE_BYTES + 16] != [0; 16]
        }
        LEASE_CERTIFICATE | PRIVATE_TRANSFER_CERTIFICATE => certificate(body.get(REFERENCE_BYTES..)),
        TRANSITION_PROPOSAL | PRIOR_COHORT => cohort(body),
        TRANSITION_CERTIFICATE => {
            body.get(REFERENCE_BYTES).is_some_and(|cohort| *cohort <= 1)
                && certificate(body.get(REFERENCE_BYTES + 1..))
        }
        SUCCESSOR_ATTACHED | TRANSITION_INSTALLED => body.len() == REFERENCE_BYTES,
        REACHABILITY_COLLECTION | PLANNED_REACHABILITY_COLLECTION => super::reachability::Collection::decode(body).is_some(),
        REACHABILITY_REPORT => super::reachability::Report::decode(body).is_some(),
        PLANNED_PREPARE => body.len() == super::planned_handover::PREPARE_MESSAGE_BYTES,
        PLANNED_READY | PLANNED_INSTALLED => body.len() == 2 * REFERENCE_BYTES,
        PLANNED_RETIRE => body.len() == super::planned_handover::RETIREMENT_BYTES,
        PLANNED_ABORT => match body {
            [0, nonce @ ..] => nonce.len() == 16 && nonce != [0; 16],
            [1, digest @ ..] => digest.len() == REFERENCE_BYTES && digest != [0; REFERENCE_BYTES],
            _ => false,
        },
        _ => false,
    }
}

fn certificate(body: Option<&[u8]>) -> bool {
    let Some((&count, ballots)) = body.and_then(|body| body.split_first()) else {
        return false;
    };
    let count = usize::from(count);
    (1..=MAX_CERTIFICATE_VOTES).contains(&count)
        && ballots.len() == count * BALLOT_BYTES
        && ordered_members(ballots, BALLOT_BYTES)
}

fn cohort(body: &[u8]) -> bool {
    let Some((&count, voters)) = body.get(8..).and_then(|body| body.split_first()) else {
        return false;
    };
    let count = usize::from(count);
    body[..8] != [0; 8]
        && (1..=MAX_ROOM_MEMBERS).contains(&count)
        && voters.len() == count * VOTER_BYTES
        && ordered_members(voters, VOTER_BYTES)
}

fn ordered_members(records: &[u8], size: usize) -> bool {
    let mut previous = &[0; 16][..];
    for record in records.chunks_exact(size) {
        if &record[..16] <= previous {
            return false;
        }
        previous = &record[..16];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vote_reference_and_carrier_identity_are_checked() {
        let mut body = [7; REFERENCE_BYTES + BALLOT_BYTES];
        let mut out = [0; PAYLOAD_MAX];
        let len = Message::encode(LEASE_VOTE, &body, &mut out).unwrap();
        assert_eq!(&out[..8], b"EDAE\x01\x02\0\0");
        let message = Message::decode(&out[..len]).unwrap();
        assert_eq!(message.kind(), LEASE_VOTE);
        assert_eq!(message.body(), body);
        assert!(message.matches_sender([2; 16], [7; 16], false));
        assert!(!message.matches_sender([2; 16], [8; 16], false));
        assert!(Message::decode(&out[..len - 1]).is_none());
        assert!(Message::decode(&out[..len + 1]).is_none());
        out[7] = 1;
        assert!(Message::decode(&out[..len]).is_none());
        body[32..48].fill(0);
        assert!(Message::encode(LEASE_VOTE, &body, &mut out).is_none());
    }

    #[test]
    fn private_vote_requires_the_sender_and_only_the_chair_relays_a_certificate() {
        let mut output = [0; PAYLOAD_MAX];
        let vote = [1; REFERENCE_BYTES + BALLOT_BYTES];
        let len = Message::encode(PRIVATE_TRANSFER_VOTE, &vote, &mut output).unwrap();
        let message = Message::decode(&output[..len]).unwrap();
        assert!(message.matches_sender([2; 16], [1; 16], false));
        assert!(!message.matches_sender([2; 16], [1; 16], true));
        assert!(!message.matches_sender([2; 16], [2; 16], false));
        let certificate = [1; REFERENCE_BYTES + 1 + BALLOT_BYTES];
        let len = Message::encode(PRIVATE_TRANSFER_CERTIFICATE, &certificate, &mut output).unwrap();
        let message = Message::decode(&output[..len]).unwrap();
        assert!(!message.matches_sender([2; 16], [1; 16], false));
        assert!(message.matches_sender([2; 16], [1; 16], true));
    }

    #[test]
    fn joint_halves_and_proposed_voter_list_are_bounded() {
        let mut output = [0; PAYLOAD_MAX];
        let mut proposal = [0; 9 + MAX_ROOM_MEMBERS * VOTER_BYTES];
        proposal[7] = 4;
        proposal[8] = MAX_ROOM_MEMBERS as u8;
        for (index, row) in proposal[9..].as_chunks_mut::<VOTER_BYTES>().0.iter_mut().enumerate() {
            row[0] = index as u8 + 1;
        }
        assert_eq!(
            Message::encode(TRANSITION_PROPOSAL, &proposal, &mut output),
            Some(401)
        );
        assert_eq!(&output[..8], b"EDAE\x01\x04\0\0");
        assert_eq!(&output[8..401], &proposal);
        let mut certificate = [0; REFERENCE_BYTES + 2 + MAX_CERTIFICATE_VOTES * BALLOT_BYTES];
        certificate[REFERENCE_BYTES] = 1;
        certificate[REFERENCE_BYTES + 1] = 5;
        for (index, row) in certificate[34..].as_chunks_mut::<BALLOT_BYTES>().0.iter_mut().enumerate() {
            row[0] = index as u8 + 1;
        }
        assert_eq!(
            Message::encode(TRANSITION_CERTIFICATE, &certificate, &mut output),
            Some(442)
        );
        assert_eq!(&output[..8], b"EDAE\x01\x06\0\0");
        assert_eq!(&output[8..442], &certificate);
        certificate[114] = 1;
        assert!(Message::encode(TRANSITION_CERTIFICATE, &certificate, &mut output).is_none());
        certificate[114] = 2;
        certificate[32] = 2;
        assert!(Message::encode(TRANSITION_CERTIFICATE, &certificate, &mut output).is_none());
        proposal[8] = 9;
        assert!(Message::encode(TRANSITION_PROPOSAL, &proposal, &mut output).is_none());
    }

    #[test]
    fn planned_abort_is_v2_and_accepts_only_exact_nonzero_references() {
        let mut wire = [0; PAYLOAD_MAX];
        let mut collection = [2; 17];
        collection[0] = 0;
        let manifest = [1; 33];
        for body in [collection.as_slice(), manifest.as_slice()] {
            let len = Message::encode(PLANNED_ABORT, body, &mut wire).unwrap();
            assert_eq!(&wire[..HEADER_BYTES], b"EDAE\x02\x12\0\0");
            let message = Message::decode(&wire[..len]).unwrap();
            assert_eq!(message.kind(), PLANNED_ABORT);
            assert_eq!(message.body(), body);
            assert!(message.matches_sender([1; 16], [2; 16], true));
            assert!(!message.matches_sender([1; 16], [3; 16], false));
            assert!(Message::decode(&wire[..len - 1]).is_none());
            assert!(Message::decode(&wire[..len + 1]).is_none());
            wire[4] = 1;
            assert!(Message::decode(&wire[..len]).is_none());
        }
        assert!(Message::encode(PLANNED_ABORT, &[0; 17], &mut wire).is_none());
        let mut zero_manifest = [0; 33];
        zero_manifest[0] = 1;
        assert!(Message::encode(PLANNED_ABORT, &zero_manifest, &mut wire).is_none());
        assert!(Message::encode(PLANNED_ABORT, &[2; 33], &mut wire).is_none());
    }

    #[test]
    fn request_uses_its_signed_coordinator_and_room() {
        let request = LeaseRequest {
            room: [1; 16],
            roster: [2; 32],
            coordinator: [3; 16],
            term: 4,
            sequence: 5,
            nonce: [6; 16],
            candidate_signature: [7; 64],
        };
        let mut out = [0; PAYLOAD_MAX];
        let len = Message::encode(REQUEST, &request.encode(), &mut out).unwrap();
        let message = Message::decode(&out[..len]).unwrap();
        assert!(message.matches_sender([1; 16], [3; 16], false));
        assert!(!message.matches_sender([2; 16], [3; 16], false));
        assert!(!message.matches_sender([1; 16], [4; 16], false));
    }
}
