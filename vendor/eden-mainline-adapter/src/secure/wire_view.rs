//! Clear-header inspection for demultiplexing. Fields remain untrusted
//! until the corresponding scoped opener authenticates the frame.

use super::{
    admission_wire, authority_control, member_control as member, pair_session as pair,
    pairs::{self, Flight},
    relay,
};

pub use super::pair_session::{PAIR_OVERHEAD, PAIR_PAYLOAD_MAX, STREAM_PAYLOAD_MAX};
pub use super::pairs::PROBE_LEN;
pub use super::relay::{MAX_FRAME as RELAY_FRAME_MAX, MAX_INNER as RELAY_INNER_MAX};
pub use super::shadow_control::SHADOW_FRAME_BYTES;

pub const DIRECT_WINDOW: usize = super::pair_delivery::DIRECT_WINDOW;
pub const STEADY_WINDOW_MS: u64 = super::recovery::STEADY_WINDOW_MS;
pub const PLANNED_TRANSFER_MS: u64 = super::driver::PLANNED_TRANSFER_MS;
pub const MAX_SHADOW_PAIRS: usize = super::pair_handover::MAX_SHADOW_PAIRS;
const SHADOW_INSTALLED_KIND: u8 =
    member::SHADOW_READY_KIND + super::shadow_control::ShadowPhase::Installed as u8;
pub const DRAIN_FRAME_BYTES: usize = PAIR_OVERHEAD + pair::ACK_BYTES;
// The ordered replacement carrier prepends a kind byte.
pub const CARRIED_FRAME_BYTES: usize = 1 + if SHADOW_FRAME_BYTES > DRAIN_FRAME_BYTES {
    SHADOW_FRAME_BYTES
} else {
    DRAIN_FRAME_BYTES
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PairKind {
    Data = pair::DATA,
    Offer = pair::OFFER,
    Accept = pair::ACCEPT,
    Fallback = pair::FALLBACK,
    DeliveryAck = pair::DELIVERY_ACK,
    Authority = pair::AUTHORITY,
    DrainBoundary = pair::DRAIN_BOUNDARY,
    DrainAck = pair::DRAIN_ACK,
    Stream = pair::STREAM,
}

impl PairKind {
    fn from_wire(value: u8) -> Option<Self> {
        match value {
            pair::DATA => Some(Self::Data),
            pair::OFFER => Some(Self::Offer),
            pair::ACCEPT => Some(Self::Accept),
            pair::FALLBACK => Some(Self::Fallback),
            pair::DELIVERY_ACK => Some(Self::DeliveryAck),
            pair::AUTHORITY => Some(Self::Authority),
            pair::DRAIN_BOUNDARY => Some(Self::DrainBoundary),
            pair::DRAIN_ACK => Some(Self::DrainAck),
            pair::STREAM => Some(Self::Stream),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MemberKind {
    Introduction = member::INTRO_KIND,
    Roster = member::ROSTER_KIND,
    Migration = member::MIGRATION_KIND,
    Addresses = member::ADDRESSES_KIND,
    VoterKey = member::VOTER_KEY_KIND,
    VoterRoster = member::VOTER_ROSTER_KIND,
    Authority = member::AUTHORITY_KIND,
    ShadowReady = member::SHADOW_READY_KIND,
    ShadowInstalled = SHADOW_INSTALLED_KIND,
    PlannedVoterRoster = member::PLANNED_VOTER_ROSTER_KIND,
    Certification = member::CERTIFICATION_KIND,
    RelayIntent = member::RELAY_INTENT_KIND,
    RelayConsent = member::RELAY_CONSENT_KIND,
    RelayGrant = member::RELAY_ROUTE_KIND,
    RouteReport = relay::ROUTE_REPORT_KIND,
    RelayRelease = relay::RELAY_RELEASE_KIND,
    RelayReturn = relay::RELAY_RETURN_KIND,
    AdmissionNomination = admission_wire::NOMINATION_KIND,
    AdmissionFlight = admission_wire::FLIGHT_KIND,
    AdmissionRoute = admission_wire::ROUTE_KIND,
}

impl MemberKind {
    fn from_wire(value: u8) -> Option<Self> {
        match value {
            member::INTRO_KIND => Some(Self::Introduction),
            member::ROSTER_KIND => Some(Self::Roster),
            member::MIGRATION_KIND => Some(Self::Migration),
            member::ADDRESSES_KIND => Some(Self::Addresses),
            member::VOTER_KEY_KIND => Some(Self::VoterKey),
            member::VOTER_ROSTER_KIND => Some(Self::VoterRoster),
            member::AUTHORITY_KIND => Some(Self::Authority),
            member::SHADOW_READY_KIND => Some(Self::ShadowReady),
            SHADOW_INSTALLED_KIND => Some(Self::ShadowInstalled),
            member::PLANNED_VOTER_ROSTER_KIND => Some(Self::PlannedVoterRoster),
            member::CERTIFICATION_KIND => Some(Self::Certification),
            member::RELAY_INTENT_KIND => Some(Self::RelayIntent),
            member::RELAY_CONSENT_KIND => Some(Self::RelayConsent),
            member::RELAY_ROUTE_KIND => Some(Self::RelayGrant),
            relay::ROUTE_REPORT_KIND => Some(Self::RouteReport),
            relay::RELAY_RELEASE_KIND => Some(Self::RelayRelease),
            relay::RELAY_RETURN_KIND => Some(Self::RelayReturn),
            admission_wire::NOMINATION_KIND => Some(Self::AdmissionNomination),
            admission_wire::FLIGHT_KIND => Some(Self::AdmissionFlight),
            admission_wire::ROUTE_KIND => Some(Self::AdmissionRoute),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AuthorityKind {
    Request = authority_control::REQUEST,
    LeaseVote = authority_control::LEASE_VOTE,
    LeaseCertificate = authority_control::LEASE_CERTIFICATE,
    TransitionProposal = authority_control::TRANSITION_PROPOSAL,
    TransitionVote = authority_control::TRANSITION_VOTE,
    TransitionCertificate = authority_control::TRANSITION_CERTIFICATE,
    SuccessorAttached = authority_control::SUCCESSOR_ATTACHED,
    PriorCohort = authority_control::PRIOR_COHORT,
    ReachabilityCollection = authority_control::REACHABILITY_COLLECTION,
    ReachabilityReport = authority_control::REACHABILITY_REPORT,
    PlannedPrepare = authority_control::PLANNED_PREPARE,
    PlannedReady = authority_control::PLANNED_READY,
    PlannedInstalled = authority_control::PLANNED_INSTALLED,
    PlannedRetire = authority_control::PLANNED_RETIRE,
    TransitionInstalled = authority_control::TRANSITION_INSTALLED,
    PrivateTransferVote = authority_control::PRIVATE_TRANSFER_VOTE,
    PrivateTransferCertificate = authority_control::PRIVATE_TRANSFER_CERTIFICATE,
    PlannedAbort = authority_control::PLANNED_ABORT,
    PlannedReachabilityCollection = authority_control::PLANNED_REACHABILITY_COLLECTION,
}

impl AuthorityKind {
    fn from_wire(value: u8) -> Option<Self> {
        match value {
            authority_control::REQUEST => Some(Self::Request),
            authority_control::LEASE_VOTE => Some(Self::LeaseVote),
            authority_control::LEASE_CERTIFICATE => Some(Self::LeaseCertificate),
            authority_control::TRANSITION_PROPOSAL => Some(Self::TransitionProposal),
            authority_control::TRANSITION_VOTE => Some(Self::TransitionVote),
            authority_control::TRANSITION_CERTIFICATE => Some(Self::TransitionCertificate),
            authority_control::SUCCESSOR_ATTACHED => Some(Self::SuccessorAttached),
            authority_control::PRIOR_COHORT => Some(Self::PriorCohort),
            authority_control::REACHABILITY_COLLECTION => Some(Self::ReachabilityCollection),
            authority_control::REACHABILITY_REPORT => Some(Self::ReachabilityReport),
            authority_control::PLANNED_PREPARE => Some(Self::PlannedPrepare),
            authority_control::PLANNED_READY => Some(Self::PlannedReady),
            authority_control::PLANNED_INSTALLED => Some(Self::PlannedInstalled),
            authority_control::PLANNED_RETIRE => Some(Self::PlannedRetire),
            authority_control::TRANSITION_INSTALLED => Some(Self::TransitionInstalled),
            authority_control::PRIVATE_TRANSFER_VOTE => Some(Self::PrivateTransferVote),
            authority_control::PRIVATE_TRANSFER_CERTIFICATE => {
                Some(Self::PrivateTransferCertificate)
            }
            authority_control::PLANNED_ABORT => Some(Self::PlannedAbort),
            authority_control::PLANNED_REACHABILITY_COLLECTION => Some(Self::PlannedReachabilityCollection),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PairFrame<'a> {
    pub kind: PairKind,
    pub pair: &'a [u8; 16],
    /// Sequence in this kind's sequence space.
    pub sequence: u64,
    pub term: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameView<'a> {
    Probe(Flight),
    Recovery(Flight),
    HandoverReachability { flight: Flight, pair: &'a [u8; 16], term: u64 },
    Pair(PairFrame<'a>),
    Member(MemberKind),
    Authority(AuthorityKind),
    Relay(relay::FrameClass),
    Admission(u8),
}

/// Inspect the existing wire family without allocation. A recognised header
/// is only a routing hint, including fields such as pair and sequence.
pub fn classify(wire: &[u8]) -> Option<FrameView<'_>> {
    let prefix: &[u8; 5] = wire.get(..5)?.try_into().ok()?;
    let kind = *wire.get(5)?;
    match prefix {
        pairs::PROBE_MAGIC | pairs::RECOVERY_MAGIC if wire.len() == PROBE_LEN => {
            let flight = match kind {
                n if n == Flight::Probe as u8 => Flight::Probe,
                n if n == Flight::Answer as u8 => Flight::Answer,
                n if n == Flight::Confirm as u8 => Flight::Confirm,
                n if n == Flight::Confirmed as u8 => Flight::Confirmed,
                _ => return None,
            };
            if prefix == pairs::PROBE_MAGIC {
                Some(FrameView::Probe(flight))
            } else {
                Some(FrameView::Recovery(flight))
            }
        }
        pairs::REACHABILITY_MAGIC if wire.len() == PROBE_LEN => {
            let flight = match kind {
                n if n == Flight::Probe as u8 => Flight::Probe,
                n if n == Flight::Answer as u8 => Flight::Answer,
                _ => return None,
            };
            Some(FrameView::HandoverReachability {
                flight,
                pair: wire[24..40].try_into().ok()?,
                term: u64::from_be_bytes(wire[40..48].try_into().ok()?),
            })
        }
        pair::CURRENT
            if (PAIR_OVERHEAD + 1..=PAIR_OVERHEAD + PAIR_PAYLOAD_MAX).contains(&wire.len()) =>
        {
            Some(FrameView::Pair(PairFrame {
                kind: PairKind::from_wire(kind)?,
                pair: wire[8..24].try_into().ok()?,
                sequence: u64::from_be_bytes(wire[24..32].try_into().ok()?),
                term: u64::from_be_bytes(wire[32..40].try_into().ok()?),
            }))
        }
        member::CONTROL_MAGIC
            if (member::CONTROL_OVERHEAD
                ..=member::CONTROL_OVERHEAD + member::CONTROL_PAYLOAD_MAX)
                .contains(&wire.len()) =>
        {
            MemberKind::from_wire(kind).map(FrameView::Member)
        }
        // This reserves the EDRA prefix even for a malformed body. Only the
        // dedicated opener may consume a packet or authenticate a scope.
        admission_wire::EDRA_MAGIC => Some(FrameView::Admission(kind)),
        _ if relay::is_frame(wire) => {
            relay::FrameClass::decode(kind).map(FrameView::Relay)
        }
        _ => AuthorityKind::from_wire(authority_control::header_kind(wire)?)
            .map(FrameView::Authority),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_wire_values() {
        assert_eq!(
            [
                DIRECT_WINDOW,
                STEADY_WINDOW_MS as usize,
                PLANNED_TRANSFER_MS as usize,
                MAX_SHADOW_PAIRS,
                PAIR_OVERHEAD,
                PAIR_PAYLOAD_MAX,
                PROBE_LEN,
                DRAIN_FRAME_BYTES,
                SHADOW_FRAME_BYTES,
                CARRIED_FRAME_BYTES,
                RELAY_INNER_MAX,
                RELAY_FRAME_MAX
            ],
            [8, 60_000, 20_000, 7, 56, 1024, 120, 64, 96, 97, 1080, 1144],
        );
        assert_eq!(
            [
                PairKind::Data as u8,
                PairKind::Offer as u8,
                PairKind::Accept as u8,
                PairKind::Fallback as u8,
                PairKind::DeliveryAck as u8,
                PairKind::Authority as u8,
                PairKind::DrainBoundary as u8,
                PairKind::DrainAck as u8,
                PairKind::Stream as u8
            ],
            [1, 2, 3, 4, 5, 6, 7, 8, 9],
        );
        assert_eq!(MemberKind::RelayGrant as u8, 14);
        assert_eq!(MemberKind::RouteReport as u8, 15);
        assert_eq!(MemberKind::RelayRelease as u8, 16);
        assert_eq!(AuthorityKind::PlannedAbort as u8, 18);
    }

    #[test]
    fn reads_clear_fields_with_bounds_and_distinct_families() {
        let mut pair = [0; DRAIN_FRAME_BYTES];
        pair[..6].copy_from_slice(b"EDMT\x02\x07");
        pair[8..24].fill(0x2a);
        pair[24..32].copy_from_slice(&257u64.to_be_bytes());
        pair[32..40].copy_from_slice(&3u64.to_be_bytes());
        assert_eq!(
            classify(&pair),
            Some(FrameView::Pair(PairFrame {
                kind: PairKind::DrainBoundary,
                pair: &[0x2a; 16],
                sequence: 257,
                term: 3,
            }))
        );
        assert_eq!(classify(&pair[..PAIR_OVERHEAD]), None);
        pair[5] = u8::MAX;
        assert_eq!(classify(&pair), None);

        let mut probe = [0; PROBE_LEN];
        probe[..6].copy_from_slice(b"EDMP\x01\x02");
        assert_eq!(classify(&probe), Some(FrameView::Probe(Flight::Answer)));
        probe[4] = 2;
        assert_eq!(classify(&probe), Some(FrameView::Recovery(Flight::Answer)));
        assert_eq!(classify(&probe[..PROBE_LEN - 1]), None);

        let mut member = [0; relay::RELAY_RELEASE_BYTES];
        member[..6].copy_from_slice(b"EDMI\x01\x10");
        assert_eq!(
            classify(&member),
            Some(FrameView::Member(MemberKind::RelayRelease))
        );
        let mut shadow = [0; SHADOW_FRAME_BYTES];
        shadow[..6].copy_from_slice(b"EDMI\x01\x09");
        assert_eq!(
            classify(&shadow),
            Some(FrameView::Member(MemberKind::ShadowInstalled))
        );
        member[5] = u8::MAX;
        assert_eq!(classify(&member), None);

        let mut envelope = [0; RELAY_FRAME_MAX];
        envelope[..6].copy_from_slice(b"EDMR\x01\x02");
        assert_eq!(
            classify(&envelope),
            Some(FrameView::Relay(relay::FrameClass::Control))
        );
        assert_eq!(classify(&envelope[..64]), None);

        let mut authority = [0; authority_control::PAYLOAD_MAX];
        let size = authority_control::Message::encode(
            authority_control::PLANNED_ABORT,
            &[1; 33],
            &mut authority,
        )
        .unwrap();
        assert_eq!(
            classify(&authority[..size]),
            Some(FrameView::Authority(AuthorityKind::PlannedAbort))
        );
        // Body validity belongs to the scoped decoder, not the routing hint.
        authority[authority_control::HEADER_BYTES] = u8::MAX;
        assert!(authority_control::Message::decode(&authority[..size]).is_none());
        assert_eq!(
            classify(&authority[..size]),
            Some(FrameView::Authority(AuthorityKind::PlannedAbort))
        );
        assert_eq!(
            classify(&authority[..authority_control::HEADER_BYTES - 1]),
            None
        );
        authority[4] = 1;
        assert_eq!(classify(&authority[..size]), None);
    }
}
