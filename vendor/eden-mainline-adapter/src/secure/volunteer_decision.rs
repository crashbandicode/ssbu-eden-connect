//! Outside decisions carry the ordinary EDMC under a per-visit exporter key.
//!
//! The relay gets a framing discriminator and ciphertext. The guest still
//! checks the original EDMC against the PAKE transcript before using it.

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::admission_wire::decision_permitted;
use super::control::GRANT_BYTES;

const DISCRIMINATOR: &[u8; 8] = b"EDVD\x01\0\0\0";
const PREFIX: usize = DISCRIMINATOR.len();
const TAG_START: usize = PREFIX + GRANT_BYTES;
const TAG_BYTES: usize = 16;
const LABEL: &[u8] = b"multi/v1/volunteer-decision/creator-to-guest";

pub(super) const WRAPPED_BYTES: usize = TAG_START + TAG_BYTES;
const _: () = assert!(WRAPPED_BYTES <= super::wire::PACKET_LEN);

pub(super) fn is_wrapped(wire: &[u8]) -> bool {
    wire.len() == WRAPPED_BYTES && wire.starts_with(DISCRIMINATOR)
}

#[derive(Clone, Copy)]
pub(super) struct Scope {
    nomination: u64,
    route: [u8; 16],
    readiness: [u8; 20],
}

impl Scope {
    pub(super) fn new(nomination: u64, route: [u8; 16], readiness: [u8; 20]) -> Option<Self> {
        (nomination != 0 && route != [0; 16] && readiness != [0; 20]).then_some(Self {
            nomination,
            route,
            readiness,
        })
    }

    fn key(self, exporter: &[u8; 32], label: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&self.readiness), exporter)
            .expand_multi_info(
                &[label, &self.route, &self.nomination.to_be_bytes()],
                &mut key[..],
            )
            .expect("fixed outside decision key length");
        key
    }

    /// The original decision is immutable for one confirmed visit. Retries
    /// seal only that cached decision, so every use of this key and nonce
    /// yields identical ciphertext.
    pub(super) fn seal(
        self,
        exporter: &[u8; 32],
        decision: &[u8; GRANT_BYTES],
    ) -> Option<[u8; WRAPPED_BYTES]> {
        self.seal_with_label(exporter, decision, LABEL)
    }

    fn seal_with_label(
        self,
        exporter: &[u8; 32],
        decision: &[u8; GRANT_BYTES],
        label: &[u8],
    ) -> Option<[u8; WRAPPED_BYTES]> {
        if !decision_permitted(decision) {
            return None;
        }
        let mut wire = [0; WRAPPED_BYTES];
        wire[..PREFIX].copy_from_slice(DISCRIMINATOR);
        let key = self.key(exporter, label);
        let mut plain = Zeroizing::new(*decision);
        let tag = ChaCha20Poly1305::new((&*key).into())
            .encrypt_inout_detached(&Nonce::default(), DISCRIMINATOR, (&mut plain[..]).into())
            .ok()?;
        wire[PREFIX..TAG_START].copy_from_slice(&plain[..]);
        wire[TAG_START..].copy_from_slice(&tag);
        Some(wire)
    }
}

/// One receiver latch per outside guest visit. Invalid frames leave it unused.
#[derive(Default)]
pub(super) struct Open {
    used: bool,
}

impl Open {
    pub(super) fn open(
        &mut self,
        scope: Scope,
        exporter: &[u8; 32],
        wire: &[u8],
    ) -> Option<Zeroizing<[u8; GRANT_BYTES]>> {
        if self.used || !is_wrapped(wire) {
            return None;
        }
        let key = scope.key(exporter, LABEL);
        let decision: [u8; GRANT_BYTES] = wire[PREFIX..TAG_START].try_into().ok()?;
        let mut plain = Zeroizing::new(decision);
        ChaCha20Poly1305::new((&*key).into())
            .decrypt_inout_detached(
                &Nonce::default(),
                DISCRIMINATOR,
                (&mut plain[..]).into(),
                &Tag::try_from(&wire[TAG_START..]).ok()?,
            )
            .ok()?;
        if !decision_permitted(&plain[..]) {
            return None;
        }
        self.used = true;
        Some(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::admission_wire::{
        Datagram, Flight, FlightDirection, Header, Kind, EDRA_HEADER_BYTES, EDRA_TAIL_BYTES,
        FLIGHT_BODY_MAX,
    };
    use crate::secure::control::{self, Decision, Grant, TransferPolicy};

    const EXPORTER: [u8; 32] = [0x21; 32];
    const TRANSCRIPT: [u8; 32] = [0x56; 32];
    const ROOM: [u8; 16] = [0x78; 16];
    const TERM: u64 = 0x4f00_ad45_c3da_05ef;
    const ROUTE: [u8; 16] = [0x13; 16];
    const NOMINATION: u64 = 37;
    const READINESS: [u8; 20] = [0x34; 20];

    fn decision() -> [u8; GRANT_BYTES] {
        control::seal(
            Grant {
                room: ROOM,
                member: [0x9a; 16],
                coordinator_generation: TERM,
                roster_generation: 3,
                capacity: 4,
                transfer_policy: TransferPolicy::Strict,
            },
            &EXPORTER,
            &TRANSCRIPT,
        )
        .0
    }

    #[test]
    fn wrapped_decision_hides_room_and_term_without_changing_the_member_flight() {
        let original = decision();
        assert_eq!(&original[8..24], &ROOM);
        assert_eq!(&original[24..32], &TERM.to_be_bytes());
        let scope = Scope::new(NOMINATION, ROUTE, READINESS).unwrap();
        let sealed = scope.seal(&EXPORTER, &original).unwrap();
        assert_eq!(sealed.len(), 123);
        let direction = FlightDirection::CreatorToGuest;
        let mut packet = [0; EDRA_HEADER_BYTES + WRAPPED_BYTES + EDRA_TAIL_BYTES];
        let header = Header {
            kind: Kind::Flight,
            route: ROUTE,
            sequence: 0,
            nomination: NOMINATION,
            cookie: [0; 8],
        };
        packet[..EDRA_HEADER_BYTES].copy_from_slice(&header.encode().unwrap());
        packet[EDRA_HEADER_BYTES..EDRA_HEADER_BYTES + WRAPPED_BYTES].copy_from_slice(&sealed);
        assert!(!packet.windows(ROOM.len()).any(|bytes| bytes == ROOM));
        assert!(!packet.windows(8).any(|bytes| bytes == TERM.to_be_bytes()));
        let visible = Datagram::decode_volunteer(&packet).unwrap();
        assert_eq!(visible.body, &sealed);
        assert!(Datagram::decode(&packet).is_none());

        let mut buffer = [0; FLIGHT_BODY_MAX];
        assert!(Flight::encode(NOMINATION, ROUTE, direction, &sealed, None, &mut buffer).is_none());
        assert!(Flight::encode_volunteer(
            NOMINATION,
            ROUTE,
            direction,
            &original,
            None,
            &mut buffer
        )
        .is_none());
        let member_len =
            Flight::encode(NOMINATION, ROUTE, direction, &original, None, &mut buffer).unwrap();
        let member = Flight::decode(&buffer[..member_len], direction).unwrap();
        assert_eq!(member.inner(), &original);
        assert!(Flight::decode_volunteer(&buffer[..member_len], direction).is_none());
        let len =
            Flight::encode_volunteer(NOMINATION, ROUTE, direction, &sealed, None, &mut buffer)
                .unwrap();
        assert!(Flight::decode(&buffer[..len], direction).is_none());
        let flight = Flight::decode_volunteer(&buffer[..len], direction).unwrap();
        assert!(
            Flight::decode_volunteer(&buffer[..len], FlightDirection::GuestToCreator).is_none()
        );
        let decoded = Open::default()
            .open(scope, &EXPORTER, flight.inner())
            .unwrap();
        assert_eq!(*decoded, original);
        assert!(
            matches!(control::open(&decoded[..], &EXPORTER, &TRANSCRIPT, 4),
            Some(Decision::Grant(grant, _)) if grant.room == ROOM && grant.coordinator_generation == TERM)
        );
        assert!(control::open(&decoded[..], &EXPORTER, &[0x42; 32], 4).is_none());
    }

    #[test]
    fn rejects_wrong_label_truncation_scope_and_replay_without_an_output() {
        let original = decision();
        let scope = Scope::new(NOMINATION, ROUTE, READINESS).unwrap();
        let wrapped = scope.seal(&EXPORTER, &original).unwrap();
        let wrong_label = scope
            .seal_with_label(&EXPORTER, &original, b"multi/v1/other")
            .unwrap();
        let mut latch = Open::default();
        for invalid in [&wrong_label[..], &wrapped[..WRAPPED_BYTES - 1]] {
            assert!(latch.open(scope, &EXPORTER, invalid).is_none());
        }
        for other in [
            Scope::new(NOMINATION + 1, ROUTE, READINESS).unwrap(),
            Scope::new(NOMINATION, [0x22; 16], READINESS).unwrap(),
            Scope::new(NOMINATION, ROUTE, [0x22; 20]).unwrap(),
        ] {
            assert!(latch.open(other, &EXPORTER, &wrapped).is_none());
        }
        assert!(latch.open(scope, &[0x54; 32], &wrapped).is_none());
        assert_eq!(*latch.open(scope, &EXPORTER, &wrapped).unwrap(), original);
        assert!(latch.open(scope, &EXPORTER, &wrapped).is_none());
    }

    #[test]
    fn selector_is_outside_only_and_has_one_exact_shape() {
        let header = Header {
            kind: Kind::Selector,
            route: ROUTE,
            sequence: 0,
            nomination: 0,
            cookie: [0; 8],
        };
        // Ruling 1407: the id asked for, then the creator's endpoint.
        let mut packet = [0; EDRA_HEADER_BYTES + 26 + EDRA_TAIL_BYTES];
        packet[..EDRA_HEADER_BYTES].copy_from_slice(&header.encode().unwrap());
        packet[EDRA_HEADER_BYTES..EDRA_HEADER_BYTES + 20].copy_from_slice(&READINESS);
        let decoded = Datagram::decode_volunteer(&packet).unwrap();
        assert_eq!(decoded.header, header);
        assert_eq!(&decoded.body[..20], &READINESS);
        assert!(Datagram::decode(&packet).is_none());
        assert!(Datagram::decode_volunteer(&packet[..packet.len() - 1]).is_none());
        let tail = packet.len() - 1;
        packet[tail] = 1;
        assert!(Datagram::decode_volunteer(&packet).is_none());
        packet[tail] = 0;
        packet[EDRA_HEADER_BYTES..EDRA_HEADER_BYTES + 20].fill(0);
        assert!(Datagram::decode_volunteer(&packet).is_none());
        assert!(Header {
            nomination: NOMINATION,
            ..header
        }
        .encode()
        .is_none());
    }
}
