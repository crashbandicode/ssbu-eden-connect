//! Batch 2 (DESIGN-paths.md rev 4, Ruling 1366): the undisputed state of a session kept across
//! paths. Pure state with no sockets: derived seat keys and their wipe, the clear/sealed latch,
//! path numbers that are never installed twice and the seat hold. The
//! callers are wired in later steps; until then the module is exercised by its tests only.
#![allow(dead_code)] // wired by the next batch 2 steps

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// DESIGN §4: the minimum a seat is kept without a path (operator, 10 s).
pub(crate) const SEAT_HOLD_MS: u64 = 10_000;
/// DESIGN §8 row 5b: the hard ceiling, today's own maximum (ENet's 30 s peer timeout).
pub(crate) const SEAT_HOLD_CEILING_MS: u64 = 30_000;
/// Path numbers one session may ever install (resource bound; a session needing more ends).
const PATHS_PER_SESSION_MAX: usize = 256;

type Key = Zeroizing<[u8; 32]>;

/// The keys a seat keeps for path changes (§8 row 2d): each derived with its own label and
/// direction from the join's session key, which itself is not kept. Holders: the creator and the
/// seat only (row 3). Wiped on drop and by `wipe`.
pub(crate) struct SeatKeys {
    seal_to_seat: Key,
    seal_to_creator: Key,
    resume: Key,
    /// Path numbers, cookies and challenges (reader 22:15Z point 2: never the seal key).
    path: Key,
    /// Hop roots of rebound scopes (§12, reader: a key of its own, never the seal or path key).
    hop: Key,
    /// Ruling 1407: where this seat's own volunteer pick announces itself (a label of its own, never a key).
    want: [u8; 20],
    wiped: bool,
}

impl SeatKeys {
    /// Derive from the join's session key. `room` and the grant's `member` id bind the keys to this
    /// seat; both ends hold both (the seat does not know its seat number).
    pub(crate) fn derive(root: &[u8; 32], room: &[u8; 16], member: &[u8; 16]) -> Self {
        let derive = |label: &[u8]| -> Key {
            let mut key = Zeroizing::new([0; 32]);
            Hkdf::<Sha256>::new(Some(room), root)
                .expand_multi_info(&[b"multi/v1/seat-session/", label, b"/", member], &mut key[..])
                .expect("32 bytes is a valid HKDF-SHA256 output");
            key
        };
        Self {
            seal_to_seat: derive(b"seat seal c>s"),
            seal_to_creator: derive(b"seat seal s>c"),
            resume: derive(b"resume"),
            path: derive(b"path"),
            hop: derive(b"hop"),
            want: derive(b"volunteer want")[..20].try_into().expect("20 of 32 bytes"),
            wiped: false,
        }
    }

    /// Ruling 1407: the id this seat's volunteer pick is announced under, the same at the seat and the creator.
    pub(crate) fn want(&self) -> [u8; 20] {
        self.want
    }

    /// The key sealing toward the seat (creator → seat), or None once wiped.
    pub(crate) fn to_seat(&self) -> Option<&[u8; 32]> {
        (!self.wiped).then_some(&*self.seal_to_seat)
    }

    /// The key sealing toward the creator (seat → creator), or None once wiped.
    pub(crate) fn to_creator(&self) -> Option<&[u8; 32]> {
        (!self.wiped).then_some(&*self.seal_to_creator)
    }

    /// The resume-proof key, or None once wiped.
    pub(crate) fn resume(&self) -> Option<&[u8; 32]> {
        (!self.wiped).then_some(&*self.resume)
    }

    /// The key for path numbers, cookies and challenges, or None once wiped.
    pub(crate) fn path(&self) -> Option<&[u8; 32]> {
        (!self.wiped).then_some(&*self.path)
    }

    /// The key for the hop roots of rebound scopes, or None once wiped.
    pub(crate) fn hop(&self) -> Option<&[u8; 32]> {
        (!self.wiped).then_some(&*self.hop)
    }

    /// Wipe at once (Leave, any authoritative end, hold end, room end: §8 rows 1d and 3).
    pub(crate) fn wipe(&mut self) {
        self.seal_to_seat.zeroize();
        self.seal_to_creator.zeroize();
        self.resume.zeroize();
        self.path.zeroize();
        self.hop.zeroize();
        self.wiped = true;
    }

    pub(crate) fn wiped(&self) -> bool {
        self.wiped
    }
}

/// §8 row 2a: once a sealed datagram of a seat was accepted, no clear one is accepted again.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealLatch {
    sealed: bool,
}

impl SealLatch {
    /// Record an accepted sealed datagram; the latch never opens again.
    pub(crate) fn sealed_accepted(&mut self) {
        self.sealed = true;
    }

    /// Whether a clear datagram of this seat may still be accepted.
    pub(crate) fn accepts_clear(&self) -> bool {
        !self.sealed
    }
}

/// §8 row 2b: a session's path numbers (random 128-bit scope nonces) are never installed twice.
#[derive(Default)]
pub(crate) struct PathNumbers {
    installed: Vec<[u8; 16]>,
}

impl PathNumbers {
    /// Whether `nonce` may be installed now: never the zero nonce, never one installed before in
    /// this session, never more than the session's bound. Records it when allowed.
    pub(crate) fn install(&mut self, nonce: [u8; 16]) -> bool {
        if nonce == [0; 16] || self.installed.contains(&nonce) || self.installed.len() >= PATHS_PER_SESSION_MAX {
            return false;
        }
        self.installed.push(nonce);
        true
    }
}

/// The seat hold (§4, §8 row 5b): kept at least `SEAT_HOLD_MS` without a path; after that it ends
/// only once its transport ended it; never longer than `SEAT_HOLD_CEILING_MS`. An authoritative
/// end (Leave and the others of row 1d) is not a hold: the caller ends the seat at once.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SeatHold {
    since: Option<u64>,
    transport_ended: bool,
}

impl SeatHold {
    /// The seat's last path was lost at `now` (a hold already running keeps its start).
    pub(crate) fn path_lost(&mut self, now: u64) {
        self.since.get_or_insert(now);
    }

    /// A path is live again: the hold ends without ending the seat.
    pub(crate) fn path_back(&mut self) {
        *self = Self::default();
    }

    /// The application's transport ended the seat (not a Leave).
    pub(crate) fn transport_ended(&mut self) {
        self.transport_ended = true;
    }

    pub(crate) fn held(&self) -> bool {
        self.since.is_some()
    }

    /// Whether the held seat ends at `now`.
    pub(crate) fn ends(&self, now: u64) -> bool {
        self.since.is_some_and(|since| {
            let held = now.saturating_sub(since);
            held >= SEAT_HOLD_CEILING_MS || (held >= SEAT_HOLD_MS && self.transport_ended)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seat_keys_differ_by_label_direction_and_seat_and_wipe() {
        let root = [7; 32];
        let mut keys = SeatKeys::derive(&root, &[1; 16], &[5; 16]);
        let (a, b, r) = (*keys.to_seat().unwrap(), *keys.to_creator().unwrap(), *keys.resume().unwrap());
        assert!(a != b && b != r && a != r, "one key per label and direction");
        assert!(a != root && b != root && r != root, "the root is not kept");
        let other = SeatKeys::derive(&root, &[1; 16], &[6; 16]);
        assert_ne!(*other.to_seat().unwrap(), a, "bound to the member");
        let other_room = SeatKeys::derive(&root, &[2; 16], &[5; 16]);
        assert_ne!(*other_room.to_seat().unwrap(), a, "bound to the room");
        keys.wipe();
        assert!(keys.wiped() && keys.to_seat().is_none() && keys.to_creator().is_none() && keys.resume().is_none());
    }

    #[test]
    fn the_latch_refuses_clear_after_the_first_sealed() {
        let mut latch = SealLatch::default();
        assert!(latch.accepts_clear());
        latch.sealed_accepted();
        assert!(!latch.accepts_clear());
        latch.sealed_accepted();
        assert!(!latch.accepts_clear(), "never opens again");
    }

    #[test]
    fn a_path_number_is_never_installed_twice() {
        let mut numbers = PathNumbers::default();
        assert!(!numbers.install([0; 16]), "never the zero nonce");
        assert!(numbers.install([3; 16]));
        assert!(!numbers.install([3; 16]), "never twice");
        assert!(numbers.install([4; 16]));
        for i in 0..PATHS_PER_SESSION_MAX as u16 {
            let mut nonce = [9; 16];
            nonce[..2].copy_from_slice(&i.to_be_bytes());
            numbers.install(nonce);
        }
        assert!(!numbers.install([0xee; 16]), "bounded per session");
    }

    #[test]
    fn a_hold_is_at_least_ten_seconds_and_at_most_thirty() {
        let mut hold = SeatHold::default();
        assert!(!hold.held() && !hold.ends(1_000_000));
        hold.path_lost(1_000);
        hold.path_lost(5_000);
        assert!(hold.held());
        hold.transport_ended();
        assert!(!hold.ends(1_000 + SEAT_HOLD_MS - 1), "never before the minimum, whatever the transport says");
        assert!(hold.ends(1_000 + SEAT_HOLD_MS), "after it, once the transport ended the seat");

        let mut alive = SeatHold::default();
        alive.path_lost(1_000);
        assert!(!alive.ends(1_000 + SEAT_HOLD_CEILING_MS - 1), "a transport that keeps the seat keeps it");
        assert!(alive.ends(1_000 + SEAT_HOLD_CEILING_MS), "the hard ceiling");

        alive.path_back();
        assert!(!alive.held() && !alive.ends(1_000 + 2 * SEAT_HOLD_CEILING_MS), "a path back ends the hold, not the seat");
    }

}
