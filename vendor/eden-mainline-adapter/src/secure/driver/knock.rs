//! Ruling 1405: a helper behind a restricted router sends first. The newcomer announces itself on the DHT; a
//! helper looks the key up with the room's own lookup code and sends one Knock to each new address it finds, which
//! opens the helper's router for that address. A Knock carries nothing and admits nothing: every receiver drops it.
//! Whoever asks a helper speaks first where that matters (`traversal::Order`): until then the helper opens only its own
//! router, with a Knock that dies on the way.
use std::{collections::VecDeque, net::SocketAddrV4};

use sha2::{Digest, Sha256};

use super::{public, RendezvousEvent, SecureRendezvous, CANDIDATES};
use super::super::traversal::{Facts, Order, Pace, Retry};
use crate::Rendezvous;

/// A volunteer-datagram kind no parser accepts. A Cookie's size, header only.
const KIND: u8 = 28;
const LEN: usize = 64;
/// Addresses remembered across lookup answers, so a flood of junk values is walked, not repeated.
pub(super) const MEMORY: usize = 64;

pub(super) fn is_knock(bytes: &[u8]) -> bool {
    bytes.len() == LEN && bytes[..6] == [b'E', b'D', b'V', b'T', 1, KIND]
}

pub(super) fn wire() -> [u8; LEN] {
    let mut wire = [0; LEN];
    wire[..6].copy_from_slice(&[b'E', b'D', b'V', b'T', 1, KIND]);
    wire
}

/// Openings go just past the own router, then past a provider's.
const OPENING_HOPS: u32 = 2;
/// The Knocks that go all the way to one address.
static ONE: Pace = Pace { pauses: &[0], sends: 1 };
/// Without a hop limit the first one goes at once in place of an opening, and the other side may not let it in yet.
static TWO: Pace = Pace { pauses: &[4_000], sends: 2 };
/// The same where the own router has a port for each peer. Nobody knows that port before a Knock shows it, and it gets in
/// only once the other side has sent to this address.
static THREE: Pace = Pace { pauses: &[2_000], sends: 3 };
/// A creator looks for volunteers every two seconds.
pub(super) const CREATOR_FIRST_MS: u64 = 4_000;
/// A newcomer asks the members two seconds after its start at the latest.
const NEWCOMER_FIRST_MS: u64 = 2_500;
/// Openings that run at the same time; more addresses are knocked at once.
const OPENINGS: usize = 16;

/// What a helper knows of its own router.
#[derive(Clone, Copy, Default)]
pub(super) struct OwnSide {
    pub symmetric: bool,
    pub moved: bool,
}

/// One address this helper lets in, and lets speak first for `wait`.
pub(super) struct Opening {
    to: SocketAddrV4,
    since: u64,
    order: Order<SocketAddrV4>,
    knocks: Retry,
    pace: &'static Pace,
}

impl Opening {
    /// `again`: how often a near opening is repeated. Without a hop limit on this socket nobody waits.
    pub(super) fn new(dht: &mut Rendezvous, to: SocketAddrV4, (wait, again): (u64, u64), now: u64) -> Self {
        let opens = wait != 0 && dht.0.can_send_short(OPENING_HOPS);
        let mut order = Order::new(opens.then_some(wait), Some(OPENING_HOPS), again);
        order.known(now);
        Self { to, since: now, order, knocks: Retry::starting(now), pace: if opens || wait == 0 { &ONE } else { &TWO } }
    }

    /// True while there is more to send.
    pub(super) fn step(&mut self, dht: &mut Rendezvous, now: u64, own: OwnSide) -> bool {
        if self.order.waits(now, own.symmetric) {
            let facts = Facts { moved: own.moved, findable: Some(self.since) };
            if let Some(hops) = self.order.opening(now, &[self.to], facts) {
                let _ = dht.0.send_opening(self.to, &wire(), hops);
            }
            return true;
        }
        let pace = if own.symmetric { &THREE } else { self.pace };
        if self.knocks.due(pace, now) {
            let _ = dht.send_raw(self.to, &wire());
            self.knocks.sent(pace, now);
        }
        !self.knocks.spent(pace)
    }
}

/// The addresses knocked in this visit. At most `CANDIDATES` new ones per lookup answer, apart from any hello
/// credit; each address once, and again only once the existing refresh period has passed since its last knock (the
/// hole that knock opened in this helper's router has closed by then, and a player may ask the same helper twice).
#[derive(Default)]
pub(super) struct Knocks {
    sent: VecDeque<(SocketAddrV4, u64)>,
}

impl Knocks {
    fn take(&mut self, now: u64, values: &[SocketAddrV4], usable: impl Fn(SocketAddrV4) -> bool) -> Vec<SocketAddrV4> {
        let mut new = Vec::new();
        for &value in values {
            if new.len() == CANDIDATES {
                break;
            }
            if !usable(value) || new.contains(&value) {
                continue;
            }
            match self.sent.iter().position(|(address, _)| *address == value) {
                Some(index) => {
                    let fresh = now
                        .checked_sub(self.sent[index].1)
                        .is_none_or(|age| u128::from(age) < crate::room::PUBLICATION_REFRESH.as_millis());
                    if fresh {
                        continue;
                    }
                    self.sent.remove(index);
                }
                None if self.sent.len() == MEMORY => {
                    self.sent.pop_front();
                }
                None => {}
            }
            self.sent.push_back((value, now));
            new.push(value);
        }
        new
    }

    pub(super) fn clear(&mut self) {
        self.sent.clear();
    }
}

/// One knock key looked up for as long as it is wanted, with the room's own sustained lookup (rounds at the room's
/// pace, as a peer lookup). The member that looks for newcomers and the volunteer that looks for whoever asks it use
/// this same one.
#[derive(Default)]
pub(super) struct Lookups {
    live: Option<([u8; 20], u64)>,
}

impl Lookups {
    /// Look up `wanted` (key, generation), or nothing; true when a previous lookup was stopped.
    pub(super) fn sync(&mut self, dht: &mut Rendezvous, wanted: Option<([u8; 20], u64)>) -> bool {
        if self.live == wanted {
            return false;
        }
        let stopped = self.live.take().map(|(key, generation)| dht.0.stop_target(key.into(), generation)).is_some();
        if let Some((key, generation)) = wanted {
            if dht.lookup(key, generation) {
                dht.0.sustain_lookup(key.into(), generation);
                self.live = wanted;
            }
        }
        stopped
    }

    #[cfg(test)]
    pub(super) fn live(&self) -> Option<([u8; 20], u64)> {
        self.live
    }

    pub(super) fn matches(&self, event: &RendezvousEvent) -> bool {
        self.live.is_some_and(|(key, generation)| {
            event.generation == generation && event.target.is_some_and(|id| *id.as_bytes() == key)
        })
    }
}
impl SecureRendezvous {
    /// Kinds 2 and 3: knock what a volunteer's lookups returned.
    pub(super) fn volunteer_knock_answer(&mut self, event: &RendezvousEvent) {
        if self.volunteering.as_ref().is_some_and(|worker| worker.knock_lookups().matches(event)) {
            // Whoever announces itself to a volunteer asks it at the same time: it spoke first already.
            self.knock(event, 0);
        }
    }

    /// A newcomer or creator announces itself where the volunteers of this scope knock. Spare places only.
    pub(super) fn announce_knock(&mut self, scope: &[u8; 20], generation: u64) {
        // Beside the main publication's first round, as a LAN word: helpers must find it while the Hello is fresh.
        // Ruling 1409: of the player's discovery class, so its early directory read never takes this place.
        let _ = self.dht.0.stage_beside_main_class(knock_id(scope).into(), generation, crate::room::CLASS_DISCOVERY);
    }

    /// Knock the usable new addresses of one lookup answer from the worker's own socket.
    pub(super) fn knock(&mut self, event: &RendezvousEvent, wait: u64) {
        let bound = self.dht.local_addr();
        let own_mapping = self.dht.0.own_mapping();
        let observed = event.observed;
        let to = self.knocks.take(self.monotonic, &event.values, |value| {
            value != bound && Some(value) != observed && Some(value) != own_mapping
                && (public(value) || bound.ip().is_loopback() && value.ip().is_loopback())
        });
        let (now, own) = (self.monotonic, self.own_router());
        for address in to {
            let wait = if self.openings.len() < OPENINGS { wait } else { 0 };
            // Two openings to an address nobody vouched for, and no more.
            let mut opening = Opening::new(&mut self.dht, address, (wait, u64::MAX), now);
            if opening.step(&mut self.dht, now, own) && self.openings.len() < OPENINGS {
                self.openings.push(opening);
            }
        }
    }

    pub(super) fn own_router(&self) -> OwnSide {
        OwnSide { symmetric: self.symmetric, moved: self.own_side().moved }
    }

    /// The openings that still run. Called each tick.
    pub(super) fn step_openings(&mut self, now: u64) {
        let own = self.own_router();
        let dht = &mut self.dht;
        self.openings.retain_mut(|opening| opening.step(dht, now, own));
    }

    /// Kind 1: while this member's nomination is live, it looks up where newcomers to that invite announce
    /// themselves (derived from the nomination's discovery id, which only the room's code holders and its nominated
    /// members know). A member's own keys may be an older invite's, so the nomination decides. Called each tick.
    pub(super) fn member_knock_lookups(&mut self) {
        let live = (self.host.is_none() && !self.advertised)
            .then(|| self.admission_publications.iter().flatten().next().copied())
            .flatten()
            .map(|(discovery, generation)| (knock_id(&discovery), generation));
        if self.member_knock.sync(&mut self.dht, live) {
            self.knocks.clear();
            self.openings.clear();
        }
    }

    /// The newcomer's side: a member it holds in its visit knocked, so its Hello can get in now.
    pub(super) fn visit_knocked(&mut self, source: SocketAddrV4, now: u64) -> bool {
        if self.admission_visit.as_mut().is_some_and(|visit| visit.knocked(&mut self.dht, now, source)) {
            return true;
        }
        if self.seat_resume.as_mut().is_some_and(|resume| resume.knocked(source)) {
            return true;
        }
        if self.outside_guest.as_mut().is_some_and(|outside| outside.knocked(&mut self.dht, now, source)) {
            return true;
        }
        // Maybe another port of a member that is not asked or not named yet (`Visit::word`).
        if self.member_admission && self.host.is_none() && self.advertised && !self.early_knocks.contains(&source) {
            if self.early_knocks.len() == CANDIDATES { self.early_knocks.pop_front(); }
            self.early_knocks.push_back(source);
        }
        false
    }

    /// Knock what a member's lookup of the newcomers' announce returned.
    pub(super) fn member_knock_answer(&mut self, event: &RendezvousEvent) {
        if self.member_knock.matches(event) {
            self.knock(event, NEWCOMER_FIRST_MS);
        }
    }

    /// The newcomer's side of kind 1: announce itself where nominated members of this invite look. Spare target
    /// slots only, never the foreground publication.
    pub(super) fn announce_for_member_knock(&mut self, discovery: [u8; 20], generation: u64, on: bool) {
        if on {
            self.announce_knock(&discovery, generation);
        } else {
            self.dht.0.stop_target(knock_id(&discovery).into(), generation);
        }
    }
}

/// Ruling 1407: a volunteer's public IPv4 address as a knock scope (zero padded). The address only: a volunteer whose
/// router maps each destination to another port (rig R1407b, V1) still knows it, and a knock opens a home router for
/// the address anyway; volunteers sharing one address share the key and each knocks.
pub(super) fn endpoint_scope(endpoint: SocketAddrV4) -> [u8; 20] {
    let mut scope = [0; 20];
    scope[..4].copy_from_slice(&endpoint.ip().octets());
    scope
}

/// Where a newcomer or seat announces itself for the volunteer at ndpoint, which looks only there.
pub(super) fn volunteer_key(endpoint: SocketAddrV4) -> [u8; 20] {
    knock_id(&endpoint_scope(endpoint))
}

/// Where newcomers announce themselves for the helpers of one scope (a nomination's discovery id, a readiness id or
/// a directory ordinal's key).
pub(super) fn knock_id(scope: &[u8; 20]) -> [u8; 20] {
    let mut hash = Sha256::new();
    hash.update(b"multi/v1/DHT knock");
    hash.update(scope);
    hash.finalize()[..20].try_into().expect("fixed digest truncation")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn addresses(range: std::ops::Range<u8>) -> Vec<SocketAddrV4> {
        range.map(|i| SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, i), 4200)).collect()
    }

    /// Point 2: at most CANDIDATES new addresses per lookup answer, each address once.
    #[test]
    fn one_answer_knocks_at_most_candidates_and_never_twice() {
        let mut knocks = Knocks::default();
        let values = addresses(1..11);
        assert_eq!(knocks.take(0, &values, |_| true), values[..CANDIDATES]);
        let mut seen = values[..CANDIDATES].to_vec();
        for _ in 0..3 {
            let next = knocks.take(0, &values, |_| true);
            assert!(next.len() <= CANDIDATES && next.iter().all(|value| !seen.contains(value)));
            seen.extend(next);
        }
        assert_eq!(seen.len(), values.len(), "every value knocked exactly once");
        assert!(knocks.take(0, &values, |_| true).is_empty());
    }

    /// Point 3: a key flooded with junk values is walked over the answers; the real newcomer behind the flood is
    /// knocked within a bounded number of answers.
    #[test]
    fn a_flooded_key_is_walked_to_the_real_newcomer() {
        let mut knocks = Knocks::default();
        let mut values = addresses(1..41);
        let newcomer = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 4200);
        values.push(newcomer);
        let answers = (1..=values.len().div_ceil(CANDIDATES))
            .find(|_| knocks.take(0, &values, |_| true).contains(&newcomer));
        assert_eq!(answers, Some(values.len().div_ceil(CANDIDATES)));
    }
    /// A player that asks the same helper again later (it left and joins again, or its session recovers) must be
    /// knocked again: by then the hole the first knock opened in the helper's router has closed. An address is
    /// knocked again once the existing refresh period has passed since its last knock, never sooner.
    #[test]
    fn an_address_is_knocked_again_once_the_refresh_period_has_passed() {
        let refresh = crate::room::PUBLICATION_REFRESH.as_millis() as u64;
        let player = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), 4_000);
        let other = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 4_000);
        let mut knocks = Knocks::default();
        assert_eq!(knocks.take(1_000, &[player], |_| true), [player]);
        assert_eq!(knocks.take(2_000, &[player, other], |_| true), [other], "not again while the hole is fresh");
        assert!(knocks.take(1_000 + refresh - 1, &[player], |_| true).is_empty());
        assert_eq!(knocks.take(1_000 + refresh, &[player], |_| true), [player], "again after the refresh period");
        assert!(knocks.take(1_001 + refresh, &[player], |_| true).is_empty(), "and then once per period");
        assert_eq!(knocks.sent.len(), 2, "one entry per address");
    }
}
