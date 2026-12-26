//! Bounded ranking hints and exact-grant teardown on admitted room controls.

use std::cmp::Reverse;

use super::{AllocationPool, EndpointPath, FORWARD_LIMIT, MemberControl, MemberId, RelayForwarder, RouteOption, Scope};
use crate::secure::member_control::{CONTROL_OVERHEAD, MemberSide};

pub const ROUTE_REPORT_KIND: u8 = 15;
pub const RELAY_RELEASE_KIND: u8 = 16;
pub(in crate::secure) const ROUTE_REPORT_BODY: usize = 42;
pub(in crate::secure) const RELAY_RELEASE_BODY: usize = 40;
pub const ROUTE_REPORT_BYTES: usize = ROUTE_REPORT_BODY + CONTROL_OVERHEAD;
pub const RELAY_RELEASE_BYTES: usize = RELAY_RELEASE_BODY + CONTROL_OVERHEAD;
pub(in crate::secure) const MIN_INTERVAL_MS: u64 = 2_000;
const RELEASE_BURST: usize = 6;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::secure) struct RouteReport {
    pub term: u64,
    pub roster: u64,
    pub revision: u64,
    pub spare: u16,
    pub rtt: [u16; 8],
}

impl RouteReport {
    pub fn encode(self) -> [u8; ROUTE_REPORT_BODY] {
        let mut out = [0; ROUTE_REPORT_BODY];
        out[..8].copy_from_slice(&self.term.to_be_bytes());
        out[8..16].copy_from_slice(&self.roster.to_be_bytes());
        out[16..24].copy_from_slice(&self.revision.to_be_bytes());
        out[24..26].copy_from_slice(&self.spare.to_be_bytes());
        let (slots, _) = out[26..].as_chunks_mut::<2>();
        for (slot, rtt) in slots.iter_mut().zip(self.rtt) {
            *slot = rtt.to_be_bytes();
        }
        out
    }

    pub fn decode(body: [u8; ROUTE_REPORT_BODY]) -> Self {
        let mut rtt = [0; 8];
        let (slots, _) = body[26..].as_chunks::<2>();
        for (rtt, &slot) in rtt.iter_mut().zip(slots) {
            *rtt = u16::from_be_bytes(slot);
        }
        Self {
            term: word(&body[..8]),
            roster: word(&body[8..16]),
            revision: word(&body[16..24]),
            spare: u16::from_be_bytes(body[24..26].try_into().expect("capacity width")),
            rtt,
        }
    }

    pub fn valid_legs(self, own: usize, members: usize) -> bool {
        self.rtt[own] == 0 && self.rtt[members..].iter().all(|&rtt| rtt == 0)
            && self.spare <= FORWARD_LIMIT
    }

    pub fn changed(self, previous: Self) -> bool {
        (self.term, self.roster, self.revision) != (previous.term, previous.roster, previous.revision)
            || (self.spare == 0) != (previous.spare == 0)
            || self.spare.abs_diff(previous.spare) >= 1_024
            || self.rtt.iter().zip(previous.rtt).any(|(&new, old)| {
                (new == 0) != (old == 0) || new.abs_diff(old) >= 5
            })
    }
}

fn word(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("control word width"))
}

#[derive(Default)]
pub(in crate::secure) struct ReleaseWindow {
    due: [u64; RELEASE_BURST],
    next: usize,
}

impl ReleaseWindow {
    pub fn available(&self, now: u64) -> bool {
        now >= self.due[self.next]
    }

    pub fn spend(&mut self, now: u64) {
        self.due[self.next] = now.saturating_add(MIN_INTERVAL_MS);
        self.next = (self.next + 1) % RELEASE_BURST;
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ReleaseKey {
    term: u64,
    roster: u64,
    serial: u64,
    nonce: [u8; 16],
}

impl ReleaseKey {
    pub(in crate::secure) fn from_scope(scope: Scope) -> Self {
        Self { term: scope.term, roster: scope.roster, serial: scope.serial, nonce: scope.nonce }
    }

    pub(super) fn matches(self, scope: Scope) -> bool {
        self == Self::from_scope(scope)
    }

    pub(in crate::secure) fn encode(self) -> [u8; RELAY_RELEASE_BODY] {
        let mut out = [0; RELAY_RELEASE_BODY];
        out[..8].copy_from_slice(&self.term.to_be_bytes());
        out[8..16].copy_from_slice(&self.roster.to_be_bytes());
        out[16..24].copy_from_slice(&self.serial.to_be_bytes());
        out[24..].copy_from_slice(&self.nonce);
        out
    }

    pub(in crate::secure) fn decode(body: [u8; RELAY_RELEASE_BODY]) -> Self {
        Self {
            term: word(&body[..8]),
            roster: word(&body[8..16]),
            serial: word(&body[16..24]),
            nonce: body[24..].try_into().expect("grant nonce width"),
        }
    }
}

pub struct ReleaseReceipt {
    key: ReleaseKey,
    room: [u8; 16],
    term: u64,
    roster: u64,
    participants: [MemberId; 3],
    requester: MemberId,
    notified: u8,
}

impl ReleaseReceipt {
    /// Seal once per affected control and keep the same bytes until queued.
    pub fn seal_notice(&mut self, control: &mut MemberControl, out: &mut [u8]) -> Option<usize> {
        let channel = control.relay_feedback_scope(MemberSide::Coordinator)?;
        let bit = 1 << self.participants.iter().position(|member| *member == channel.member)?;
        if (channel.room, channel.term, channel.roster.generation()) != (self.room, self.term, self.roster)
            || channel.member == self.requester || self.notified & bit != 0
        {
            return None;
        }
        let len = control.seal_relay_feedback(RELAY_RELEASE_KIND, &self.key.encode(), out)?;
        self.notified |= bit;
        Some(len)
    }
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct FeedbackStats {
    pub report_throttled: u64,
    pub release_unapplied: u64,
    pub release_throttled: u64,
}

#[derive(Default)]
struct Source {
    report: Option<(u64, RouteReport)>,
    pending_report: Option<RouteReport>,
    releases: ReleaseWindow,
}

impl Source {
    fn promote_report(&mut self, now: u64) {
        let Some((last, _)) = self.report else { return };
        let due = last.saturating_add(MIN_INTERVAL_MS);
        if now < due { return; }
        if let Some(report) = self.pending_report.take() {
            self.report = Some((due, report));
        }
    }
}

#[derive(Default)]
pub(super) struct Feedback {
    sources: [Source; 8],
    stats: FeedbackStats,
}

impl Feedback {
    #[inline(never)]
    pub fn boxed() -> Box<Self> {
        Box::new(Self::default())
    }
}

impl AllocationPool {
    pub fn feedback_stats(&self) -> FeedbackStats {
        self.feedback.as_ref().map_or(FeedbackStats::default(), |state| state.stats)
    }

    /// Collect a member's own advisory row. The caller independently qualifies
    /// both direct legs before including a candidate in allocation options.
    pub fn accept_route_report(&mut self, control: &mut MemberControl, frame: &[u8], now: u64) -> bool {
        let Some(channel) = control.relay_feedback_scope(MemberSide::Coordinator) else { return false };
        if (channel.room, channel.term, channel.roster) != (self.room, self.term, self.roster) {
            return false;
        }
        let Some(body) = control.open_relay_feedback::<ROUTE_REPORT_BODY>(frame, ROUTE_REPORT_KIND) else {
            return false;
        };
        let row = RouteReport::decode(body);
        let Ok(index) = self.roster.members().binary_search(&channel.member) else { return false };
        if (row.term, row.roster, row.revision) != (self.term, self.roster.generation(), self.consent.revision)
            || !row.valid_legs(index, self.roster.members().len())
            || row.spare != 0 && !self.consent.allows(&self.roster, channel.member)
        {
            return false;
        }
        let state = self.feedback.get_or_insert_with(Feedback::boxed);
        let source = &mut state.sources[index];
        source.promote_report(now);
        if source.report.is_some_and(|(last, _)| now < last.saturating_add(MIN_INTERVAL_MS)) {
            // An ordered, reliably delivered update can arrive close behind
            // its predecessor. Retain only the latest until its slot opens.
            source.pending_report = Some(row);
            state.stats.report_throttled = state.stats.report_throttled.saturating_add(1);
            return false;
        }
        source.report = Some((now, row));
        true
    }

    pub(super) fn choose_reported(&mut self, endpoints: [MemberId; 2], candidates: &[RouteOption], now: u64) -> Option<MemberId> {
        if let Some(state) = &mut self.feedback {
            for source in &mut state.sources {
                source.promote_report(now);
            }
        }
        let members = self.roster.members();
        let left = members.binary_search(&endpoints[0]).ok()?;
        let right = members.binary_search(&endpoints[1]).ok()?;
        candidates.iter().filter(|route| {
            !endpoints.contains(&route.relay) && self.consent.allows(&self.roster, route.relay)
        }).min_by_key(|route| {
            // A steady, independently live route keeps its last report. The
            // consent revision fences cached rows and withdrawn legs go to zero.
            let report = self.feedback.as_ref().and_then(|state| {
                let index = members.binary_search(&route.relay).ok()?;
                let (received, row) = state.sources[index].report?;
                (now >= received && row.revision == self.consent.revision
                    && row.spare != 0 && row.rtt[left] != 0 && row.rtt[right] != 0).then_some(row)
            });
            match report {
                Some(row) => (0, u32::from(row.rtt[left]) + u32::from(row.rtt[right]), Reverse(row.spare), route.relay),
                None => (1, 0, Reverse(0), route.relay),
            }
        }).map(|route| route.relay)
    }

    pub fn accept_release(&mut self, control: &mut MemberControl, frame: &[u8], now: u64) -> Option<ReleaseReceipt> {
        let receipt = self.take_release(control, frame, now);
        if receipt.is_none() {
            let stats = &mut self.feedback.get_or_insert_with(Feedback::boxed).stats;
            stats.release_unapplied = stats.release_unapplied.saturating_add(1);
        }
        receipt
    }

    fn take_release(&mut self, control: &mut MemberControl, frame: &[u8], now: u64) -> Option<ReleaseReceipt> {
        let channel = control.relay_feedback_scope(MemberSide::Coordinator)?;
        if (channel.room, channel.term, channel.roster) != (self.room, self.term, self.roster) {
            return None;
        }
        let body = control.open_relay_feedback::<RELAY_RELEASE_BODY>(frame, RELAY_RELEASE_KIND)?;
        let key = ReleaseKey::decode(body);
        let member = channel.member;
        let index = self.roster.members().binary_search(&member).ok()?;
        let state = self.feedback.get_or_insert_with(Feedback::boxed);
        let window = &mut state.sources[index].releases;
        if !window.available(now) {
            state.stats.release_throttled = state.stats.release_throttled.saturating_add(1);
            return None;
        }
        window.spend(now);
        let slot = self.allocations.iter_mut().chain(&mut self.standby).find(|item| {
            item.as_ref().is_some_and(|allocation| {
                key.matches(allocation.scope) && (allocation.scope.relay == member || allocation.scope.endpoints.contains(&member))
            })
        })?;
        let scope = slot.take()?.scope;
        Some(ReleaseReceipt {
            key, room: self.room, term: self.term, roster: self.roster.generation(),
            participants: [scope.endpoints[0], scope.endpoints[1], scope.relay], requester: member, notified: 0,
        })
    }
}

impl EndpointPath {
    pub fn seal_release(&self, control: &mut MemberControl, now: u64, out: &mut [u8]) -> Option<usize> {
        let scope = self.carrier.scope;
        control.seal_relay_release(scope, scope.endpoints[usize::from(self.carrier.side)], self.promoted, now, out)
    }

    /// On match, the caller withdraws this path and rewinds its pair delivery.
    pub fn matches_release(&self, key: ReleaseKey) -> bool {
        key.matches(self.carrier.scope)
    }
}

impl RelayForwarder {
    pub fn seal_release(&self, control: &mut MemberControl, standby: bool, now: u64, out: &mut [u8]) -> Option<usize> {
        let carrier = if standby { self.standby.as_ref() } else { self.current.as_ref() }?;
        control.seal_relay_release(carrier.scope, self.local, carrier.promoted, now, out)
    }

    pub fn apply_release(&mut self, key: ReleaseKey) -> bool {
        if self.current.as_ref().is_some_and(|carrier| key.matches(carrier.scope)) {
            if let Some(carrier) = self.current.take() { carrier.purge(&mut self.forwarding); }
            return true;
        }
        if self.standby.as_ref().is_some_and(|carrier| key.matches(carrier.scope)) {
            self.clear_standby();
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::{control::Grant, member_control::{ActiveMembers, Roster}, pairs::PairIdentity, seats::SeatId};
    use std::{io, sync::{Arc, Mutex}};

    const ROOM: [u8; 16] = [8; 16];
    const CHAIR: MemberId = [1; 16];
    const A: MemberId = [2; 16];
    const B: MemberId = [3; 16];
    const C: MemberId = [4; 16];
    const D: MemberId = [5; 16];
    const ENDPOINTS: [MemberId; 2] = [A, B];

    struct Controls {
        hub: MemberControl,
        guest: MemberControl,
    }

    fn seat(member: MemberId) -> SeatId {
        SeatId::from_raw(u64::from(member[0])).unwrap()
    }

    fn fixture(capacity: u8) -> (AllocationPool, Vec<Controls>, Arc<Mutex<ActiveMembers>>) {
        let mut members = [CHAIR, A, B, C, D, [0; 16], [0; 16], [0; 16]];
        if capacity == 4 { members[4] = [0; 16]; }
        let roster = Roster::new(4, CHAIR, members).unwrap();
        let mut active = ActiveMembers::default();
        active.seed_coordinator(CHAIR);
        for &member in &roster.members()[1..] {
            active.add(seat(member), member, roster.generation());
        }
        let active = Arc::new(Mutex::new(active));
        let mut controls = Vec::new();
        for &member in &roster.members()[1..] {
            let grant = Grant {
                room: ROOM, member, coordinator_generation: 1, roster_generation: 2,
                capacity, transfer_policy: Default::default(),
            };
            let exporter = [member[0]; 32];
            let mut hub = MemberControl::new(grant, &exporter, MemberSide::Coordinator);
            let mut guest = MemberControl::new(grant, &exporter, MemberSide::Member);
            hub.bind(seat(member), &active);
            synchronize(&mut hub, &mut guest, roster);
            controls.push(Controls { hub, guest });
        }
        (AllocationPool::new(roster, ROOM, 1, capacity).unwrap(), controls, active)
    }

    fn synchronize(hub: &mut MemberControl, guest: &mut MemberControl, roster: Roster) {
        let mut wire = [0; 256];
        let size = hub.seal_roster(roster, &mut wire).unwrap();
        assert_eq!(guest.open_roster(&wire[..size]), Some(roster));
    }

    fn permit(pool: &mut AllocationPool, controls: &mut Controls, allow: bool) {
        let mut wire = [0; 64];
        let size = controls.guest.seal_relay_intent(allow, &mut wire).unwrap();
        assert_eq!(pool.record_intent(controls.hub.open_relay_intent(&wire[..size]).unwrap()), Some(true));
    }

    fn consent(pool: &AllocationPool, controls: &mut Controls) -> super::super::Consent {
        let mut wire = [0; 64];
        let size = controls.hub.seal_relay_consent(pool.consent(), &mut wire).unwrap();
        controls.guest.open_relay_consent(&wire[..size]).unwrap()
    }

    fn rtt(a: u16, b: u16) -> [u16; 8] {
        [0, a, b, 0, 0, 0, 0, 0]
    }

    fn sample(pool: &mut AllocationPool, controls: &mut Controls, a: u16, b: u16, spare: u16) {
        let snapshot = consent(pool, controls);
        let mut wire = [0; ROUTE_REPORT_BYTES];
        assert_eq!(controls.guest.seal_route_report(snapshot, rtt(a, b), spare, 0, &mut wire), Some(wire.len()));
        assert!(pool.accept_route_report(&mut controls.hub, &wire, 0));
    }

    fn routes() -> [RouteOption; 2] {
        // These numbers are never used to rank the reported choice.
        [RouteOption { relay: C, leg_rtt_ms: [1; 2], spare_bytes_per_second: u16::MAX },
         RouteOption { relay: D, leg_rtt_ms: [0; 2], spare_bytes_per_second: 0 }]
    }

    fn entropy(out: &mut [u8]) -> io::Result<()> {
        out.fill(7);
        Ok(())
    }

    fn selected(pool: &mut AllocationPool, options: &[RouteOption], now: u64) -> MemberId {
        let slot = pool.allocate_reported(ENDPOINTS, options, None, now, &mut entropy).unwrap();
        let allocation = pool.allocations[usize::from(slot)].as_ref().unwrap();
        let scope = allocation.scope;
        assert!(pool.release(scope.serial));
        scope.relay
    }

    #[test]
    fn loopback_proof_times_alone_choose_the_reported_relay() {
        use crate::secure::{pair_session::{PairPacket, PairSession}, pairs::Transport};
        use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

        // Real loopback datagrams with deterministic worker timestamps. Do
        // not make route ordering depend on the test machine's load.
        let bind = || {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            socket
        };
        let left = bind();
        let right = bind();
        let flight = |tx: &UdpSocket, rx: &UdpSocket, bytes: &[u8]| {
            assert_eq!(tx.send_to(bytes, rx.local_addr().unwrap()).unwrap(), bytes.len());
            let mut wire = [0; 256];
            let (n, from) = rx.recv_from(&mut wire).unwrap();
            assert_eq!(from, tx.local_addr().unwrap());
            let SocketAddr::V4(peer) = from else { unreachable!() };
            (peer, wire[..n].to_vec())
        };
        let measure = |endpoint: MemberId, relay: MemberId, delay: u64| {
            let live = Arc::new(());
            let id = PairIdentity {
                room: ROOM, pair: [endpoint[0] + relay[0] * 8; 16],
                coordinator_generation: 1, roster_generation: 4, members: [endpoint, relay],
            };
            let make = |member, nonce| PairSession::new(
                id, member, &[7; 32], [nonce; 16], 1_000, 1_000, Arc::downgrade(&live),
            ).unwrap();
            let mut a = make(endpoint, 8);
            let mut b = make(relay, 9);
            let (src, probe) = flight(&left, &right, &a.probe(1).unwrap());
            let answer = b.receive_probe(src, &probe, 2).unwrap().reply.unwrap();
            let (dst, answer) = flight(&right, &left, &answer);
            let confirm = a.receive_probe(dst, &answer, 3).unwrap().reply.unwrap();
            let (src, confirm) = flight(&left, &right, &confirm);
            let done = b.receive_probe(src, &confirm, 2 + delay).unwrap().reply.unwrap();
            let (dst, done) = flight(&right, &left, &done);
            assert!(a.receive_probe(dst, &done, 3 + delay).unwrap().established.is_some());
            let cutover = |sender: &mut PairSession, receiver: &mut PairSession| {
                let mut wire = [0; 96];
                let mut plain = [0; 64];
                let n = sender.offer_direct(&mut wire).unwrap();
                let Some(PairPacket::AcceptedOffer(offer)) =
                    receiver.open(Transport::Hub, &wire[..n], &mut plain) else { panic!() };
                let n = receiver.acknowledge_direct(offer, &mut wire).unwrap();
                assert_eq!(sender.open(Transport::Hub, &wire[..n], &mut plain), Some(PairPacket::DirectActive));
            };
            cutover(&mut a, &mut b);
            cutover(&mut b, &mut a);
            let sample = b.relay_leg_rtt_ms();
            assert_eq!(u64::from(sample), delay);
            sample
        };
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        let options = [C, D].map(|relay| RouteOption {
            relay, leg_rtt_ms: [0; 2], spare_bytes_per_second: 0,
        });
        assert_eq!(selected(&mut pool, &options, 0), C);
        for (peer, (candidate, ms)) in peers[2..4].iter_mut().zip([(C, 45), (D, 20)]) {
            let snapshot = consent(&pool, peer);
            let legs = rtt(measure(A, candidate, ms), measure(B, candidate, 25));
            let mut wire = [0; ROUTE_REPORT_BYTES];
            let n = peer.guest.seal_route_report(snapshot, legs, 2_048, 0, &mut wire).unwrap();
            let (_, report) = flight(&right, &left, &wire[..n]);
            assert!(pool.accept_route_report(&mut peer.hub, &report, 0));
        }
        assert_eq!(selected(&mut pool, &options, 60_000), D);
    }

    #[test]
    fn report_rtt_ranks_after_a_steady_minute_without_refresh() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        assert_eq!(selected(&mut pool, &routes(), 0), C);
        sample(&mut pool, &mut peers[2], 45, 25, 16_384);
        sample(&mut pool, &mut peers[3], 20, 25, 2_048);
        let snapshot = consent(&pool, &mut peers[3]);
        let mut wire = [0; ROUTE_REPORT_BYTES];
        assert!(peers[3].guest.seal_route_report(snapshot, rtt(20, 25), 2_048, 60_000, &mut wire).is_none());
        assert_eq!(selected(&mut pool, &routes(), 60_000), D);
    }

    #[test]
    fn report_delivered_in_a_burst_is_used_after_its_receive_slot_without_a_resend() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        sample(&mut pool, &mut peers[2], 10, 11, 8_192);
        sample(&mut pool, &mut peers[3], 20, 25, 8_192);
        let snapshot = consent(&pool, &mut peers[3]);
        let mut wire = [0; ROUTE_REPORT_BYTES];
        peers[3].guest.seal_route_report(snapshot, rtt(1, 2), 8_192, 2_000, &mut wire).unwrap();
        assert!(!pool.accept_route_report(&mut peers[3].hub, &wire, 1_999));
        assert_eq!(selected(&mut pool, &routes(), 1_999), C);
        assert_eq!(selected(&mut pool, &routes(), 60_000), D);
        assert_eq!(pool.feedback_stats().report_throttled, 1);
    }

    #[test]
    fn report_capacity_breaks_rtt_tie_and_old_consent_falls_back_to_roster_order() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        sample(&mut pool, &mut peers[2], 10, 20, 1_024);
        sample(&mut pool, &mut peers[3], 20, 10, 8_192);
        assert_eq!(selected(&mut pool, &routes(), 50), D);
        // Changing a third member's consent advances the scope without
        // removing either candidate or authorizing any endpoint as a relay.
        permit(&mut pool, &mut peers[0], true);
        assert_eq!(selected(&mut pool, &routes(), 51), C);
    }

    #[test]
    fn report_advice_cannot_forge_a_leg_or_survive_its_withdrawal() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        sample(&mut pool, &mut peers[2], 10, 20, 16_384);
        let mut forged = RouteReport {
            term: 1, roster: 4, revision: pool.consent.revision,
            spare: 8_192, rtt: rtt(1, 1),
        };
        let mut wire = [0; ROUTE_REPORT_BYTES];
        forged.rtt[4] = 1;
        peers[3].guest.seal_relay_feedback(ROUTE_REPORT_KIND, &forged.encode(), &mut wire).unwrap();
        assert!(!pool.accept_route_report(&mut peers[3].hub, &wire, 0));
        assert_eq!(selected(&mut pool, &routes(), 0), C);

        sample(&mut pool, &mut peers[3], 1, 1, 8_192);
        assert_eq!(selected(&mut pool, &routes()[..1], 1), C);
        let snapshot = consent(&pool, &mut peers[3]);
        peers[3].guest.seal_route_report(snapshot, rtt(1, 0), 8_192, 2_000, &mut wire).unwrap();
        assert!(pool.accept_route_report(&mut peers[3].hub, &wire, 2_000));
        assert_eq!(selected(&mut pool, &routes(), 2_001), C);
    }

    #[test]
    fn report_sends_only_meaningful_changes_and_both_ends_enforce_pacing() {
        let (mut pool, mut peers, _active) = fixture(4);
        let c = &mut peers[2];
        permit(&mut pool, c, true);
        sample(&mut pool, c, 7, 14, 8_192);
        let snapshot = consent(&pool, c);
        let mut wire = [0; ROUTE_REPORT_BYTES];
        assert!(c.guest.seal_route_report(snapshot, rtt(12, 14), 8_192, 1_999, &mut wire).is_none());
        assert!(c.guest.seal_route_report(snapshot, rtt(11, 14), 9_215, 2_000, &mut wire).is_none());
        c.guest.seal_route_report(snapshot, rtt(12, 14), 8_192, 2_000, &mut wire).unwrap();
        assert!(!pool.accept_route_report(&mut c.hub, &wire, 1_999));
        assert_eq!(pool.feedback_stats().report_throttled, 1);
        assert!(!pool.accept_route_report(&mut c.hub, &wire, 2_000));
        permit(&mut pool, c, false);
        let snapshot = consent(&pool, c);
        c.guest.seal_route_report(snapshot, rtt(12, 14), u16::MAX, 4_000, &mut wire).unwrap();
        assert!(pool.accept_route_report(&mut c.hub, &wire, 4_000));
        let state = pool.feedback.as_ref().unwrap();
        assert_eq!(state.sources[3].report.unwrap().1.spare, 0);
    }

    fn grant(pool: &mut AllocationPool, c: &mut Controls) -> (u8, Scope, Box<RelayForwarder>) {
        let slot = pool.allocate_reported(ENDPOINTS, &routes(), None, 0, &mut entropy).unwrap();
        let scope = pool.allocations[usize::from(slot)].as_ref().unwrap().scope;
        let snapshot = consent(pool, c);
        let mut wire = [0; super::super::super::member_control::RELAY_GRANT_BYTES];
        pool.seal_grant(slot, &mut c.hub, &mut wire).unwrap();
        let mut forwarder = RelayForwarder::new(C);
        forwarder.set_consent(true);
        forwarder.install(&mut c.guest, snapshot, &wire).unwrap();
        (slot, scope, forwarder)
    }

    fn endpoint(pool: &AllocationPool, scope: Scope, member: MemberId) -> EndpointPath {
        use super::super::{GRANT_PAYLOAD, Installed};
        let mut body = [0; GRANT_PAYLOAD];
        let allocation = pool.allocations.iter().flatten().find(|item| item.scope == scope).unwrap();
        scope.material(member, allocation.secret.as_ref().unwrap(), &mut body).unwrap();
        let Installed::Endpoint(carrier) = Installed::decode(
            &pool.roster, pool.consent(), ROOM, pool.term, member, &body, None
        ).unwrap() else { panic!("wrong grant role") };
        let identity = PairIdentity {
            room: ROOM, pair: [6; 16], coordinator_generation: pool.term,
            roster_generation: pool.roster.generation(), members: ENDPOINTS,
        };
        EndpointPath::start(carrier, identity, &[4; 32], 0, &mut entropy).unwrap()
    }

    #[test]
    fn release_frees_one_slot_sends_exact_notices_and_ignores_duplicate() {
        let (mut pool, mut peers, _active) = fixture(4);
        let [a, b, c] = peers.as_mut_slice() else { panic!("wrong fixture capacity") };
        permit(&mut pool, c, true);
        let (slot, scope, mut forwarder) = grant(&mut pool, c);
        let a_path = endpoint(&pool, scope, A);
        let b_path = endpoint(&pool, scope, B);
        assert!(pool.allocate_reported(ENDPOINTS, &routes(), None, 0, &mut entropy).is_none());

        let mut wire = [0; RELAY_RELEASE_BYTES];
        a_path.seal_release(&mut a.guest, 0, &mut wire).unwrap();
        let mut receipt = pool.accept_release(&mut a.hub, &wire, 0).unwrap();
        assert!(pool.allocation_serial(slot).is_none());
        assert!(pool.accept_release(&mut a.hub, &wire, 0).is_none());
        let mut notice = [0; RELAY_RELEASE_BYTES];
        assert!(receipt.seal_notice(&mut a.hub, &mut notice).is_none());
        receipt.seal_notice(&mut b.hub, &mut notice).unwrap();
        let key = b.guest.open_relay_release_notice(&notice).unwrap();
        assert!(b_path.matches_release(key));
        assert!(b.guest.open_relay_release_notice(&notice).is_none());
        assert!(receipt.seal_notice(&mut b.hub, &mut notice).is_none());
        receipt.seal_notice(&mut c.hub, &mut notice).unwrap();
        let key = c.guest.open_relay_release_notice(&notice).unwrap();
        assert!(forwarder.apply_release(key));
        assert!(forwarder.forwarding_members(false).is_none());
        assert!(!forwarder.apply_release(key));

        let (_, replacement, _) = grant(&mut pool, c);
        assert_ne!(replacement.serial, scope.serial);
        a_path.seal_release(&mut a.guest, 1, &mut wire).unwrap();
        assert!(pool.accept_release(&mut a.hub, &wire, 1).is_none());
        assert_eq!(pool.allocation_serial(slot), Some(replacement.serial));
        assert_eq!(pool.feedback_stats().release_unapplied, 2);
    }

    #[test]
    fn release_cannot_free_a_replacement_in_a_new_roster() {
        let (mut old, mut peers, active) = fixture(6);
        permit(&mut old, &mut peers[2], true);
        let (_, scope, _) = grant(&mut old, &mut peers[2]);
        let a = endpoint(&old, scope, A);
        let mut wire = [0; RELAY_RELEASE_BYTES];
        a.seal_release(&mut peers[0].guest, 0, &mut wire).unwrap();
        let next = Roster::new(5, CHAIR, [CHAIR, A, B, C, [0; 16], [0; 16], [0; 16], [0; 16]]).unwrap();
        active.lock().unwrap().remove(seat(D), next.generation());
        for peer in &mut peers[..3] {
            synchronize(&mut peer.hub, &mut peer.guest, next);
        }
        let mut pool = AllocationPool::new(next, ROOM, 1, 4).unwrap();
        permit(&mut pool, &mut peers[2], true);
        let (slot, current, _) = grant(&mut pool, &mut peers[2]);
        assert_eq!(scope.serial, current.serial);
        assert!(pool.accept_release(&mut peers[0].hub, &wire, 0).is_none());
        assert_eq!(pool.allocation_serial(slot), Some(current.serial));
        assert_eq!(pool.feedback_stats().release_unapplied, 1);
    }

    #[test]
    fn release_checks_sender_and_preserves_unrelated_allocations() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        let (first, scope, forwarder) = grant(&mut pool, &mut peers[2]);
        let second = pool.allocate_reported([A, C], &routes()[1..], None, 0, &mut entropy).unwrap();
        let sibling = pool.allocation_serial(second).unwrap();
        let body = ReleaseKey::from_scope(scope).encode();
        let mut wire = [0; RELAY_RELEASE_BYTES];
        for _ in 0..RELEASE_BURST + 1 {
            peers[3].guest.seal_relay_feedback(RELAY_RELEASE_KIND, &body, &mut wire).unwrap();
            assert!(pool.accept_release(&mut peers[3].hub, &wire, 0).is_none());
        }
        assert_eq!(pool.allocation_serial(first), Some(scope.serial));
        assert_eq!(pool.feedback_stats().release_throttled, 1);
        forwarder.seal_release(&mut peers[2].guest, false, 0, &mut wire).unwrap();
        let mut receipt = pool.accept_release(&mut peers[2].hub, &wire, 0).unwrap();
        assert!(receipt.seal_notice(&mut peers[3].hub, &mut wire).is_none());
        assert_eq!(pool.allocation_serial(first), None);
        assert_eq!(pool.allocation_serial(second), Some(sibling));
    }
}
