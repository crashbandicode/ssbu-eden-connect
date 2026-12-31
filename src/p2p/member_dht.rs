//! 0.3.2 admission (Ruling 1270 A): a member that carries joins keeps its own DHT worker
//! after its join, so a joiner can find the nomination it publishes. Game-independent.
//!
//! - Kept only while the member's control agreed member admission, and dropped at leave,
//!   room close or exit (the caller owns that lifetime).
//! - Idle until nominated: the worker is ticked only while it publishes a nomination, so a
//!   member without one sends no DHT packet at all (the DHT's own table maintenance included).
//!   On revoke, expiry or a full room it is idle again on the same pass.
//! - The room socket's gate takes DHT datagrams from unknown nodes for the worker only while
//!   a nomination is published, within the host ingress's limits (24 datagrams of at most
//!   2,048 B). Otherwise it stays as in 0.3.1.
//! - The member's own game goes first: the caller runs `turn` after its gameplay on the pass.

use std::{collections::VecDeque, net::SocketAddrV4, sync::{Arc, Mutex}};

/// DHT datagrams the gate keeps for the worker at most, and their largest size: the host's
/// ingress limits.
pub(crate) const DHT_HELD: usize = 24;
pub(crate) const DHT_BYTES: usize = 2048;

/// What a member's kept worker does for its admission place.
pub(crate) trait Worker {
    /// Whether a nomination is published after the last sync or withdraw.
    fn publishing(&self) -> bool;
    /// One DHT tick: only while publishing.
    fn tick(&mut self, utc: u64, now: u64);
    /// Stop every publication of this member at once.
    fn withdraw(&mut self);
}

#[derive(Default)]
struct Held {
    open: bool,
    queue: VecDeque<(SocketAddrV4, Box<[u8]>)>,
    /// §4a: a volunteer lane's datagrams for a held seat's resume on the join's rendezvous. Kept
    /// apart from the DHT queue: a shut gate (no nomination) never drops them.
    resume: VecDeque<(SocketAddrV4, Box<[u8]>)>,
    /// DHT datagrams left out for a full queue.
    full: u32,
    /// The worker's socket reads only from this queue (after the member's join).
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    kept: bool,
    /// Ruling 1407 (R1407b, as Eden 0bb8e964e0): the handle is a seat's, which looks up its own
    /// volunteer and spare on every pass. Its DHT replies and a volunteer's Knock (EDVT) are
    /// kept with or without a nomination, and a shut gate does not drop them.
    seat: bool,
}

/// A volunteer-datagram header (EDVT): a volunteer's Knock for a seat that looked it up.
const VOLUNTEER_DATAGRAM: &[u8; 4] = b"EDVT";

/// The gate's side of the kept worker: shared by the room socket's gate (`offer`) and the
/// worker's socket (`take`), both on the room worker.
#[derive(Clone, Default)]
pub(crate) struct DhtGate(Arc<Mutex<Held>>);

impl DhtGate {
    /// Whether the DHT datagram `datagram` from `from` was kept for the worker: only while the
    /// gate is open, only what `dht` classifies as DHT, within the bounds.
    pub(crate) fn offer(&self, from: SocketAddrV4, datagram: &[u8], dht: impl Fn(&[u8]) -> bool) -> bool {
        // Only the room worker uses the queue; a lock it cannot take keeps nothing.
        let Ok(mut held) = self.0.try_lock() else { return false };
        // A seat's handle takes its DHT replies and a volunteer's Knock with or without a
        // nomination; nothing else (a pair's gameplay datagram never reaches this call).
        let taken = if held.seat { dht(datagram) || datagram.starts_with(VOLUNTEER_DATAGRAM) } else { held.open && dht(datagram) };
        if !taken || datagram.len() > DHT_BYTES { return false; }
        if held.queue.len() >= DHT_HELD {
            held.full = held.full.saturating_add(1);
            return false;
        }
        held.queue.push_back((from, datagram.into()));
        true
    }

    /// §4a: a volunteer lane's datagram for the join's rendezvous while the seat's resume is due
    /// (the caller checked the lane and the time), within the same bounds. Whether it was kept.
    pub(crate) fn offer_resume(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        let Ok(mut held) = self.0.try_lock() else { return false };
        if datagram.len() > DHT_BYTES || held.resume.len() >= DHT_HELD { return false; }
        held.resume.push_back((from, datagram.into()));
        true
    }

    /// The worker's next datagram, copied into `out`: a resume lane's first, then the DHT's.
    pub(crate) fn take(&self, out: &mut [u8]) -> Option<(SocketAddrV4, usize)> {
        let mut held = self.0.try_lock().ok()?;
        let (from, datagram) = match held.resume.pop_front() { Some(next) => next, None => held.queue.pop_front()? };
        let into = out.get_mut(..datagram.len())?;
        into.copy_from_slice(&datagram);
        Some((from, datagram.len()))
    }

    /// From the member's join on: the worker's socket reads only from this queue, never the
    /// room socket, which the room transport reads alone.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn keep(&self) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).kept = true;
    }

    /// Whether the worker's socket reads from this queue.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    /// A lock that cannot be read must not send the worker's socket back to the room socket:
    /// as `keep` and `set`, this takes the lock, poisoned or not.
    pub(crate) fn kept(&self) -> bool { self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).kept }

    /// Whether the gate is open to unknown DHT nodes now.
    pub(crate) fn is_open(&self) -> bool { self.0.try_lock().is_ok_and(|held| held.open) }

    /// DHT datagrams left out for a full queue so far.
    pub(crate) fn full(&self) -> u32 { self.0.try_lock().map_or(0, |held| held.full) }

    /// Open while a nomination is published; shut drops what was queued (not a seat's).
    fn set(&self, open: bool) {
        // The worker alone locks this; a poisoned lock still shuts the gate.
        let mut held = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        held.open = open;
        if !open && !held.seat { held.queue.clear(); }
    }

    /// Ruling 1407 (R1407b): the handle behind this gate is a seated player's (the join's kept
    /// rendezvous), which looks up its own volunteer and spare on every pass.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn seat(&self) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).seat = true;
    }
}

/// A member's kept DHT worker and its gate.
pub(crate) struct MemberDht<W: Worker> {
    worker: W,
    gate: DhtGate,
}

impl<W: Worker> MemberDht<W> {
    pub(crate) fn new(worker: W, gate: DhtGate) -> Self { Self { worker, gate } }

    /// One pass, after the member's own game traffic: `sync` brings the place's publication up
    /// to date on the worker; the worker ticks only while it publishes, and the gate is open
    /// exactly then. Whether it ticked.
    pub(crate) fn turn(&mut self, sync: impl FnOnce(&mut W), utc: u64, now: u64) -> bool {
        sync(&mut self.worker);
        let live = self.worker.publishing();
        self.gate.set(live);
        if live { self.worker.tick(utc, now); }
        live
    }

    /// The member leaves, its room closes or the program exits: nothing is left published and
    /// the gate is closed.
    pub(crate) fn leave(&mut self) {
        self.worker.withdraw();
        self.gate.set(false);
    }

    #[cfg(test)]
    fn worker(&self) -> &W { &self.worker }
}

impl<W: Worker> Drop for MemberDht<W> {
    fn drop(&mut self) { self.leave(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// A worker that counts what it was asked; `published` is what the last sync left.
    #[derive(Default)]
    struct Counting { published: bool, ticks: u32, withdrawn: u32 }

    impl Worker for Counting {
        fn publishing(&self) -> bool { self.published }
        fn tick(&mut self, _: u64, _: u64) { self.ticks += 1; }
        fn withdraw(&mut self) { self.published = false; self.withdrawn += 1; }
    }

    const NODE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 6881);
    const KRPC: &[u8] = b"d1:ad2:id20:abcdefghijklmnopqrste1:q4:ping1:t2:aa1:y1:qe";

    fn dht(datagram: &[u8]) -> bool { datagram.starts_with(b"d1:") }

    fn member() -> (MemberDht<Counting>, DhtGate) {
        let gate = DhtGate::default();
        (MemberDht::new(Counting::default(), gate.clone()), gate)
    }

    /// Ruling 1407 (R1407b, as Eden 0bb8e964e0): a seated player's handle looks up its own
    /// volunteer and spare on every pass, nominated or not. Its gate keeps the DHT replies and a
    /// volunteer's Knock (EDVT) without a nomination, a shut gate does not drop them, and nothing
    /// else (a pair's frame) is taken.
    #[test]
    fn a_seats_gate_keeps_its_dht_replies_and_a_knock_without_a_nomination() {
        let (mut member, gate) = member();
        assert!(!gate.offer(NODE, KRPC, dht), "not a seat yet: shut");
        gate.seat();
        assert!(gate.offer(NODE, KRPC, dht), "a DHT reply for the seat's own lookup");
        let mut knock = [0u8; 64];
        knock[..6].copy_from_slice(&[b'E', b'D', b'V', b'T', 1, 28]);
        assert!(gate.offer(NODE, &knock, dht), "a volunteer's Knock");
        assert!(!gate.offer(NODE, b"EDMT\x02 pair frame", dht), "never a pair's frame");
        // No nomination: the turn shuts the gate, and the seat's datagrams stay for the worker.
        assert!(!member.turn(|_| (), 1, 16));
        let mut out = [0u8; DHT_BYTES];
        assert_eq!(gate.take(&mut out), Some((NODE, KRPC.len())));
        assert_eq!(gate.take(&mut out).map(|(_, n)| n), Some(64));
        assert!(gate.take(&mut out).is_none());
    }

    /// R1270 A5 row 1: without a nomination the kept worker sends nothing after the join: it is
    /// never ticked, and the gate takes no DHT datagram from an unknown node.
    #[test]
    fn without_a_nomination_the_kept_worker_is_never_ticked_and_the_gate_stays_shut() {
        let (mut member, gate) = member();
        for pass in 0..100 { assert!(!member.turn(|_| {}, 1, pass * 16)); }
        assert_eq!(member.worker().ticks, 0);
        assert!(!gate.is_open() && !gate.offer(NODE, KRPC, dht));
        assert!(gate.take(&mut [0; DHT_BYTES]).is_none());
    }

    /// R1270 A5 row 2 (SSC's part; the core's fixture finds the publication): with a nomination
    /// the worker ticks on each pass and the gate keeps DHT datagrams for it, and nothing else,
    /// within the host ingress's limits.
    #[test]
    fn a_nomination_ticks_the_worker_and_opens_the_gate_to_dht_only() {
        let (mut member, gate) = member();
        assert!(member.turn(|worker| worker.published = true, 1, 16));
        assert_eq!(member.worker().ticks, 1);
        assert!(gate.is_open());
        assert!(gate.offer(NODE, KRPC, dht));
        assert!(!gate.offer(NODE, b"EDMT\x02 not dht", dht));
        assert!(!gate.offer(NODE, &[b'd'; DHT_BYTES + 1], |_| true));
        let mut out = [0; DHT_BYTES];
        assert_eq!(gate.take(&mut out), Some((NODE, KRPC.len())));
        assert_eq!(&out[..KRPC.len()], KRPC);
        for _ in 0..DHT_HELD { assert!(gate.offer(NODE, KRPC, dht)); }
        assert!(!gate.offer(NODE, KRPC, dht));
        assert_eq!(gate.full(), 1);
        assert!(member.turn(|_| {}, 1, 32));
        assert_eq!(member.worker().ticks, 2);
    }

    /// R1270 A5 row 3: a revoked or expired nomination leaves the worker idle on the same pass,
    /// the gate shut and nothing queued for it.
    #[test]
    fn a_revoke_is_silent_on_the_same_pass_and_shuts_the_gate() {
        let (mut member, gate) = member();
        assert!(member.turn(|worker| worker.published = true, 1, 16));
        assert!(gate.offer(NODE, KRPC, dht));
        assert!(!member.turn(|worker| worker.published = false, 1, 32));
        assert_eq!(member.worker().ticks, 1);
        assert!(!gate.is_open() && !gate.offer(NODE, KRPC, dht));
        assert!(gate.take(&mut [0; DHT_BYTES]).is_none());
    }

    /// R1270 A5 row 4: leaving in the middle of a publication withdraws it at once and leaves
    /// nothing behind: no publication, a shut gate, an empty queue and no further tick.
    #[test]
    fn leaving_mid_publication_leaves_nothing_behind() {
        let (mut member, gate) = member();
        assert!(member.turn(|worker| worker.published = true, 1, 16));
        assert!(gate.offer(NODE, KRPC, dht));
        member.leave();
        assert_eq!(member.worker().withdrawn, 1);
        assert!(!member.worker().publishing());
        assert!(!gate.is_open() && gate.take(&mut [0; DHT_BYTES]).is_none());
        // A dropped worker withdraws too.
        let (mut dropped, gate) = super::tests::member();
        assert!(dropped.turn(|worker| worker.published = true, 1, 16));
        drop(dropped);
        assert!(!gate.is_open());
    }

    /// §4a: a volunteer lane's datagram for a held seat's resume reaches the join's rendezvous
    /// whether or not a nomination is published: a shut gate (and its shutting) never drops it,
    /// and it comes before the DHT's. Within the same bounds.
    #[test]
    fn a_resume_lanes_datagram_is_kept_through_a_shut_gate() {
        let (mut member, gate) = member();
        const COOKIE: &[u8] = b"EDRA\x01\x02\x00\x00 the volunteer's cookie";
        assert!(!gate.is_open());
        assert!(gate.offer_resume(NODE, COOKIE));
        assert!(!member.turn(|_| {}, 1, 16), "no nomination: the gate shuts again");
        let mut out = [0; DHT_BYTES];
        assert_eq!(gate.take(&mut out), Some((NODE, COOKIE.len())));
        assert_eq!(&out[..COOKIE.len()], COOKIE);
        assert!(!gate.offer_resume(NODE, &[0; DHT_BYTES + 1]));
        for _ in 0..DHT_HELD { assert!(gate.offer_resume(NODE, COOKIE)); }
        assert!(!gate.offer_resume(NODE, COOKIE), "bounded");
    }
}

#[cfg(test)]
mod poisoned {
    use super::DhtGate;

    /// R1270 A: once kept, the worker's socket never reads the room socket again, whatever
    /// became of the lock.
    #[test]
    fn a_kept_worker_reads_only_its_queue_over_a_poisoned_lock_too() {
        let gate = DhtGate::default();
        gate.keep();
        let held = gate.clone();
        let _ = std::thread::spawn(move || {
            let _guard = held.0.lock().unwrap();
            panic!("poison the gate's lock");
        }).join();
        assert!(gate.0.is_poisoned() && gate.kept());
        assert!(gate.take(&mut [0; 64]).is_none());
    }
}
