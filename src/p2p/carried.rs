//! 0.3.2 admission, creator side: the room connections of guests that joined through a carrying
//! member. ENet addresses such a guest by a typed local address of its seat, never on the wire
//! and never a pair candidate; its datagrams travel sealed through the carrier. The room socket's
//! gate queues the carriers' tunnel datagrams here; the room worker opens them for ENet and seals
//! ENet's answers, on its own pass. Only the room worker takes the lock, and never blocks on it.

use eden_mainline_adapter::secure::{SeatId, SecureRendezvous, ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX};
use crate::p2p::tunnel_budget::TunnelBudget;
use std::{collections::VecDeque, net::{Ipv4Addr, SocketAddrV4}, sync::{atomic::{AtomicBool, AtomicU32, Ordering::Relaxed}, Arc, Mutex}};

/// Ruling 1285 D: core results and lock attempts that change nothing but were dropped without a
/// trace before: a creator's flight the core failed on, a carrier's tunnel datagram whose queue
/// was busy, a member place the core could not begin, and a carried seat's address that could
/// not be taken or freed for a busy queue. Counts only, for one trace line per change.
pub(crate) struct Lost { counts: [AtomicU32; 5] }

pub(crate) const CONTROL_ERROR: usize = 0;
pub(crate) const OFFER_BUSY: usize = 1;
pub(crate) const BEGIN_ERROR: usize = 2;
pub(crate) const ADD_BUSY: usize = 3;
pub(crate) const REMOVE_BUSY: usize = 4;

pub(crate) static LOST: Lost = Lost { counts: [const { AtomicU32::new(0) }; 5] };

impl Lost {
    pub(crate) fn count(&self, what: usize) { self.counts[what].fetch_add(1, Relaxed); }
    pub(crate) fn read(&self) -> [u32; 5] { std::array::from_fn(|at| self.counts[at].load(Relaxed)) }
    /// One count-only line when a count changed since `was`.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn line(&self, was: &mut [u32; 5]) -> Option<String> {
        let now = self.read();
        if now == *was { return None; }
        *was = now;
        Some(format!("p2p admission lost control_error={} offer_busy={} begin_error={} add_busy={} remove_busy={}", now[0], now[1], now[2], now[3], now[4]))
    }
}

/// The creator's carried seats: each one's local address (`Carried`) and the observed address
/// its carrier reported, from its attachment to its release (Ruling 1285 point 4).
#[derive(Default)]
pub(crate) struct CarriedSeats {
    pub(crate) queues: Carried,
    hints: Vec<(u64, Option<SocketAddrV4>)>,
    /// 0.3.2 outside admission: the seats that joined through an outside volunteer.
    outside: Vec<u64>,
}

impl CarriedSeats {
    /// A carried attachment: a local address only when a held place is free, so a seat that
    /// finds no place takes none. `outside`: the seat joined through an outside volunteer
    /// (0.3.2 outside admission), whose route the core seals and opens by its own calls; its
    /// observed address is a hint as a carrier's is (Ruling 1281 C).
    pub(crate) fn attach(&mut self, seat: u64, observed: Option<SocketAddrV4>, place_free: bool, outside: bool) -> Option<SocketAddrV4> {
        if !place_free { return None; }
        let local = self.queues.add(seat, outside)?;
        self.hints.push((seat, observed));
        if outside { self.outside.push(seat); }
        Some(local)
    }

    /// The seat is gone (released, or its guest left by its own Leave): address and hint free.
    pub(crate) fn release(&mut self, seat: u64) {
        self.queues.remove(seat);
        self.hints.retain(|(held, _)| *held != seat);
        self.outside.retain(|held| *held != seat);
    }

    /// The creator's held places after its tick: a place whose seat the core let go (its guest
    /// never attached, or it timed out) is freed, and with it that seat's carried address, hint
    /// and outside mark (a0d9 47db60a): an outside seat whose volunteer tuple was never learned
    /// would otherwise keep the gate open to tunnel datagrams from anyone.
    pub(crate) fn free_dead<A>(&mut self, held: &mut [Option<(SeatId, A)>], live: &mut dyn FnMut(SeatId) -> bool) {
        for slot in held.iter_mut() {
            let Some(seat) = slot.as_ref().map(|(seat, _)| *seat) else { continue };
            if !live(seat) {
                self.release(seat.get());
                *slot = None;
            }
        }
    }

    /// Whether `seat` joined through an outside volunteer.
    pub(crate) fn outside(&self, seat: u64) -> bool { self.outside.contains(&seat) }

    /// Whether `seat` joined through a carrier.
    pub(crate) fn holds(&self, seat: u64) -> bool { self.hints.iter().any(|(held, _)| *held == seat) }

    /// The observed address the carrier reported for `seat`.
    pub(crate) fn hint(&self, seat: u64) -> Option<Option<SocketAddrV4>> { self.hints.iter().find(|(held, _)| *held == seat).map(|&(_, hint)| hint) }

    /// Ruling 1284: whether the creator's admission turn goes past its carriers: only with a
    /// carrier or a carried seat.
    pub(crate) fn active(&self, carriers: bool) -> bool { carriers || !self.hints.is_empty() }
}

/// An EDRA tunnel datagram's first bytes: magic, version 1, kind 5 (Sealed), two zero bytes.
const SEALED_EDRA: &[u8; 8] = b"EDRA\x01\x05\x00\x00";

/// The most datagrams each queue holds; the oldest is dropped beyond it, like a lost datagram.
const HELD: usize = 32;
/// The most carried seats at once (a room of four has three guests; Eden rooms hold eight).
const SEATS: usize = 7;

/// The typed local address ENet knows a carried seat by: loopback, port 0, never sent to.
pub(crate) fn local_address(slot: usize) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(127, 77, 0, 1 + slot as u8), 0)
}

#[derive(Default)]
struct Queues {
    /// The carried seats, by slot: seat and its local address.
    seats: [Option<u64>; SEATS],
    /// 0.3.2 outside admission, by slot: the seat's route is an outside volunteer's, with the
    /// volunteer's tuple once a datagram of it opened for the seat (None until then).
    outside: [Option<Option<SocketAddrV4>>; SEATS],
    /// Tunnel datagrams from carriers, as read: source and bytes.
    inbound: VecDeque<(SocketAddrV4, Box<[u8]>)>,
    /// Opened datagrams for ENet: local address and bytes.
    to_enet: VecDeque<(SocketAddrV4, Box<[u8]>)>,
    /// ENet's datagrams to a carried seat: local address and bytes.
    from_enet: VecDeque<(SocketAddrV4, Box<[u8]>)>,
    counts: TunnelCounts,
    /// Ruling 1333 C: each carried seat's down direction of its carrier's window, as this room
    /// sends into it (`tunnel_budget`), by slot.
    windows: [TunnelBudget; SEATS],
    /// §12 (R2): the direct seats: seat and the address ENet knows it by. b4 (as Eden's creator,
    /// hub.cpp:899-923): ENet's every datagram to one asks the core on the worker's pass; what
    /// the core seals goes sealed to the core's target (a moved path, a member's tunnel, a
    /// volunteer's lane), anything else plain to that address. No guess of SSC's own.
    direct: Vec<(u64, SocketAddrV4)>,
    /// §12 (co6): the direct seats that resumed onto a volunteer's lane; the creator keeps that
    /// lane's lease for them, as for an outside seat (`outside`).
    direct_outside: Vec<u64>,
    /// The tuples a seat's datagram has opened from (seat and tuple; the newest `SEEN` of them): a
    /// lane's or the seat's own path's. Such a tuple is the seat's, not a stranger's: it keeps the
    /// full queue, so a stranger's flood of the right shape cannot starve it (`from_a_seat`).
    seen: Vec<(u64, SocketAddrV4)>,
}

/// The most tuples kept in `Queues::seen`: two for each seat (a seat between two paths).
const SEEN: usize = 2 * (SEATS + 1);

/// R1265 D: one end of the admission tunnel, counts only (no address, no identity), for the
/// existing trace path. The creator's for all its carried seats, or a joined guest's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TunnelCounts {
    /// Tunnel datagrams read; opened for ENet; not opened (scope, replay, window, late).
    pub(crate) read: u32,
    pub(crate) opened: u32,
    pub(crate) unopened: u32,
    /// ENet datagrams sealed and written; over the tunnel's 1,024 B (before any copy); not
    /// sealed; sealed but not written by the socket.
    pub(crate) sealed: u32,
    pub(crate) oversize: u32,
    pub(crate) unsealed: u32,
    pub(crate) unsent: u32,
    /// Datagrams a full queue dropped, as a lost datagram would be.
    pub(crate) dropped: u32,
    /// 0.3.2 outside admission (Ruling 1273 A): lease renewals sealed and written, written by
    /// nobody (the socket took none), and the volunteer’s acknowledgements opened.
    pub(crate) renewals: u32,
    pub(crate) renewal_unsent: u32,
    pub(crate) renewal_acks: u32,
    /// From the carrier or volunteer and no tunnel datagram at all: dropped, never ENet's.
    pub(crate) foreign: u32,
    /// Ruling 1333 C: room packets the tunnel's window had game room for, and those dropped
    /// before ENet for want of it.
    pub(crate) game_admitted: u32,
    pub(crate) game_dropped: u32,
    /// b4: ENet's datagrams to a direct seat the core sealed nothing for, written plain to it.
    pub(crate) plain: u32,
}

impl TunnelCounts {
    /// R1265 D: one count-only trace line for side when a count other than the throughput
    /// changed, or at most every 256 datagrams carried each way; was is the last one logged.
    pub(crate) fn line(self, side: &str, was: &mut Self) -> Option<String> {
        let quiet = |c: Self| (c.unopened, c.oversize, c.unsealed, c.unsent, c.dropped, c.renewal_unsent, c.foreign);
        // Dropped game packets come on most passes of an overloaded tunnel, and the room worker
        // writes this line to the log file: the first one, then as the throughput.
        let moved = self.opened >= was.opened.saturating_add(256) || self.sealed >= was.sealed.saturating_add(256)
            || (was.game_dropped == 0 && self.game_dropped != 0) || self.game_dropped >= was.game_dropped.saturating_add(256);
        if quiet(self) == quiet(*was) && !moved { return None; }
        *was = self;
        Some(format!("p2p admission tunnel side={side} read={} opened={} unopened={} sealed={} oversize={} unsealed={} unsent={} dropped={} renewals={} renewal_unsent={} renewal_acks={} foreign={} game_admitted={} game_dropped={} plain={}",
            self.read, self.opened, self.unopened, self.sealed, self.oversize, self.unsealed, self.unsent, self.dropped, self.renewals, self.renewal_unsent, self.renewal_acks, self.foreign, self.game_admitted, self.game_dropped, self.plain))
    }
}

/// Shared by the room socket and the room worker. `.1`: a direct seat was held in this room (one
/// load before any lock on ENet's send to an address that is no carried seat's).
#[derive(Clone, Default)]
pub(crate) struct Carried(Arc<Mutex<Queues>>, Arc<AtomicBool>);

impl Carried {
    /// Only the room worker locks, and never while it already holds the lock.
    fn queues(&self) -> Option<std::sync::MutexGuard<'_, Queues>> { self.0.try_lock().ok() }

    fn slot_of(address: SocketAddrV4) -> Option<usize> {
        let [a, b, c, d] = address.ip().octets();
        ((a, b, c) == (127, 77, 0) && address.port() == 0 && d >= 1).then(|| usize::from(d - 1)).filter(|slot| *slot < SEATS)
    }

    /// A carried seat the creator committed: its local address.
    pub(crate) fn add(&self, seat: u64, outside: bool) -> Option<SocketAddrV4> {
        let Some(mut queues) = self.queues() else { LOST.count(ADD_BUSY); return None };
        let slot = queues.seats.iter().position(|held| *held == Some(seat))
            .or_else(|| queues.seats.iter().position(Option::is_none))?;
        if queues.seats[slot] != Some(seat) { queues.windows[slot] = TunnelBudget::default(); }
        queues.seats[slot] = Some(seat);
        queues.outside[slot] = outside.then_some(None);
        Some(local_address(slot))
    }

    /// The seat left: its local address is free again, and nothing queued for it stays.
    pub(crate) fn remove(&self, seat: u64) {
        let Some(mut queues) = self.queues() else { LOST.count(REMOVE_BUSY); return };
        queues.seen.retain(|(held, _)| *held != seat);
        Self::remove_direct(&mut queues, seat);
        let Some(slot) = queues.seats.iter().position(|held| *held == Some(seat)) else { return };
        queues.seats[slot] = None;
        queues.outside[slot] = None;
        queues.windows[slot] = TunnelBudget::default();
        let gone = local_address(slot);
        queues.to_enet.retain(|(at, _)| *at != gone);
        queues.from_enet.retain(|(at, _)| *at != gone);
    }

    /// §12 (R2): a direct seat the creator seated at `address` (ENet's peer address for it).
    pub(crate) fn add_direct(&self, seat: u64, address: SocketAddrV4) {
        let Some(mut queues) = self.queues() else { LOST.count(ADD_BUSY); return };
        queues.direct.retain(|(held, ..)| *held != seat);
        queues.direct.push((seat, address));
        self.1.store(true, Relaxed);
    }

    /// A direct seat left: nothing queued for it stays.
    fn remove_direct(queues: &mut Queues, seat: u64) {
        queues.direct_outside.retain(|held| *held != seat);
        let Some(at) = queues.direct.iter().position(|(held, ..)| *held == seat) else { return };
        let (_, gone) = queues.direct.swap_remove(at);
        queues.to_enet.retain(|(at, _)| *at != gone);
        queues.from_enet.retain(|(at, _)| *at != gone);
    }

    /// Whether ENet's datagram to `to` goes through the room worker's pass: a carried seat's
    /// local address, or (§12, R2; b4) a direct seat's address, whose datagrams the core seals
    /// when its path moved and the pass writes plain otherwise.
    pub(crate) fn routes(&self, to: SocketAddrV4) -> bool {
        if Self::slot_of(to).is_some() { return self.seat_of(to).is_some(); }
        self.1.load(Relaxed) && self.queues().is_some_and(|queues| queues.direct.iter().any(|&(_, at)| at == to))
    }

    /// Whether `to` is a carried seat's local address (never written to as such).
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn local(to: SocketAddrV4) -> bool { Self::slot_of(to).is_some() }

    /// Bytes taken on the host queue (zero if dropped); None goes to the socket.
    pub(crate) fn route_enet(queue: Option<&Self>, closing: bool, to: SocketAddrV4, bytes: &[u8]) -> Option<usize> {
        // A carried seat has no UDP fallback, even after discovery stopped.
        if !Self::local(to) && (closing || !queue.is_some_and(|q| q.routes(to))) { return None; }
        Some(if queue.is_some_and(|q| q.send_from_enet(to, bytes)) { bytes.len() } else { 0 })
    }

    /// Whether a seat of any kind is held (carried or direct).
    fn any_seat(queues: &Queues) -> bool { queues.seats.iter().any(Option::is_some) || !queues.direct.is_empty() }

    /// §12: whether `datagram` from someone who is no member may be a volunteer lane's sealed
    /// tunnel datagram for a seat that resumed there (EDRA version 1, kind Sealed): only while
    /// a seat is held. Never admission control, which stays the core's ingress's.
    pub(crate) fn lane_data(&self, datagram: &[u8]) -> bool {
        datagram.starts_with(SEALED_EDRA) && self.queues().is_some_and(|queues| Self::any_seat(&queues))
    }

    /// Whether the worker's pass has datagrams to move either way.
    pub(crate) fn pending(&self) -> bool { self.queues().is_some_and(|queues| !queues.inbound.is_empty() || !queues.from_enet.is_empty()) }

    /// R1265 D: the creator's tunnel counts so far.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn counts(&self) -> Option<TunnelCounts> { Some(self.queues()?.counts) }

    /// The seat of a local address.
    pub(crate) fn seat_of(&self, address: SocketAddrV4) -> Option<u64> {
        let slot = Self::slot_of(address)?;
        self.queues()?.seats[slot]
    }

    /// The gate: a tunnel datagram from an admitted member, for the worker. Whether it was kept.
    pub(crate) fn offer(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        if !datagram.starts_with(b"EDRA") || datagram.len() > ADMISSION_WIRE_MAX { return false; }
        let Some(mut queues) = self.queues() else { LOST.count(OFFER_BUSY); return false };
        queues.counts.read += 1;
        if queues.inbound.len() >= HELD { queues.inbound.pop_front(); queues.counts.dropped += 1; }
        queues.inbound.push_back((from, datagram.into()));
        true
    }

    /// 0.3.2 outside admission: a tunnel datagram from someone who is no member (an outside
    /// seat's volunteer, or a stranger while that seat's tuple is not known yet). The room's
    /// own carried seats go first: it never pushes a queued datagram out and takes at most half
    /// of the places. Whether it was kept.
    pub(crate) fn offer_outside(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        if !datagram.starts_with(b"EDRA") || datagram.len() > ADMISSION_WIRE_MAX { return false; }
        let Some(mut queues) = self.queues() else { LOST.count(OFFER_BUSY); return false };
        queues.counts.read += 1;
        Self::keep(&mut queues, from, datagram)
    }

    /// A datagram from a tuple that is no member's. From a tuple a seat's datagram has opened from
    /// it is that seat's and gets the full queue (the oldest gives way, as for a member); from
    /// anyone else it never pushes a queued datagram out and takes at most half of the places.
    fn keep(queues: &mut Queues, from: SocketAddrV4, datagram: &[u8]) -> bool {
        if queues.seen.iter().any(|(_, tuple)| *tuple == from) {
            if queues.inbound.len() >= HELD { queues.inbound.pop_front(); queues.counts.dropped += 1; }
        } else if queues.inbound.len() >= HELD / 2 {
            queues.counts.dropped += 1;
            return false;
        }
        queues.inbound.push_back((from, datagram.into()));
        true
    }

    /// R1 (§12): a seat's own sealed path frame (SEA1/SEC1/SEH1) from any tuple, while a carried
    /// seat is held. Like a stranger's, it never pushes a queued datagram out and takes at most
    /// half of the places; the core opens it on the worker's pass (`open_carried`). Whether it
    /// was kept.
    pub(crate) fn offer_seat_path(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        if !crate::p2p::tunnel::seat_path_frame(datagram) { return false; }
        let Some(mut queues) = self.queues() else { LOST.count(OFFER_BUSY); return false };
        if !Self::any_seat(&queues) { return false; }
        queues.counts.read += 1;
        Self::keep(&mut queues, from, datagram)
    }

    /// 0.3.2 outside admission: whether a tunnel datagram from `from`, who is no member, may be
    /// an outside route's: only while an outside seat is held, and once that seat's volunteer
    /// tuple is known (its first datagram opened), only from that tuple. Nothing is queued here.
    pub(crate) fn outside_from(&self, from: SocketAddrV4) -> bool {
        self.queues().is_some_and(|queues| queues.outside.iter().flatten().any(|tuple| tuple.is_none_or(|tuple| tuple == from)))
    }

    /// Ruling 1333 C: whether a room packet of `len` bytes for the ENet address `to` may go to
    /// ENet at `now`. Only a carried seat's local address is asked; any other address is no
    /// tunnel's and always may. A carried seat's copy needs game room in its carrier's window.
    pub(crate) fn admit_game(&self, to: SocketAddrV4, len: usize, now: u64) -> bool {
        let Some(slot) = Self::slot_of(to) else { return true };
        // Only the room worker locks; a lock it cannot take asks nothing of the window.
        let Some(mut queues) = self.queues() else { return true };
        if queues.seats[slot].is_none() { return true; }
        let admitted = queues.windows[slot].admit_game(len, now);
        if admitted { queues.counts.game_admitted += 1; } else { queues.counts.game_dropped += 1; }
        admitted
    }

    /// The room socket: the next opened datagram for ENet, into `out`.
    pub(crate) fn take_for_enet(&self, out: &mut [u8]) -> Option<(SocketAddrV4, usize)> {
        let (at, datagram) = self.queues()?.to_enet.pop_front()?;
        let n = datagram.len();
        out.get_mut(..n)?.copy_from_slice(&datagram);
        Some((at, n))
    }

    /// The room socket: ENet sends `datagram` to a carried seat's local address. Whether it was
    /// taken (over the tunnel's size it is refused before anything is copied).
    pub(crate) fn send_from_enet(&self, to: SocketAddrV4, datagram: &[u8]) -> bool {
        let Some(mut queues) = self.queues() else { return false };
        let held = match Self::slot_of(to) {
            Some(slot) => queues.seats[slot].is_some(),
            // §12 (R2; b4): a direct seat, whatever its path.
            None => queues.direct.iter().any(|&(_, at)| at == to),
        };
        if !held { return false; }
        // The tunnel's size is a carried seat's limit. A direct seat on its plain path has none: a
        // 0.3.1 guest joins by code with ENet's stock size, and what the core cannot seal goes plain.
        if Self::slot_of(to).is_some() && datagram.len() > ADMISSION_DATAGRAM_MAX { queues.counts.oversize += 1; return false; }
        if queues.from_enet.len() >= HELD { queues.from_enet.pop_front(); queues.counts.dropped += 1; }
        queues.from_enet.push_back((to, datagram.into()));
        true
    }

    /// The room worker's pass: open what the carriers sent, seal what ENet sent, each written
    /// to its carrier by `write`. How many datagrams went each way.
    pub(crate) fn pump(&self, room: &mut SecureRendezvous, now: u64, write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> (usize, usize) {
        let Some(mut queues) = self.queues() else { return (0, 0) };
        let (mut opened, mut sealed) = (0, 0);
        let mut scratch = vec![0u8; ADMISSION_WIRE_MAX];
        let mut plain = [0u8; ADMISSION_DATAGRAM_MAX];
        let outside = queues.outside.iter().any(Option::is_some) || !queues.direct_outside.is_empty();
        while let Some((from, datagram)) = queues.inbound.pop_front() {
            // A member's route first; then the outside route's data (an outside seat, or §12 any
            // seat resumed through a volunteer's lane) and its lease acknowledgement (typed
            // control, never ENet's).
            let carried = room.open_carried(from, now, &datagram, &mut scratch, &mut plain);
            let via_outside = carried.is_none();
            let got = carried.or_else(|| room.open_outside(from, now, &datagram, &mut scratch, &mut plain));
            let Some((seat, n)) = got else {
                if outside && room.open_outside_renewal(from, now, &datagram) { queues.counts.renewal_acks += 1; } else { queues.counts.unopened += 1; }
                continue;
            };
            let at = match queues.seats.iter().position(|held| *held == Some(seat.get())) {
                Some(slot) => {
                    // The outside seat's volunteer tuple, from the first datagram that opened for it.
                    // §12 (co6): a seat that resumed onto a volunteer's lane becomes an outside seat
                    // (its lease kept), and one back on a member's tunnel or its own path is not.
                    if via_outside {
                        match &mut queues.outside[slot] {
                            Some(tuple @ None) => *tuple = Some(from),
                            Some(Some(_)) => {}
                            none => *none = Some(Some(from)),
                        }
                    } else {
                        queues.outside[slot] = None;
                    }
                    local_address(slot)
                }
                // §12 (R2): a direct seat's datagram through the core; ENet hears it at the
                // address it knows the seat by.
                None => {
                    // §12 (co6): a direct seat on a volunteer's lane keeps that lane's lease too.
                    queues.direct_outside.retain(|held| *held != seat.get());
                    if via_outside { queues.direct_outside.push(seat.get()); }
                    let Some(&(_, address)) = queues.direct.iter().find(|(held, ..)| *held == seat.get()) else { queues.counts.unopened += 1; continue };
                    address
                }
            };
            // The tuple this seat's datagram opened from is the seat's from now on (`keep`).
            if !queues.seen.contains(&(seat.get(), from)) {
                if queues.seen.len() >= SEEN { queues.seen.remove(0); }
                queues.seen.push((seat.get(), from));
            }
            queues.counts.opened += 1;
            // b4: a direct seat's empty seat-path frame (an Eden guest proves its own tuple at every
            // join) is no ENet datagram; Eden's creator skips it too (hub.cpp:1000).
            if n == 0 && Self::slot_of(at).is_none() { continue; }
            if queues.to_enet.len() >= HELD { queues.to_enet.pop_front(); queues.counts.dropped += 1; }
            queues.to_enet.push_back((at, plain[..n].into()));
            opened += 1;
        }
        let mut wire = vec![0u8; ADMISSION_WIRE_MAX];
        while let Some((to, datagram)) = queues.from_enet.pop_front() {
            // A carried seat by its local address; §12 (R2) a direct seat by its own.
            let slot = Self::slot_of(to);
            let seat = match slot {
                Some(slot) => queues.seats[slot],
                None => queues.direct.iter().find(|&&(_, at)| at == to).map(|&(seat, _)| seat),
            };
            let Some(seat) = seat.and_then(SeatId::from_raw) else { continue };
            // R2 (§12): `seal_carried` picks a moved seat's own path itself, whatever carried it
            // in; a seat on a volunteer's lane (an outside seat, or one resumed there) is the
            // outside route's.
            let sealed_for = room.seal_carried(seat, now, &datagram, &mut wire)
                .or_else(|| room.seal_outside(seat, now, &datagram, &mut wire));
            let Some((carrier, n)) = sealed_for else {
                // b4 (Eden's creator, hub.cpp:910-927): a direct seat the core seals nothing for
                // is on its first, plain path: ENet's datagram goes there as it is. A carried seat
                // has no plain path; its datagram is counted as unsealed.
                if slot.is_none() {
                    if write(to, &datagram) { queues.counts.plain += 1; } else { queues.counts.unsent += 1; }
                } else { queues.counts.unsealed += 1; }
                continue;
            };
            if write(carrier, &wire[..n]) {
                sealed += 1;
                queues.counts.sealed += 1;
                // The carrier charges it to this seat's down window.
                if let Some(slot) = slot { queues.windows[slot].sent(n, now); }
            } else { queues.counts.unsent += 1; }
        }
        // 0.3.2 outside admission (Ruling 1273 A, Ruling 1289 C3): each outside seat's lease on
        // the refresh opportunity of every pass; the core seals one only when it is due and
        // repeats an unanswered one at most twice. Nothing due is the core's None.
        for slot in 0..SEATS {
            if queues.outside[slot].is_none() { continue; }
            let Some(seat) = queues.seats[slot].and_then(SeatId::from_raw) else { continue };
            let Some((volunteer, n)) = room.seal_outside_renewal(seat, now, true, &mut wire) else { continue };
            if write(volunteer, &wire[..n]) { queues.counts.renewals += 1; queues.windows[slot].sent(n, now); } else { queues.counts.renewal_unsent += 1; }
        }
        for seat in queues.direct_outside.clone() {
            let Some(seat) = SeatId::from_raw(seat) else { continue };
            let Some((volunteer, n)) = room.seal_outside_renewal(seat, now, true, &mut wire) else { continue };
            if write(volunteer, &wire[..n]) { queues.counts.renewals += 1; } else { queues.counts.renewal_unsent += 1; }
        }
        (opened, sealed)
    }
}

const _: () = assert!(ADMISSION_WIRE_MAX > ADMISSION_DATAGRAM_MAX);

#[cfg(test)]
mod tests {
    use super::*;

    /// Ruling 1285 point 4 (a0d9 27760b2): a carried guest that leaves by its own Leave frees its
    /// address and hint, so seven such leaves still let an eighth carried join be seated; an
    /// attachment with no held place free keeps no address.
    #[test]
    fn carried_seats_free_their_address_on_leave_and_take_none_without_a_place() {
        let mut seats = CarriedSeats::default();
        let hint = Some(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 7));
        for seat in 1..=7 {
            assert!(seats.attach(seat, hint, true, false).is_some());
            assert!(seats.holds(seat) && seats.hint(seat) == Some(hint));
            seats.release(seat);
            assert!(!seats.holds(seat) && seats.queues.seat_of(local_address(0)).is_none());
        }
        assert!(seats.attach(8, hint, true, false).is_some(), "the eighth carried join is seated");
        seats.release(8);
        // No held place: nothing is taken, so all seven addresses stay free.
        for seat in 10..20 { assert!(seats.attach(seat, hint, false, false).is_none()); }
        assert!(!seats.active(false));
        for seat in 20..27 { assert!(seats.attach(seat, hint, true, false).is_some()); }
        assert!(seats.attach(27, hint, true, false).is_none(), "seven at once");
    }

    /// Ruling 1284 (a0d9 8f2df82): a room without a carrier and without a carried seat goes no
    /// further than the carriers' loop; one with either does.
    #[test]
    fn only_a_room_with_a_carrier_or_a_carried_seat_asks_for_carried_attachments() {
        let mut seats = CarriedSeats::default();
        assert!(!seats.active(false));
        assert!(seats.active(true));
        assert!(seats.attach(3, None, true, false).is_some());
        assert!(seats.active(false));
        seats.release(3);
        assert!(!seats.active(false));
    }

    /// Review of Ruling 1333 C: under overload a game packet is dropped on most passes. The
    /// trace line is written to the log file by the room worker, so drops must not write one
    /// line a pass: the first drop is logged, then one line per 256, as for the throughput.
    #[test]
    fn dropped_game_packets_do_not_write_a_trace_line_each_pass() {
        let (mut counts, mut was, mut lines) = (TunnelCounts::default(), TunnelCounts::default(), 0);
        for _ in 0..600 {
            counts.game_dropped += 1;
            if counts.line("creator", &mut was).is_some() { lines += 1; }
        }
        assert_eq!(lines, 3, "the first drop, then one line per 256 of 600");
    }

    /// Ruling 1285 D: a count-only line when a lost result was counted, none otherwise.
    #[test]
    fn lost_results_are_counted_in_one_line() {
        let mut was = LOST.read();
        assert!(LOST.line(&mut was).is_none());
        LOST.count(CONTROL_ERROR);
        let line = LOST.line(&mut was).unwrap();
        assert!(line.starts_with("p2p admission lost control_error=") && !line.contains("refus"));
        assert!(LOST.line(&mut was).is_none());
    }
    use eden_mainline_adapter::secure::admission_fixture::{carried_join, Side3};

    /// 0.3.2 outside admission: an outside seat takes a local address as a carried one does and
    /// is known as outside. Only while one is held may a non-member's tunnel datagram be an
    /// outside route's. One the core does not open is counted and reaches no ENet.
    #[test]
    fn an_outside_seat_is_held_like_a_carried_one_and_opens_the_gate_only_while_held() {
        let mut seats = CarriedSeats::default();
        let volunteer = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 8), 8);
        assert!(!seats.queues.outside_from(volunteer), "no outside seat: no outside datagram");
        let local = seats.attach(4, None, true, true).unwrap();
        assert!(seats.outside(4) && seats.holds(4) && seats.queues.seat_of(local) == Some(4));
        assert!(seats.queues.outside_from(volunteer));
        let mut join = carried_join();
        let mut forged = vec![0; 80];
        forged[..6].copy_from_slice(b"EDRA\x01\x01");
        assert!(seats.queues.offer(volunteer, &forged));
        assert_eq!(seats.queues.pump(&mut join.creator, join.joined_at + 1, &mut |_, _| true), (0, 0));
        assert_eq!(seats.queues.counts().map(|c| (c.read, c.opened, c.unopened, c.renewal_acks, c.renewals)), Some((1, 0, 1, 0, 0)));
        let mut enet = [0; 1_400];
        assert!(seats.queues.take_for_enet(&mut enet).is_none());
        seats.release(4);
        assert!(!seats.outside(4) && !seats.queues.outside_from(volunteer));
    }

    /// a0d9 47db60a, defect 1: a held place whose seat the core let go frees its carried entry.
    /// A dead outside seat whose volunteer tuple was never learned then no longer opens the gate
    /// to anyone, and its local address is free; a live member-carried seat keeps its own.
    #[test]
    fn a_dead_seats_place_frees_its_carried_entry_and_closes_the_gate() {
        let mut seats = CarriedSeats::default();
        let stranger = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
        let (outside, member) = (SeatId::from_raw(4).unwrap(), SeatId::from_raw(5).unwrap());
        let mut held = [None; 3];
        held[0] = seats.attach(outside.get(), None, true, true).map(|local| (outside, local));
        held[2] = seats.attach(member.get(), None, true, false).map(|local| (member, local));
        assert!(seats.queues.outside_from(stranger), "an outside seat without its tuple yet");
        // The core keeps the member-carried seat and lets the outside one go.
        seats.free_dead(&mut held, &mut |seat| seat == member);
        assert!(held[0].is_none() && held[2].is_some_and(|(seat, _)| seat == member));
        assert!(!seats.holds(4) && !seats.outside(4) && seats.holds(5));
        assert!(!seats.queues.outside_from(stranger), "the gate is closed to strangers again");
        assert_eq!(seats.queues.seat_of(local_address(0)), None, "its local address is free");
        // Every place's seat gone: nothing carried is left.
        seats.free_dead(&mut held, &mut |_| false);
        assert!(held.iter().all(Option::is_none) && !seats.active(false));
    }

    /// While an outside seat's volunteer tuple is not known yet, anyone's tunnel datagram
    /// passes the gate. Such a burst never pushes out a member-carried seat's datagrams and
    /// leaves them half of the places.
    #[test]
    fn a_strangers_burst_costs_the_member_carried_seats_nothing() {
        let mut seats = CarriedSeats::default();
        seats.attach(4, None, true, true).unwrap();
        let (carrier, stranger) = (
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 5), 5),
            SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9),
        );
        let mut datagram = vec![0; 80];
        datagram[..6].copy_from_slice(b"EDRA\x01\x01");
        for _ in 0..HELD / 2 { assert!(seats.queues.offer(carrier, &datagram)); }
        let kept = (0..HELD).filter(|_| seats.queues.offer_outside(stranger, &datagram)).count();
        assert_eq!(kept, 0, "a full half belongs to the member-carried seats");
        for _ in 0..HELD / 2 { assert!(seats.queues.offer(carrier, &datagram)); }
        let from = |who| seats.queues.queues().unwrap().inbound.iter().filter(|(from, _)| *from == who).count();
        assert_eq!((from(carrier), from(stranger)), (HELD, 0), "every member-carried datagram kept");

        // An empty queue takes a stranger's burst up to half, and the carrier's still fit.
        let seats = { let mut fresh = CarriedSeats::default(); fresh.attach(4, None, true, true).unwrap(); fresh };
        let kept = (0..HELD).filter(|_| seats.queues.offer_outside(stranger, &datagram)).count();
        assert_eq!(kept, HELD / 2);
        for _ in 0..HELD / 2 { assert!(seats.queues.offer(carrier, &datagram)); }
        let from = |who| seats.queues.queues().unwrap().inbound.iter().filter(|(from, _)| *from == who).count();
        assert_eq!((from(carrier), from(stranger)), (HELD / 2, HELD / 2));
    }

    /// A guest's ENet datagram through the carrier reaches ENet at the seat's local address, and
    /// ENet's answer to that address reaches the guest; 1,025 B to the seat is refused.
    #[test]
    fn a_carried_seat_talks_to_enet_by_its_local_address() {
        let mut join = carried_join();
        let carried = Carried::default();
        let local = carried.add(join.seat.get(), false).expect("a local address for the carried seat");
        assert_eq!(carried.seat_of(local), Some(join.seat.get()));
        let now = join.joined_at + 1;
        // The guest sends; the carrier forwards; the creator's room socket reads it.
        let mut wire = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.endpoint.seal(now, &[0x61; 300], &mut wire).unwrap();
        assert!(join.send_raw(Side3::Guest, to, &wire[..n]));
        let (from, packet) = join.next_raw(Side3::Member).unwrap();
        let mut forwarded = [0; ADMISSION_WIRE_MAX];
        let mut out = None;
        join.forwarder.admission_forward(&mut join.carrier_control, now, (from, &packet), &mut forwarded, |to, wire| { out = Some((to, wire.to_vec())); true }).unwrap();
        let (to, wire) = out.unwrap();
        assert!(join.send_raw(Side3::Member, to, &wire));
        let (from, packet) = join.next_raw(Side3::Creator).unwrap();
        assert!(carried.offer(from, &packet));
        let mut writes = Vec::new();
        assert_eq!(carried.pump(&mut join.creator, now, &mut |to, wire| { writes.push((to, wire.to_vec())); true }), (1, 0));
        let mut enet = [0; 1_400];
        assert_eq!(carried.take_for_enet(&mut enet), Some((local, 300)));
        assert_eq!(&enet[..300], &[0x61; 300][..]);
        // ENet answers the local address: sealed for the carrier on the next pump.
        assert!(carried.send_from_enet(local, &[0x62; 200]));
        assert!(!carried.send_from_enet(local, &[0x63; ADMISSION_DATAGRAM_MAX + 1]));
        assert_eq!(carried.pump(&mut join.creator, now, &mut |to, wire| { writes.push((to, wire.to_vec())); true }), (0, 1));
        let (to, wire) = writes.pop().unwrap();
        assert_eq!(to, join.member_addr);
        assert!(join.send_raw(Side3::Creator, to, &wire));
        let (from, packet) = join.next_raw(Side3::Member).unwrap();
        let mut out = None;
        join.forwarder.admission_forward(&mut join.carrier_control, now, (from, &packet), &mut forwarded, |to, wire| { out = Some((to, wire.to_vec())); true }).unwrap();
        let (to, wire) = out.unwrap();
        assert!(join.send_raw(Side3::Member, to, &wire));
        let (from, packet) = join.next_raw(Side3::Guest).unwrap();
        let mut plain = [0; ADMISSION_DATAGRAM_MAX];
        assert_eq!(join.endpoint.open(now, from, &packet, &mut plain), Some(200));
        // R1265 D: one read and opened, one sealed and written, one over the tunnel's size;
        // a datagram the core does not open is counted as such and reaches nothing.
        let counts = carried.counts().unwrap();
        assert_eq!((counts.read, counts.opened, counts.unopened, counts.sealed, counts.oversize, counts.unsealed, counts.unsent, counts.dropped), (1, 1, 0, 1, 1, 0, 0, 0));
        let mut forged = packet.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(carried.offer(join.creator_addr, &forged));
        assert_eq!(carried.pump(&mut join.creator, now, &mut |_, _| true), (0, 0));
        assert_eq!(carried.counts().map(|counts| (counts.read, counts.unopened)), Some((2, 1)));
        // An ENet datagram the socket does not write is counted, not retried.
        assert!(carried.send_from_enet(local, &[0x65; 20]));
        assert_eq!(carried.pump(&mut join.creator, now, &mut |_, _| false), (0, 0));
        assert_eq!(carried.counts().map(|counts| (counts.sealed, counts.unsent)), Some((1, 1)));
        // The seat leaves: its address is not a seat any more and takes nothing.
        carried.remove(join.seat.get());
        assert_eq!(carried.seat_of(local), None);
        assert!(!carried.send_from_enet(local, &[0x64; 10]));
    }

    /// Reading the b4 fix: every direct seat's datagram now goes through the pass, and the pass's
    /// door still turned away anything over the tunnel's size. A 0.3.1 guest joins by code with
    /// ENet's stock size (1,392 B), so the creator's larger datagrams to it (a full room record)
    /// were never written. The tunnel's size is a carried seat's limit; a direct seat on its
    /// plain path has none.
    #[test]
    fn a_direct_seats_datagram_over_the_tunnels_size_still_goes_plain() {
        let mut join = carried_join();
        let carried = Carried::default();
        let address = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 45), 4_045);
        carried.add_direct(u64::MAX - 7, address); // a direct seat the core seals nothing for
        let large = [0x5A; 1_300];
        assert!(carried.send_from_enet(address, &large), "taken, whatever its size");
        let mut writes = Vec::new();
        assert_eq!(carried.pump(&mut join.creator, join.joined_at + 1, &mut |to, wire| { writes.push((to, wire.to_vec())); true }), (0, 0));
        assert_eq!(writes.len(), 1, "written on the pass");
        assert_eq!((writes[0].0, writes[0].1.len()), (address, large.len()), "plain, to its own address, whole");
        assert_eq!(carried.counts().unwrap().plain, 1);
        // A carried seat keeps the tunnel's limit.
        let local = carried.add(join.seat.get(), false).unwrap();
        assert!(!carried.send_from_enet(local, &large));
        assert_eq!(carried.counts().unwrap().oversize, 1);
    }

    /// §12 (R2): a direct seat (ENet knows it by its own address) whose path moved onto a lane.
    /// ENet's sends to it ask the core on the pass (b4: plain where the core seals nothing, see
    /// pairs/tests/direct_seat_paths.rs); once one opened through the lane, ENet hears it at that
    /// same address, and ENet's answers to it are sealed by `seal_carried` for the lane. It
    /// leaves: nothing is routed for its address any more.
    #[test]
    fn a_moved_direct_seat_is_heard_and_sent_through_the_core() {
        let mut join = carried_join();
        let carried = Carried::default();
        let address = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 44), 4_044);
        assert!(!carried.routes(address), "no direct seat yet");
        carried.add_direct(join.seat.get(), address);
        let now = join.joined_at + 1;
        assert!(carried.routes(address), "a direct seat's datagrams ask the core");
        // The seat's datagram over the lane (its carrier), read by the creator's gate.
        let mut wire = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.endpoint.seal(now, &[0x71; 40], &mut wire).unwrap();
        assert!(join.send_raw(Side3::Guest, to, &wire[..n]));
        let (from, packet) = join.next_raw(Side3::Member).unwrap();
        let mut forwarded = [0; ADMISSION_WIRE_MAX];
        let mut out = None;
        join.forwarder.admission_forward(&mut join.carrier_control, now, (from, &packet), &mut forwarded, |to, wire| { out = Some((to, wire.to_vec())); true }).unwrap();
        let (to, wire) = out.unwrap();
        assert!(join.send_raw(Side3::Member, to, &wire));
        let (from, packet) = join.next_raw(Side3::Creator).unwrap();
        assert!(carried.offer(from, &packet));
        assert_eq!(carried.pump(&mut join.creator, now, &mut |_, _| true), (1, 0));
        let mut enet = [0; 1_400];
        assert_eq!(carried.take_for_enet(&mut enet), Some((address, 40)), "ENet hears it at the address it knows");
        // Moved: ENet's answer goes through the core to the lane.
        assert!(carried.routes(address));
        assert!(carried.send_from_enet(address, &[0x72; 30]));
        let mut writes = Vec::new();
        assert_eq!(carried.pump(&mut join.creator, now, &mut |to, wire| { writes.push((to, wire.to_vec())); true }), (0, 1));
        assert_eq!(writes[0].0, join.member_addr, "sealed for the lane, never to the old address");
        assert!(!carried.pending(), "the pass moved everything");
        // A volunteer lane's sealed datagram from a non-member is the queue's while a seat is held;
        // admission control (a Hello) never is.
        let mut sealed = [0u8; 80];
        sealed[..8].copy_from_slice(SEALED_EDRA);
        let mut hello = sealed;
        hello[5] = 1;
        assert!(carried.lane_data(&sealed) && !carried.lane_data(&hello));
        carried.remove(join.seat.get());
        assert!(!carried.routes(address) && !carried.send_from_enet(address, &[0x73; 10]));
        assert!(!carried.lane_data(&sealed), "no seat held: the core's ingress decides");
    }

    /// Security read of the 0.3.2 path rows: a seat that moved to its own sealed path, or resumed
    /// through a volunteer's lane, sends its whole room connection in from a tuple that is no
    /// member's. Those datagrams shared the strangers' half of the queue, so anyone who knows the
    /// creator's address could fill that half with frames of the right shape and starve the seat. A
    /// tuple a seat's datagram has opened from is the seat's: it keeps the full queue, as a member's.
    #[test]
    fn a_strangers_flood_never_starves_a_tuple_a_seat_opened_from() {
        let mut join = carried_join();
        let carried = Carried::default();
        carried.add_direct(join.seat.get(), SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 44), 4_044));
        let now = join.joined_at + 1;
        // The seat's datagram over its lane opens: the creator knows that tuple as the seat's.
        let mut wire = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.endpoint.seal(now, &[0x71; 40], &mut wire).unwrap();
        assert!(join.send_raw(Side3::Guest, to, &wire[..n]));
        let (from, packet) = join.next_raw(Side3::Member).unwrap();
        let mut forwarded = [0; ADMISSION_WIRE_MAX];
        let mut out = None;
        join.forwarder.admission_forward(&mut join.carrier_control, now, (from, &packet), &mut forwarded, |to, wire| { out = Some((to, wire.to_vec())); true }).unwrap();
        let (to, wire) = out.unwrap();
        assert!(join.send_raw(Side3::Member, to, &wire));
        let (seats_tuple, packet) = join.next_raw(Side3::Creator).unwrap();
        assert!(carried.offer_outside(seats_tuple, &packet), "not known yet: a stranger's place");
        assert_eq!(carried.pump(&mut join.creator, now, &mut |_, _| true), (1, 0));
        // A stranger fills its half with frames of the right shape (a seat path frame, a sealed lane datagram).
        let stranger = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 40_009);
        let mut frame = [0u8; 60];
        frame[..4].copy_from_slice(b"SEA1");
        let kept = (0..HELD).filter(|_| carried.offer_seat_path(stranger, &frame)).count();
        assert_eq!(kept, HELD / 2, "a stranger takes at most half of the places");
        assert!(!carried.offer_outside(stranger, &packet), "and no more");
        // The seat's own tuple is not a stranger's: both of its kinds are still kept.
        assert!(carried.offer_seat_path(seats_tuple, &frame), "the seat's own sealed path frame is kept");
        assert!(carried.offer_outside(seats_tuple, &packet), "and its lane's sealed datagram");
    }

    /// Ruling 1333 C: only a carried seat's local address is asked. Its room packets take the
    /// window's game share and no more, what the pump writes to its carrier is charged to that
    /// seat's window, and a seat that leaves takes its window with it.
    #[test]
    fn a_carried_seats_room_packets_use_only_its_windows_game_share() {
        use crate::p2p::tunnel_budget::{COPY_OVERHEAD, GAME_SHARE, IP_UDP};
        let mut join = carried_join();
        let carried = Carried::default();
        let local = carried.add(join.seat.get(), false).unwrap();
        let member = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), 9);
        let now = join.joined_at + 1;
        let fit = GAME_SHARE / (200 + COPY_OVERHEAD);
        for _ in 0..fit { assert!(carried.admit_game(local, 200, now)); }
        assert!(!carried.admit_game(local, 200, now), "the share is used");
        assert!((0..100).all(|_| carried.admit_game(member, 200, now)), "no tunnel: never asked");
        assert_eq!(carried.counts().map(|c| (c.game_admitted, c.game_dropped)), Some((fit as u32, 1)));
        // Gone and back: a fresh window.
        carried.remove(join.seat.get());
        let local = carried.add(join.seat.get(), false).unwrap();
        // What the pump writes is charged: twenty 1,000 B datagrams leave little game room.
        for _ in 0..20 { assert!(carried.send_from_enet(local, &[0x66; 1_000])); }
        assert_eq!(carried.pump(&mut join.creator, now, &mut |_, _| true), (0, 20));
        let room = GAME_SHARE.saturating_sub(20 * (1_000 + IP_UDP)) / (200 + COPY_OVERHEAD);
        let admitted = (0..fit).take_while(|_| carried.admit_game(local, 200, now)).count();
        assert!(admitted <= room, "{admitted} admitted, at most {room} fit beside what was sent");
    }
}
