//! 0.3.2 admission (CONTRACT-admission-through-member.md): a joining guest's room connection
//! through a carrying member. ENet's datagrams to the carrier are sealed for the tunnel, and only
//! the tunnel's datagrams from the carrier reach ENet; nothing else the carrier's tuple sends is
//! taken as room transport. The connection keeps this path for its lifetime (R1259 C).

use eden_mainline_adapter::secure::{AdmissionEndpoint, ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX};
use crate::p2p::tunnel_budget::TunnelBudget;
use std::{net::SocketAddrV4, sync::{Arc, Mutex}};

/// What a datagram on the room socket is to the tunnel.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TunnelRead {
    /// A tunnel datagram from the carrier, opened: this many ENet bytes in the caller's buffer.
    Deliver(usize),
    /// From the carrier and not for ENet (another kind, or one the core did not open): dropped.
    Skip,
    /// Not from the carrier: the socket's other readers decide.
    NotMine,
}

/// The guest's end of the tunnel, owned by its room socket. On the heap.
pub(crate) struct GuestTunnel {
    endpoint: Box<AdmissionEndpoint>,
    carrier: SocketAddrV4,
    wire: Box<[u8; ADMISSION_WIRE_MAX]>,
    /// The core was told of the Join once.
    joined: bool,
    /// R1265 D: this end's counts.
    counts: crate::p2p::carried::TunnelCounts,
    logged: crate::p2p::carried::TunnelCounts,
    /// Ruling 1333 C: this guest's up direction of its carrier's window, shared with the
    /// guest's room transport, which asks it before a room packet goes to ENet (`GameWindow`).
    window: Arc<Mutex<TunnelBudget>>,
}

/// Ruling 1333 C: the up direction of a carried guest's tunnel window, as the guest's room
/// transport asks it. Only the room worker uses it (the socket and the transport are both its).
#[derive(Clone)]
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) struct GameWindow(Arc<Mutex<TunnelBudget>>);

#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
impl GameWindow {
    /// Whether a room packet of `len` bytes may go to ENet at `now`; false: drop it (counted).
    /// A lock the worker cannot take asks nothing of the window.
    pub(crate) fn admit(&self, len: usize, now: u64) -> bool { self.0.try_lock().map_or(true, |mut window| window.admit_game(len, now)) }
}

impl GuestTunnel {
    pub(crate) fn new(endpoint: Box<AdmissionEndpoint>, carrier: SocketAddrV4) -> Box<Self> {
        Box::new(Self { endpoint, carrier, wire: Box::new([0; ADMISSION_WIRE_MAX]), joined: false, counts: Default::default(), logged: Default::default(), window: Arc::default() })
    }

    /// Ruling 1333 C: the window the room transport asks before a room packet goes to ENet.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn game_window(&self) -> GameWindow { GameWindow(self.window.clone()) }

    /// The tunnel's sealed datagram of `n` bytes was written: the carrier charges it to this
    /// guest's up window.
    fn charged(&self, n: usize, now: u64) { if let Ok(mut window) = self.window.try_lock() { window.sent(n, now); } }

    /// The carrier's proved tuple: the room connection's only peer. Never a pair candidate.
    pub(crate) fn carrier(&self) -> SocketAddrV4 { self.carrier }

    /// ENet sends `datagram`: sealed for the carrier and handed to `write`. The bytes ENet may
    /// count as sent (all of them, or 0 when refused: over the tunnel's size, before anything is
    /// copied, or the core seals nothing).
    pub(crate) fn send(&mut self, now: u64, datagram: &[u8], write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> usize {
        if datagram.len() > ADMISSION_DATAGRAM_MAX { self.counts.oversize += 1; return 0; }
        let Some((to, n)) = self.endpoint.seal(now, datagram, &mut self.wire[..]) else { self.counts.unsealed += 1; return 0 };
        if write(to, &self.wire[..n]) { self.counts.sealed += 1; self.charged(n, now); datagram.len() } else { self.counts.unsent += 1; 0 }
    }

    /// A datagram the room socket read from `from`. `out` is ENet's receive buffer.
    pub(crate) fn receive(&mut self, now: u64, from: SocketAddrV4, datagram: &[u8], out: &mut [u8]) -> TunnelRead {
        if from != self.carrier { return TunnelRead::NotMine; }
        // The carrier is also a member: its own pair datagrams are its links', not ENet's.
        if datagram.starts_with(b"EDM") { return TunnelRead::NotMine; }
        if !datagram.starts_with(b"EDRA") { self.counts.foreign += 1; return TunnelRead::Skip; }
        self.counts.read += 1;
        // 0.3.2 outside admission (Ruling 1273 A): the volunteer's acknowledgement of this
        // route's lease renewal is typed control, never ENet's. The core takes it only on the
        // bound tuple while a renewal of its own is pending; anything else goes on below.
        if self.endpoint.open_volunteer_renewal(now, from, datagram) {
            self.counts.renewal_acks += 1;
            return TunnelRead::Skip;
        }
        match self.endpoint.open(now, from, datagram, out) {
            Some(n) => { self.counts.opened += 1; TunnelRead::Deliver(n) }
            None => { self.counts.unopened += 1; TunnelRead::Skip }
        }
    }

    /// 0.3.2 outside admission (Ruling 1273 A, Ruling 1289 C3): once per full pass after the
    /// Join, the existing refresh opportunity. The core seals a renewal of the route's 60 s
    /// lease only when one is due (28 s after the last) and repeats an unanswered one after its
    /// 2 s query timeout, at most twice; a member's tunnel has no outside lease and seals
    /// nothing. Nothing due is the core's None, not a failure. Whether one was written.
    pub(crate) fn renew(&mut self, now: u64, write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> bool {
        if !self.joined { return false; }
        let Some((to, n)) = self.endpoint.seal_volunteer_renewal(now, true, &mut self.wire[..]) else { return false };
        let written = write(to, &self.wire[..n]);
        if written { self.counts.renewals += 1; self.charged(n, now); } else { self.counts.renewal_unsent += 1; }
        written
    }

    /// R1265 D: this end's trace line, when one is due.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn trace(&mut self) -> Option<String> { let counts = self.counts(); counts.line("guest", &mut self.logged) }

    /// R1265 D: this end's counts so far.
    pub(crate) fn counts(&self) -> crate::p2p::carried::TunnelCounts {
        let mut counts = self.counts;
        if let Ok(window) = self.window.try_lock() { (counts.game_admitted, counts.game_dropped) = (window.counts.admitted, window.counts.dropped); }
        counts
    }

    /// The ordinary application Join completed on this connection: the core is told once.
    /// Whether this call told it.
    pub(crate) fn joined(&mut self, now: u64) -> bool {
        if std::mem::replace(&mut self.joined, true) { return false; }
        self.endpoint.attached(now)
    }
}

const _: () = assert!(ADMISSION_DATAGRAM_MAX == crate::model::ADMISSION_MTU as usize);

#[cfg(test)]
mod tests {
    use super::*;
    use eden_mainline_adapter::secure::admission_fixture::{carried_join, CarriedJoin, Side3};

    fn tunnel(join: &mut CarriedJoin) -> Box<GuestTunnel> {
        // The fixture's endpoint is attached already; a product's is attached after its Join.
        let endpoint = std::mem::replace(&mut join.endpoint, carried_join().endpoint);
        GuestTunnel::new(endpoint, join.member_addr)
    }

    /// The carrier forwards the next datagram it got, and the far end `to` reads it.
    fn carry(join: &mut CarriedJoin, to: Side3, now: u64) -> Option<(SocketAddrV4, Vec<u8>)> {
        let (source, packet) = join.next_raw(Side3::Member)?;
        let mut forwarded = [0; ADMISSION_WIRE_MAX];
        let mut out = None;
        join.forwarder.admission_forward(&mut join.carrier_control, now, (source, &packet), &mut forwarded, |to, wire| { out = Some((to, wire.to_vec())); true })?;
        let (dest, wire) = out?;
        assert!(join.send_raw(Side3::Member, dest, &wire));
        join.next_raw(to)
    }

    /// ENet's datagram of the full 1,024 B goes through the carrier to the creator's seat, and the
    /// creator's answer comes back to ENet in full; 1,025 B is refused before anything is written.
    #[test]
    fn enet_datagrams_cross_the_tunnel_both_ways_and_an_oversize_one_is_refused() {
        let mut join = carried_join();
        let mut guest = tunnel(&mut join);
        let now = join.joined_at + 1;
        let mut written = Vec::new();
        assert_eq!(guest.send(now, &[0x11; ADMISSION_DATAGRAM_MAX], &mut |to, wire| { written.push((to, wire.to_vec())); true }), ADMISSION_DATAGRAM_MAX);
        let (to, wire) = written.pop().expect("sealed for the carrier");
        assert_eq!(to, join.member_addr);
        assert!(join.send_raw(Side3::Guest, to, &wire));
        let (from, packet) = carry(&mut join, Side3::Creator, now).expect("the creator got it");
        let (mut scratch, mut plain) = (vec![0; ADMISSION_WIRE_MAX], [0; ADMISSION_DATAGRAM_MAX]);
        assert_eq!(join.creator.open_carried(from, now, &packet, &mut scratch, &mut plain), Some((join.seat, ADMISSION_DATAGRAM_MAX)));
        // The creator's answer.
        let mut sealed = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.creator.seal_carried(join.seat, now, &[0x22; ADMISSION_DATAGRAM_MAX], &mut sealed).unwrap();
        assert!(join.send_raw(Side3::Creator, to, &sealed[..n]));
        let (from, packet) = carry(&mut join, Side3::Guest, now).expect("the guest got it");
        let mut enet = [0; 1_400];
        assert_eq!(guest.receive(now, from, &packet, &mut enet), TunnelRead::Deliver(ADMISSION_DATAGRAM_MAX));
        assert_eq!(&enet[..ADMISSION_DATAGRAM_MAX], &[0x22; ADMISSION_DATAGRAM_MAX][..]);
        // One byte over: refused, nothing written.
        let mut written = 0;
        assert_eq!(guest.send(now, &[0x33; ADMISSION_DATAGRAM_MAX + 1], &mut |_, _| { written += 1; true }), 0);
        assert_eq!(written, 0);
        // R1265 D: one sealed and written, one over the size, one read and opened.
        let counts = guest.counts();
        assert_eq!((counts.sealed, counts.oversize, counts.read, counts.opened, counts.unopened, counts.unsent), (1, 1, 1, 1, 0, 0));
        // A datagram the socket does not write is counted and reported as unsent to ENet.
        assert_eq!(guest.send(now, &[0x34; 10], &mut |_, _| false), 0);
        assert_eq!(guest.counts().unsent, 1);
        // One trace line for the change, then none until the next one.
        assert!(guest.trace().is_some_and(|line| line.starts_with("p2p admission tunnel side=guest ") && line.contains(" unsent=1 ")));
        assert!(guest.trace().is_none());
    }

    /// From the carrier only tunnel datagrams reach ENet: anything else from that tuple is dropped
    /// (Skip), and a tunnel datagram from another source is not the tunnel's (NotMine).
    #[test]
    fn only_the_carriers_tunnel_datagrams_reach_enet() {
        let mut join = carried_join();
        let mut guest = tunnel(&mut join);
        let now = join.joined_at + 1;
        let carrier = guest.carrier();
        let mut enet = [0; 1_400];
        // An ENet command or a room packet straight from the carrier's tuple.
        assert_eq!(guest.receive(now, carrier, &[0x80, 0, 0x12, 0x34], &mut enet), TunnelRead::Skip);
        assert_eq!(guest.counts().foreign, 1, "counted, never ENet's");
        // A pair datagram of the carrier's own links is not ENet either, and is left for the links.
        assert_eq!(guest.receive(now, carrier, b"EDMT\x02 pair", &mut enet), TunnelRead::NotMine);
        // A real tunnel datagram replayed from a stranger.
        let mut sealed = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.creator.seal_carried(join.seat, now, &[0x44; 32], &mut sealed).unwrap();
        assert!(join.send_raw(Side3::Creator, to, &sealed[..n]));
        let (_, packet) = carry(&mut join, Side3::Guest, now).unwrap();
        let stranger = SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 9), 40_009);
        assert_eq!(guest.receive(now, stranger, &packet, &mut enet), TunnelRead::NotMine);
        // The same from the carrier opens once; the replay is dropped.
        assert_eq!(guest.receive(now, carrier, &packet, &mut enet), TunnelRead::Deliver(32));
        assert_eq!(guest.receive(now, carrier, &packet, &mut enet), TunnelRead::Skip);
        // R1265 D: both tries were read from the carrier; the replay is the one not opened.
        assert_eq!(guest.counts().read, 2);
        assert_eq!((guest.counts().opened, guest.counts().unopened), (1, 1));
        // The core is told of the Join once, however often the room socket sees it Joined.
        guest.joined(now);
        assert!(!guest.joined(now));
    }

    /// Ruling 1273 A on a member's tunnel: there is no outside lease, so the pass's renewal
    /// opportunity writes nothing and counts nothing, before and after the Join, and the
    /// member's tunnel datagrams still reach ENet.
    #[test]
    fn a_members_tunnel_has_no_lease_to_renew() {
        let mut join = carried_join();
        let mut guest = tunnel(&mut join);
        let now = join.joined_at + 1;
        let mut written = 0;
        assert!(!guest.renew(now, &mut |_, _| { written += 1; true }), "not before the Join");
        guest.joined(now);
        assert!(!guest.renew(now, &mut |_, _| { written += 1; true }));
        assert_eq!(written, 0);
        let mut sealed = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.creator.seal_carried(join.seat, now, &[0x45; 16], &mut sealed).unwrap();
        assert!(join.send_raw(Side3::Creator, to, &sealed[..n]));
        let (from, packet) = carry(&mut join, Side3::Guest, now).unwrap();
        let mut enet = [0; 1_400];
        assert_eq!(guest.receive(now, from, &packet, &mut enet), TunnelRead::Deliver(16));
        // A whole refresh opportunity later there is still nothing to renew.
        assert!(!guest.renew(now + 28_000, &mut |_, _| { written += 1; true }));
        assert_eq!(written, 0);
        let counts = guest.counts();
        assert_eq!((counts.renewals, counts.renewal_unsent, counts.renewal_acks), (0, 0, 0));
    }
    /// Ruling 1333 C: what the guest writes into its tunnel is charged to the up window its room
    /// transport asks: after twenty full datagrams little game room is left, and a room packet
    /// that does not fit is refused and counted.
    #[test]
    fn what_the_guest_writes_is_charged_to_the_window_its_transport_asks() {
        use crate::p2p::tunnel_budget::{COPY_OVERHEAD, GAME_SHARE, IP_UDP};
        let mut join = carried_join();
        let mut guest = tunnel(&mut join);
        let window = guest.game_window();
        let now = join.joined_at + 1;
        for _ in 0..20 { assert_eq!(guest.send(now, &[0x12; ADMISSION_DATAGRAM_MAX], &mut |_, _| true), ADMISSION_DATAGRAM_MAX); }
        let room = GAME_SHARE.saturating_sub(20 * (ADMISSION_DATAGRAM_MAX + IP_UDP)) / (200 + COPY_OVERHEAD);
        let admitted = (0..2_000).take_while(|_| window.admit(200, now)).count();
        assert!(admitted <= room, "{admitted} admitted, at most {room} fit beside what was written");
        assert_eq!((guest.counts().game_admitted, guest.counts().game_dropped), (admitted as u32, 1));
    }
}
