//! Who speaks first. A router without a firewall of its own, or with an exposed host, that is spoken to first from
//! outside moves the host's packets to that joiner to another port for good (its table holds the joiner's packet), and
//! a joiner behind exact filtering never hears the host. So the joiner first opens only its own router and lets the
//! host speak. That is an optimization: ordinary punching always starts by itself and keeps its whole time.
use super::{Context, Message, SecureRendezvous, CANDIDATES, READY_MS};
use std::io;

/// The port others see is the socket's own behind most home routers. Then one router is to be opened, and a little later
/// a second one at home; a host may be as near as the third router, and an opening that reaches it is the fault this
/// order avoids (CGNAT rig: four hops joined 0 of 50 there).
const SECOND_AT_HOME: (u64, u32) = (2 * READY_MS, 1);
/// Another port may be a provider's NAT: one behind the home router or one router further on at once, a more distant one
/// only when nineteen hosts in twenty would have spoken (rig). Counted from when this side's own record is in the DHT: no
/// host can speak before that. Going far at once lost most joins to an open router near by (CGNAT rig: 3 to 5 of 50).
const PROVIDER: [(u64, u32); 2] = [(0, 2), (2_100, 6)];

#[derive(Default)]
pub(super) struct HostFirst {
    /// How long, from the moment the joiner knows an address of the host. None: the joiner speaks at once.
    wait: Option<u64>,
    hops: Option<u32>,
    /// When it knew the first one.
    from: Option<u64>,
    heard: bool,
    next: u64,
    /// How far the last ones went.
    opened: u32,
}

impl HostFirst {
    /// Whether ordinary datagrams to a public address of the host still wait. `symmetric`: this side's own router gives
    /// every destination a port of its own; the host's packet cannot get in, so waiting for it is no use.
    pub(super) fn waits(&self, now: u64, symmetric: bool) -> bool {
        !self.heard && !symmetric
            && self.wait.is_some_and(|wait| self.from.is_none_or(|from| now < from.saturating_add(wait)))
    }

    /// Whoever sent a Ready has the code: the host spoke, so the joiner may.
    pub(super) fn heard(&mut self) { self.heard = true; }

    /// How much later than the join ordinary punching began, at the most.
    pub(super) fn waited(&self, started: u64) -> u64 {
        self.from.zip(self.wait).map_or(0, |(from, wait)| from.saturating_sub(started).saturating_add(wait))
    }
}

impl SecureRendezvous {
    /// Say nothing to a public address of the host for `wait_ms` from the moment it is known, or until the host is
    /// heard. An address on this LAN never waits. `hops`: meanwhile open this side's own router with datagrams that die
    /// after so many routers (2: just past it), and some more later, so that the host's Ready gets in.
    /// False: not a guest, or already ticked.
    pub fn let_host_go_first(&mut self, wait_ms: u64, hops: Option<u32>) -> bool {
        if self.ticked || self.host.is_some() { return false; }
        self.host_first = HostFirst { wait: (wait_ms != 0).then_some(wait_ms), hops, ..HostFirst::default() };
        true
    }

    /// Whether this socket can send the datagrams that `let_host_go_first` opens the own router with.
    pub fn can_open_own_router(&mut self, hops: u32) -> bool { self.dht.0.can_send_short(hops) }

    /// While the host goes first. The datagram carries what a host's Ready does; a host passes over one that reaches it
    /// all the same.
    pub(super) fn open_own_router(&mut self, now: u64) {
        if !self.host_first.waits(now, self.symmetric) { return; }
        let known = self.queued.iter().filter(|(route, _)| !route.endpoint.ip().is_private()).take(CANDIDATES);
        let known: Vec<_> = known.map(|(route, _)| *route).collect();
        if known.is_empty() { return; }
        let from = *self.host_first.from.get_or_insert(now);
        let Some(hops) = self.host_first.hops else { return };
        let hops = hops.saturating_add(self.further(now, from));
        if now < self.host_first.next && hops <= self.host_first.opened { return; }
        (self.host_first.next, self.host_first.opened) = (now.saturating_add(READY_MS), hops);
        for route in known {
            let packet = Context::fresh(route.epoch, [0; 16]).packet(Message::Ready, &route.room_tag);
            let sent: io::Result<()> = self.dht.0.send_opening(route.endpoint, &packet, hops);
            // Refused here: nothing is lost, ordinary punching follows.
            drop(sent);
        }
    }

    fn further(&self, now: u64, from: u64) -> u32 {
        let own = self.dht.local_addr().port();
        if own == 0 || self.observed.is_none_or(|seen| seen.port() == own) {
            return if now.saturating_sub(from) >= SECOND_AT_HOME.0 { SECOND_AT_HOME.1 } else { 0 };
        }
        let Some(stored) = self.progress.first_ack_ms else { return 0 };
        let since = now.saturating_sub(self.started.saturating_add(stored));
        PROVIDER.iter().rev().find(|(after, _)| since >= *after).map_or(0, |(_, hops)| *hops)
    }
}
