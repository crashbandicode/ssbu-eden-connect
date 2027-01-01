//! The joiner lets its host speak first (`traversal::Order`): the datagrams and the questions from other ports.
use super::super::traversal::{Facts, Order};
use super::{entropy_error, Context, Entropy, Frame, Guest, Message, Route, SecureRendezvous, CANDIDATES, CURRENT, READY_MS};
use std::io;

pub(super) struct HostFirst {
    pub order: Order<Route>,
    /// The same Hello from another port of ours. An answer shows that the host's router lets strangers in: such a
    /// router is not harmed by being spoken to first, and nobody has to wait.
    asides: Vec<(Route, Guest)>,
}

impl Default for HostFirst {
    fn default() -> Self { Self { order: Order::new(None, None, READY_MS), asides: Vec::new() } }
}

impl SecureRendezvous {
    /// Say nothing to a public address of the host for `wait_ms` from the moment it is known, or until the host is
    /// heard. An address on this LAN never waits. `hops`: meanwhile open this side's own router with datagrams that die
    /// after so many routers (2: just past it), and some more later, so that the host's Ready gets in.
    /// False: not a guest, or already ticked.
    pub fn let_host_go_first(&mut self, wait_ms: u64, hops: Option<u32>) -> bool {
        if self.ticked || self.host.is_some() { return false; }
        self.host_first = HostFirst { order: Order::new((wait_ms != 0).then_some(wait_ms), hops, READY_MS), asides: Vec::new() };
        true
    }

    /// Whether this socket can send the datagrams that `let_host_go_first` opens the own router with.
    pub fn can_open_own_router(&mut self, hops: u32) -> bool { self.dht.0.can_send_short(hops) }

    /// While the host goes first. The datagram carries what a host's Ready does; a host passes over one that reaches it
    /// all the same.
    pub(super) fn open_own_router(&mut self, now: u64, entropy: &mut impl Entropy) -> io::Result<()> {
        if !self.host_first.order.waits(now, self.symmetric) {
            if !self.host_first.asides.is_empty() {
                self.host_first.asides.clear();
                self.dht.0.close_aside();
            }
            return Ok(());
        }
        let known = self.turns.line().iter().filter(|(route, _)| !route.endpoint.ip().is_private()).take(CANDIDATES);
        let known: Vec<_> = known.map(|(route, _)| *route).collect();
        if known.is_empty() { return Ok(()); }
        self.host_first.order.known(now);
        self.ask_aside(&known, now, entropy)?;
        let facts = self.own_side();
        let Some(hops) = self.host_first.order.opening(now, &known, facts) else { return Ok(()) };
        for &route in &known {
            let packet = Context::fresh(route.epoch, [0; 16]).packet(Message::Ready, &route.room_tag);
            let sent: io::Result<()> = self.dht.0.send_opening(route.endpoint, &packet, hops);
            // Refused here: nothing is lost, ordinary punching follows.
            drop(sent);
        }
        Ok(())
    }

    fn ask_aside(&mut self, known: &[Route], now: u64, entropy: &mut impl Entropy) -> io::Result<()> {
        for &route in known {
            let asides = &self.host_first.asides;
            if asides.len() == CANDIDATES || asides.iter().any(|(asked, _)| *asked == route) { continue; }
            let keys = match &self.guest_edge {
                Some(edge) if edge.keys.epoch() == route.epoch => &edge.keys,
                _ => &self.current,
            };
            let hello = Guest::for_attempt(route.endpoint, keys, CURRENT, now, self.join_group, entropy, 0).map_err(entropy_error)?;
            self.host_first.asides.push((route, hello));
        }
        let hops = self.host_first.order.question();
        let (mut refused, mut asked) = (false, false);
        for (route, hello) in &mut self.host_first.asides {
            let _ = hello.transmit(now, |packet| {
                let sent = self.dht.0.send_aside(route.endpoint, packet, hops);
                // The report about the datagram before this one can come with this call.
                refused |= sent.as_ref().is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused);
                asked |= sent.is_ok();
                sent
            });
        }
        self.host_first.order.questioned(now, asked, refused);
        for _ in 0..CANDIDATES {
            let (from, bytes) = match self.dht.0.recv_aside() {
                Ok(Some(answer)) => answer,
                Ok(None) => break,
                Err(error) => {
                    if error.kind() == io::ErrorKind::ConnectionRefused { self.host_first.order.refused(); }
                    continue;
                }
            };
            let Some(frame) = Frame::parse(&bytes).filter(|frame| frame.kind == Message::Challenge) else { continue };
            if self.host_first.asides.iter().any(|(route, hello)| {
                route.endpoint == from && route.epoch == frame.context.epoch && hello.matches_hello(frame.context) && frame.body == route.room_tag
            }) {
                self.host_first.order.heard();
            }
        }
        Ok(())
    }

    /// What this side knows about its own routers.
    pub(super) fn own_side(&self) -> Facts {
        let own = self.dht.local_addr().port();
        Facts {
            moved: own != 0 && self.observed.is_some_and(|seen| seen.port() != own),
            findable: self.progress.first_ack_ms.map(|stored| self.started.saturating_add(stored)),
        }
    }
}
