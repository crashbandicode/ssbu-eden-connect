//! Ruling 1250 Goal A (CONTRACT-creator-links.md): the creator's own pair links. The creator
//! is an ordinary pair member with every guest that agreed creator links (bit 3): it seals the
//! guest's introduction on that guest's control, keeps its own end of the pair here, and sends
//! and receives the pair's datagrams on the room socket. The room connection stays the hub
//! path and the authority for admission, roster, control and hand-over: losing a link never
//! ends a membership.
//!
//! On the host, `Path::Hub(m)` is a pair message from the creator's identity to member `m` on
//! the room connection, `Path::Direct`/`Path::Via` a datagram on the room socket, and
//! `Path::Room` a room packet the room server routes as the host's own. `Path::Host` is never
//! used here. The creator's own endpoint routes live in the hub participant's carriers, which
//! the hub never used before.

use super::*;

/// The creator's own links, on the heap beside the hub. None until the first introduction.
pub(crate) struct Own {
    pub(super) links: Vec<Link>,
    inbox: Inbox,
    frame: Box<[u8; PAIR_FRAME]>,
    packet: Box<[u8; PAIR_PAYLOAD_MAX]>,
    recovery: RecoverySends,
    /// The creator's own room address.
    room: Ipv4Addr,
    /// Authority messages a link opened: the creator reads none; kept only for the shared
    /// relay opener, bounded and cleared every pass.
    mail: VecDeque<(Id, Box<[u8]>)>,
    /// Ruling 1002 C6: the creator's broadcasts sent once through the room server.
    stream: StreamTrace,
}

impl Own {
    fn new(room: Ipv4Addr) -> Box<Self> {
        Box::new(Self {
            links: Vec::new(), inbox: Inbox::new(), frame: Box::new([0; PAIR_FRAME]), packet: Box::new([0; PAIR_PAYLOAD_MAX]),
            recovery: RecoverySends::new(), room, mail: VecDeque::new(), stream: StreamTrace::default(),
        })
    }

    /// The inbox keeps the datagrams of these pairs and the envelopes of these routes.
    fn watch(&self, party: Option<&Participant>) {
        let mut pairs = [[0; MEMBER_ID]; LINKS];
        for (slot, link) in pairs.iter_mut().zip(&self.links) { *slot = link.session.identity().pair; }
        let nonces = party.map_or([[0; 16]; NONCES], Participant::nonces);
        self.inbox.watch(pairs, nonces, true);
    }
}

impl Hub {
    /// R1263 C2: the oldest note of the creator's own route over a member.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn take_route_note(&mut self) -> Option<participant::RouteNote> { self.participant.as_deref_mut()?.take_note() }

    /// The creator's identity in the roster, once drawn.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn creator_id(&self) -> Option<Id> { self.creator }

    /// Whether the creator's own end carries gameplay to `member` on a proved room detour.
    #[cfg(test)]
    pub(crate) fn own_carrying(&self, member: &Id) -> bool {
        self.participant.as_deref().is_some_and(|party| party.carrying(member).is_some())
    }

    /// The roster of the hub's current pool. Ruling 1254: the creator's own routes use the
    /// pool's present consent snapshot, the one the hub seals for its members; the hub's
    /// participant takes it here before any of its routes is used.
    fn own_roster(&mut self) -> Option<Roster> {
        let party = self.participant.as_deref_mut()?;
        let (roster, consent) = party.coordinator.as_deref().map(|pool| (pool.roster(), pool.pool().consent()))?;
        if party.consent() != consent { party.consented(consent); }
        Some(roster)
    }

    /// After `announce`, on the same pass: an introduction naming the creator for each seat
    /// that agreed creator links and was told this roster, once per seat. It carries no
    /// candidates: the creator's only one is the seat's observed room address. A seat the
    /// core seals none for now is asked again on a later pass; one whose queue does not take
    /// it is sent away, as for any control message. How many were introduced.
    #[inline(never)]
    pub(crate) fn own_introductions(&mut self, now: u64, own: Ipv4Addr, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> u32 {
        if self.transfer.is_some() || self.restored() || self.announced == 0 { return 0; }
        let Some(creator) = self.creator else { return 0 };
        let (generation, mut made) = (self.announced, 0);
        let mut message = [0; 1 + CONTROL_FRAME];
        message[0] = CONTROL_MESSAGE;
        for at in 0..self.seats.len() {
            let seat = &self.seats[at];
            if seat.retired || seat.away || seat.greeted != generation || !seat.control.creator_links() { continue; }
            let held = self.own.as_deref().map_or(0, |own| own.links.len());
            if held >= LINKS || self.own.as_deref().is_some_and(|own| own.links.iter().any(|link| link.member == seat.member)) { continue; }
            let grant = seat.control.grant();
            let (mut id, mut secret, mut challenge) = ([0; MEMBER_ID], Zeroizing::new([0; 32]), [0; 16]);
            // Tried again on the next pass.
            if !entropy(&mut id) || !entropy(&mut secret[..]) || !entropy(&mut challenge) { continue; }
            let mut members = [creator, seat.member];
            members.sort_unstable();
            let identity = PairIdentity { room: grant.room, pair: id, coordinator_generation: grant.coordinator_generation, roster_generation: generation, members };
            let Some(intro) = Introduction::new(identity, secret, PROVE_MS, [None; PAIR_CANDIDATES_MAX]) else { continue };
            let seat = &mut self.seats[at];
            let Some((n, session)) = seat.control.seal_own_introduction(&intro, now, challenge, &mut message[1..]) else { continue };
            if !send(&seat.member, Some(&message[..1 + n])) {
                seat.retired = true;
                continue;
            }
            // A member that joined through a carrier (a member or a volunteer) starts with no
            // candidate: its transport address is the carrier's (R1260 A). co11: the pair is not
            // started blocked. The member probes the creator's room tuple from its room record,
            // and the seat's tuple becomes this link's candidate only when the pair's own
            // authenticated proof names it (`Link::may_learn`). A silent tuple leaves the pair to
            // fall back at the first proof's deadline, on the room connection as before.
            let mut candidates = [None; PAIR_CANDIDATES_MAX];
            candidates[0] = seat.direct.then_some(seat.address);
            let mut link = Link::new(seat.member, Some(seat.room), session, candidates, None, now, now.saturating_add(u64::from(PROVE_MS)), true);
            link.carried = (!seat.direct).then_some(seat.address);
            self.own.get_or_insert_with(|| Own::new(own)).links.push(link);
            made += 1;
        }
        if made != 0 {
            if let Some(own) = self.own.as_deref() { own.watch(self.participant.as_deref()); }
        }
        made
    }

    /// The queue the room socket's gate fills with the creator links' datagrams.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn own_inbox(&self) -> Option<Inbox> { self.own.as_deref().map(|own| own.inbox.clone()) }

    /// A room packet the creator's game sends. None when no link of the creator's takes it:
    /// it then goes through the room server as today. Otherwise as `Pairs::route_within`
    /// for a guest: whether it was sent; a frame the queue did not take is never passed.
    #[inline(never)]
    pub(crate) fn own_route(&mut self, wire: &[u8], now: u64, room: &dyn Fn(usize, usize) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<bool> {
        if wire.first() != Some(&PACKET) || self.own.is_none() { return None; }
        let route = RoomAddressing::endpoints(wire)?;
        if route.broadcast { return self.own_stream(wire, now, room, send); }
        let roster = self.own_roster();
        let handing_over = self.transfer.is_some();
        let Self { own, participant, seats, .. } = self;
        let Own { links, frame, .. } = own.as_deref_mut()?;
        let index = links.iter().position(|link| link.address == Some(*route.to.ip()))?;
        // A member whose seat is gone keeps its link until the creator's next turn. Its packets
        // are the room server's, as today: never a failed send of the creator's game.
        if !seats.iter().any(|seat| seat.member == links[index].member && !seat.retired) { return None; }
        if links[index].on_host() {
            let routed = Pairs::via(participant.as_deref_mut(), roster.as_ref(), links, index, wire, now, send);
            if routed.is_some() { return routed; }
        }
        let link = &links[index];
        if link.direct && !link.ended && !handing_over && wire.len() <= STREAM_PAYLOAD_MAX {
            let control = seats.iter().find(|seat| seat.member == link.member).map(|seat| &*seat.control);
            if let (Some(roster), Some(control)) = (roster.as_ref(), control) {
                if Pairs::via_room_stream((links, index), participant.as_deref_mut(), (roster, control), wire, now, &mut frame[..], send) {
                    return Some(true);
                }
            }
        }
        let link = &mut links[index];
        if link.on_host() && link.session.next_relay().is_some() && !link.flush(send) { return Some(false); }
        if wire.len() > PAIR_PAYLOAD_MAX {
            if link.session.awaiting_delivery() && !link.fall_back(&mut frame[..], send) { return Some(false); }
            return None;
        }
        // Ruling 1004 B, as for a guest: the ninth while eight wait goes on the stream lane.
        if link.session.send_blocked() && link.direct && !link.ended && !link.session.handover_pending() {
            let Some((to, n)) = link.session.seal_stream(wire, &mut frame[..], now) else {
                bump(&mut link.trace.counts.window_dropped);
                return Some(true);
            };
            bump(&mut link.trace.counts.window_streamed);
            if link.send_direct(to, &frame[..n], send) { link.session.note_route_stream_dispatch(&frame[..n], now); }
            return Some(true);
        }
        if link.session.send_blocked() && !link.fall_back(&mut frame[..], send) { return Some(false); }
        let Some((path, n)) = link.session.seal_data(wire, &mut frame[..]) else { return Some(false) };
        Some(match path {
            Transport::Hub => send(Path::Hub(&link.member), &frame[..n]),
            Transport::Direct(to) => {
                if link.waiting.is_none() { link.waiting = Some(now); }
                link.keep_sent(&frame[..n]);
                if link.send_direct(to, &frame[..n], send) {
                    link.trace.wrote(&frame[..n], now);
                    true
                } else {
                    link.fall_back(&mut frame[..], send)
                }
            }
        })
    }

    /// Ruling 1002 C1 for the creator (contract section 5): its game broadcast as one
    /// addressed copy per seated member, each by exactly one route, decided before the first
    /// copy: the stream lane straight to a member whose pair is direct, the pair's room detour
    /// where it carries, otherwise through the room server as a room packet. None leaves the
    /// broadcast to the room server as it is, once: no link on a route, the packet too large,
    /// a hand-over, or the queue without room for a copy to every member.
    #[inline(never)]
    fn own_stream(&mut self, wire: &[u8], now: u64, room: &dyn Fn(usize, usize) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<bool> {
        let roster = self.own_roster();
        let Self { own, participant, seats, transfer, .. } = self;
        let own = own.as_deref_mut()?;
        let live = |seat: &&Seat| !seat.retired && !seat.away;
        let count = seats.iter().filter(live).count();
        let on_route = own.links.iter().any(|link| (link.direct && !link.ended)
            || participant.as_deref().is_some_and(|party| party.carrying(&link.member).is_some()));
        if !on_route || transfer.is_some() || wire.len() > STREAM_PAYLOAD_MAX || !room(count, wire.len()) {
            bump(&mut own.stream.counts.single);
            return None;
        }
        let Own { links, frame, packet, stream, .. } = own;
        for seat in seats.iter().filter(live) {
            let Some(copy) = packet.get_mut(..wire.len()) else { return Some(false) };
            copy.copy_from_slice(wire);
            if !RoomAddressing::readdress(copy, seat.room, false) { return Some(false); }
            let Some(index) = links.iter().position(|link| link.member == seat.member) else {
                if !send(Path::Room, copy) { return Some(false); }
                bump(&mut stream.counts.hub);
                continue;
            };
            if let Some(roster) = roster.as_ref() {
                if Pairs::via_room_stream((links, index), participant.as_deref_mut(), (roster, &seat.control), copy, now, &mut frame[..], send) { continue; }
            }
            let link = &mut links[index];
            if link.direct && !link.ended {
                if let Some((to, n)) = link.session.seal_stream(copy, &mut frame[..], now) {
                    bump(&mut link.stream.counts.sent);
                    if link.send_direct(to, &frame[..n], send) { link.session.note_route_stream_dispatch(&frame[..n], now); }
                    continue;
                }
            }
            if !send(Path::Room, copy) { return Some(false); }
            bump(&mut link.stream.counts.hub);
        }
        Some(true)
    }

    /// A pair frame member `from` sent the creator on the hub path (the room server took it
    /// as addressed to the creator's identity). The room packet it carried, for the
    /// creator's own game.
    #[inline(never)]
    pub(crate) fn own_relayed(&mut self, from: &Id, sealed: &[u8], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<&[u8]> {
        let Self { own, participant, .. } = self;
        let Own { links, frame, packet, room, .. } = own.as_deref_mut()?;
        let own = Some(*room);
        let link = links.iter_mut().find(|link| link.member == *from)?;
        let Some(opened) = link.session.open(Transport::Hub, sealed, &mut packet[..]) else {
            // An early Offer, kept as a guest keeps one.
            if !link.direct && sealed.len() == PAIR_OVERHEAD + 16
                && matches!(wire_view::classify(sealed), Some(FrameView::Pair(view))
                    if view.kind == PairKind::Offer && *view.pair == link.session.identity().pair)
            {
                link.early_offer = sealed.try_into().ok();
            }
            return None;
        };
        // A member's authority message is never for the creator on a pair.
        if matches!(opened, PairPacket::Authority(_)) { return None; }
        if matches!(opened, PairPacket::Data(_)) { link.trace.received(sealed); }
        let n = link.opened(participant.as_deref_mut(), opened, &packet[..], own, now, &mut frame[..], send)?;
        Some(&packet[..n])
    }

    /// The creator links' datagrams the room socket read on this pass, up to the first that
    /// carried a room packet for the creator's game: that packet. As `Pairs::direct`.
    #[inline(never)]
    pub(crate) fn own_direct(&mut self, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<&[u8]> {
        let quiet = self.transfer.is_some();
        let roster = self.own_roster();
        let Self { own, participant, .. } = self;
        let Own { links, frame, packet, inbox, room, mail, .. } = own.as_deref_mut()?;
        let own = Some(*room);
        mail.clear();
        while let Some((from, datagram)) = inbox.take() {
            if is_direct_recovery(&datagram) {
                // co11: a carried seat's link hands the core a recovery datagram from any source but
                // the carrier's; only the core's authenticated reply goes back there (`own_recover`).
                let Some(link) = links.iter_mut().find(|link| link.session.identity().pair == datagram[24..40]).filter(|link| !quiet && (link.permits(from, true) || link.may_learn(from))) else { continue };
                let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
                if link.session.receive_direct_recovery(from, &datagram, now, &mut fill) {
                    link.proof_flight(from, datagram[5]);
                    link.learn_route();
                }
            } else if datagram.len() == PROBE_LEN && datagram.starts_with(b"EDMP") {
                // The creator asks no on-demand check of itself (EDMP 3 is a guest's).
                if quiet || datagram.starts_with(b"EDMP\x03") { continue; }
                for link in links.iter_mut() {
                    // co11: a carried seat's link, before its route is proved, gives the core the
                    // probe from any source but the carrier's; the core authenticates it.
                    if !link.permits(from, false) && !link.may_learn(from) { continue; }
                    let Some(action) = link.session.receive_probe(from, &datagram, now) else { continue };
                    if let Some(reply) = action.reply { link.send_proof(from, &reply[..], send); }
                    let Some(endpoint) = action.established else { break };
                    link.route = Some(endpoint);
                    link.learn_route();
                    let offered = link.early_offer.take().and_then(|early| link.session.open(Transport::Hub, &early, &mut packet[..]));
                    if let Some(opened @ PairPacket::AcceptedOffer(_)) = offered {
                        link.opened(participant.as_deref_mut(), opened, &packet[..], own, now, &mut frame[..], send);
                        break;
                    }
                    if action.reply.is_none() {
                        if let Some(n) = link.session.offer_direct(&mut frame[..]) { send(Path::Hub(&link.member), &frame[..n]); }
                    }
                    break;
                }
            } else if participant::envelope(&datagram) {
                // Only the creator's own endpoint routes: the chair carries on the hub path.
                let Some(party) = participant.as_deref_mut().filter(|party| party.addressed(&datagram).is_some()) else { inbox.missed(); continue };
                let (mut succession, mut declined) = (None, None);
                if let Some(n) = Pairs::relay_in(party, roster.as_ref(), links, (from, &datagram), (&mut frame[..], &mut packet[..]), (mail, &mut succession, &mut declined), (own, now), send) {
                    return Some(&packet[..n]);
                }
            } else if let Some(link) = links.iter_mut().find(|link| datagram.get(8..24) == Some(&link.session.identity().pair[..])) {
                if !link.permits(from, false) { continue; }
                let opened = link.session.open_at(Transport::Direct(from), &datagram, &mut packet[..], now);
                if opened.is_some() { link.route = Some(from); }
                link.trace.direct(&datagram, matches!(opened, Some(PairPacket::Data(_))), opened.is_some(), now);
                if let Some(PairPacket::Stream(n)) = opened {
                    link.stream_completed(participant.as_deref_mut());
                    if let Some(n) = link.streamed(&datagram, &packet[..], n, own) { return Some(&packet[..n]); }
                    continue;
                }
                if matches!(opened, Some(PairPacket::Authority(_))) { continue; }
                let carried = opened.and_then(|opened| link.opened(participant.as_deref_mut(), opened, &packet[..], own, now, &mut frame[..], send));
                if let Some(n) = carried { return Some(&packet[..n]); }
            }
        }
        None
    }

    /// Once per worker pass, after the room's packets and the hub's own turn: the creator's
    /// own routes (opened from its pool, released, drained, returned), its links' turns as a
    /// guest's, their route turns, and its own pair samples for the pool. A hand-over first
    /// takes every creator pair back to the hub path, and nothing of it is carried into the
    /// next term (contract section 4 step 8).
    #[inline(never)]
    pub(crate) fn own_tick(&mut self, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        let handing_over = self.transfer.is_some();
        let roster = self.own_roster();
        let Self { own, participant, seats, .. } = self;
        let Some(own) = own.as_deref_mut() else { return };
        // A member that left takes its link with it; its route ends with the roster.
        own.links.retain(|link| seats.iter().any(|seat| seat.member == link.member && !seat.retired));
        let Own { links, frame, .. } = &mut *own;
        if let Some(party) = participant.as_deref_mut() {
            Self::own_routes(party, links, handing_over, now, entropy, send);
            if let Some(roster) = roster.as_ref() {
                for slot in 0..NONCES { Pairs::relay_turn(party, slot, roster, links, now, send); }
            }
            // Its own pair samples, while each pair is direct (the chair's carrier row stays
            // the room transport's, `chair_legs`).
            if let Some(coordinator) = party.coordinator.as_deref_mut() {
                let mut samples = links.iter().filter_map(|link| Some((link.member, link.session.relay_stream_sample(now)?)));
                coordinator.creator_pairs(&mut samples);
                // Ruling 1303 B: the creator's own legs as evidence (a carried member's is
                // stranded both ways, a live direct one is proved; a gone seat clears them).
                use crate::p2p::participant::allocate::CreatorLeg;
                let links = &*links;
                coordinator.creator_legs(&|member| {
                    let Some(seat) = seats.iter().find(|seat| seat.member == *member && !seat.retired) else { return Some(CreatorLeg::Gone) };
                    let link = links.iter().find(|link| link.member == *member);
                    // co11: a carried seat's pair that proved and cut over is a live direct leg.
                    if !seat.direct && !link.is_some_and(|link| link.direct && !link.ended) { return Some(CreatorLeg::Carried); }
                    let link = link?;
                    Some(if link.direct && !link.ended { CreatorLeg::Direct } else { CreatorLeg::Down })
                });
            }
        }
        for link in links.iter_mut() {
            // The hand-over's fall-back before its Prepare: the pair is not carried over.
            if handing_over && !link.on_host() && !link.fall_back(&mut frame[..], send) { return; }
            let mut hold = |member: &Id, ack: &[u8]| Pairs::hold_ack(participant.as_deref_mut(), member, ack);
            #[cfg(feature = "test-block-direct")]
            let head = link.turn_head(now, (handing_over, true), None, &mut frame[..], &mut hold, send);
            #[cfg(not(feature = "test-block-direct"))]
            let head = link.turn_head(now, (handing_over, true), &mut frame[..], &mut hold, send);
            if !head || !link.turn_tail(now, false, &mut frame[..], send) { return; }
        }
        if let Some(party) = participant.as_deref_mut() { Pairs::via_stream_ack(party, roster, links, now, send); }
        own.watch(participant.as_deref());
    }

    /// The creator's own endpoint routes: a drained one ends; a failed or withdrawn one is
    /// released in its own pool (the other two are told); one the pool let go ends here as a
    /// released route; a new one the pool chose is opened from the creator's own material.
    /// During a hand-over every one ends at once, without drain.
    fn own_routes(party: &mut Participant, links: &mut [Link], handing_over: bool, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        for slot in participant::current_slots() {
            if party.carrier(slot).is_some_and(|carrier| carrier.drained(now)) {
                if let Some(carrier) = party.carrier(slot) { carrier.invalidate(); }
                continue;
            }
            let failed = handing_over || party.carrier(slot).is_some_and(|carrier| carrier.room_route_failed(now));
            if let Some((far, _)) = party.carrier(slot).filter(|_| failed).and_then(|carrier| carrier.route()) {
                relay_lost(party, slot, links.iter_mut().find(|link| link.member == far), if handing_over { "hand_over" } else { "failed" }, send);
            }
            if let Some(far) = party.withdrawn(slot).and_then(|carrier| carrier.member()) {
                // Kept for the next pass when every notice place is taken.
                let released = handing_over || party.coordinator.as_deref_mut().is_none_or(|pool| pool.release_own(&far, true) || !pool.own_live(&far));
                if released {
                    if let Some(carrier) = party.withdrawn(slot) { carrier.invalidate(); }
                    party.released = party.released.saturating_add(1);
                }
                continue;
            }
            let Some((far, _)) = party.carrier(slot).and_then(|carrier| carrier.route()) else { continue };
            let draining = party.carrier(slot).is_some_and(|carrier| carrier.draining());
            if !draining && !party.coordinator.as_deref().is_some_and(|pool| pool.own_live(&far)) {
                released_route(party, slot, links.iter_mut().find(|link| link.member == far), send);
            }
        }
        if handing_over { return; }
        let allocations = party.coordinator.as_deref().map_or(0, consent::Coordinator::allocations);
        for at in 0..allocations {
            let Some(far) = party.coordinator.as_deref().and_then(|pool| pool.own_untold(at)) else { continue };
            let Some(link) = links.iter_mut().find(|link| link.member == far) else { continue };
            // The pool opens the creator's end once: never without a place to hold it.
            if party.grant_slot(&far, true).is_none() { continue; }
            let path = party.coordinator.as_deref_mut().and_then(|pool| pool.open_own(at, &mut link.session, now, entropy));
            if let Some(path) = path { party.own_grant(&far, path); }
        }
    }

    /// Last in the pass: recovery probes of the creator's links on the hub path, on the room
    /// socket's recovery slots, to the seat's room address only. Nothing during a hand-over.
    #[inline(never)]
    pub(crate) fn own_recover(&mut self, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        if self.transfer.is_some() { return; }
        let Some(Own { links, frame, packet, recovery, room, .. }) = self.own.as_deref_mut() else { return };
        let own = Some(*room);
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        for link in links.iter_mut().filter(|link| link.ended) {
            let candidate = match link.route {
                Some(route) if link.permits(route, true) => None,
                _ => link.candidates[0],
            };
            // co11: a carried seat's link without a candidate polls with none: the core then only
            // answers a recovery the pair's key authenticated, at that datagram's source.
            if let Some(probe) = link.session.poll_direct_recovery(recovery, candidate, now, &mut fill) {
                if link.permits(probe.peer, true) || link.may_learn(probe.peer) {
                    link.proof_flight(probe.peer, probe.packet[5]);
                    link.learn_route();
                    link.send_proof(probe.peer, &probe.packet[..], send);
                }
            }
            link.reoffer(&mut packet[..], own, now, &mut frame[..], send);
        }
    }

    /// Test seam: the creator's own pair samples, as its links would give them.
    #[cfg(test)]
    pub(crate) fn observe_creator_pairs(&mut self, now: u64, sample: &mut dyn FnMut(&Id) -> RelayLegSample) {
        let Some(own) = self.own.as_deref() else { return };
        let Some(coordinator) = self.participant.as_deref_mut().and_then(|party| party.coordinator.as_deref_mut()) else { return };
        let mut samples = own.links.iter().map(|link| (link.member, eden_mainline_adapter::secure::relay::RelayStreamSample {
            leg: sample(&link.member), mean_ack_delay_ms: 0, sampled_at_ms: now,
        }));
        coordinator.creator_pairs(&mut samples);
    }
}
