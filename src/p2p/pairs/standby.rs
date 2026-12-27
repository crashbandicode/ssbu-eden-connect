//! Replacement carrier. The runtime owns the gated socket, tests supply the same
//! ENet transport with in-memory datagrams.
use super::{Carrier, MEMBER_ID, retain::{CARRIED, DRAIN, DRAIN_FRAME}};
use std::collections::VecDeque;
use rusty_enet::Socket;
use std::net::SocketAddrV4;

/// The first byte of a frame on a standby transport (stage 3b): a frame of the leg between
/// the two ends, or one relayed through the candidate, the 16-byte member id after it (the
/// member it goes to on the way in, the member it came from on the way out).
const STANDBY_LEG: u8 = 1;
const STANDBY_RELAY: u8 = 2;

/// A guest's standby host (stage 3b): a second ENet host on its room socket that reads only
/// what the room transport's gate left in the standby queue. No separate socket type: an
/// ordinary client or server over a `Udp` whose gate is `Gate::Standby`.
pub(crate) enum StandbyHost<S: Socket<Address = SocketAddrV4>> {
    /// A member that follows: a client to the candidate, and the candidate's id.
    Follower(Box<crate::client::Client<S>>, Id),
    /// The candidate: a server the followers reach, with each follower's id and proved endpoint.
    Candidate(Box<crate::server::Server<S>>, Vec<(Id, SocketAddrV4)>, VecDeque<(SocketAddrV4, Vec<u8>)>),
}

type Id = [u8; MEMBER_ID];

impl<S: Socket<Address = SocketAddrV4>> StandbyHost<S> {
    pub(crate) fn new(udp: S, candidate: bool, peers: Vec<(Id, SocketAddrV4)>, seats: crate::model::RoomSeats) -> Option<Self> {
        // A sender must map to exactly one leg, in both directions.
        if peers.is_empty() || peers.len() > crate::p2p::gate::MAX || peers.iter().enumerate().any(|(i,(id, addr))| {
            peers[..i].iter().any(|(other, endpoint)| other == id || endpoint == addr)
        }) { return None; }
        if candidate {
            let server = crate::server::Server::standby_for(udp, peers.len(), seats).ok()?;
            Some(Self::Candidate(Box::new(server), peers, VecDeque::new()))
        } else {
            let &[(to, route)] = &peers[..] else { return None };
            let client = crate::client::Client::standby_for(udp, route, seats).ok()?;
            Some(Self::Follower(Box::new(client), to))
        }
    }

    /// A follower's standby transport at succession: the follower returns over a new
    /// connection from its proved address (C15). That is how an Eden successor takes a
    /// follower back, having closed its standby leg, and an SSC successor lets the silent
    /// standby connection go for it. A control gap still ends this visit, even when it
    /// happened before the follower switched. Ok: the standby transport's class, for the log.
    /// The caller opens the new connection before this transport goes: ENet seeds a host's
    /// connect id from its address, and a host opened where this one was freed could draw
    /// the same id, which a successor that still holds this connection ignores.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn follow(&self) -> Result<&'static str, &'static str> {
        let Self::Follower(client, _) = self else { return Ok("no_standby") };
        if client.order.overflow != 0 { return Err("control_gap"); }
        Ok(if client.state == crate::client::State::Admitting { "standby_up" } else { "standby_down" })
    }

    /// One frame of the replacement carrier, framed for the standby transport.
    fn framed(kind: u8, member: Option<&Id>, frame: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + MEMBER_ID + frame.len());
        out.push(kind);
        if let Some(member) = member { out.extend_from_slice(member); }
        out.extend_from_slice(frame);
        out
    }

    // Only a pair drain can traverse the hub. No leg frame, nested envelope
    // or arbitrary-sized ENet payload can be accepted as a relay.
    fn drain(frame: &[u8]) -> bool {
        frame.len() == DRAIN_FRAME + 1 && frame[0] == DRAIN
    }

    /// The frames heard on this pass, each with the member it came from. A candidate
    /// forwards a relayed frame on to the follower it names, with the sender's id in front.
    pub(crate) fn heard(&mut self) -> Vec<(Id, Vec<u8>)> {
        let mut heard = Vec::new();
        match self {
            Self::Follower(client, candidate) => client.tick_standby(&mut |data| match data.split_first() {
                Some((&STANDBY_LEG, frame)) if (1..=CARRIED).contains(&frame.len()) => heard.push((*candidate, frame.to_vec())),
                Some((&STANDBY_RELAY, rest)) if rest.len() > MEMBER_ID => {
                    let (from, frame) = rest.split_at(MEMBER_ID);
                    if let Ok(sender) = Id::try_from(from) {
                        if Self::drain(frame) && sender != *candidate { heard.push((sender, frame.to_vec())); }
                    }
                }
                _ => {}
            }),
            Self::Candidate(server, followers, forward) => {
                server.tick_standby(&mut |from, data| {
                    let Some(&(sender, _)) = followers.iter().find(|(_, route)| route == from) else { return };
                    match data.split_first() {
                        Some((&STANDBY_LEG, frame)) if (1..=CARRIED).contains(&frame.len()) => heard.push((sender, frame.to_vec())),
                        Some((&STANDBY_RELAY, rest)) if rest.len() > MEMBER_ID => {
                            let (to, frame) = rest.split_at(MEMBER_ID);
                            if sender == to || !Self::drain(frame) { return; }
                            let Some(&(_, route)) = followers.iter().find(|(member, _)| member[..] == *to) else { return };
                            // A pair sends at most an offer and an acknowledgement each
                            // way. Bound each directed pair independently.
                            if forward.iter().filter(|(addr, bytes)| *addr == route && bytes[1..=MEMBER_ID] == sender).count() < 2 {
                                forward.push_back((route, Self::framed(STANDBY_RELAY, Some(&sender), frame)));
                            }
                        }
                        _ => {}
                    }
                });
                // The first hop already consumed the sender's ticket. Keep those
                // exact bytes in order if the second leg has not yet connected.
                while let Some((route, framed)) = forward.front() {
                    if !server.send_standby(route, framed) { break; }
                    forward.pop_front();
                }
            }
        }
        heard
    }

    /// One frame of this member's stage on its carrier. Whether the transport's queue took it.
    pub(crate) fn send(&mut self, carrier: Carrier<'_>, frame: &[u8]) -> bool {
        match (self, carrier) {
            (Self::Follower(client, candidate), Carrier::Leg(to)) if to == candidate => client.send_standby(&Self::framed(STANDBY_LEG, None, frame)),
            (Self::Follower(client, candidate), Carrier::Relay(to)) if to != candidate && Self::drain(frame) => client.send_standby(&Self::framed(STANDBY_RELAY, Some(to), frame)),
            (Self::Candidate(server, followers, _), Carrier::Leg(to)) => {
                let Some(&(_, route)) = followers.iter().find(|(member, _)| member == to) else { return false };
                server.send_standby(&route, &Self::framed(STANDBY_LEG, None, frame))
            }
            _ => false,
        }
    }
}

// A frame of the replacement carrier is never read as member control (Ruling 758): on a
// promoted connection a late one is counted and dropped.
const _: () = assert!(STANDBY_LEG != crate::model::CONTROL_MESSAGE && STANDBY_RELAY != crate::model::CONTROL_MESSAGE);

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::p2p::gate::{Admitted, Standby};
    use rusty_enet::{PacketReceived, MTU_MAX};
    use std::net::Ipv4Addr;

    // The real ENet client/server and the room's standby queues. Only the UDP wire
    // is in memory. A member that has not turned yet cannot have connected.
    #[derive(Clone)]
    pub(crate) struct Wire {
        own: SocketAddrV4,
        queue: Standby,
        routes: Vec<(SocketAddrV4, Standby)>,
    }

    /// One wire per end, each of whose queues takes datagrams only from the ends it names.
    pub(crate) fn wires(ends: &[(SocketAddrV4, &[SocketAddrV4])]) -> Vec<Wire> {
        let routes: Vec<_> = ends.iter().map(|(own, from)| (*own, Standby::new(from).unwrap())).collect();
        routes.iter().map(|(own, queue)| Wire { own: *own, queue: queue.clone(), routes: routes.clone() }).collect()
    }

    impl Socket for Wire {
        type Address = SocketAddrV4;
        type Error = std::io::Error;

        fn send(&mut self, to: SocketAddrV4, bytes: &[u8]) -> Result<usize, Self::Error> {
            let (_, queue) = self.routes.iter().find(|(addr, _)| *addr == to).unwrap();
            assert!(queue.offer(&Admitted::default(), self.own, bytes));
            Ok(bytes.len())
        }

        fn receive(&mut self, buf: &mut [u8; MTU_MAX]) -> Result<Option<(SocketAddrV4, PacketReceived)>, Self::Error> {
            let Some((from, data)) = self.queue.take() else { return Ok(None) };
            buf[..data.len()].copy_from_slice(&data);
            Ok(Some((from, PacketReceived::Complete(data.len()))))
        }
    }

    const A: Id = [1; MEMBER_ID];
    const B: Id = [2; MEMBER_ID];
    const C: Id = [3; MEMBER_ID];

    fn room() -> [StandbyHost<Wire>; 3] {
        let [a,b,c] = [1,2,3].map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let queues = [Standby::new(&[c]).unwrap(), Standby::new(&[c]).unwrap(), Standby::new(&[a,b]).unwrap()];
        let routes: Vec<_> = [a,b,c].into_iter().zip(queues).collect();
        [0,1,2].map(|i| {
            let (own, queue) = routes[i].clone();
            let peers = if i == 2 { vec![(A,a),(B,b)] } else { vec![(C,c)] };
            StandbyHost::new(Wire { own, queue, routes: routes.clone() }, i == 2, peers, crate::model::RoomSeats::BY_CODE).unwrap()
        })
    }

    #[test]
    fn both_transports_promote_in_a_room_larger_than_the_ssc_creator_default() {
        let [a, c] = [1, 3].map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let [wa, wc]: [Wire; 2] = wires(&[(a, &[c]), (c, &[a])]).try_into().ok().unwrap();
        let seats = crate::model::RoomSeats::MAX;
        let mut candidate = StandbyHost::new(wc, true, vec![(A, a)], seats).unwrap();
        let mut follower = StandbyHost::new(wa, false, vec![(C, c)], seats).unwrap();
        for _ in 0..16 {
            assert!(follower.heard().is_empty());
            assert!(candidate.heard().is_empty());
        }
        let StandbyHost::Candidate(server, ..) = candidate else { panic!() };
        let room = (*server).promoted(24872, "Taker", seats, [192, 168, 1, 3]).unwrap();
        assert_eq!(room.seats(), seats);
        let StandbyHost::Follower(mut client, _) = follower else { panic!() };
        assert_eq!(client.roster.capacity, u32::from(seats.get()));
        assert!(client.promote(c, "Guest0", Ipv4Addr::new(192, 168, 1, 2)));
    }

    #[test]
    fn early_control_overflow_after_the_candidate_moves_cannot_turn_into_a_reconnect() {
        let [a, c] = [1, 3].map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let [wa, wc]: [Wire; 2] = wires(&[(a, &[c]), (c, &[a])]).try_into().ok().unwrap();
        let seats = crate::model::RoomSeats::BY_CODE;
        let mut candidate = crate::server::Server::standby_for(wc, 1, crate::model::RoomSeats::BY_CODE).unwrap();
        let mut follower = StandbyHost::new(wa, false, vec![(C, c)], seats).unwrap();
        for _ in 0..16 {
            assert!(follower.heard().is_empty());
            candidate.tick_standby(&mut |_, _| ());
        }
        for _ in 0..=crate::model::early_control_packets(seats) {
            assert!(candidate.send_standby(&a, &[crate::model::CONTROL_MESSAGE, 1]));
        }
        candidate.flush();
        assert!(follower.heard().is_empty());
        assert_eq!(follower.follow(), Err("control_gap"));
    }

    fn drain(n: u8) -> Vec<u8> {
        let mut packet = vec![n; 1 + DRAIN_FRAME];
        packet[0] = DRAIN;
        packet
    }

    #[test]
    fn standby_relay_keeps_accepted_drain_until_the_second_follower_connects() {
        let [mut a, mut b, mut c] = room();
        for _ in 0..8 { a.heard(); c.heard(); }
        assert!(a.send(Carrier::Relay(&B), &drain(1)));
        assert!(a.send(Carrier::Relay(&B), &drain(2)));
        for _ in 0..8 { a.heard(); assert!(c.heard().is_empty()); }
        let mut got = Vec::new();
        for _ in 0..16 {
            assert!(c.heard().is_empty());
            got.extend(b.heard());
            assert!(a.heard().is_empty());
        }
        assert_eq!(got, [(A, drain(1)), (A, drain(2))]);
    }

    #[test]
    fn standby_relay_only_forwards_a_drain_to_a_different_follower() {
        let [mut a, mut b, mut c] = room();
        for _ in 0..8 { a.heard(); b.heard(); c.heard(); }
        let StandbyHost::Follower(client, _) = &mut a else { unreachable!() };
        for (to, frame) in [(A, drain(1)), (C, drain(2)), ([4; MEMBER_ID], drain(3)),
                            (B, vec![1; DRAIN_FRAME + 1]), (B, vec![DRAIN; DRAIN_FRAME + 2])] {
            assert!(client.send_standby(&StandbyHost::<Wire>::framed(STANDBY_RELAY, Some(&to), &frame)));
        }
        assert!(a.send(Carrier::Relay(&B), &drain(4)));
        let (mut echoed, mut got) = (Vec::new(), Vec::new());
        for _ in 0..16 {
            echoed.extend(a.heard());
            assert!(c.heard().is_empty());
            got.extend(b.heard());
        }
        assert!(echoed.is_empty());
        assert_eq!(got, [(A, drain(4))]);
    }
}
