use super::*;
use crate::client::State;

pub type Send<'a> = dyn FnMut(SocketAddrV4, &[u8]) -> bool + 'a;
#[derive(Clone, Copy)]
struct Member {
    endpoint: SocketAddrV4,
    nonce: Nonce,
    name: Name,
    last: u64,
}
enum Role {
    Official(Box<official::Connection>),
    Guest {
        server: SocketAddrV4,
        nonce: Nonce,
        nick: Name,
        since: u64,
        last_pong: u64,
        ping_stamp: Option<u64>,
        rejoining: bool,
    },
    Host {
        nick: Name,
        peers: Box<[Option<Member>; 7]>,
    },
}
pub struct Room {
    role: Role,
    pub state: State,
    mask: u8,
    replaced: u8,
    next: u64,
}
impl Room {
    pub fn official(connection: official::Connection) -> Self {
        let state = connection.assigned().map_or(State::Connecting, State::Joined);
        Self { role: Role::Official(Box::new(connection)), state, mask: 0, replaced: 0, next: 0 }
    }

    pub fn is_official(&self) -> bool { matches!(self.role, Role::Official(_)) }

    pub fn version(&self) -> u8 {
        match &self.role {
            Role::Official(c) => c.version(),
            _ => 2,
        }
    }

    pub fn region(&mut self) -> Option<&mut official::Connection> {
        match &mut self.role { Role::Official(c) => Some(c), _ => None }
    }

    pub fn guest(server: SocketAddrV4, nonce: Nonce, nick: Name) -> Self {
        Self {
            role: Role::Guest {
                server,
                nonce,
                nick,
                since: 0,
                last_pong: 0,
                ping_stamp: None,
                rejoining: false,
            },
            state: State::Connecting,
            mask: 0,
            replaced: 0,
            next: 0,
        }
    }
    pub fn host(nick: Name) -> Self {
        Self {
            role: Role::Host {
                nick,
                peers: Box::new([None; 7]),
            },
            state: State::Joined(HOST),
            mask: 1,
            replaced: 0,
            next: 0,
        }
    }
    pub fn members(&self) -> u32 {
        if let Role::Official(c) = &self.role { return c.members(); }
        self.mask.count_ones()
    }
    pub fn member_mask(&self) -> u8 {
        self.mask
    }
    /// A new nonce may take over the same virtual address even when the roster mask is unchanged.
    pub fn take_departed(&mut self, previous: u8) -> u8 {
        (previous & !self.mask) | std::mem::take(&mut self.replaced)
    }
    pub fn server(&self) -> Option<SocketAddrV4> {
        match self.role {
            Role::Official(ref c) => Some(c.endpoint()),
            Role::Guest { server, .. } => Some(server),
            _ => None,
        }
    }
    pub fn ip(&self) -> Option<Ipv4Addr> {
        if let State::Joined(ip) = self.state {
            Some(ip)
        } else {
            None
        }
    }
    fn publish(&mut self, welcome: Option<usize>, changed: bool, send: &mut Send) -> bool {
        let Role::Host { nick, peers } = &self.role else {
            return false;
        };
        let entries = || {
            std::iter::once((HOST, &*nick)).chain(
                peers
                    .iter()
                    .enumerate()
                    .filter_map(|(i, m)| Some((virtual_ip(i + 1), &m.as_ref()?.name))),
            )
        };
        self.mask = entries().fold(0, |bits, (ip, _)| bits | 1 << index(ip).unwrap());
        let mut buf = [0; 26 + 8 * 36];
        let mut ok = true;
        if changed {
            let len = write_roster(&mut buf, None, entries()).unwrap();
            for peer in peers.iter().flatten() {
                ok &= send(peer.endpoint, &buf[..len]);
            }
        }
        if let Some(i) = welcome {
            let peer = peers[i].unwrap();
            let len =
                write_roster(&mut buf, Some((peer.nonce, virtual_ip(i + 1))), entries()).unwrap();
            ok &= send(peer.endpoint, &buf[..len]);
        }
        ok
    }
    pub fn tick(&mut self, now: u64, local: SocketAddrV4, send: &mut Send) -> bool {
        if now < self.next {
            return true;
        }
        match &mut self.role {
            Role::Official(connection) => {
                let ok = connection.tick(now, local, |to, p| {
                    if send(to, p) { Ok(()) } else { Err(std::io::ErrorKind::BrokenPipe.into()) }
                }).is_ok();
                if connection.assigned().is_none() && matches!(self.state, State::Joined(_)) {
                    self.state = State::End("room_closed");
                }
                ok
            }
            Role::Guest {
                server,
                nonce,
                nick,
                since,
                last_pong,
                ping_stamp,
                rejoining,
            } => {
                if matches!(self.state, State::Joined(_))
                    && !*rejoining
                    && now.saturating_sub(*last_pong) > 10000
                {
                    *rejoining = true;
                    *since = now;
                }
                if self.state == State::Connecting || *rejoining {
                    if now.saturating_sub(*since) > 10000 {
                        self.state = State::End(if *rejoining {
                            "room_closed"
                        } else {
                            "unreachable"
                        });
                        return true;
                    }
                    self.next = now + 500;
                    send(*server, &join(*nonce, *nick))
                } else if matches!(self.state, State::Joined(_)) {
                    self.next = now + 1000;
                    *ping_stamp = Some(now);
                    send(*server, &ping(*nonce, now, local))
                } else {
                    true
                }
            }
            Role::Host { peers, .. } => {
                self.next = now + 1000;
                let mut changed = false;
                for member in peers.iter_mut() {
                    if member.is_some_and(|m| now.saturating_sub(m.last) > 10000) {
                        *member = None;
                        changed = true;
                    }
                }
                !changed || self.publish(None, true, send)
            }
        }
    }
    /// A true delivery result hands this same validated DATA datagram to the local game.
    pub fn receive(
        &mut self,
        now: u64,
        from: SocketAddrV4,
        w: &[u8],
        send: &mut Send,
    ) -> Result<bool, &'static str> {
        match &mut self.role {
            Role::Official(connection) => {
                connection.receive(from, w, now).map_err(|reason| super::official::refusal_message(reason, "join_declined"))?;
                if let Some(ip) = connection.assigned() {
                    self.state = State::Joined(ip);
                }
                return Ok(connection.inbound_data(from, w));
            }
            Role::Guest {
                server,
                nonce,
                last_pong,
                ping_stamp,
                rejoining,
                ..
            } => {
                if from != *server || matches!(self.state,State::End(_)) {
                    return Ok(false);
                }
                match kind(w) {
                    Some(2) => {
                        if let Some((Some(ip), mask)) = roster(w, Some(*nonce)) {
                            if matches!(self.state,State::Joined(old) if old!=ip) {
                                self.state = State::End("room_closed");
                            } else {
                                self.state = State::Joined(ip);
                                self.mask = mask;
                                *last_pong = now;
                                *rejoining = false;
                                self.next = now;
                            }
                        }
                    }
                    Some(3) if w.len() >= 77 && w[4..12] == *nonce => {
                        self.state = State::End(match w[12] {
                            1 => "room_full",
                            2 | 3 | 6 => "version_mismatch",
                            _ => "join_declined",
                        })
                    }
                    Some(7) => {
                        if let Some((_, mask)) = roster(w, None) {
                            self.mask = mask;
                        }
                    }
                    Some(5)
                        if w.len() == 17
                            && ping_stamp.is_some_and(|stamp| w[4..12] == stamp.to_be_bytes()) =>
                    {
                        *last_pong = now
                    }
                    Some(6) => {
                        if let (Some(ip), Some((route, _))) = (self.ip(), read_data(w)) {
                            if ip == *route.from.ip() || !(route.broadcast || *route.to.ip() == ip) {
                                return Ok(false);
                            }
                            // The host relays for anyone it seats, so a sender outside the slot
                            // table or the last roster is admitted (operator order 2026-12-20,
                            // coordinator Ruling 502). The datagram came from our own server.
                            #[cfg(any(test, target_os = "switch"))]
                            if !index(*route.from.ip()).is_some_and(|i| self.mask & (1 << i) != 0) {
                                crate::net_state::widened(crate::net_state::Wide::Seat);
                            }
                            return Ok(true);
                        }
                    }
                    _ => (),
                }
            }
            Role::Host { peers, .. } => {
                // An unreplyable source cannot be a private relay peer.
                if from.port() == 0
                    || from.ip().is_unspecified()
                    || from.ip().is_multicast()
                    || from.ip().is_broadcast()
                {
                    return Ok(false);
                }
                if let Some(admit) = admission(w) {
                    let (nonce, nick) = match admit {
                        Admission::Refuse(n, r) => {
                            send(from, &refusal(n, r));
                            return Ok(false);
                        }
                        Admission::Join(n, nick) => (n, nick),
                    };
                    let old = peers
                        .iter()
                        .position(|m| m.is_some_and(|m| m.endpoint == from));
                    let same = peers
                        .iter()
                        .position(|m| m.is_some_and(|m| m.nonce == nonce));
                    if old != same {
                        if let Some(i) = old {
                            self.replaced |= 1 << (i + 1);
                            peers[i] = None;
                        }
                    }
                    let changed = same.is_none() || (old.is_some() && old != same);
                    let Some(i) = same.or_else(|| peers.iter().position(Option::is_none)) else {
                        send(from, &refusal(nonce, 1));
                        return Ok(false);
                    };
                    peers[i] = Some(Member {
                        endpoint: from,
                        nonce,
                        name: peers[i].map_or(nick, |existing| existing.name),
                        last: now,
                    });
                    if !self.publish(Some(i), changed, send) {
                        return Err("send_failed");
                    }
                    return Ok(false);
                }
                let Some(i) = peers
                    .iter()
                    .position(|m| m.is_some_and(|m| m.endpoint == from))
                else {
                    return Ok(false);
                };
                let member = peers[i].as_mut().unwrap();
                match kind(w) {
                    Some(4) if w.len() >= 20 && w[4..12] == member.nonce => {
                        member.last = now;
                        if !send(from, &pong(w, self.members() as usize).unwrap()) {
                            return Err("send_failed");
                        }
                    }
                    Some(8) if w.len() == 12 && w[4..] == member.nonce => {
                        peers[i] = None;
                        if !self.publish(None, true, send) {
                            return Err("send_failed");
                        }
                    }
                    Some(6) => {
                        let Some((route, _)) = read_data(w) else {
                            return Ok(false);
                        };
                        if *route.from.ip() != virtual_ip(i + 1) {
                            return Ok(false);
                        }
                        member.last = now;
                        if !self.transmit(route, w, send) {
                            return Err("send_failed");
                        }
                        return Ok(route.broadcast || *route.to.ip() == HOST);
                    }
                    _ => (),
                }
            }
        }
        Ok(false)
    }
    fn transmit(&self, route: Route, w: &[u8], send: &mut Send) -> bool {
        match &self.role {
            // Any destination the relay may hand on, inside its net or not (operator order
            // 2026-12-20, coordinator Ruling 502); the frame still goes only to the relay.
            Role::Official(c) => {
                if !c.admitted() { return false; }
                #[cfg(any(test, target_os = "switch"))]
                if !route.broadcast && !relay_address(*route.to.ip()) {
                    crate::net_state::widened(crate::net_state::Wide::RoomOut);
                }
                send(c.endpoint(), w)
            }
            Role::Guest { server, .. } => send(*server, w),
            Role::Host { peers, .. } => {
                let mut ok = true;
                for (i, m) in peers.iter().enumerate() {
                    let ip = virtual_ip(i + 1);
                    if let Some(m) = m {
                        if ip != *route.from.ip() && (route.broadcast || *route.to.ip() == ip) {
                            ok &= send(m.endpoint, w);
                        }
                    }
                }
                ok
            }
        }
    }
    pub fn send(&self, w: &[u8], send: &mut Send) -> bool {
        read_data_for(w, self.version())
            .is_some_and(|(r, _)| Some(*r.from.ip()) == self.ip() && self.transmit(r, w, send))
    }
    pub fn leave(&mut self, send: &mut Send) {
        if let Role::Official(connection) = &mut self.role {
            let _ = connection.leave(|to, p| {
                if send(to, p) { Ok(()) } else { Err(std::io::ErrorKind::BrokenPipe.into()) }
            });
        }
        if let Role::Guest { server, nonce, .. } = self.role {
            send(server, &leave(nonce));
        }
    }
}
