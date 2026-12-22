//! EDP2 handshake messages and the verification state (Eden PROTOCOL.md section 6, event mode).
use super::code::{Keys, Role};
use std::net::SocketAddrV4;

pub(crate) type Nonce = [u8; 16];
pub(crate) const PROBE_LEN: usize = 40;
pub(crate) const ACK_LEN: usize = 56;
const MAGIC: &[u8; 4] = b"EDP2";

/// A datagram to send: the bytes are `bytes[..len]`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Wire { pub(crate) bytes: [u8; ACK_LEN], pub(crate) len: usize }

impl Wire {
    pub(crate) fn as_slice(&self) -> &[u8] { &self.bytes[..self.len] }
}

fn sealed(keys: &Keys, kind: u8, role: Role, nat: u8, nonce: &Nonce, echoed: Option<&Nonce>) -> Wire {
    let mut bytes = [0; ACK_LEN];
    bytes[..4].copy_from_slice(MAGIC);
    bytes[4..8].copy_from_slice(&[1, kind, role as u8, nat]);
    bytes[8..24].copy_from_slice(nonce);
    let mut body = 24;
    if let Some(echoed) = echoed {
        bytes[24..40].copy_from_slice(echoed);
        body = 40;
    }
    let mac = keys.mac(&bytes[..body]);
    bytes[body..body + 16].copy_from_slice(&mac);
    Wire { bytes, len: body + 16 }
}

pub(crate) fn probe(keys: &Keys, role: Role, nat: u8, nonce: &Nonce) -> Wire { sealed(keys, 1, role, nat, nonce, None) }

pub(crate) fn ack(keys: &Keys, role: Role, nat: u8, nonce: &Nonce, echoed: &Nonce) -> Wire {
    sealed(keys, 2, role, nat, nonce, Some(echoed))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Message {
    Probe { nat: u8, nonce: Nonce },
    Ack { nat: u8, nonce: Nonce, echoed: Nonce },
}

/// A datagram of the other role with a valid MAC, or nothing. Our own reflection has our role
/// and is dropped here.
pub(crate) fn parse(keys: &Keys, own: Role, datagram: &[u8]) -> Option<Message> {
    if datagram.len() < 8 || &datagram[..4] != MAGIC || datagram[4] != 1 { return None; }
    let body = match (datagram[5], datagram.len()) {
        (1, PROBE_LEN) => 24,
        (2, ACK_LEN) => 40,
        _ => return None,
    };
    if datagram[6] != own.peer() as u8 { return None; }
    let mac = keys.mac(&datagram[..body]);
    // Constant time: every byte is compared.
    if mac.iter().zip(&datagram[body..]).fold(0, |acc, (a, b)| acc | (a ^ b)) != 0 { return None; }
    let nonce: Nonce = datagram[8..24].try_into().ok()?;
    Some(if body == 24 { Message::Probe { nat: datagram[7], nonce } } else {
        Message::Ack { nat: datagram[7], nonce, echoed: datagram[24..40].try_into().ok()? }
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Peer { pub(crate) nonce: Nonce, pub(crate) nat: u8, pub(crate) endpoint: SocketAddrV4 }

/// One side's handshake. Only an ACK that echoes our nonce verifies the peer; a PROBE never does.
pub(crate) struct Handshake {
    role: Role,
    nonce: Nonce,
    peer: Option<Peer>,
    bound: bool,
}

impl Handshake {
    pub(crate) fn new(role: Role, nonce: Nonce) -> Self { Self { role, nonce, peer: None, bound: false } }
    pub(crate) fn nonce(&self) -> &Nonce { &self.nonce }
    pub(crate) fn peer(&self) -> Option<&Peer> { self.peer.as_ref() }
    /// Verified, and we have sent an ACK that binds the peer's nonce.
    pub(crate) fn complete(&self) -> bool { self.peer.is_some() && self.bound }
    pub(crate) fn probe(&self, keys: &Keys, nat: u8) -> Wire { probe(keys, self.role, nat, &self.nonce) }

    /// The sender calls this only after the full datagram was accepted by the socket.
    /// Merely producing a reply (including one dropped by the reply budget) is not a send.
    pub(crate) fn ack_sent(&mut self, to: SocketAddrV4, wire: &Wire) {
        let Some(peer) = self.peer else { return };
        if to == peer.endpoint && wire.len == ACK_LEN && wire.bytes[5] == 2
            && wire.bytes[6] == self.role as u8 && wire.bytes[8..24] == self.nonce
            && wire.bytes[24..40] == peer.nonce
        {
            self.bound = true;
        }
    }

    /// What to send back to `from` for an authentic message, if anything.
    pub(crate) fn receive(&mut self, keys: &Keys, nat: u8, from: SocketAddrV4, message: Message) -> Option<Wire> {
        match (message, self.peer) {
            // After verification only the verified tuple with its own nonce gets a recovery ACK.
            (Message::Probe { nonce, .. }, Some(peer)) => {
                if nonce != peer.nonce || from != peer.endpoint { return None; }
                Some(ack(keys, self.role, nat, &self.nonce, &nonce))
            }
            // An unverified guest answers with its own PROBE: the host keeps punching and the
            // host's first valid ACK then selects the guest's route.
            (Message::Probe { .. }, None) if self.role == Role::Guest => Some(self.probe(keys, nat)),
            (Message::Probe { nonce, .. }, None) => Some(ack(keys, self.role, nat, &self.nonce, &nonce)),
            (Message::Ack { echoed, .. }, _) if echoed != self.nonce => None,
            // Already verified: nothing, so that ACKs do not bounce for ever.
            (Message::Ack { .. }, Some(_)) => None,
            (Message::Ack { nat: peer_nat, nonce, .. }, None) => {
                self.peer = Some(Peer { nonce, nat: peer_nat, endpoint: from });
                Some(ack(keys, self.role, nat, &self.nonce, &nonce))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::{blake2b::hex, code::{tests::{CODE, TEST_COST}, PRODUCTION}};
    use std::net::Ipv4Addr;

    fn nonces() -> (Nonce, Nonce) { (core::array::from_fn(|i| i as u8), core::array::from_fn(|i| 16 + i as u8)) }
    fn at(last: u8, port: u16) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(203, 0, 114, last), port) }

    #[test]
    fn the_handshake_datagrams_match_the_reference_vectors() {
        let (host, guest) = nonces();
        let keys = Keys::derive(CODE, PRODUCTION);
        assert_eq!(hex(probe(&keys, Role::Host, 1, &host).as_slice()),
                   "4544503201010001000102030405060708090a0b0c0d0e0fb95b746ddbcfc9ba08d113316c0d8306");
        assert_eq!(hex(ack(&keys, Role::Guest, 2, &guest, &host).as_slice()),
                   "4544503201020102101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f988afcf015926d5ad25ac5939abc1bd3");
        assert_eq!(hex(ack(&keys, Role::Host, 1, &host, &guest).as_slice()),
                   "4544503201020001000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f604630bd9a64d781dcc603580d7bc9af");
        let test = Keys::derive(CODE, TEST_COST);
        assert_eq!(hex(probe(&test, Role::Host, 1, &host).as_slice()),
                   "4544503201010001000102030405060708090a0b0c0d0e0f4011c92201263ba47c0d5cd6d23e8463");
        assert_eq!(hex(ack(&test, Role::Guest, 2, &guest, &host).as_slice()),
                   "4544503201020102101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f397a96632f2c1de6eb62936f5d2501fa");
        assert_eq!(hex(ack(&test, Role::Host, 1, &host, &guest).as_slice()),
                   "4544503201020001000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f04ea4f057c8d241ddceb0dcf8a6c92bd");
    }

    #[test]
    fn a_datagram_is_dropped_unless_magic_version_type_length_role_and_mac_all_hold() {
        let (host, guest) = nonces();
        let keys = Keys::derive(CODE, TEST_COST);
        let good = probe(&keys, Role::Host, 1, &host);
        assert_eq!(parse(&keys, Role::Guest, good.as_slice()), Some(Message::Probe { nat: 1, nonce: host }));
        // Our own reflection, and the same bytes read by the wrong side.
        assert_eq!(parse(&keys, Role::Host, good.as_slice()), None);
        for at in 0..PROBE_LEN {
            let mut bad = good;
            bad.bytes[at] ^= 1;
            assert_eq!(parse(&keys, Role::Guest, bad.as_slice()), None, "byte {at}");
        }
        for len in [0, 7, 8, 39, 41, 55, 56] { assert_eq!(parse(&keys, Role::Guest, &good.bytes[..len]), None, "{len}"); }
        let reply = ack(&keys, Role::Guest, 2, &guest, &host);
        assert_eq!(parse(&keys, Role::Host, reply.as_slice()), Some(Message::Ack { nat: 2, nonce: guest, echoed: host }));
        assert_eq!(parse(&keys, Role::Host, &reply.bytes[..PROBE_LEN]), None);
        // Another code: another MAC.
        let other = Keys::derive(b"12345679", TEST_COST);
        assert_eq!(parse(&other, Role::Guest, good.as_slice()), None);
        // A role byte outside 0 and 1 never equals the peer's role.
        let mut odd = good;
        odd.bytes[6] = 2;
        assert_eq!(parse(&keys, Role::Guest, odd.as_slice()), None);
    }

    /// Deliver `wire` from `from` and return the reply.
    fn deliver(side: &mut Handshake, keys: &Keys, own: Role, from: SocketAddrV4, wire: Option<Wire>) -> Option<Wire> {
        let message = parse(keys, own, wire?.as_slice())?;
        let reply = side.receive(keys, 1, from, message)?;
        side.ack_sent(from, &reply);
        Some(reply)
    }

    #[test]
    fn a_prepared_ack_does_not_complete_a_handshake() {
        let (host_nonce, guest_nonce) = nonces();
        let keys = Keys::derive(CODE, TEST_COST);
        let host = at(1, 5000);
        let mut guest = Handshake::new(Role::Guest, guest_nonce);
        let first = Message::Ack { nat: 1, nonce: host_nonce, echoed: guest_nonce };
        let reply = guest.receive(&keys, 1, host, first).unwrap();
        assert_eq!(reply.len, ACK_LEN);
        // Would-block or a rejected send leaves the route selected but not complete.
        assert_eq!(guest.peer().unwrap().endpoint, host);
        assert!(!guest.complete());
        let probe = Message::Probe { nat: 1, nonce: host_nonce };
        assert_eq!(guest.receive(&keys, 1, host, probe), Some(reply));
        assert!(!guest.complete());
        guest.ack_sent(at(1, 5001), &reply);
        guest.ack_sent(host, &guest.probe(&keys, 1));
        guest.ack_sent(host, &ack(&keys, Role::Guest, 1, &guest_nonce, &[9; 16]));
        assert!(!guest.complete());
        guest.ack_sent(host, &reply);
        assert!(guest.complete());
    }

    #[test]
    fn event_mode_completes_both_sides_whoever_starts_and_the_guest_picks_the_route() {
        let (host_nonce, guest_nonce) = nonces();
        let keys = Keys::derive(CODE, TEST_COST);
        let (host_at, guest_at) = (at(1, 5000), at(2, 6000));
        for host_starts in [true, false] {
            let (mut host, mut guest) = (Handshake::new(Role::Host, host_nonce), Handshake::new(Role::Guest, guest_nonce));
            let guest_probe = if host_starts {
                // The host's PROBE draws a guest PROBE, not an ACK: nothing is verified by it.
                let reply = deliver(&mut guest, &keys, Role::Guest, host_at, Some(host.probe(&keys, 1)));
                assert_eq!(reply.map(|w| w.len), Some(PROBE_LEN));
                reply
            } else { Some(guest.probe(&keys, 1)) };
            let host_ack = deliver(&mut host, &keys, Role::Host, guest_at, guest_probe);
            assert!(host.peer().is_none() && !host.complete(), "a PROBE never verifies");
            let guest_ack = deliver(&mut guest, &keys, Role::Guest, host_at, host_ack);
            assert!(guest.complete());
            assert_eq!(guest.peer().unwrap().endpoint, host_at);
            let last = deliver(&mut host, &keys, Role::Host, guest_at, guest_ack);
            assert!(host.complete());
            assert_eq!((host.peer().unwrap().nonce, host.peer().unwrap().endpoint), (guest_nonce, guest_at));
            // The host's last ACK is ignored by the completed guest.
            assert_eq!(deliver(&mut guest, &keys, Role::Guest, host_at, last), None);
            assert_eq!(keys.password(host.nonce(), &host.peer().unwrap().nonce), keys.password(&guest.peer().unwrap().nonce, guest.nonce()));
        }
    }

    #[test]
    fn replays_other_sessions_and_other_sources_change_nothing_after_verification() {
        let (host_nonce, guest_nonce) = nonces();
        let keys = Keys::derive(CODE, TEST_COST);
        let (host_at, guest_at, elsewhere) = (at(1, 5000), at(2, 6000), at(3, 7000));
        let mut host = Handshake::new(Role::Host, host_nonce);
        // An ACK that echoes another session's nonce.
        let stale = ack(&keys, Role::Guest, 1, &guest_nonce, &[9; 16]);
        assert_eq!(deliver(&mut host, &keys, Role::Host, guest_at, Some(stale)), None);
        assert!(host.peer().is_none());
        let good = ack(&keys, Role::Guest, 1, &guest_nonce, &host_nonce);
        assert!(deliver(&mut host, &keys, Role::Host, guest_at, Some(good)).is_some());
        assert!(host.complete());
        // The same ACK again, an ACK or a PROBE with another nonce, the right PROBE from another source.
        assert_eq!(deliver(&mut host, &keys, Role::Host, guest_at, Some(good)), None);
        assert_eq!(deliver(&mut host, &keys, Role::Host, elsewhere, Some(ack(&keys, Role::Guest, 1, &[7; 16], &host_nonce))), None);
        assert_eq!(deliver(&mut host, &keys, Role::Host, guest_at, Some(probe(&keys, Role::Guest, 1, &[7; 16]))), None);
        assert_eq!(deliver(&mut host, &keys, Role::Host, elsewhere, Some(probe(&keys, Role::Guest, 1, &guest_nonce))), None);
        assert_eq!(host.peer().unwrap().endpoint, guest_at);
        // The verified peer's PROBE (its ACK from us was lost) gets the recovery ACK.
        let recovery = deliver(&mut host, &keys, Role::Host, guest_at, Some(probe(&keys, Role::Guest, 1, &guest_nonce)));
        assert_eq!(recovery, Some(ack(&keys, Role::Host, 1, &host_nonce, &guest_nonce)));
        let _ = host_at;
    }
}
