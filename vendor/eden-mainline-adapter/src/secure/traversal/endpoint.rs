use std::net::SocketAddrV4;

/// What a role's own authenticator has in hand when it vouches for an address. The type belongs to that authenticator,
/// with a private field, so nobody else makes one, and the proof of one role is no proof for another.
pub trait Evidence {
    /// How often one endpoint may move by it. None: as often as it is proven.
    const MOVES: Option<u8>;
    /// True where a key proves who sent from there. False for a number of ours that came back: it only shows that the
    /// sender is behind the address we asked, so nothing but the port may differ.
    fn any_address(&self) -> bool;
}

/// The role checked that the other side receives at `at`. It is used up by the endpoint that takes it.
#[derive(Debug)]
pub struct Proven<P> {
    at: SocketAddrV4,
    by: P,
}

impl<P: Evidence> Proven<P> {
    pub fn new(by: P, at: SocketAddrV4) -> Self {
        Self { at, by }
    }
}

/// Where the other side is. There is no other way to change it than `accept`.
#[derive(Debug)]
pub struct Endpoint<P> {
    at: Option<SocketAddrV4>,
    moves: u8,
    proof: std::marker::PhantomData<fn(P)>,
}

impl<P: Evidence> Endpoint<P> {
    /// `at`: an address that the role knows by other means, or none yet.
    pub fn new(at: Option<SocketAddrV4>) -> Self {
        Self { at, moves: 0, proof: std::marker::PhantomData }
    }

    pub fn at(&self) -> Option<SocketAddrV4> {
        self.at
    }

    pub fn moved(&self) -> bool {
        self.moves != 0
    }

    /// Whether another proof could still move it.
    pub fn open(&self) -> bool {
        P::MOVES.is_none_or(|most| self.moves < most)
    }

    /// `asked`: the addresses this side sent to.
    pub fn accept(&mut self, asked: impl IntoIterator<Item = SocketAddrV4>, proof: Proven<P>) -> bool {
        if !self.open() || proof.at.port() == 0
            || !proof.by.any_address() && !asked.into_iter().any(|asked| asked.ip() == proof.at.ip())
        {
            return false;
        }
        self.at = Some(proof.at);
        self.moves = self.moves.saturating_add(1);
        true
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    pub(in super::super) struct Nonce;
    impl Evidence for Nonce {
        const MOVES: Option<u8> = Some(1);
        fn any_address(&self) -> bool { false }
    }
    struct Key;
    impl Evidence for Key {
        const MOVES: Option<u8> = None;
        fn any_address(&self) -> bool { true }
    }

    pub(in super::super) fn at(host: u8, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, host), port)
    }

    #[test]
    fn a_number_that_came_back_moves_the_port_once_and_never_the_address() {
        let mut end = Endpoint::<Nonce>::new(None);
        assert!(!end.accept([at(1, 10)], Proven::new(Nonce, at(2, 10))), "another address");
        assert!(!end.accept([], Proven::new(Nonce, at(1, 10))), "nobody was asked");
        assert!(!end.moved() && end.at().is_none());
        assert!(end.accept([at(1, 10)], Proven::new(Nonce, at(1, 11))));
        assert!(!end.accept([at(1, 10)], Proven::new(Nonce, at(1, 12))), "once");
        assert_eq!(end.at(), Some(at(1, 11)));
    }

    #[test]
    fn a_key_moves_it_anywhere_and_again() {
        let mut end = Endpoint::<Key>::new(Some(at(1, 10)));
        for to in [at(2, 20), at(1, 11), at(1, 10)] {
            assert!(end.accept([], Proven::new(Key, to)));
            assert_eq!(end.at(), Some(to));
        }
        assert!(!end.accept([], Proven::new(Key, at(3, 0))), "no address");
    }
}
