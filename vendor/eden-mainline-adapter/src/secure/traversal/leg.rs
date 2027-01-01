use std::{collections::VecDeque, net::SocketAddrV4};

use super::{Endpoint, Evidence, Proven, Turns};

/// One visit to somebody who may help: the addresses it may be at, in turn, until one of them is proven.
///
/// A router can send this visit's answers, or the first word of the other side, from another port than the one everybody
/// else sees. Such a word proves nothing. It names one more address, at a place that is asked already, and that one then
/// has every second datagram of the same budget. So a false word costs no extra datagram and cannot take all of them.
#[derive(Debug)]
pub struct Leg<P> {
    turns: Turns<SocketAddrV4>,
    /// Who got a datagram, and when the first one. At most one entry per datagram of the budget.
    asked: Vec<(SocketAddrV4, u64)>,
    /// From unproven words, the last few in turn, and whether the last datagram went to one of them.
    learned: VecDeque<SocketAddrV4>,
    learned_last: bool,
    first: SocketAddrV4,
    end: Endpoint<P>,
}

impl<P: Evidence> Leg<P> {
    const WORDS: usize = 4;

    /// `room`: how many named addresses it holds at most.
    pub fn new(first: SocketAddrV4, room: usize) -> Self {
        let mut turns = Turns::new(room, room);
        turns.offer(first, u64::MAX, |_| false);
        Self { turns, asked: Vec::new(), learned: VecDeque::new(), learned_last: false, first, end: Endpoint::new(None) }
    }

    /// Another address that the role named.
    pub fn offer(&mut self, at: SocketAddrV4) {
        if !self.settled() {
            self.turns.offer(at, u64::MAX, |_| false);
        }
    }

    /// An unproven word from `source`. True when it names another port of an address this visit asks.
    pub fn word(&mut self, source: SocketAddrV4) -> bool {
        let near = self.turns.line().iter().any(|(at, _)| at.ip() == source.ip());
        near && self.vouched(source)
    }

    /// The role knows who spoke from there, but not yet that the other side also receives there.
    pub fn vouched(&mut self, source: SocketAddrV4) -> bool {
        if self.settled() || source.port() == 0 || self.names(source) {
            return false;
        }
        if !self.learned.contains(&source) {
            if self.learned.len() == Self::WORDS { self.learned.pop_front(); }
            self.learned.push_back(source);
        }
        true
    }

    /// One of the addresses the role named.
    pub fn names(&self, at: SocketAddrV4) -> bool {
        self.turns.waits(&at)
    }

    /// Where the next datagram goes.
    pub fn to(&self) -> SocketAddrV4 {
        self.end.at()
            .or_else(|| self.learned.front().copied().filter(|_| !self.learned_last))
            .or_else(|| self.turns.line().front().map(|(at, _)| *at))
            .unwrap_or(self.first)
    }

    /// It went there.
    pub fn sent(&mut self, now: u64) {
        if self.settled() {
            return;
        }
        let to = self.to();
        self.learned_last = !self.learned_last && !self.learned.is_empty();
        if self.learned_last {
            self.learned.rotate_left(1);
        } else {
            self.turns.remove(&to);
            self.turns.silent(to);
            self.turns.again(to, u64::MAX);
        }
        if !self.asked.iter().any(|(at, _)| *at == to) {
            self.asked.push((to, now));
        }
    }

    /// The role's proof decides where the other side is, once.
    pub fn accept(&mut self, proof: Proven<P>) -> bool {
        self.end.accept(self.asked.iter().map(|(at, _)| *at), proof)
    }

    pub fn settled(&self) -> bool {
        self.end.at().is_some()
    }

    /// The proven address; before that, the first one named.
    pub fn peer(&self) -> SocketAddrV4 {
        self.end.at().unwrap_or(self.first)
    }

    /// Everybody named was asked, and that long ago.
    pub fn unanswered(&self, now: u64, age: u64) -> bool {
        !self.settled() && self.turns.line().iter().all(|(named, _)| {
            self.asked.iter().any(|(at, since)| at == named && now.saturating_sub(*since) >= age)
        })
    }

    /// The named ones that never got a datagram.
    pub fn unasked(&self) -> impl Iterator<Item = SocketAddrV4> + '_ {
        self.turns.line().iter().map(|(at, _)| *at).filter(|named| !self.asked.iter().any(|(at, _)| at == named))
    }
}

/// The last unproven words of helpers that are not visited at the moment, by the address each is known at: the visit
/// that follows asks there too.
#[derive(Debug, Default)]
pub struct Words(Vec<(SocketAddrV4, SocketAddrV4)>);

impl Words {
    const ROOM: usize = 4;

    pub fn note(&mut self, named: SocketAddrV4, source: SocketAddrV4) {
        self.0.retain(|(held, _)| *held != named);
        if self.0.len() == Self::ROOM {
            self.0.remove(0);
        }
        self.0.push((named, source));
    }

    pub fn of(&self, named: SocketAddrV4) -> Option<SocketAddrV4> {
        self.0.iter().find(|(held, _)| *held == named).map(|(_, source)| *source)
    }
}

#[cfg(test)]
mod tests {
    use super::super::endpoint::tests::{at, Nonce};
    use super::*;

    fn sends(leg: &mut Leg<Nonce>, count: u64) -> Vec<SocketAddrV4> {
        (0..count).map(|now| { let to = leg.to(); leg.sent(now); to }).collect()
    }

    #[test]
    fn everybody_named_has_a_turn_before_anybody_has_two() {
        let mut leg = Leg::<Nonce>::new(at(1, 1), 11);
        for host in 2..=5 { leg.offer(at(host, 1)); }
        assert_eq!(leg.unasked().count(), 5);
        let first = sends(&mut leg, 3);
        leg.offer(at(6, 1)); // named late: still before those that were asked
        leg.offer(at(1, 1)); // named again: nothing new
        let all: Vec<_> = first.into_iter().chain(sends(&mut leg, 4)).collect();
        assert_eq!(all, [at(1, 1), at(2, 1), at(3, 1), at(4, 1), at(5, 1), at(6, 1), at(1, 1)]);
        assert!(leg.unanswered(500, 450) && !leg.unanswered(400, 450));
    }

    #[test]
    fn a_word_from_another_port_has_every_second_datagram_and_moves_nothing() {
        let mut leg = Leg::<Nonce>::new(at(1, 1), 11);
        assert!(!leg.word(at(2, 7)), "nobody asks there");
        assert!(!leg.word(at(1, 1)), "that one is asked anyway");
        assert!(leg.word(at(1, 7)));
        assert_eq!(leg.peer(), at(1, 1));
        assert_eq!(sends(&mut leg, 4), [at(1, 7), at(1, 1), at(1, 7), at(1, 1)]);
        // A flood of words: the named address keeps its half.
        let sent: Vec<_> = (20..40).flat_map(|port| { leg.word(at(1, port)); sends(&mut leg, 1) }).collect();
        assert_eq!(sent.iter().filter(|to| **to == at(1, 1)).count(), 10);
    }

    #[test]
    fn one_proof_ends_it() {
        let mut leg = Leg::<Nonce>::new(at(1, 1), 11);
        assert!(!leg.accept(Proven::new(Nonce, at(1, 1))), "nothing was sent: nothing can come back");
        leg.sent(0);
        assert!(!leg.accept(Proven::new(Nonce, at(3, 1))), "not asked");
        assert!(leg.accept(Proven::new(Nonce, at(1, 5))), "the answer came from another port");
        assert!(!leg.accept(Proven::new(Nonce, at(1, 1))) && !leg.word(at(1, 6)));
        leg.offer(at(2, 1));
        assert_eq!((leg.to(), leg.peer(), leg.settled()), (at(1, 5), at(1, 5), true));
    }

    #[test]
    fn words_keep_the_last_of_a_few() {
        let mut words = Words::default();
        for host in 1..=6 { words.note(at(host, 1), at(host, 2)); }
        words.note(at(6, 1), at(6, 3));
        assert_eq!((words.of(at(1, 1)), words.of(at(6, 1))), (None, Some(at(6, 3))));
        assert_eq!(words.0.len(), 4);
    }
}
