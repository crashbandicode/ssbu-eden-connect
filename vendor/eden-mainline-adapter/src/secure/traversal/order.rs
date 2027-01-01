//! Who speaks first. A router without a firewall of its own, or with an exposed host, that is spoken to first from
//! outside moves its player's packets to that stranger to another port for good (its table holds the stranger's packet),
//! and a stranger behind exact filtering never hears the player. So one side speaks first, and the other one opens only
//! its own routers meanwhile. That is an optimization: ordinary punching always starts by itself and keeps its whole time.
//!
//! The side that waits may ask from other ports of its own. Three things can come back, and none of it touches the port
//! the other side will speak to. An answer: the router lets everybody in, and nobody has to wait. "Port unreachable": it
//! is a router of the kind above, so the other side gets much more time, and the openings stay short of it. Nothing: a
//! router that drops what it did not ask for, or a report that was lost; then the other side has its ordinary time.

/// The port others see is the socket's own behind most home routers. Then there are one or two routers at home, and both
/// are opened at once: where the second one takes what nobody asked for, a host that speaks before it is open moves the
/// joiner's port, and a join that always worked is lost (CGNAT rig: 13 of 20 against 20 of 20). A host is hardly nearer
/// than the fourth router, and an opening that reaches it is the fault this order avoids (four hops joined 0 of 50).
const SECOND_AT_HOME: u32 = 1;
/// Another port may be a provider's NAT, often some routers away: past it at once, so that this side loses no time
/// against speaking first itself. Another side with an open router within these hops is then spoken to first, as until
/// 0.3.3; one further away is joined.
const PROVIDER: u32 = 10;
/// An opening goes that far only when the other router had this long to say from our other port that it takes what nobody
/// asked for.
const ANSWER_MS: u64 = 400;
/// Where it said so, the questions go less and less far until no report comes back. So far the openings then go: past this
/// side's own routers as well as can be, and never to that one.
const REACH: [u32; 5] = [18, PROVIDER, 6, 3, SECOND_AT_HOME];
/// A provider's NAT that keeps the port cannot be told from one router at home. Without such a report the openings go as
/// far for everybody this long after the other side was known.
const LATER_MS: u64 = 900;
/// The same where the question cannot be asked. Counted from when this side can be found: nobody can speak to it before
/// that, and nineteen in twenty have by then (rig).
const LATER_UNASKED_MS: u64 = 2_100;
/// A far opening goes out this often only. What it opens stays open for half a minute, so the next one is for a lost
/// datagram; and a firewall that shuts out who speaks unasked for a while lets the other side through in between.
const FAR_AGAIN_MS: u64 = 3_000;
/// The other router, or what stands behind it, answered our question from another port with "port unreachable": it takes
/// what nobody asked for. Such a router may remember who spoke first and then sends its player's own packets to that one
/// from another port, for good. So a player who is slow to find us gets this long. Ordinary punching, which seldom helps
/// there, still has the rest of the time.
const TAKES_UNASKED_MS: u64 = 17_000;

/// What the role knows about its own side.
#[derive(Clone, Copy, Debug, Default)]
pub struct Facts {
    /// Others see another port than the socket's own.
    pub moved: bool,
    /// Since when this side can be found.
    pub findable: Option<u64>,
}

/// The side that lets the other one speak first. `K`: an address as the role keeps it.
#[derive(Debug)]
pub struct Order<K> {
    /// How long, from the moment an address of the other side is known. None: this side speaks at once.
    wait: Option<u64>,
    hops: Option<u32>,
    /// A near opening goes out again after this long.
    again: u64,
    /// When it knew the first one.
    from: Option<u64>,
    heard: bool,
    next: u64,
    /// How far the last ones went, and when the next far one may go.
    opened: u32,
    next_far: u64,
    far_to: Vec<K>,
    /// A question went out.
    asked: bool,
    /// The other router takes what nobody asked for. Then how far the questions go now, by `REACH`, and since when.
    takes_unasked: bool,
    reach: usize,
    reach_since: Option<u64>,
}

impl<K: Copy + PartialEq> Order<K> {
    /// `hops`: openings die after so many routers (2: just past the own one), and some more later. None: no openings.
    pub fn new(wait: Option<u64>, hops: Option<u32>, again: u64) -> Self {
        Self {
            wait, hops, again, from: None, heard: false, next: 0, opened: 0, next_far: 0, far_to: Vec::new(),
            asked: false, takes_unasked: false, reach: 0, reach_since: None,
        }
    }

    /// Whether ordinary datagrams still wait. `symmetric`: this side's own router gives every destination a port of its
    /// own; the other side's first packet cannot get in, so waiting for it is no use.
    pub fn waits(&self, now: u64, symmetric: bool) -> bool {
        !self.heard && !symmetric
            && self.wait.map(|wait| if self.takes_unasked { wait.max(TAKES_UNASKED_MS) } else { wait })
                .is_some_and(|wait| self.from.is_none_or(|from| now < from.saturating_add(wait)))
    }

    /// This side knows that order at all.
    pub fn used(&self) -> bool {
        self.wait.is_some()
    }

    /// The other side spoke, so this one may.
    pub fn heard(&mut self) {
        self.heard = true;
    }

    /// How much later than `started` ordinary punching began, at the most.
    pub fn waited(&self, started: u64) -> u64 {
        self.from.zip(self.wait).map_or(0, |(from, wait)| from.saturating_sub(started).saturating_add(wait))
    }

    /// An address of the other side is known: its time runs.
    pub fn known(&mut self, now: u64) {
        self.from.get_or_insert(now);
    }

    /// How far the next question from another port goes. None: all the way.
    pub fn question(&self) -> Option<u32> {
        self.hops.filter(|_| self.takes_unasked).map(|hops| hops + REACH[self.reach])
    }

    /// Questions went out as far as `question` said (`sent`), or a report came back with it that nobody is there.
    pub fn questioned(&mut self, now: u64, sent: bool, refused: bool) {
        let limited = self.question().is_some();
        if refused { self.refused(); }
        self.asked |= sent;
        if sent && limited { self.reach_since.get_or_insert(now); }
    }

    /// "Port unreachable" came back.
    pub fn refused(&mut self) {
        self.takes_unasked = true;
        if self.reach_since.take().is_some() { self.reach = (self.reach + 1).min(REACH.len() - 1); }
    }

    /// The range of the openings that are due now, one to each address in `known`.
    pub fn opening(&mut self, now: u64, known: &[K], facts: Facts) -> Option<u32> {
        let further = self.further(now, facts);
        let far = further > SECOND_AT_HOME
            && (!self.asked || now >= self.next_far || known.iter().any(|at| !self.far_to.contains(at)));
        let hops = self.hops?.saturating_add(if far { further } else { SECOND_AT_HOME });
        if now < self.next && hops <= self.opened { return None; }
        (self.next, self.opened) = (now.saturating_add(self.again), hops);
        if far {
            self.next_far = now.saturating_add(FAR_AGAIN_MS);
            self.far_to = known.to_vec();
        }
        Some(hops)
    }

    fn further(&self, now: u64, facts: Facts) -> u32 {
        if self.takes_unasked {
            return match self.reach_since {
                Some(since) if now.saturating_sub(since) >= ANSWER_MS => REACH[self.reach],
                _ => SECOND_AT_HOME,
            };
        }
        let known = self.from.map_or(0, |from| now.saturating_sub(from));
        let far = if self.asked {
            known >= if facts.moved { ANSWER_MS } else { LATER_MS }
        } else {
            facts.moved || facts.findable.is_some_and(|since| now >= since.saturating_add(LATER_UNASKED_MS))
        };
        if far { PROVIDER } else { SECOND_AT_HOME }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn openings(order: &mut Order<u8>, facts: Facts, until: u64) -> Vec<(u64, u32)> {
        (0..until).filter_map(|now| {
            order.known(now);
            if !order.waits(now, false) { return None; }
            order.opening(now, &[1], facts).map(|hops| (now, hops))
        }).collect()
    }

    /// Whatever became of the openings, ordinary punching begins when the time is over.
    #[test]
    fn ordinary_punching_always_begins() {
        for hops in [None, Some(0), Some(2), Some(60)] {
            let mut order = Order::<u8>::new(Some(4_000), hops, 600);
            assert!(order.waits(0, false) && !order.waits(0, true));
            order.known(1_000);
            assert!(order.waits(4_999, false) && !order.waits(5_000, false), "{hops:?}");
            assert_eq!(order.waited(500), 4_500);
        }
        let mut order = Order::<u8>::new(Some(4_000), Some(2), 600);
        order.known(0);
        order.refused();
        assert!(order.waits(16_999, false) && !order.waits(17_000, false), "a slow one gets longer, and no more");
        assert!(!Order::<u8>::new(None, Some(2), 600).waits(0, false));
    }

    #[test]
    fn the_other_side_ends_the_wait() {
        let mut order = Order::<u8>::new(Some(4_000), Some(2), 600);
        order.known(0);
        order.heard();
        assert!(!order.waits(1, false));
    }

    #[test]
    fn openings_stay_near_until_a_second_router_is_likely() {
        let near = openings(&mut Order::new(Some(2_000), Some(2), 600), Facts::default(), 3_000);
        assert_eq!(near, [(0, 3), (600, 3), (1_200, 3), (1_800, 3)]);
        let moved = openings(&mut Order::new(Some(2_000), Some(2), 600), Facts { moved: true, findable: None }, 3_000);
        assert_eq!(moved[0], (0, 12), "past a provider's at once");
        let later = openings(&mut Order::new(Some(4_000), Some(2), u64::MAX), Facts { moved: false, findable: Some(0) }, 9_000);
        assert_eq!(later, [(0, 3), (2_100, 12)], "two and no more where the role wants no repeats");
    }

    /// The router that takes what nobody asked for is not reached by an opening.
    #[test]
    fn openings_stay_short_of_a_router_that_reported() {
        let mut order = Order::<u8>::new(Some(6_000), Some(2), 600);
        order.known(0);
        order.questioned(0, true, true);
        assert_eq!(order.question(), Some(20));
        order.questioned(100, true, false);
        order.refused();
        assert_eq!(order.question(), Some(12), "it is nearer than that");
        order.questioned(200, true, false);
        assert_eq!(order.opening(300, &[1], Facts::default()), Some(3));
        assert_eq!(order.opening(600, &[1], Facts::default()), Some(12), "no report from there");
    }
}
