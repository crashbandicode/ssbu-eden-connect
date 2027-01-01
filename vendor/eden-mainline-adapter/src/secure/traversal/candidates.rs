use std::collections::VecDeque;

/// Addresses wait in a line for their turn. One that never had a turn goes before those that did and stayed silent, so
/// that many wrong ones cost the right one nothing.
#[derive(Debug)]
pub struct Turns<K> {
    line: VecDeque<(K, u64)>,
    tried: VecDeque<K>,
    room: usize,
    memory: usize,
}

impl<K: Copy + PartialEq> Turns<K> {
    /// `room`: how many wait at most; `memory`: how many are remembered as tried.
    pub const fn new(room: usize, memory: usize) -> Self {
        Self { line: VecDeque::new(), tried: VecDeque::new(), room, memory }
    }

    /// The same with the memory of the line taken now.
    pub fn reserved(room: usize, memory: usize) -> Result<Self, std::collections::TryReserveError> {
        let mut turns = Self::new(room, memory);
        turns.line.try_reserve_exact(room)?;
        Ok(turns)
    }

    /// An address that the role named. `behind`: others that wait behind a fresh one for a reason of the role's. False:
    /// it waits already, or there is no room for it.
    pub fn offer(&mut self, key: K, until: u64, behind: impl Fn(&K) -> bool) -> bool {
        if self.waits(&key) {
            return false;
        }
        let later = |key: &K| self.tried.contains(key) || behind(key);
        let first_later = self.line.iter().position(|(held, _)| later(held));
        let fresh = !later(&key);
        if self.line.len() >= self.room {
            match first_later {
                Some(_) => { self.line.pop_back(); }
                None if fresh => { self.line.pop_front(); }
                None => return false,
            }
        }
        let place = first_later.filter(|_| fresh).unwrap_or(self.line.len()).min(self.line.len());
        self.line.insert(place, (key, until));
        true
    }

    /// Something came from there: it is the next one.
    pub fn first(&mut self, key: K) {
        if let Some(index) = self.line.iter().position(|(held, _)| *held == key) {
            let heard = self.line.remove(index).expect("found position");
            self.line.push_front(heard);
        }
    }

    /// The next one that may go leaves the line for its turn.
    pub fn take(&mut self, may: impl Fn(&K) -> bool) -> Option<(K, u64)> {
        let index = self.line.iter().position(|(key, _)| may(key))?;
        self.line.remove(index)
    }

    /// Its turn is over without an answer.
    pub fn silent(&mut self, key: K) {
        if !self.tried.contains(&key) {
            if self.tried.len() == self.memory { self.tried.pop_front(); }
            self.tried.push_back(key);
        }
    }

    /// Another turn, behind all that wait.
    pub fn again(&mut self, key: K, until: u64) {
        self.line.push_back((key, until));
    }

    /// Those were heard of: they count as fresh.
    pub fn forget(&mut self, which: impl Fn(&K) -> bool) {
        self.tried.retain(|key| !which(key));
    }

    pub fn remove(&mut self, key: &K) {
        self.line.retain(|(held, _)| held != key);
    }

    pub fn retain(&mut self, keep: impl Fn(&K, u64) -> bool) {
        self.line.retain(|(key, until)| keep(key, *until));
    }

    pub fn clear(&mut self) {
        self.line.clear();
    }

    pub fn waits(&self, key: &K) -> bool {
        self.line.iter().any(|(held, _)| held == key)
    }

    /// Somebody waits who never had a turn.
    pub fn fresh(&self) -> bool {
        self.line.iter().any(|(key, _)| !self.tried.contains(key))
    }

    pub fn line(&self) -> &VecDeque<(K, u64)> {
        &self.line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(turns: &Turns<u8>) -> Vec<u8> {
        turns.line().iter().map(|(key, _)| *key).collect()
    }

    #[test]
    fn a_fresh_one_goes_before_those_that_stayed_silent() {
        let mut turns = Turns::new(4, 2);
        for key in [1, 2, 3] { assert!(turns.offer(key, 9, |_| false)); }
        assert!(!turns.offer(2, 9, |_| false), "once in the line");
        assert_eq!(turns.take(|key| *key != 1), Some((2, 9)), "the first that may go");
        turns.silent(2);
        turns.again(2, 9);
        assert!(turns.offer(4, 9, |_| false));
        assert_eq!(order(&turns), [1, 3, 4, 2]);
        assert!(turns.offer(5, 9, |_| false), "full: the last of the tried makes room");
        assert_eq!(order(&turns), [1, 3, 4, 5]);
        assert!(!turns.offer(2, 9, |_| false), "a tried one takes nobody's place");
        turns.first(4);
        turns.forget(|key| *key == 2);
        assert!(turns.offer(2, 9, |_| false), "heard of again: as good as new");
        assert_eq!(order(&turns), [1, 3, 5, 2]);
    }

    #[test]
    fn the_memory_and_the_line_have_an_end() {
        let mut turns = Turns::new(4, 2);
        for key in 0..200 {
            turns.offer(key, 9, |_| false);
            turns.silent(key);
            assert!(turns.line.len() <= 4 && turns.tried.len() <= 2);
        }
    }
}
