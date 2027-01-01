//! Whether a new player can find a host's room now. The adapter keeps its code current once a
//! close DHT node acknowledged the room's record, however long ago that was. So the host's line
//! needs its own answer: the DHT still talks to this console, and it confirmed the record lately.
//! Room worker only; counts and times, no address and no code.

/// Nothing at all came from the DHT for this long. A host asks it all the time: on the public DHT
/// about 40 datagrams a second came in, never more than 0.4 s apart (120 s, 2026-12-31).
pub const SILENT_MS: u64 = 5_000;
/// The record was not confirmed for this long. The adapter renews each confirmation after 30 s.
pub const UNCONFIRMED_MS: u64 = 45_000;
/// After a silence, the DHT has talked again for this long. If the console has another address by
/// now, the adapter has noticed it in that time and waits for a new confirmation itself.
const TALKS_MS: u64 = 2_000;
/// A worker that did not run for this long (a loading game, a paused emulator) heard nothing
/// because it did not listen: that time counts for neither limit.
const PAUSE_MS: u64 = 1_000;

/// Why nobody can find the room. The class is all that reaches `events.log`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why { Silent, Unconfirmed }

/// One worker pass: whether the adapter has a current code, its count of confirmations of the
/// room's record (it starts over with a new record), how many nodes hold one younger than 30 s,
/// and how many DHT datagrams this console has read so far.
#[derive(Clone, Copy, Debug, Default)]
pub struct Seen { pub current: bool, pub acks: u32, pub fresh: u32, pub heard: u64 }

#[derive(Default)]
pub struct Findable {
    last: Option<(u64, Seen)>,
    /// The last DHT datagram, and the first one after the last gap of a second.
    heard_at: u64,
    talks_from: u64,
    confirmed_at: u64,
    lost: Option<Why>,
}

impl Findable {
    /// Why nobody can find the room now, or None: it can be found, or no code is current. A room
    /// that was lost is found again with the next confirmation of its record, or, after a short
    /// silence, once the DHT talks again while a confirmation from before still counts. A moment
    /// without a current code (the host's screens come and go) does not end a loss.
    pub fn pass(&mut self, now: u64, seen: Seen) -> Option<Why> {
        let before = self.last.replace((now, seen));
        let confirmed = seen.acks != 0 && before.is_some_and(|(_, before)| seen.acks != before.acks);
        if confirmed { (self.confirmed_at, self.lost) = (now, None); }
        if !seen.current { return None; }
        let Some((then, before)) = before.filter(|(_, before)| before.current) else {
            (self.heard_at, self.talks_from, self.confirmed_at) = (now, now, now);
            return self.lost;
        };
        let away = Some(now.saturating_sub(then)).filter(|gap| *gap > PAUSE_MS).unwrap_or(0);
        self.heard_at += away;
        self.confirmed_at += away;
        if seen.heard != before.heard {
            if now.saturating_sub(self.heard_at) >= PAUSE_MS { self.talks_from = now; }
            self.heard_at = now;
        }
        let quiet = now.saturating_sub(self.heard_at);
        let talks = quiet < PAUSE_MS && now.saturating_sub(self.talks_from) >= TALKS_MS;
        self.lost = match self.lost {
            Some(_) if talks && seen.fresh != 0 => None,
            Some(why) => Some(why),
            None if quiet >= SILENT_MS => Some(Why::Silent),
            None if now.saturating_sub(self.confirmed_at) >= UNCONFIRMED_MS => Some(Why::Unconfirmed),
            None => None,
        };
        self.lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host on the DHT: an answer in every pass of 50 ms, each confirmation renewed 30 s later.
    struct Host { state: Findable, now: u64, seen: Seen, confirmed: u64 }
    impl Host {
        fn new() -> Self {
            let mut host = Self { state: Findable::default(), now: 5_000, seen: Seen { current: true, acks: 1, fresh: 1, heard: 10 }, confirmed: 5_000 };
            assert_eq!(host.state.pass(host.now, host.seen), None);
            host.run(3_000, true, true);
            host
        }
        /// `ms` of passes. `answers`: the DHT talks. `confirms`: it renews the record.
        fn run(&mut self, ms: u64, answers: bool, confirms: bool) -> Vec<(u64, Option<Why>)> {
            let (from, mut changes) = (self.now, Vec::new());
            let mut was = self.state.lost;
            while self.now < from + ms {
                self.now += 50;
                self.seen.heard += u64::from(answers);
                if answers && confirms && self.now - self.confirmed >= 30_500 { self.seen.acks += 1; self.confirmed = self.now; }
                self.seen.fresh = u32::from(self.now - self.confirmed < 30_000);
                let got = self.state.pass(self.now, self.seen);
                if got != was { changes.push((self.now - from, got)); was = got; }
            }
            changes
        }
    }

    #[test]
    fn a_room_the_dht_confirms_every_half_minute_never_loses_its_code() {
        assert_eq!(Host::new().run(280_000, true, true), []);
    }

    #[test]
    fn a_network_that_goes_away_takes_the_code_off_after_five_seconds() {
        let mut host = Host::new();
        assert_eq!(host.run(4_000, false, false), [], "a short gap is not worth a word");
        assert_eq!(host.run(120_000, false, false), [(1_000, Some(Why::Silent))], "one change, however long it lasts");
    }

    #[test]
    fn a_dht_that_talks_but_takes_no_record_is_not_enough() {
        let mut host = Host::new();
        let changes = host.run(60_000, true, false);
        assert!(matches!(changes[..], [(at, Some(Why::Unconfirmed))] if (41_000..=45_000).contains(&at)), "{changes:?}");
    }

    /// The record from before is still out there, and the adapter saw no other address.
    #[test]
    fn after_a_short_silence_the_code_is_back_when_the_dht_talks_again() {
        let mut host = Host::new();
        assert_eq!(host.run(10_000, false, false).len(), 1);
        assert_eq!(host.run(20_000, true, false), [(2_050, None)]);
        // One stray datagram is no conversation.
        let mut host = Host::new();
        host.run(10_000, false, false);
        host.run(50, true, false);
        assert_eq!(host.run(9_000, false, false), []);
    }

    /// Nobody holds a young confirmation any more: only a new one says the record is right.
    #[test]
    fn after_a_long_silence_the_code_is_back_with_the_next_confirmation() {
        let mut host = Host::new();
        host.run(120_000, false, false);
        assert_eq!(host.state.lost, Some(Why::Silent));
        assert_eq!(host.run(5_000, true, false), [], "answers alone do not bring it back");
        host.seen.acks += 1;
        host.confirmed = host.now;
        assert_eq!(host.run(100, true, true), [(50, None)]);
        assert_eq!(host.run(100_000, true, true), []);
    }

    /// The adapter replaced the record (another address or a new code): its count starts over.
    #[test]
    fn a_count_that_starts_over_is_a_confirmation_too() {
        let mut host = Host::new();
        host.seen.acks = 40;
        host.run(60_000, false, false);
        host.seen.acks = 1;
        assert_eq!(host.run(100, true, false), [(50, None)]);
        // A record that nobody confirmed yet is none.
        host.run(60_000, false, false);
        host.seen.acks = 0;
        assert_eq!(host.run(100, true, false), []);
    }

    #[test]
    fn a_worker_that_did_not_run_heard_nothing_and_says_nothing() {
        let mut host = Host::new();
        for _ in 0..5 { host.now += 30_000; assert_eq!(host.state.pass(host.now, host.seen), None); }
        assert_eq!(host.run(4_000, false, false), []);
        assert_eq!(host.run(2_000, false, false).len(), 1, "from there the limit counts as ever");
    }

    /// Away from the room's screens the adapter shows no code and publishes nothing.
    #[test]
    fn a_code_that_appears_starts_with_the_full_time() {
        let mut host = Host::new();
        host.seen.current = false;
        assert_eq!(host.run(300_000, false, false), []);
        host.seen.current = true;
        assert_eq!(host.run(4_000, false, false), []);
        assert_eq!(host.run(2_000, false, false).len(), 1);
    }

    /// The host's permit to admit comes and goes for a moment; the network is still away.
    #[test]
    fn a_loss_outlives_a_moment_without_a_code() {
        let mut host = Host::new();
        host.run(60_000, false, false);
        host.seen.current = false;
        assert_eq!(host.state.pass(host.now + 50, host.seen), None, "no code, nothing to say about it");
        host.seen.current = true;
        assert_eq!(host.state.pass(host.now + 100, host.seen), Some(Why::Silent));
        // A new code is current only with a confirmation of its own, perhaps seen a pass before.
        host.seen.current = false;
        host.seen.acks = 3;
        assert_eq!(host.state.pass(host.now + 150, host.seen), None);
        host.seen.current = true;
        assert_eq!(host.state.pass(host.now + 200, host.seen), None);
    }
}
