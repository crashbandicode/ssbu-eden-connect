//! P2 part 2: the account jobs a worker runs for one Pando visit, and the one published
//! envelope game hooks read without any lock.
//!
//! The jobs (`/api/me`, `/api/online-status`, `POST /api/game-token`) run on a plugin helper
//! thread over the caller's verified-TLS transport; their result is published into
//! [`Published`], tied to the provider generation it was made for. A hook reads it with bounded
//! atomic operations and no wait: a stale generation, an expired proof, a cleared cell or a
//! publication racing the read all fail closed.
use super::{envelope, game_token_answer, me_answer, me_username, online_status_answer, renew_after, turned_away, Answer, Refusal, Session};
use crate::https::{Response, Scratch};
use std::{
    cell::UnsafeCell,
    io,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
};

/// What one run of the account jobs found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Fresh(Fresh),
    /// 401 on any job: the saved session is cleared.
    SignedOut,
    /// The service does not let the account online now, and why. The session stays.
    Barred(Box<Refusal>),
    /// Transport, server or malformed answer: the session stays, nothing is published.
    Failed,
}

impl Outcome {
    /// A failed check does not supersede the last refusal, which can still be waiting for Main.
    pub(crate) fn notice_update(&self) -> Option<super::Notice> {
        match self {
            Self::Failed => None,
            Self::Barred(refusal) => Some(refusal.notice),
            Self::Fresh(_) | Self::SignedOut => Some(super::Notice::NONE),
        }
    }
}

pub(crate) struct Fresh {
    /// The account number from `/api/me` (the native login's account id; never logged).
    pub account: u64,
    /// The account's country from `/api/me`: two uppercase ASCII letters.
    pub country: [u8; 2],
    pub envelope: Scratch,
    /// Reader-clock seconds just before the proof request, before any handoff delay.
    pub requested_at: u64,
    /// The proof's lifetime in seconds, as issued.
    pub lifetime: u64,
    /// The account's name from `/api/me`, for the menu only (RAM, never logged).
    pub username: Option<Scratch>,
}

impl Fresh {
    /// Waiting for the editor or the save image consumes lifetime. Never restart
    /// the issuer's clock when publishing an answer from the helper.
    pub(crate) fn deadlines_at(&self, now: u64) -> io::Result<(u64, u64)> {
        let (renew, expiry) = deadlines(self.requested_at, self.lifetime);
        if now < self.requested_at || now >= expiry { return Err(io::ErrorKind::TimedOut.into()); }
        Ok((renew, expiry))
    }
}

impl PartialEq for Fresh {
    fn eq(&self, other: &Self) -> bool {
        self.account == other.account && self.country == other.country && self.lifetime == other.lifetime
            && self.requested_at == other.requested_at && self.envelope.bytes() == other.envelope.bytes()
            && self.username.as_ref().map(Scratch::bytes) == other.username.as_ref().map(Scratch::bytes)
    }
}
impl Eq for Fresh {}

impl std::fmt::Debug for Fresh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "Fresh({} s)", self.lifetime) }
}

fn step<T>(answer: Answer<T>) -> Result<T, Outcome> {
    match answer {
        Answer::Ok(value) => Ok(value),
        Answer::SignedOut => Err(Outcome::SignedOut),
        Answer::Failed => Err(Outcome::Failed),
    }
}

/// Runs me → online-status → game-token and builds the envelope. `send` carries one request
/// to the account origin over verified TLS and reads its answer.
pub(crate) fn refresh(
    session: &Session,
    now_unix: i64,
    version: Option<&str>,
    random: &envelope::Random,
    proof_clock: impl Fn() -> u64,
    mut send: impl FnMut(&Scratch) -> io::Result<Response>,
) -> Outcome {
    let mut run = || -> Result<Fresh, Outcome> {
        let request = |r: io::Result<Scratch>| r.map_err(|_| Outcome::Failed);
        let me = send(&request(super::me_request(session))?);
        if let Some(refusal) = turned_away(&me) { return Err(Outcome::Barred(refusal)); }
        let (account, country) = step(me_answer(&me))?;
        let username = me_username(&me);
        // No country, no visit: a default would publish a region the account never had.
        let country = country.ok_or(Outcome::Failed)?;
        if let Some(refusal) = step(online_status_answer(&send(&request(super::online_status_request(session))?)))? {
            return Err(Outcome::Barred(refusal));
        }
        let requested_at = proof_clock();
        let proof = send(&request(super::game_token_request(session))?);
        if let Some(refusal) = turned_away(&proof) { return Err(Outcome::Barred(refusal)); }
        let proof = step(game_token_answer(&proof))?;
        let envelope = envelope::build(proof.token.bytes(), now_unix, version, random).map_err(|_| Outcome::Failed)?;
        Ok(Fresh { account, country, envelope, requested_at, lifetime: proof.lifetime, username })
    };
    run().map_or_else(|outcome| outcome, Outcome::Fresh)
}

/// The clock values a publication carries, in the reader's unit (seconds).
pub(crate) fn deadlines(issued: u64, lifetime: u64) -> (u64, u64) {
    (issued.saturating_add(renew_after(lifetime)), issued.saturating_add(lifetime))
}

struct Slot {
    readers: AtomicUsize,
    data: UnsafeCell<Entry>,
}

#[derive(Default)]
struct Entry {
    generation: u64,
    expires_at: u64,
    account: u64,
    envelope: Option<Box<[u8]>>,
}

impl Drop for Entry {
    fn drop(&mut self) { if let Some(bytes) = &mut self.envelope { crate::https::wipe(bytes); } }
}

// The low bits name the current slot, whether it is live, and a writer's
// exclusive reservation. Clear revokes both the current entry and permission
// to commit, without releasing the writer's slot while it is being filled.
const LIVE: u64 = 2;
const WRITING: u64 = 4;
const COMMIT: u64 = 8;
const CLAIM: u64 = WRITING | COMMIT;
const STEP: u64 = 16;

struct Pin<'a>(&'a AtomicUsize);
impl Drop for Pin<'_> {
    fn drop(&mut self) { self.0.fetch_sub(1, SeqCst); }
}

/// A native login borrows the worker's NUL-terminated bytes until its synchronous
/// copy returns. Withdrawal revokes the proof but cannot recycle a pinned slot.
pub(crate) struct Login<'a> {
    owner: &'a Published,
    state: u64,
    entry: &'a Entry,
    _pin: Pin<'a>,
}

impl Login<'_> {
    /// Recheck at the argument hook too. The scheduler can cross a renewal,
    /// expiry or withdrawal between preparing a login and reading its arguments.
    pub(crate) fn credentials(&self, now: u64) -> Option<(u64, &[u8])> {
        if now >= self.entry.expires_at || self.owner.current() != self.state { return None; }
        Some((self.entry.account, self.entry.envelope.as_deref()?))
    }
}

/// A plugin worker writes the inactive slot. Hooks pin only the current slot.
pub(crate) struct Published {
    state: AtomicU64,
    slots: [Slot; 2],
}

// The slots' data are written only while unpinned and not current, and read only while
// pinned and current (see `publish` / `login`).
unsafe impl Sync for Published {}

impl Published {
    pub(crate) const fn new() -> Self {
        const fn slot() -> Slot {
            Slot { readers: AtomicUsize::new(0), data: UnsafeCell::new(Entry { generation: 0, expires_at: 0, account: 0, envelope: None }) }
        }
        Self { state: AtomicU64::new(1), slots: [slot(), slot()] }
    }

    /// Plugin threads only. Never wait for another writer or a pinned slot.
    pub(crate) fn publish(&self, generation: u64, expires_at: u64, account: u64, envelope: &[u8]) -> bool {
        if generation == 0 || account == 0 || expires_at == 0 || envelope.is_empty()
            || envelope.len() > envelope::ENVELOPE_LIMIT || envelope.contains(&0) {
            return false;
        }
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(envelope.len() + 1).is_err() { return false; }
        bytes.extend_from_slice(envelope);
        bytes.push(0);
        let entry = Entry { generation, expires_at, account, envelope: Some(bytes.into_boxed_slice()) };
        let state = self.state.load(SeqCst);
        if state & WRITING != 0 || self.state.compare_exchange(state, state | CLAIM, SeqCst, SeqCst).is_err() {
            return false;
        }
        let target = (state & 1) ^ 1;
        let slot = &self.slots[target as usize];
        if slot.readers.load(SeqCst) == 0 {
            // SAFETY: only the claiming writer can access the inactive, unpinned
            // slot. A late pin from an old snapshot must recheck before reading.
            unsafe { *slot.data.get() = entry; }
            let next = (state & !(STEP - 1)).wrapping_add(STEP) | LIVE | target;
            if self.state.compare_exchange(state | CLAIM, next, SeqCst, SeqCst).is_ok() { return true; }
        }
        self.state.fetch_and(!CLAIM, SeqCst);
        false
    }

    pub(crate) fn clear(&self) { self.state.fetch_and(!(LIVE | COMMIT), SeqCst); }

    fn current(&self) -> u64 { self.state.load(SeqCst) & !CLAIM }

    pub(crate) fn login(&self, generation: u64, now: u64) -> Option<Login<'_>> {
        let state = self.current();
        if state & LIVE == 0 { return None; }
        let slot = &self.slots[state as usize & 1];
        slot.readers.fetch_add(1, SeqCst);
        let pin = Pin(&slot.readers);
        if self.current() != state { return None; }
        // SAFETY: pinned while current. Even after replacement the writer cannot
        // reuse this slot until the pin drops, including during unwinding.
        let entry = unsafe { &*slot.data.get() };
        if entry.generation != generation || now >= entry.expires_at { return None; }
        Some(Login { owner: self, state, entry, _pin: pin })
    }

    /// Pure copy only. Discard any bytes copied if the publication changed.
    pub(crate) fn read<T>(&self, generation: u64, now: u64, f: impl FnOnce(&[u8], u64) -> T) -> Option<T> {
        let login = self.login(generation, now)?;
        let (account, token) = login.credentials(now)?;
        let result = f(token.strip_suffix(&[0])?, account);
        (self.current() == login.state).then_some(result)
    }
}

impl Default for Published {
    fn default() -> Self { Self::new() }
}

/// Copy the envelope and its NUL into caller-provided storage, the rest zero-filled.
/// Returns the envelope's full length and the account, or None (fail closed) when nothing
/// usable is published or `out` cannot hold it whole.
pub(crate) fn fill(published: &Published, generation: u64, now: u64, out: &mut [u8]) -> Option<(usize, u64)> {
    let copied = published.read(generation, now, |envelope, account| {
        let whole = out.get_mut(..=envelope.len())?;
        whole[..envelope.len()].copy_from_slice(envelope);
        whole[envelope.len()] = 0;
        Some((envelope.len(), account))
    }).flatten();
    let used = copied.map_or(0, |(length, _)| length + 1);
    out[used..].fill(0);
    copied
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::https::pando::{ORIGIN, Session};

    const DEVICE: [u8; 32] = *b"0123456789abcdef0123456789abcdef";
    const BEARER: &[u8] = b"fixture-bearer-aaaaaaaaaaaaaaaa";
    const RANDOM: envelope::Random = envelope::Random { sub: [1; 16], jti: [2; 16], di: [3; 16], did: [4; 16] };

    fn session() -> Session<'static> { Session { origin: ORIGIN.as_bytes(), device: &DEVICE, bearer: BEARER } }

    fn reply(status: u16, body: &str) -> io::Result<Response> {
        Ok(Response { status, json_content: true, body: Scratch::concat(&[body.as_bytes()]) })
    }

    /// An owned local fixture standing in for the account origin: answers by request path.
    fn fixture(answers: [io::Result<Response>; 3]) -> (impl FnMut(&Scratch) -> io::Result<Response>, std::rc::Rc<std::cell::Cell<usize>>) {
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let seen = calls.clone();
        let mut answers = answers.map(Some);
        (move |request: &Scratch| {
            let text = request.bytes();
            assert!(text.windows(ORIGIN.len()).any(|w| w == ORIGIN.as_bytes()), "only the account origin");
            let index = if text.starts_with(b"GET /api/me ") { 0 }
                else if text.starts_with(b"GET /api/online-status ") { 1 }
                else if text.starts_with(b"POST /api/game-token ") { 2 }
                else { panic!("unexpected request") };
            seen.set(seen.get() + 1);
            answers[index].take().expect("each job once")
        }, calls)
    }

    fn ok_answers() -> [io::Result<Response>; 3] {
        [reply(200, r#"{"account":{"pid":77,"country":"ca"}}"#), reply(200, r#"{"allow":true}"#),
         reply(200, r#"{"token":"proof-abc","expires_in":3600}"#)]
    }

    #[test]
    fn the_three_jobs_run_in_order_and_build_the_envelope() {
        let (send, calls) = fixture(ok_answers());
        let Outcome::Fresh(fresh) = refresh(&session(), 1_700_000_000, Some("13.0.5"), &RANDOM, || 0, send) else { panic!() };
        assert_eq!((fresh.account, fresh.country, fresh.lifetime, calls.get()), (77, *b"CA", 3600, 3));
        assert_eq!(fresh.envelope.bytes().iter().filter(|b| **b == b'.').count(), 2);
        assert_eq!(format!("{fresh:?}"), "Fresh(3600 s)", "no envelope or account in Debug");
    }

    /// Pando's refusal as a 403 on the account or the game proof is a refusal too, with its words,
    /// and not "unreachable"; the session is not signed out by it.
    #[test]
    fn a_refusal_on_any_job_is_told_apart_from_a_failure() {
        for index in 0..3 {
            let mut answers = ok_answers();
            answers[index] = reply(403, r#"{"error":"discord_too_new","message":"Too new, try again later."}"#);
            match refresh(&session(), 1, None, &RANDOM, || 0, fixture(answers).0) {
                Outcome::Barred(refusal) => assert!(refusal.passes && refusal.notice.as_str() == "Too new, try again later."),
                other => panic!("{index}: {other:?}"),
            }
            let mut answers = ok_answers();
            answers[index] = reply(503, r#"{"error":"x","message":"y"}"#);
            assert_eq!(refresh(&session(), 1, None, &RANDOM, || 0, fixture(answers).0), Outcome::Failed);
        }
    }

    #[test]
    fn a_401_on_any_job_signs_out_and_a_bar_or_failure_publishes_nothing() {
        for (index, status) in [(0, 401), (1, 401), (2, 401)] {
            let mut answers = ok_answers();
            answers[index] = reply(status, "{}");
            assert_eq!(refresh(&session(), 1, None, &RANDOM, || 0, fixture(answers).0), Outcome::SignedOut);
        }
        let mut answers = ok_answers();
        answers[1] = reply(200, r#"{"allow":false,"reason":"account_disabled"}"#);
        let (send, calls) = fixture(answers);
        assert_eq!(refresh(&session(), 1, None, &RANDOM, || 0, send), Outcome::Barred(
            super::super::turned_away(&reply(403, r#"{"error":"account_disabled"}"#)).unwrap()));
        assert_eq!(calls.get(), 2, "no game proof for a barred account");
        let mut answers = ok_answers();
        answers[2] = Err(io::ErrorKind::TimedOut.into());
        assert_eq!(refresh(&session(), 1, None, &RANDOM, || 0, fixture(answers).0), Outcome::Failed);
        let mut answers = ok_answers();
        answers[0] = reply(503, "{}");
        let (send, calls) = fixture(answers);
        assert_eq!(refresh(&session(), 1, None, &RANDOM, || 0, send), Outcome::Failed);
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn an_account_without_a_usable_country_fails_before_the_proof() {
        for body in [r#"{"account":{"pid":77}}"#, r#"{"account":{"pid":77,"country":"USA"}}"#] {
            let mut answers = ok_answers();
            answers[0] = reply(200, body);
            let (send, calls) = fixture(answers);
            assert_eq!(refresh(&session(), 1, None, &RANDOM, || 0, send), Outcome::Failed);
            assert_eq!(calls.get(), 1, "no further job without a country");
        }
    }

    #[test]
    fn waiting_for_the_editor_never_extends_a_game_proof() {
        let (send, calls) = fixture(ok_answers());
        let clock = || {
            assert_eq!(calls.get(), 2, "stamp the proof request after the account checks");
            100
        };
        let Outcome::Fresh(fresh) = refresh(&session(), 1, None, &RANDOM, clock, send) else { panic!() };
        assert_eq!(fresh.deadlines_at(99).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(fresh.deadlines_at(125).unwrap(), (3640, 3700));
        assert_eq!(fresh.deadlines_at(3699).unwrap(), (3640, 3700));
        assert_eq!(fresh.deadlines_at(3700).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn renewal_is_ahead_of_expiry() {
        assert_eq!(deadlines(1000, 3600), (1000 + 3540, 4600));
        assert_eq!(deadlines(1000, 40), (1030, 1040));
        let (renew, expiry) = deadlines(u64::MAX - 5, 3600);
        assert!(renew <= expiry);
    }

    #[test]
    fn a_read_is_bound_to_its_generation_and_expiry_and_fails_closed_after_clear() {
        let cell = Published::new();
        assert_eq!(cell.read(1, 0, |e, _| e.to_vec()), None, "nothing published");
        assert!(cell.publish(1, 100, 77, b"one"));
        assert_eq!(cell.read(1, 99, |e, a| (e.to_vec(), a)), Some((b"one".to_vec(), 77)));
        assert_eq!(cell.read(1, 100, |_, _| ()), None, "expired");
        assert_eq!(cell.read(2, 0, |_, _| ()), None, "another generation (provider or visit)");
        assert!(cell.publish(2, 200, 78, b"two"));
        assert_eq!(cell.read(1, 0, |_, _| ()), None, "the old generation is gone");
        assert_eq!(cell.read(2, 0, |e, _| e.to_vec()), Some(b"two".to_vec()));
        assert!(cell.publish(2, 300, 78, b"three"), "reuses the first slot");
        assert_eq!(cell.read(2, 250, |e, _| e.to_vec()), Some(b"three".to_vec()));
        cell.clear();
        assert_eq!(cell.read(2, 0, |_, _| ()), None, "retired");
    }

    #[test]
    fn a_held_slot_is_never_rewritten_and_a_racing_read_lets_go() {
        let cell = Published::new();
        assert!(cell.publish(1, 100, 1, b"a"));
        assert!(cell.publish(1, 100, 1, b"b"));
        // A reader holds the free slot (it pinned "a" just before "b" was published).
        cell.slots[0].readers.fetch_add(1, SeqCst);
        assert!(!cell.publish(1, 100, 1, b"c"), "the held slot is not rewritten");
        assert_eq!(cell.read(1, 0, |e, _| e.to_vec()), Some(b"b".to_vec()));
        cell.slots[0].readers.fetch_sub(1, SeqCst);
        assert!(cell.publish(1, 100, 1, b"c"));
    }

    #[test]
    fn clear_revokes_an_inflight_writer_without_admitting_another() {
        let cell = Published::new();
        assert!(cell.publish(7, 100, 1, b"a"));
        let before = cell.state.fetch_or(CLAIM, SeqCst);
        assert!(!cell.publish(7, 100, 2, b"b"));
        cell.clear();
        assert_eq!(cell.state.load(SeqCst), (before & !LIVE) | WRITING);
        assert!(!cell.publish(7, 100, 3, b"c"));
        assert_eq!(cell.read(7, 0, |_, _| ()), None);
    }

    #[test]
    fn replacing_during_copy_invalidates_the_result_and_pins_the_old_slot() {
        let cell = Published::new();
        assert!(cell.publish(7, 100, 1, b"a"));
        let answer = cell.read(7, 0, |_, account| {
            cell.clear();
            assert!(cell.publish(7, 100, 2, b"b"));
            assert!(!cell.publish(7, 100, 3, b"c"));
            account
        });
        assert_eq!(answer, None);
        assert_eq!(cell.read(7, 0, |_, a| a), Some(2));
        assert!(cell.publish(7, 100, 3, b"c"));
    }

    #[test]
    fn malformed_publications_cannot_supply_a_hook_copy() {
        let cell = Published::new();
        assert!(!cell.publish(0, 100, 1, b"a"));
        assert!(!cell.publish(7, 100, 0, b"a"));
        assert!(!cell.publish(7, 100, 1, b""));
        assert!(!cell.publish(7, 100, 1, b"a\0b"));
        assert!(!cell.publish(7, 100, 1, &vec![b'a'; envelope::ENVELOPE_LIMIT + 1]));
        let mut out = [0xff; 3];
        assert_eq!(fill(&cell, 7, 0, &mut out), None);
        assert_eq!(out, [0; 3]);
    }

    #[test]
    fn concurrent_readers_see_only_whole_publications() {
        let cell = std::sync::Arc::new(Published::new());
        assert!(cell.publish(7, u64::MAX, 1, &[b'a'; 64]));
        let readers: Vec<_> = (0..4).map(|_| {
            let cell = cell.clone();
            std::thread::spawn(move || for _ in 0..20_000 {
                cell.read(7, 0, |e, _| assert!(e.len() == 64 && e.iter().all(|b| *b == e[0]), "torn read"));
            })
        }).collect();
        for round in 0..2_000u32 {
            let byte = b'a' + (round % 26) as u8;
            while !cell.publish(7, u64::MAX, 1, &[byte; 64]) {}
        }
        for reader in readers { reader.join().unwrap(); }
    }

    #[test]
    fn the_hook_copy_zero_fills_reports_the_full_length_and_fails_closed() {
        let cell = Published::new();
        let mut out = [0xa5; 8];
        assert_eq!(fill(&cell, 1, 0, &mut out), None);
        assert_eq!(out, [0; 8], "closed leaves nothing behind");
        assert!(cell.publish(1, 10, 77, b"abcd"));
        out = [0xa5; 8];
        assert_eq!(fill(&cell, 1, 0, &mut out), Some((4, 77)));
        assert_eq!(&out, b"abcd\0\0\0\0");
        out = [0xa5; 8];
        let mut small = [0xa5; 4];
        assert_eq!(fill(&cell, 1, 0, &mut small), None, "never truncated");
        assert_eq!(small, [0; 4]);
        assert_eq!(fill(&cell, 1, 10, &mut out), None, "expired");
        assert_eq!(out, [0; 8]);
    }
}
