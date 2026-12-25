//! P2 part 2: the account jobs a worker runs for one Pando visit, and the one published
//! envelope game hooks read without any lock.
//!
//! The jobs (`/api/me`, `/api/online-status`, `POST /api/game-token`) run on a plugin helper
//! thread over the caller's verified-TLS transport; their result is published into
//! [`Published`], tied to the provider generation it was made for. A hook reads it with two
//! atomic operations and no wait: a stale generation, an expired proof, a cleared cell or a
//! publication racing the read all fail closed.
use super::{envelope, game_token_answer, me_answer, online_status_answer, renew_after, Answer, Barred, Session};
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
    /// 400/401 on any job: the saved session is cleared.
    SignedOut,
    /// The service does not let the account online now (class only).
    Barred(Barred),
    /// Transport, server or malformed answer: the session stays, nothing is published.
    Failed,
}

pub(crate) struct Fresh {
    /// The account number from `/api/me` (the native login's account id; never logged).
    pub account: u64,
    pub envelope: Scratch,
    /// The proof's lifetime in seconds, as issued.
    pub lifetime: u64,
}

impl PartialEq for Fresh {
    fn eq(&self, other: &Self) -> bool {
        self.account == other.account && self.lifetime == other.lifetime && self.envelope.bytes() == other.envelope.bytes()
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
    mut send: impl FnMut(&Scratch) -> io::Result<Response>,
) -> Outcome {
    let mut run = || -> Result<Fresh, Outcome> {
        let request = |r: io::Result<Scratch>| r.map_err(|_| Outcome::Failed);
        let account = step(me_answer(&send(&request(super::me_request(session))?)))?;
        if let Some(class) = step(online_status_answer(&send(&request(super::online_status_request(session))?)))? {
            return Err(Outcome::Barred(class));
        }
        let proof = step(game_token_answer(&send(&request(super::game_token_request(session))?)))?;
        let envelope = envelope::build(proof.token.bytes(), now_unix, version, random).map_err(|_| Outcome::Failed)?;
        Ok(Fresh { account, envelope, lifetime: proof.lifetime })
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

/// One published envelope in two slots. The single writer (a plugin thread, serialized by the
/// caller) fills the slot no reader holds and then switches `state` to it; a reader pins the
/// current slot, re-reads `state`, and only then reads it. A slot is rewritten only once no
/// reader holds it, so a reader never sees a slot change under it.
pub(crate) struct Published {
    /// 0 = nothing published; else (sequence << 1) | slot.
    state: AtomicU64,
    slots: [Slot; 2],
}

// The slots' data are written only while unpinned and not current, and read only while
// pinned and current (see `publish` / `read`).
unsafe impl Sync for Published {}

impl Published {
    pub(crate) const fn new() -> Self {
        const fn slot() -> Slot {
            Slot { readers: AtomicUsize::new(0), data: UnsafeCell::new(Entry { generation: 0, expires_at: 0, account: 0, envelope: None }) }
        }
        Self { state: AtomicU64::new(0), slots: [slot(), slot()] }
    }

    /// Publishes `envelope` for `generation` until `expires_at`. Writer side only: never from
    /// a game hook. False (nothing changes) when the free slot stays held by a reader.
    pub(crate) fn publish(&self, generation: u64, expires_at: u64, account: u64, envelope: &[u8]) -> bool {
        let state = self.state.load(SeqCst);
        let target = if state == 0 { 0 } else { (state as usize & 1) ^ 1 };
        let slot = &self.slots[target];
        let mut spins = 0;
        while slot.readers.load(SeqCst) != 0 {
            spins += 1;
            if spins > 1000 { return false; }
            std::thread::yield_now();
        }
        // SAFETY: the slot is not current and no reader holds it; a reader that pins it from
        // now on sees `state` unchanged-from-its-load fail and lets go without reading.
        let entry = unsafe { &mut *slot.data.get() };
        *entry = Entry { generation, expires_at, account, envelope: Some(envelope.into()) };
        let sequence = (state >> 1).wrapping_add(1).max(1);
        self.state.store((sequence << 1) | target as u64, SeqCst);
        true
    }

    /// Retires the publication: every later read fails closed. Writer side.
    pub(crate) fn clear(&self) { self.state.store(0, SeqCst); }

    /// Lock-free read for a hook: `f(envelope, account)` only for the current publication of
    /// `generation` before its expiry. No wait, no allocation.
    pub(crate) fn read<T>(&self, generation: u64, now: u64, f: impl FnOnce(&[u8], u64) -> T) -> Option<T> {
        let state = self.state.load(SeqCst);
        if state == 0 { return None; }
        let slot = &self.slots[state as usize & 1];
        slot.readers.fetch_add(1, SeqCst);
        let result = if self.state.load(SeqCst) == state {
            // SAFETY: pinned while current: the writer does not touch this slot.
            let entry = unsafe { &*slot.data.get() };
            match &entry.envelope {
                Some(bytes) if entry.generation == generation && now < entry.expires_at => Some(f(bytes, entry.account)),
                _ => None,
            }
        } else {
            None
        };
        slot.readers.fetch_sub(1, SeqCst);
        result
    }
}

impl Default for Published {
    fn default() -> Self { Self::new() }
}

/// The hook's copy (part 3): the envelope and its NUL into `out`, the rest zero-filled.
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
        [reply(200, r#"{"account":{"pid":77}}"#), reply(200, r#"{"allow":true}"#),
         reply(200, r#"{"token":"proof-abc","expires_in":3600}"#)]
    }

    #[test]
    fn the_three_jobs_run_in_order_and_build_the_envelope() {
        let (send, calls) = fixture(ok_answers());
        let Outcome::Fresh(fresh) = refresh(&session(), 1_700_000_000, Some("13.0.5"), &RANDOM, send) else { panic!() };
        assert_eq!((fresh.account, fresh.lifetime, calls.get()), (77, 3600, 3));
        assert_eq!(fresh.envelope.bytes().iter().filter(|b| **b == b'.').count(), 2);
        assert_eq!(format!("{fresh:?}"), "Fresh(3600 s)", "no envelope or account in Debug");
    }

    #[test]
    fn a_400_or_401_on_any_job_signs_out_and_a_bar_or_failure_publishes_nothing() {
        for (index, status) in [(0, 401), (1, 400), (2, 401)] {
            let mut answers = ok_answers();
            answers[index] = reply(status, "{}");
            assert_eq!(refresh(&session(), 1, None, &RANDOM, fixture(answers).0), Outcome::SignedOut);
        }
        let mut answers = ok_answers();
        answers[1] = reply(200, r#"{"allow":false,"reason":"account_disabled"}"#);
        let (send, calls) = fixture(answers);
        assert_eq!(refresh(&session(), 1, None, &RANDOM, send), Outcome::Barred(Barred::Disabled));
        assert_eq!(calls.get(), 2, "no game proof for a barred account");
        let mut answers = ok_answers();
        answers[2] = Err(io::ErrorKind::TimedOut.into());
        assert_eq!(refresh(&session(), 1, None, &RANDOM, fixture(answers).0), Outcome::Failed);
        let mut answers = ok_answers();
        answers[0] = reply(503, "{}");
        let (send, calls) = fixture(answers);
        assert_eq!(refresh(&session(), 1, None, &RANDOM, send), Outcome::Failed);
        assert_eq!(calls.get(), 1);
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
