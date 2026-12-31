//! When the host of a room by code takes new players.
//!
//! Taking a player costs memory and worker time: the key derivation needs a workspace of
//! 4 MiB, and discovery sends and receives on the room socket. None of that may run beside a
//! match. The host therefore admits only while one of the screens that show the room's code
//! is on screen. Which screens those are, and how a frame shows one, is the game
//! integration's (`AdmissionScene`; Smash: `game_integration::smash::rooms_list`). Members
//! keep their seats through such a pause; only new players wait for the host to come back.
//!
//! The frame that draws the code stamps the scene clock. The room worker compares that stamp
//! with the current tick, so a screen that stopped drawing reads as gone without anybody
//! having to notice the screen that replaced it. That stamp (`on_screen`, `LINGER`) only
//! decides when the key workspace is freed.
//!
//! Admitting is decided by a stricter permit (`Permit`, M3b): a positive observation, made
//! by the game's frame hook in the coordinator's own visit, of a screen on which it may admit,
//! at most `FRESH` old. An unsafe draw of such a screen and the end of the visit revoke it at
//! once; a freeze, a cancel, an activation or a discontinuity of the worker revoke it until a
//! later observation. The worker samples it before each tick, when it takes a helper's answer
//! and at each attach dispatch.
//!
//! Nothing here knows a game or a platform: the clock and its figures come from the game
//! integration's `AdmissionClock`, the observations from its `AdmissionScene`. Both are static
//! dispatch; no vtable, lock or allocation is on a frame hook's path.
use std::marker::PhantomData;

/// The clock on which a game integration observes its admitting screens, and the permit's
/// figures on that clock. The defaults are the figures every room has used so far.
pub trait AdmissionClock {
    /// One second on the scene clock, in its ticks.
    const SECOND: u64;

    /// How long after its last frame a code screen still counts as on screen. A scene change
    /// can drop frames for longer than one frame time; a match cannot start within this span.
    const LINGER: u64 = 2 * Self::SECOND;

    /// How recent the last positive observation of an admitting screen must be for the
    /// coordinator to admit. Unlike `LINGER`, which only decides when the key workspace is
    /// freed, this is the permit itself: a quarter of a second after the last such frame the
    /// permit is gone, and a frame that shows the screen unsafe takes it at once.
    const FRESH: u64 = Self::SECOND / 4;

    /// Two samples of the permit further apart than this are a discontinuity of the worker
    /// (the console slept, or the worker was held): nothing observed before it grants again.
    const DISCONTINUITY: u64 = Self::SECOND;
}

/// What the room worker asks the game integration when it decides whether its room may
/// admit. Implemented by the game integration on the platform it runs on; called by the
/// networking. Every call is a plain load: the game's frame hooks write, nobody waits.
pub trait AdmissionScene: AdmissionClock {
    /// The scene clock now.
    fn now() -> u64;
    /// The frame hook's last observation of an admitting screen (`Observation::read`).
    fn observation() -> u64;
    /// The scene-clock stamp of the last frame that showed the room's code; zero for none.
    fn code_screen() -> u64;
}

/// Whether a code screen is on screen at `now`, from the tick `drawn` of its last frame.
/// Zero means no such frame was ever drawn.
pub fn on_screen<C: AdmissionClock>(drawn: u64, now: u64) -> bool {
    drawn != 0 && now >= drawn && now - drawn <= C::LINGER
}

/// Whether a code screen of the game's scene `S` is on screen now: its last stamp, then its
/// clock, read in that order.
pub fn code_screen_up<S: AdmissionScene>() -> bool { on_screen::<S>(S::code_screen(), S::now()) }

/// Observations are stored in units of 2,048 ticks (about 107 µs on a 19.2 MHz clock) in 44
/// bits, beside 20 bits of the visit they belong to.
const UNIT: u32 = 11;
const STAMP: u64 = (1 << 44) - 1;

fn visit_tag(visit: u64) -> u64 { visit & 0xf_ffff }

/// The frame hook's last positive observation of a screen on which the coordinator of a room
/// by code may admit (Smash: its own waiting room drawn in its safe state, or the Rooms List
/// in its stable phase). Bound to the visit it was made in. Zero after an observation that
/// the screen is not safe. Atomics only: written by the game's frame, read by the room
/// worker, no lock on either side.
pub struct Observation<C>(std::sync::atomic::AtomicU64, PhantomData<fn() -> C>);

impl<C: AdmissionClock> Observation<C> {
    pub const fn new() -> Self { Self(std::sync::atomic::AtomicU64::new(0), PhantomData) }

    /// An admitting screen was drawn safe at `tick` during `visit`.
    pub fn seen(&self, visit: u64, tick: u64) {
        let word = (visit_tag(visit) << 44) | ((tick >> UNIT) & STAMP);
        self.0.store(word, std::sync::atomic::Ordering::Release);
    }

    /// The screen was drawn in a state that admits nobody, or the visit ended: revoke at once.
    pub fn revoked(&self) { self.0.store(0, std::sync::atomic::Ordering::Release); }

    pub fn read(&self) -> u64 { self.0.load(std::sync::atomic::Ordering::Acquire) }

    /// It holds a positive observation of `visit`, not revoked since and at most `FRESH` old
    /// at `now`: the one the permit would grant on.
    pub fn holds(&self, visit: u64, now: u64) -> bool { Permit::<C>::observation(self.read(), visit, now).is_some() }
}

impl<C: AdmissionClock> Default for Observation<C> {
    fn default() -> Self { Self::new() }
}

/// The coordinator's permit to admit, on the room worker. It holds only while the frame hook's
/// last observation is positive, belongs to the coordinator's own visit, is at most `FRESH`
/// old and was made after the last revocation (freeze, cancel, activation, discontinuity).
pub struct Permit<C> {
    /// No observation at or before this tick grants.
    floor: u64,
    /// The tick of the previous sample.
    last: u64,
    /// Last positive frame that granted admission. Only the room lifetime uses its linger.
    last_grant: u64,
    clock: PhantomData<fn() -> C>,
}

impl<C> Default for Permit<C> {
    fn default() -> Self { Self { floor: 0, last: 0, last_grant: 0, clock: PhantomData } }
}

impl<C: AdmissionClock> Permit<C> {
    /// Activation keeps the driver closed until a later observation of this visit.
    /// Start its cached eligibility at the same value as the driver.
    pub fn after_activation(now: u64) -> (Self, bool) {
        let mut permit = Self::default();
        permit.revoke(now);
        (permit, false)
    }

    /// One sample at `now` of `word` (an `Observation`) for the room of `visit`.
    pub fn sample(&mut self, word: u64, visit: u64, now: u64) -> bool {
        if self.last != 0 && (now < self.last || now - self.last > C::DISCONTINUITY) {
            // Forward: nothing before the resume. Backward: nothing up to the latest time seen.
            self.revoke(now.max(self.last));
        }
        self.last = self.last.max(now);
        let Some(at) = Self::observation(word, visit, now).filter(|&at| at > self.floor) else { return false };
        self.last_grant = at;
        true
    }

    fn observation(word: u64, visit: u64, now: u64) -> Option<u64> {
        if word == 0 || word >> 44 != visit_tag(visit) { return None; }
        let at = (word & STAMP) << UNIT;
        let now_unit = (now >> UNIT) << UNIT;
        (at <= now_unit && now_unit - at <= C::FRESH).then_some(at)
    }

    /// An expired lobby can wait through a missed permit until the normal screen linger ends.
    /// Publication, admission and key work still require a fresh permit.
    pub fn renewal_can_wait(&self, screen: bool, admitting: bool) -> bool {
        screen && (admitting || (self.last_grant != 0 && self.last - self.last_grant <= C::LINGER))
    }

    /// A freeze revokes admission, not the scene the player is still in.
    /// Check the frame itself and the worker clock before sampling a new permit.
    pub fn same_scene(&self, word: u64, visit: u64, now: u64) -> bool {
        (self.last == 0 || (now >= self.last && now - self.last <= C::DISCONTINUITY))
            && Self::observation(word, visit, now).is_some()
    }

    /// Forget every observation up to `now`: only a fresh one grants again.
    pub fn revoke(&mut self, now: u64) {
        self.floor = self.floor.max(now);
        self.last_grant = 0;
    }
}

/// Every exit invalidates pending work, even if a previous pause is still in force.
/// Observe returns while the helper is busy, before deciding whether to start a job.
pub fn must_pause(visible: bool, paused: bool, returned: &mut Option<u64>, now: u64) -> bool {
    if visible {
        if paused { returned.get_or_insert(now); }
        false
    } else {
        returned.take().is_some() || !paused
    }
}

/// Whether a paused host's socket still hands `datagram` to the core's ingress. Core b949ac1
/// serves its volunteer lanes while admission is paused (the spare's keepalive, a seat's switch
/// to its spare through the volunteer's ticket control): volunteer datagrams (EDVT) pass, and
/// only those; DHT replies and admission stay out while paused.
pub fn reaches_core_while_paused(datagram: &[u8]) -> bool { datagram.starts_with(b"EDVT") }

/// Whether a host may start key work and show its code: a code screen is up and a seat is
/// free (committed seats only). The admission pause does not follow this: it follows the
/// screen alone (`must_pause`), because a paused host reads no discovery datagram and could
/// not tell a player with a valid code that the room is full.
pub fn vacant_code_screen(visible: bool, vacant: bool) -> bool { visible && vacant }

/// Keep the host worker past invite expiry while it serves a member, can immediately
/// arrange a fresh invite, or had a guest before (`hosted`): that room waits, without a
/// code, for its host to come back to the lobby.
pub fn keep_expired(admitting: bool, occupied: bool, hosted: bool) -> bool { admitting || occupied || hosted }

/// Whether the key helper may take a job on this turn.
pub fn key_work_due(ready: bool, now: u64, retry_at: u64) -> bool {
    ready && now >= retry_at
}

/// The existing delay between unsuccessful key workspace attempts.
pub const RESUME_RETRY_MS: u64 = 1_000;

pub fn retry_after_key_error(now: u64) -> u64 { now.saturating_add(RESUME_RETRY_MS) }

#[cfg(test)]
mod tests {
    use super::*;

    /// Core b949ac1 (core-032-slots): a paused creator (a match is on) still serves its volunteer
    /// lanes: the spare's keepalive and a seat's switch to its spare through the volunteer's ticket
    /// control, both volunteer datagrams (EDVT). Those reach the core's ingress while paused; KRPC
    /// and everything else stay out, as before.
    #[test]
    fn a_paused_creator_still_hands_volunteer_datagrams_to_the_core() {
        let mut edvt = [0u8; 64];
        edvt[..6].copy_from_slice(&[b'E', b'D', b'V', b'T', 1, 28]);
        assert!(reaches_core_while_paused(&edvt), "a volunteer datagram");
        assert!(!reaches_core_while_paused(b"d1:ad2:id20:abcdefghijklmnopqrste1:q4:ping1:t2:aa1:y1:qe"), "no DHT while paused");
        assert!(!reaches_core_while_paused(b"EDRA\x01\x01 hello"), "no admission while paused");
        assert!(!reaches_core_while_paused(b"EDV"), "a header, not a prefix of one");
    }

    /// A scene clock with the figures the permit has always had (19.2 MHz ticks).
    enum Ticks {}
    impl AdmissionClock for Ticks { const SECOND: u64 = 19_200_000; }
    const SECOND: u64 = Ticks::SECOND;
    const LINGER: u64 = Ticks::LINGER;
    const FRESH: u64 = Ticks::FRESH;
    type Observation = super::Observation<Ticks>;
    type Permit = super::Permit<Ticks>;
    fn on_screen(drawn: u64, now: u64) -> bool { super::on_screen::<Ticks>(drawn, now) }

    // The host remains on the same screen at both expiries. A valid invite
    // consumed the waiting-entry edge before each deadline.
    fn renew_twice(members: u32) {
        let mut renewals = 0;
        for expiry in [600_000, 1_200_000] {
            let allowed = vacant_code_screen(true, members < 4);
            assert!(keep_expired(allowed, members > 1, members > 1), "the lobby must survive its code");
            if key_work_due(allowed, expiry, 0) {
                renewals += 1;
            }
        }
        assert_eq!(renewals, 2);
    }

    #[test]
    fn occupied_lobby_renews_two_expiries() { renew_twice(3); }

    #[test]
    fn empty_lobby_renews_two_expiries() { renew_twice(1); }

    #[test]
    fn full_lobby_starts_no_invite_work() {
        let allowed = vacant_code_screen(true, false);
        assert!(!allowed, "a full host starts no key work");
        assert!(!key_work_due(allowed, 600_000, 0));
        assert!(key_work_due(vacant_code_screen(true, true), 600_001, 0));
    }

    // 0.3.0 behaviour kept: the pause is decided from the screen alone, so a full room in
    // the lobby goes on answering (Room full). `Attempt::service` gives `screen_gate` the
    // screen and never the vacancy.
    #[test]
    fn full_lobby_is_not_paused() {
        let mut returned = None;
        assert!(!must_pause(true, false, &mut returned, 600_000));
        assert!(must_pause(false, false, &mut returned, 600_001), "leaving for the match still pauses it");
    }

    // 0.3.0 behaviour kept: a room that had a guest and emptied after its code expired,
    // away from the lobby, stays for its host; one nobody joined ends there.
    #[test]
    fn hosted_room_that_emptied_waits_for_its_host() {
        assert!(keep_expired(false, false, true));
        assert!(!keep_expired(false, false, false));
        assert!(key_work_due(vacant_code_screen(true, true), 600_001, 0), "back in the lobby it renews at once");
    }

    #[test]
    fn an_empty_lobby_survives_a_missed_permit_during_renewal() {
        let scene = Observation::new();
        let mut permit = Permit::default();
        let start = 3 * SECOND;
        scene.seen(VISIT, start);
        let allowed = permit.sample(scene.read(), VISIT, start);
        assert!(key_work_due(allowed, 600_000, 0));

        // The renewal is already running when a list refresh loses one safe observation.
        scene.revoked();
        let allowed = permit.sample(scene.read(), VISIT, start + FRAME);
        assert!(!allowed);
        let keeps_lobby = permit.renewal_can_wait(true, allowed);
        assert!(keep_expired(keeps_lobby, false, false));
        assert!(!key_work_due(allowed, 600_017, 0));
        assert!(!permit.renewal_can_wait(false, allowed));

        // Even if the helper reply was discarded, the next safe frame can retry.
        let resumed = start + 2 * FRAME;
        scene.seen(VISIT, resumed);
        let allowed = permit.sample(scene.read(), VISIT, resumed);
        assert!(key_work_due(allowed, 600_034, 0));

        scene.revoked();
        for elapsed in [SECOND / 2, SECOND, 3 * SECOND / 2, 2 * SECOND] {
            assert!(!permit.sample(scene.read(), VISIT, resumed + elapsed));
        }
        let late = resumed + 2 * SECOND + FRAME;
        let allowed = permit.sample(scene.read(), VISIT, late);
        assert!(!permit.renewal_can_wait(true, allowed));
    }

    #[test]
    fn match_expiry_waits_for_the_lobby() {
        assert!(!keep_expired(false, false, false), "an empty room away from the lobby ends");
        assert!(keep_expired(false, true, true), "members keep their seats through the match");
        assert!(!key_work_due(false, 600_000, 0));
        assert!(key_work_due(true, 600_001, 0), "the return permits a fresh code at once");
    }

    #[test]
    fn failed_renewal_retries_at_the_existing_pace() {
        let failed = 600_000;
        let deadline = retry_after_key_error(failed);
        assert!(!key_work_due(true, failed, deadline));
        assert!(!key_work_due(true, failed + RESUME_RETRY_MS - 1, deadline));
        assert!(key_work_due(true, failed + RESUME_RETRY_MS, deadline));
    }

    // The scene as a game integration gives it to the room worker: its frame's stamps.
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static NOW: AtomicU64 = AtomicU64::new(0);
    static DRAWN: AtomicU64 = AtomicU64::new(0);
    static SCENE: Observation = Observation::new();
    impl AdmissionScene for Ticks {
        fn now() -> u64 { NOW.load(Relaxed) }
        fn observation() -> u64 { SCENE.read() }
        fn code_screen() -> u64 { DRAWN.load(Relaxed) }
    }

    #[test]
    fn successor_forwards_the_first_positive_waiting_sample() {
        let (mut permit, mut cached) = Permit::after_activation(SECOND - FRAME);
        assert!(!permit.sample(seen(VISIT, SECOND - FRAME), VISIT, SECOND - FRAME));
        let mut updates = Vec::new();
        for tick in [SECOND, SECOND + FRAME, SECOND + 2 * FRAME] {
            let wanted = permit.sample(seen(VISIT, tick), VISIT, tick);
            if wanted != cached {
                updates.push(wanted);
                cached = wanted;
            }
        }
        assert_eq!(updates, [true], "the core stays fenced until it receives this edge");
    }

    #[test]
    fn a_revoked_permit_does_not_end_the_scene_but_a_gap_or_unsafe_frame_does() {
        let (mut permit, scene) = (Permit::default(), Observation::new());
        scene.seen(1, SECOND);
        assert!(permit.sample(scene.read(), 1, SECOND));
        permit.revoke(SECOND);
        assert!(!permit.sample(scene.read(), 1, SECOND));
        assert!(permit.same_scene(scene.read(), 1, SECOND));
        assert!(!permit.same_scene(scene.read(), 2, SECOND));
        assert!(!permit.same_scene(scene.read(), 1, SECOND + FRESH + 2048));
        scene.seen(1, 3 * SECOND);
        assert!(!permit.same_scene(scene.read(), 1, 3 * SECOND));
        scene.revoked();
        assert!(!permit.same_scene(scene.read(), 1, SECOND));
    }

    #[test]
    fn admission_is_allowed_only_while_a_code_screen_was_drawn_in_the_last_two_seconds() {
        let drawn = 1_000 * SECOND;
        assert!(on_screen(drawn, drawn));
        assert!(on_screen(drawn, drawn + SECOND / 60));
        assert!(on_screen(drawn, drawn + LINGER));
        assert!(!on_screen(drawn, drawn + LINGER + 1));
        assert!(!on_screen(0, drawn), "no code screen was ever drawn");
        assert!(!on_screen(0, 0));
        assert!(!on_screen(drawn, drawn - 1), "a stamp from after the sample decides nothing");
        assert_eq!(LINGER, 38_400_000);
    }

    const VISIT: u64 = 7;
    const FRAME: u64 = SECOND / 60;

    fn seen(visit: u64, tick: u64) -> u64 {
        let observation = Observation::new();
        observation.seen(visit, tick);
        observation.read()
    }

    #[test]
    fn the_permit_needs_a_fresh_positive_observation_of_the_coordinators_own_visit() {
        let at = 1_000 * SECOND;
        let mut permit = Permit::default();
        assert!(permit.sample(seen(VISIT, at), VISIT, at));
        assert!(permit.sample(seen(VISIT, at), VISIT, at + FRESH - (1 << UNIT)));
        assert!(!permit.sample(seen(VISIT, at), VISIT, at + FRESH + (1 << UNIT)), "a stale frame is no permit");
        assert!(!permit.sample(0, VISIT, at), "nothing observed");
        assert!(!permit.sample(seen(VISIT + 2, at), VISIT, at), "another visit's frame");
        assert!(!permit.sample(seen(VISIT, at + SECOND), VISIT, at), "a stamp from after the sample decides nothing");
        const { assert!(FRESH < LINGER, "the permit is stricter than the workspace's hysteresis") };
    }

    #[test]
    fn an_unsafe_frame_revokes_the_permit_at_once() {
        let at = 1_000 * SECOND;
        let observation = Observation::new();
        let mut permit = Permit::default();
        observation.seen(VISIT, at);
        assert!(permit.sample(observation.read(), VISIT, at));
        // The waiting room drawn unsafe, or the Rooms List out of its stable phase.
        observation.revoked();
        assert!(!permit.sample(observation.read(), VISIT, at + 1));
        observation.seen(VISIT, at + SECOND / 60);
        assert!(permit.sample(observation.read(), VISIT, at + SECOND / 60));
    }

    #[test]
    fn after_a_freeze_cancel_or_activation_only_a_later_observation_grants() {
        let at = 1_000 * SECOND;
        let mut permit = Permit::default();
        let before = seen(VISIT, at);
        assert!(permit.sample(before, VISIT, at));
        permit.revoke(at + 1);
        assert!(!permit.sample(before, VISIT, at + 2), "the frame before the revocation");
        let after = at + SECOND / 30;
        assert!(permit.sample(seen(VISIT, after), VISIT, after));
    }

    #[test]
    fn a_discontinuity_of_the_worker_revokes_until_a_frame_after_it() {
        let at = 1_000 * SECOND;
        let mut permit = Permit::default();
        assert!(permit.sample(seen(VISIT, at), VISIT, at));
        // The console slept: the next sample comes long after, and the hook's last word is
        // from before the sleep (or, drawn on the resume frame itself, not after it).
        let resumed = at + 30 * SECOND;
        assert!(!permit.sample(seen(VISIT, resumed), VISIT, resumed));
        let next = resumed + SECOND / 60 + (1 << UNIT);
        assert!(permit.sample(seen(VISIT, next), VISIT, next));
        // A clock that goes back is a discontinuity too.
        assert!(!permit.sample(seen(VISIT, next), VISIT, next - SECOND));
        assert!(!permit.sample(seen(VISIT, next), VISIT, next + 1));
    }

    #[test]
    fn a_match_never_reads_as_a_permit() {
        // The waiting room's last frame, then fighter selection and a match: the hook writes
        // nothing more, and every later sample reads as no permit.
        let last = 500 * SECOND;
        let mut permit = Permit::default();
        let word = seen(VISIT, last);
        assert!(permit.sample(word, VISIT, last));
        for ms in [300, 1_000, 3_000, 60_000] {
            let now = last + ms * SECOND / 1_000;
            assert!(!permit.sample(word, VISIT, now), "{ms} ms after the last frame");
        }
    }

    #[test]
    fn observations_keep_their_visit_over_a_long_session() {
        // 44 bits of 2,048-tick units hold years; the visit tag keeps its own 20 bits.
        let tick = 400 * 24 * 3600 * SECOND;
        let word = seen(0xf_ffff, tick);
        assert_eq!(word >> 44, 0xf_ffff);
        let mut permit = Permit::default();
        assert!(permit.sample(word, 0xf_ffff, tick));
        assert!(!permit.sample(word, 1, tick), "another visit's tag");
    }

    #[test]
    fn a_busy_helper_cannot_hide_another_departure() {
        let mut returned = None;
        assert!(must_pause(false, false, &mut returned, 1));
        assert!(!must_pause(false, true, &mut returned, 2));
        assert!(!must_pause(true, true, &mut returned, 3));
        assert!(!must_pause(true, true, &mut returned, 4));
        assert_eq!(returned, Some(3));
        assert!(must_pause(false, true, &mut returned, 5));
        assert_eq!(returned, None);
        assert!(!must_pause(false, true, &mut returned, 6));
    }

    #[test]
    fn the_observation_holds_only_for_its_own_live_visit() {
        let at = 1_000 * SECOND;
        let observation = Observation::new();
        assert!(!observation.holds(VISIT, at));
        observation.seen(VISIT, at);
        assert!(observation.holds(VISIT, at + FRAME));
        assert!(!observation.holds(VISIT + 1, at + FRAME), "another visit");
        assert!(!observation.holds(VISIT, at + FRESH + (1 << UNIT)), "older than FRESH");
        observation.revoked();
        assert!(!observation.holds(VISIT, at + FRAME));
    }

    #[test]
    fn a_match_never_reads_as_waiting_from_a_stale_stamp() {
        // The waiting room's last frame, then fighter selection, a match of seven minutes
        // and its results: no frame stamps, and every sample in between reads as gone.
        let last = 500 * SECOND;
        for seconds in [3, 10, 60, 7 * 60, 3600] {
            assert!(!on_screen(last, last + seconds * SECOND), "{seconds} s after the last frame");
        }
        // Back in the waiting room the next frame stamps again.
        let back = last + 8 * 60 * SECOND;
        assert!(on_screen(back, back + SECOND / 30));
        // The same, read through the scene the room worker asks; its permit as well.
        DRAWN.store(last, Relaxed);
        SCENE.seen(VISIT, last);
        NOW.store(last + 3 * SECOND, Relaxed);
        assert!(!code_screen_up::<Ticks>());
        assert!(!Permit::default().sample(Ticks::observation(), VISIT, Ticks::now()));
        DRAWN.store(back, Relaxed);
        SCENE.seen(VISIT, back);
        NOW.store(back + SECOND / 30, Relaxed);
        assert!(code_screen_up::<Ticks>());
        assert!(Permit::default().sample(Ticks::observation(), VISIT, Ticks::now()));
    }
}
