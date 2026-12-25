//! When the host of a room by code takes new players.
//!
//! Taking a player costs memory and worker time: the key derivation needs a workspace of
//! 4 MiB, and discovery sends and receives on the room socket. None of that may run beside a
//! match. The host therefore admits only while one of the screens that show the room's code
//! is on screen: the plugin's own menu, the Local Wireless room list and the waiting room.
//! Fighter and stage selection, the match and its results show no code and admit nobody.
//! Members keep their seats through such a pause; only new players wait for the host to
//! come back.
//!
//! The frame that draws the code stamps the system tick. The room worker compares that stamp
//! with the current tick, so a screen that stopped drawing reads as gone without anybody
//! having to notice the screen that replaced it. That stamp (`on_screen`, `LINGER`) only
//! decides when the key workspace is freed.
//!
//! Admitting is decided by a stricter permit (`Permit`, M3b): a positive observation, made
//! by the frame hook in the coordinator's own visit, of its waiting room in the safe state or
//! of the Rooms List (its stable phase or the stock idle scan), at most `FRESH` old. An unsafe draw of either screen
//! and the end of the visit revoke it at once; a freeze, a cancel, an activation or a
//! discontinuity of the worker revoke it until a later observation. The worker samples it
//! before each tick, when it takes a helper's answer and at each attach dispatch.

/// One second in system ticks.
pub const SECOND: u64 = 19_200_000;

/// How long after its last frame a code screen still counts as on screen. A scene change
/// can drop frames for longer than one frame time; a match cannot start within this span.
pub const LINGER: u64 = 2 * SECOND;

/// Whether a code screen is on screen at `now`, from the tick `drawn` of its last frame.
/// Zero means no such frame was ever drawn.
pub fn on_screen(drawn: u64, now: u64) -> bool {
    drawn != 0 && now >= drawn && now - drawn <= LINGER
}

/// How recent the last positive observation of the waiting room or the stable Rooms List must
/// be for the coordinator to admit. Unlike `LINGER`, which only decides when the key workspace
/// is freed, this is the permit itself: a quarter of a second after the last such frame the
/// permit is gone, and a frame that shows either screen unsafe takes it at once.
pub const FRESH: u64 = SECOND / 4;

/// Two samples of the permit further apart than this are a discontinuity of the worker (the
/// console slept, or the worker was held): nothing observed before it grants again.
pub const DISCONTINUITY: u64 = SECOND;

/// The Rooms List as the LocalTop dispatcher's top owner shows it to the list hook.
///
/// The LocalTop constructor registers its phases with these callbacks (offsets in main,
/// 13.0.5; the Bridge's R749 constructor map): 4 is the stock idle scan, 5 the list, 7 Join.
/// The dispatcher copies the running phase's callback into the owner at +8.
pub const SCAN_CALLBACK: usize = 0x1855600;
pub const LIST_CALLBACK: usize = 0x18557b0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomsList {
    /// Phase 5, waiting for input.
    Stable,
    /// Phase 4: after five seconds without input the game rescans for about a second and
    /// returns to 5. Still the Rooms List: no match and no native room starts from it.
    Scan,
}

/// Whether the owner's active callback is one of the two Rooms List phases. Read before the
/// rest of the owner.
pub fn rooms_list_callback(callback: usize) -> bool {
    matches!(callback, LIST_CALLBACK | SCAN_CALLBACK)
}

/// The top owner's active callback and its (current, stack top) phases. Both phases must agree
/// with the callback: a phase change on its way in or out reads as neither.
pub fn rooms_list_top(callback: usize, top: (u32, u32)) -> Option<RoomsList> {
    match (callback, top) {
        (LIST_CALLBACK, (5, 5)) => Some(RoomsList::Stable),
        (SCAN_CALLBACK, (4, 4)) => Some(RoomsList::Scan),
        _ => None,
    }
}

/// The list child: flag zero and (current, stack top) phase 2/2. Create a Room is phase 3; a
/// selected room on its way to Join goes to 4 and sets the flag.
pub fn rooms_list_child(flag: u32, child: (u32, u32)) -> bool { flag == 0 && child == (2, 2) }

/// The list hook's word: the frame's tick on the Rooms List, with `SCAN_BIT` set during the
/// idle scan; zero anywhere else.
const SCAN_BIT: u64 = 1 << 63;

pub fn list_word(tick: u64, list: Option<RoomsList>) -> u64 {
    match list {
        Some(RoomsList::Stable) => tick & !SCAN_BIT,
        Some(RoomsList::Scan) => tick | SCAN_BIT,
        None => 0,
    }
}

/// The stable Rooms List only (phase 5): zero during the idle scan. The reading of every
/// consumer other than the permit, unchanged by the scan.
pub fn stable_tick(word: u64) -> u64 { if word & SCAN_BIT != 0 { 0 } else { word } }

/// The Rooms List including its idle scan: the permit's reading.
pub fn rooms_list_tick(word: u64) -> u64 { word & !SCAN_BIT }

/// Whether a `local_top` draw at `now` observes the Rooms List: the list hook saw it within
/// `FRESH`.
pub fn list_positive(list: u64, now: u64) -> bool { list != 0 && now >= list && now - list <= FRESH }

/// Observations are stored in units of 2,048 ticks (about 107 µs) in 44 bits, beside 20 bits
/// of the visit they belong to.
const UNIT: u32 = 11;
const STAMP: u64 = (1 << 44) - 1;

fn visit_tag(visit: u64) -> u64 { visit & 0xf_ffff }

/// The frame hook's last positive observation of a screen on which the coordinator of a room
/// by code may admit: its own waiting room drawn in its safe state, or the Rooms List in its
/// stable phase. Bound to the Local Wireless visit it was made in. Zero after an observation
/// that the screen is not safe. Atomics only: written by the game's frame, read by the room
/// worker, no lock on either side.
pub struct Observation(std::sync::atomic::AtomicU64);

impl Observation {
    pub const fn new() -> Self { Self(std::sync::atomic::AtomicU64::new(0)) }

    /// A safe waiting room or a stable Rooms List was drawn at `tick` during `visit`.
    pub fn seen(&self, visit: u64, tick: u64) {
        let word = (visit_tag(visit) << 44) | ((tick >> UNIT) & STAMP);
        self.0.store(word, std::sync::atomic::Ordering::Release);
    }

    /// The screen was drawn in a state that admits nobody, or the visit ended: revoke at once.
    pub fn revoked(&self) { self.0.store(0, std::sync::atomic::Ordering::Release); }

    pub fn read(&self) -> u64 { self.0.load(std::sync::atomic::Ordering::Acquire) }
}

impl Default for Observation {
    fn default() -> Self { Self::new() }
}

/// The coordinator's permit to admit, on the room worker. It holds only while the frame hook's
/// last observation is positive, belongs to the coordinator's own visit, is at most `FRESH`
/// old and was made after the last revocation (freeze, cancel, activation, discontinuity).
#[derive(Default)]
pub struct Permit {
    /// No observation at or before this tick grants.
    floor: u64,
    /// The tick of the previous sample.
    last: u64,
}

impl Permit {
    /// One sample at `now` of `word` (an `Observation`) for the room of `visit`.
    pub fn sample(&mut self, word: u64, visit: u64, now: u64) -> bool {
        if self.last != 0 && (now < self.last || now - self.last > DISCONTINUITY) {
            // Forward: nothing before the resume. Backward: nothing up to the latest time seen.
            self.floor = self.floor.max(now).max(self.last);
        }
        self.last = self.last.max(now);
        Self::observation(word, visit, now).is_some_and(|at| at > self.floor)
    }

    fn observation(word: u64, visit: u64, now: u64) -> Option<u64> {
        if word == 0 || word >> 44 != visit_tag(visit) { return None; }
        let at = (word & STAMP) << UNIT;
        let now_unit = (now >> UNIT) << UNIT;
        (at <= now_unit && now_unit - at <= FRESH).then_some(at)
    }

    /// A freeze revokes admission, not the scene the player is still in.
    /// Check the frame itself and the worker clock before sampling a new permit.
    pub fn same_scene(&self, word: u64, visit: u64, now: u64) -> bool {
        (self.last == 0 || (now >= self.last && now - self.last <= DISCONTINUITY))
            && Self::observation(word, visit, now).is_some()
    }

    /// Forget every observation up to `now`: only a fresh one grants again.
    pub fn revoke(&mut self, now: u64) { self.floor = self.floor.max(now); }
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

#[cfg(test)]
mod tests {
    use super::*;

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

    /// The list hook's chain: the callback first, then the top's phases, then the list child.
    fn observe(callback: usize, top: (u32, u32), flag: u32, child: (u32, u32)) -> Option<RoomsList> {
        if !rooms_list_callback(callback) { return None; }
        rooms_list_top(callback, top).filter(|_| rooms_list_child(flag, child))
    }

    const JOIN_CALLBACK: usize = 0x1855ae0;
    const FRAME: u64 = SECOND / 60;

    #[test]
    fn the_idle_scan_with_the_list_child_at_rest_is_the_rooms_list() {
        assert_eq!(observe(SCAN_CALLBACK, (4, 4), 0, (2, 2)), Some(RoomsList::Scan));
        assert_eq!(observe(LIST_CALLBACK, (5, 5), 0, (2, 2)), Some(RoomsList::Stable));
    }

    #[test]
    fn anything_else_is_not_the_rooms_list() {
        // The callback and both phases must agree.
        for top in [(4, 5), (5, 4), (5, 5), (3, 3), (7, 7)] {
            assert_eq!(observe(SCAN_CALLBACK, top, 0, (2, 2)), None, "scan callback, top {top:?}");
        }
        for top in [(4, 4), (4, 5), (5, 4), (5, 7), (7, 7)] {
            assert_eq!(observe(LIST_CALLBACK, top, 0, (2, 2)), None, "list callback, top {top:?}");
        }
        // Join and foreign callbacks.
        for callback in [JOIN_CALLBACK, 0, SCAN_CALLBACK + 8, LIST_CALLBACK - 8, 0x1855680] {
            for top in [(4, 4), (5, 5), (7, 7)] {
                assert_eq!(observe(callback, top, 0, (2, 2)), None, "callback {callback:#x}, top {top:?}");
            }
        }
        // Create a Room (child 3), a selected room on its way to Join (child 4), a flag.
        for top in [(LIST_CALLBACK, (5, 5)), (SCAN_CALLBACK, (4, 4))] {
            for child in [(3, 3), (4, 4), (2, 3), (2, 4), (3, 2), (4, 2)] {
                assert_eq!(observe(top.0, top.1, 0, child), None, "child {child:?}");
            }
            for flag in [1, 2, 7, u32::MAX] {
                assert_eq!(observe(top.0, top.1, flag, (2, 2)), None, "flag {flag}");
            }
        }
    }

    #[test]
    fn only_the_permit_reads_the_scan_as_the_rooms_list() {
        let at = 1_000 * SECOND;
        let stable = list_word(at, Some(RoomsList::Stable));
        let scan = list_word(at, Some(RoomsList::Scan));
        assert_eq!((stable_tick(stable), rooms_list_tick(stable)), (at, at));
        assert_eq!((stable_tick(scan), rooms_list_tick(scan)), (0, at), "other consumers read the scan as before");
        assert_eq!((stable_tick(0), rooms_list_tick(0)), (0, 0));
        assert_eq!(list_word(at, None), 0);
    }

    /// One frame: the list hook writes its word, then the `local_top` draw observes it.
    fn frame(observation: &Observation, word: &mut u64, list: Option<RoomsList>, now: u64) -> bool {
        *word = list_word(now, list);
        let positive = list_positive(rooms_list_tick(*word), now);
        if positive { observation.seen(VISIT, now); } else { observation.revoked(); }
        positive
    }

    #[test]
    fn a_scan_between_two_list_frames_keeps_the_permit() {
        let (observation, mut permit, mut word) = (Observation::new(), Permit::default(), 0);
        let mut now = 1_000 * SECOND;
        let tops = [(LIST_CALLBACK, (5, 5)); 3].into_iter()
            .chain([(SCAN_CALLBACK, (4, 4)); 60])
            .chain([(LIST_CALLBACK, (5, 5)); 3]);
        for (callback, top) in tops {
            let list = observe(callback, top, 0, (2, 2));
            assert!(frame(&observation, &mut word, list, now), "revoked at {top:?}");
            assert!(permit.sample(observation.read(), VISIT, now + FRAME / 2));
            assert_eq!(stable_tick(word) == 0, top == (4, 4));
            now += FRAME;
        }
    }

    #[test]
    fn a_join_edge_revokes_the_permit_at_once() {
        let (observation, mut permit, mut word) = (Observation::new(), Permit::default(), 0);
        let at = 1_000 * SECOND;
        assert!(frame(&observation, &mut word, observe(LIST_CALLBACK, (5, 5), 0, (2, 2)), at));
        assert!(permit.sample(observation.read(), VISIT, at));
        // The selected room's child leaves 2 for 4, then the top schedules and runs 7.
        let edges = [(LIST_CALLBACK, (5, 5), 0, (2, 4)), (LIST_CALLBACK, (5, 5), 7, (4, 4)),
            (LIST_CALLBACK, (5, 7), 7, (4, 4)), (JOIN_CALLBACK, (7, 7), 7, (4, 4))];
        for (n, (callback, top, flag, child)) in edges.into_iter().enumerate() {
            let now = at + (n as u64 + 1) * FRAME;
            assert!(!frame(&observation, &mut word, observe(callback, top, flag, child), now));
            assert_eq!(observation.read(), 0, "revoked on the frame itself");
            assert!(!permit.sample(observation.read(), VISIT, now));
        }
    }

    /// An idle creator on the Rooms List for 61 s: the stock scan starts 5 s after the last
    /// input and recurs every 6.1 s for 1.0 s (ten scans, the last ending at 60.9 s). Returns
    /// the number of eligible=0 transitions.
    fn idle_lapses(read: fn(u64) -> u64) -> usize {
        let (observation, mut permit) = (Observation::new(), Permit::default());
        let start = 1_000 * SECOND;
        let (period, length) = (6_100 * SECOND / 1_000, SECOND);
        let (mut eligible, mut lapses) = (false, 0);
        let mut now = start;
        while now < start + 61 * SECOND {
            let idle = now - start;
            let scanning = idle >= 5 * SECOND && (idle - 5 * SECOND) % period < length;
            let (callback, top) = if scanning { (SCAN_CALLBACK, (4, 4)) } else { (LIST_CALLBACK, (5, 5)) };
            let word = list_word(now, observe(callback, top, 0, (2, 2)));
            if list_positive(read(word), now) { observation.seen(VISIT, now); } else { observation.revoked(); }
            // The worker samples twice between frames.
            for at in [now + FRAME / 3, now + 2 * FRAME / 3] {
                let granted = permit.sample(observation.read(), VISIT, at);
                lapses += usize::from(eligible && !granted);
                eligible = granted;
            }
            now += FRAME;
        }
        assert!(eligible);
        lapses
    }

    #[test]
    fn an_idle_creator_on_the_rooms_list_never_loses_the_permit_to_the_scan() {
        assert_eq!(idle_lapses(rooms_list_tick), 0);
        // The stable phase alone (the reading before the scan counted) lapses on each scan.
        assert_eq!(idle_lapses(stable_tick), 10);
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
    }
}
