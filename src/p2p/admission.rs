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
//! of the Rooms List (its stable phase, the stock idle scan with its two phase-change frames,
//! or the refresh that ends it after a listed frame), at most `FRESH` old. An unsafe draw of either screen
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
    /// returns to 5. Still the Rooms List: no match and no native room starts from it. Also
    /// the two frames on which the dispatcher changes phase into and out of the scan.
    Scan,
    /// The stock refresh at main+0x1bd43a0 rebuilt the rows at the scan's end and reset the
    /// list child; the child installs phase 2 again on its own. An actionless Rooms List.
    Rebuild,
}

/// Whether the owner's active callback is one of the two Rooms List phases. Read before the
/// rest of the owner.
pub fn rooms_list_callback(callback: usize) -> bool {
    matches!(callback, LIST_CALLBACK | SCAN_CALLBACK)
}

/// What the list hook reads at main+0x1859290, the first load from the LocalTop owner: the
/// state the previous frame's callbacks left, before this frame's phase change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListFrame {
    /// The active callback (owner+8), as an offset in main. The dispatcher writes it on the
    /// same phase change that writes the current phase (main+0x18592bc..0x18592d0).
    pub callback: usize,
    /// The owner's (current +0x138, stack top) phases. They differ only on the one frame
    /// after a callback scheduled another phase: this frame's dispatch installs it.
    pub top: (u32, u32),
    /// The owner's stack depth (+0x134).
    pub depth: u32,
    /// The phase before the current one (+0x140, written on the phase change).
    pub previous: u32,
    /// The owner's selection (+0x168) and the list child's (+0x160); -1 when disabled.
    pub selections: (i32, i32),
    /// The list child's flag (+0x1c4).
    pub flag: u32,
    /// The list child's stack depth (+0x124).
    pub child_depth: u32,
    /// The list child's (current +0x128, stack top) phases.
    pub child: (u32, u32),
}

/// The list child after the stock refresh: flag 0, depth 0, current -1, next phase 2.
const CHILD_RESET: (u32, u32, (u32, u32)) = (0, 0, (u32::MAX, 2));

/// Whether the frame shows the Rooms List. The callback must be that of the current phase;
/// the tops are a 4/5 combination; the list child is at rest (flag 0, phase 2/2) or, only at
/// the scan's end, in the refresh's reset with both selections disabled and the owner at its
/// root. Phase 7 (Join), the child in 3 (Create a Room) or 4 (a room selected), entry phases
/// 0, 2 and 11, and the first scan after entry (previous 11) are not the Rooms List.
///
/// `listed`: the previous frame was part of a Rooms List scan. The reset
/// that the first load of the list can leave (5/5 after 4) looks the same, so it counts only
/// as the continuation of a list already seen.
pub fn rooms_list(frame: &ListFrame, listed: bool) -> Option<RoomsList> {
    let at_rest = frame.flag == 0 && frame.child == (2, 2);
    // The previous phase each rebuild landing must have: 4/5 leaving a scan entered from the
    // list (5), then 5/5 entered from the scan (4).
    let (list, rebuild_after) = match (frame.callback, frame.top) {
        (LIST_CALLBACK, (5, 5)) => (RoomsList::Stable, Some(4)),
        // The five-second timer scheduled the scan; this frame's dispatch enters it.
        (LIST_CALLBACK, (5, 4)) => (RoomsList::Scan, None),
        // Only a scan entered from the list is periodic. Entry comes from phase 11,
        // even if the child has already installed phase 2 by the time we read it.
        (SCAN_CALLBACK, (4, 4)) if frame.previous == 5 => (RoomsList::Scan, None),
        (SCAN_CALLBACK, (4, 5)) if frame.previous == 5 => (RoomsList::Scan, Some(5)),
        _ => return None,
    };
    if at_rest {
        return Some(list);
    }
    let reset = (frame.flag, frame.child_depth, frame.child) == CHILD_RESET
        && frame.depth == 0 && frame.selections == (-1, -1);
    (listed && reset && rebuild_after == Some(frame.previous)).then_some(RoomsList::Rebuild)
}

/// The list hook's word: the frame's tick on the Rooms List, with `SCAN_BIT` set outside its
/// stable phase and `REBUILD_BIT` beside it for a rebuild; zero anywhere else.
const SCAN_BIT: u64 = 1 << 63;
const REBUILD_BIT: u64 = 1 << 62;

pub fn list_word(tick: u64, list: Option<RoomsList>) -> u64 {
    let tick = tick & !(SCAN_BIT | REBUILD_BIT);
    match list {
        Some(RoomsList::Stable) => tick,
        Some(RoomsList::Scan) => tick | SCAN_BIT,
        Some(RoomsList::Rebuild) => tick | SCAN_BIT | REBUILD_BIT,
        None => 0,
    }
}

/// The stable Rooms List only (phase 5): zero during the idle scan. The reading of every
/// consumer other than the permit, unchanged by the scan.
pub fn stable_tick(word: u64) -> u64 { if word & SCAN_BIT != 0 { 0 } else { word } }

/// The Rooms List including its idle scan: the permit's reading.
pub fn rooms_list_tick(word: u64) -> u64 { word & !(SCAN_BIT | REBUILD_BIT) }

/// A periodic reset follows a scan or its landing. A stable tick can also survive while
/// the list hook is inactive, so it never establishes that a scan preceded a reset.
pub fn scan_precedes(word: u64, now: u64) -> bool {
    word & SCAN_BIT != 0 && list_positive(rooms_list_tick(word), now)
}

/// The scene thread is the only writer. Break the chain when leaving the list or
/// changing visits. Marked words already read as zero for every stable-list reader.
pub fn forget_scan(tick: &std::sync::atomic::AtomicU64) {
    use std::sync::atomic::Ordering::{Acquire, Release};
    if tick.load(Acquire) & SCAN_BIT != 0 { tick.store(0, Release); }
}

/// Whether the list hook's word is a rebuild.
pub fn rebuild(word: u64) -> bool { word & REBUILD_BIT != 0 }

/// The `local_top` draw's observation: the list hook saw the Rooms List within `FRESH`; a
/// rebuild counts only while `held`, the coordinator's observation of this visit from before
/// it (`Observation::holds`). A rebuild can only follow a list already observed.
pub fn list_observed(word: u64, now: u64, held: bool) -> bool {
    list_positive(rooms_list_tick(word), now) && (!rebuild(word) || held)
}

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

    /// It holds a positive observation of `visit`, not revoked since and at most `FRESH` old
    /// at `now`: the one the permit would grant on.
    pub fn holds(&self, visit: u64, now: u64) -> bool { Permit::observation(self.read(), visit, now).is_some() }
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

    const JOIN_CALLBACK: usize = 0x1855ae0;
    /// LocalTop's entry phases 0, 2 and 11 (the Bridge's R749 constructor map).
    const ENTRY_CALLBACKS: [(usize, u32); 3] = [(0x18550d0, 0), (0x18553f0, 2), (0x1856330, 11)];
    const FRAME: u64 = SECOND / 60;

    /// A frame with the list child at rest (flag 0, phase 2/2) and a row selected.
    fn at_rest(callback: usize, top: (u32, u32), previous: u32) -> ListFrame {
        ListFrame { callback, top, depth: 0, previous, selections: (1, 1), flag: 0, child_depth: 0, child: (2, 2) }
    }

    /// A frame with the list child as the stock refresh leaves it: both selections disabled,
    /// flag 0, depth 0, current -1, next phase 2.
    fn reset(callback: usize, top: (u32, u32), previous: u32) -> ListFrame {
        ListFrame { callback, top, depth: 0, previous, selections: (-1, -1), flag: 0, child_depth: 0, child: (u32::MAX, 2) }
    }

    /// The list child in `child` with `flag`, under the given top.
    fn child(callback: usize, top: (u32, u32), flag: u32, child: (u32, u32)) -> ListFrame {
        ListFrame { flag, child, ..at_rest(callback, top, 5) }
    }

    /// 66e6688's reading: the list (5/5) and the scan (4/4), each with its own callback and
    /// the child at rest; nothing else.
    fn before(frame: &ListFrame, _: bool) -> Option<RoomsList> {
        let at_rest = frame.flag == 0 && frame.child == (2, 2);
        match (frame.callback, frame.top) {
            (LIST_CALLBACK, (5, 5)) if at_rest => Some(RoomsList::Stable),
            (SCAN_CALLBACK, (4, 4)) if at_rest => Some(RoomsList::Scan),
            _ => None,
        }
    }

    type Reader = fn(&ListFrame, bool) -> Option<RoomsList>;

    #[test]
    fn the_scan_edges_and_the_rebuild_after_a_listed_frame_are_the_rooms_list() {
        // The list and the scan, as before.
        assert_eq!(rooms_list(&at_rest(LIST_CALLBACK, (5, 5), 4), false), Some(RoomsList::Stable));
        assert_eq!(rooms_list(&at_rest(SCAN_CALLBACK, (4, 4), 5), false), Some(RoomsList::Scan));
        // Scan start: phase 5's timer scheduled 4 (5/4, list callback). Scan end: the scan
        // scheduled 5 (4/5, scan callback). Each lasts the one frame before the dispatch.
        assert_eq!(rooms_list(&at_rest(LIST_CALLBACK, (5, 4), 4), false), Some(RoomsList::Scan));
        assert_eq!(rooms_list(&at_rest(SCAN_CALLBACK, (4, 5), 5), false), Some(RoomsList::Scan));
        // The periodic rebuild: 4/5 leaving a scan entered from the list, then 5/5 entered
        // from the scan, the child still reset; each only after a listed frame.
        assert_eq!(rooms_list(&reset(SCAN_CALLBACK, (4, 5), 5), true), Some(RoomsList::Rebuild));
        assert_eq!(rooms_list(&reset(LIST_CALLBACK, (5, 5), 4), true), Some(RoomsList::Rebuild));
    }

    #[test]
    fn near_misses_of_the_edges_and_the_rebuild_are_not_the_rooms_list() {
        // The callback must be the current phase's: a phase change seen from the other side.
        for (callback, top) in [(SCAN_CALLBACK, (5, 4)), (LIST_CALLBACK, (4, 5)), (SCAN_CALLBACK, (5, 5)),
            (LIST_CALLBACK, (4, 4)), (LIST_CALLBACK, (5, 7)), (SCAN_CALLBACK, (4, 7)), (LIST_CALLBACK, (5, 3))]
        {
            assert_eq!(rooms_list(&at_rest(callback, top, 5), true), None, "{callback:#x} {top:?}");
            assert_eq!(rooms_list(&reset(callback, top, 5), true), None, "reset {callback:#x} {top:?}");
            assert_eq!(rooms_list(&reset(callback, top, 4), true), None, "reset {callback:#x} {top:?}");
        }
        // Join (callback 7) and foreign callbacks, on every edge top.
        let foreign = [JOIN_CALLBACK, 0, SCAN_CALLBACK + 8, LIST_CALLBACK - 8, 0x1855680, 0x18550d0, 0x1856330];
        for callback in foreign {
            assert!(!rooms_list_callback(callback));
            for top in [(5, 4), (4, 5), (4, 4), (5, 5), (7, 7), (5, 7)] {
                assert_eq!(rooms_list(&at_rest(callback, top, 5), true), None, "{callback:#x} {top:?}");
                assert_eq!(rooms_list(&reset(callback, top, 5), true), None, "{callback:#x} {top:?}");
            }
        }
        // Create a Room (child 3), a selected room on its way to Join (child 4), a flag, on
        // every accepted top.
        for (callback, top) in [(LIST_CALLBACK, (5, 5)), (LIST_CALLBACK, (5, 4)), (SCAN_CALLBACK, (4, 4)), (SCAN_CALLBACK, (4, 5))] {
            for state in [(3, 3), (4, 4), (2, 3), (2, 4), (3, 2), (4, 2), (u32::MAX, 3), (u32::MAX, 4)] {
                assert_eq!(rooms_list(&child(callback, top, 0, state), true), None, "{top:?} child {state:?}");
            }
            for flag in [1, 2, 7, u32::MAX] {
                assert_eq!(rooms_list(&child(callback, top, flag, (2, 2)), true), None, "{top:?} flag {flag}");
                assert_eq!(rooms_list(&ListFrame { flag, ..reset(callback, top, 5) }, true), None);
                assert_eq!(rooms_list(&ListFrame { flag, ..reset(callback, top, 4) }, true), None);
            }
        }
        // The rebuild: no listed frame before it, the wrong previous phase (11 is the first
        // scan after entry), a selection still enabled, the owner off its root, the child not
        // exactly reset, or the reset on the scan start or inside the scan.
        for listed in [false, true] {
            let first = !listed;
            assert_eq!(rooms_list(&reset(SCAN_CALLBACK, (4, 5), 5), listed).is_none(), first);
            assert_eq!(rooms_list(&reset(LIST_CALLBACK, (5, 5), 4), listed).is_none(), first);
            for previous in [11, 4, 2, 0, 7, u32::MAX] {
                assert_eq!(rooms_list(&reset(SCAN_CALLBACK, (4, 5), previous), listed), None, "4/5 after {previous}");
            }
            for previous in [11, 5, 2, 0, 7, u32::MAX] {
                assert_eq!(rooms_list(&reset(LIST_CALLBACK, (5, 5), previous), listed), None, "5/5 after {previous}");
            }
            for frame in [reset(SCAN_CALLBACK, (4, 5), 5), reset(LIST_CALLBACK, (5, 5), 4)] {
                for selections in [(0, -1), (-1, 0), (1, 1)] {
                    assert_eq!(rooms_list(&ListFrame { selections, ..frame }, listed), None);
                }
                assert_eq!(rooms_list(&ListFrame { depth: 1, ..frame }, listed), None);
                assert_eq!(rooms_list(&ListFrame { child_depth: 1, ..frame }, listed), None);
                for state in [(u32::MAX, 3), (u32::MAX, 4), (u32::MAX, 0), (0, 2), (2, 3)] {
                    assert_eq!(rooms_list(&ListFrame { child: state, ..frame }, listed), None, "{state:?}");
                }
            }
            for previous in [4, 5, 11] {
                assert_eq!(rooms_list(&reset(LIST_CALLBACK, (5, 4), previous), listed), None);
                assert_eq!(rooms_list(&reset(SCAN_CALLBACK, (4, 4), previous), listed), None);
            }
        }
        // The entry phases 0, 2 and 11 with any top or child.
        for (callback, phase) in ENTRY_CALLBACKS {
            for top in [(phase, phase), (0, 2), (2, 11), (11, 4), (4, 4), (5, 5)] {
                assert_eq!(rooms_list(&at_rest(callback, top, 2), true), None);
                assert_eq!(rooms_list(&reset(callback, top, 2), true), None);
            }
        }
    }

    #[test]
    fn only_the_permit_reads_the_scan_as_the_rooms_list() {
        let at = 1_000 * SECOND;
        let stable = list_word(at, Some(RoomsList::Stable));
        let scan = list_word(at, Some(RoomsList::Scan));
        let rebuilt = list_word(at, Some(RoomsList::Rebuild));
        assert_eq!((stable_tick(stable), rooms_list_tick(stable), rebuild(stable)), (at, at, false));
        assert_eq!((stable_tick(scan), rooms_list_tick(scan), rebuild(scan)), (0, at, false), "other consumers read the scan as before");
        assert_eq!((stable_tick(rebuilt), rooms_list_tick(rebuilt), rebuild(rebuilt)), (0, at, true));
        assert_eq!((stable_tick(0), rooms_list_tick(0), rebuild(0)), (0, 0, false));
        assert_eq!(list_word(at, None), 0);
        // The draw: a rebuild only while this visit's observation holds.
        for word in [stable, scan] {
            assert!(list_observed(word, at, false) && list_observed(word, at, true));
        }
        assert!(!list_observed(rebuilt, at, false));
        assert!(list_observed(rebuilt, at, true));
        assert!(!list_observed(rebuilt, at + FRESH + 1, true), "FRESH unchanged");
        assert!(!list_observed(0, at, true));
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

    /// One creator seat, frame by frame: the list hook reads its frame and writes its word,
    /// the `local_top` draw observes it, and the worker samples the permit twice before the
    /// next frame (as `may_admit` does before each tick and at each dispatch).
    struct Seat { word: u64, observation: Observation, permit: Permit, eligible: bool, lapses: usize, now: u64, read: Reader }

    impl Seat {
        fn new(read: Reader) -> Self {
            Self { word: 0, observation: Observation::new(), permit: Permit::default(), eligible: false, lapses: 0, now: 1_000 * SECOND, read }
        }

        /// Whether the worker held the permit at both samples after this frame.
        fn frame(&mut self, frame: &ListFrame) -> bool {
            let listed = scan_precedes(self.word, self.now);
            self.word = list_word(self.now, (self.read)(frame, listed));
            if list_observed(self.word, self.now, self.observation.holds(VISIT, self.now)) {
                self.observation.seen(VISIT, self.now);
            } else {
                self.observation.revoked();
            }
            let mut held = true;
            for at in [self.now + FRAME / 3, self.now + 2 * FRAME / 3] {
                let granted = self.permit.sample(self.observation.read(), VISIT, at);
                self.lapses += usize::from(self.eligible && !granted);
                self.eligible = granted;
                held &= granted;
            }
            self.now += FRAME;
            held
        }
    }

    /// Frame-exact idle Rooms List at 60 frames per second for `seconds`: the stock timer
    /// schedules the scan after 5 s without input (300 frames) and every 6.1 s (366 frames)
    /// after that; the scan lasts 1.0 s (60 frames). Each scan: one 5/4 frame (start), 59
    /// frames 4/4, one 4/5 frame (end), then with `rebuilt` the refresh's reset on that 4/5
    /// frame and one 5/5 frame after it, as the Bridge's 128.1 s fixture orders them.
    fn idle_schedule(seconds: usize, rebuilt: bool) -> Vec<ListFrame> {
        let mut frames = vec![at_rest(LIST_CALLBACK, (5, 5), 4); seconds * 60];
        let mut start = 300;
        while start + 62 <= frames.len() {
            frames[start] = at_rest(LIST_CALLBACK, (5, 4), 4);
            for frame in &mut frames[start + 1..start + 60] {
                *frame = at_rest(SCAN_CALLBACK, (4, 4), 5);
            }
            if rebuilt {
                frames[start + 60] = reset(SCAN_CALLBACK, (4, 5), 5);
                frames[start + 61] = reset(LIST_CALLBACK, (5, 5), 4);
            } else {
                frames[start + 60] = at_rest(SCAN_CALLBACK, (4, 5), 5);
            }
            start += 366;
        }
        frames
    }

    fn idle_lapses(read: Reader, rebuilt: bool) -> (usize, usize) {
        let schedule = idle_schedule(61, rebuilt);
        let scans = schedule.iter().filter(|frame| frame.top == (5, 4)).count();
        let mut seat = Seat::new(read);
        for frame in &schedule {
            seat.frame(frame);
        }
        assert!(seat.eligible);
        (scans, seat.lapses)
    }

    #[test]
    fn an_idle_creator_on_the_rooms_list_never_loses_the_permit_to_the_scan() {
        for rebuilt in [true, false] {
            assert_eq!(idle_lapses(rooms_list, rebuilt), (10, 0), "rebuilt {rebuilt}");
            // 66e6688: one lapse at each scan's start and one at its end, as the seat logged.
            assert_eq!(idle_lapses(before, rebuilt), (10, 20), "rebuilt {rebuilt}");
        }
    }

    #[test]
    fn the_first_load_of_the_list_grants_only_on_the_settled_list() {
        // Entry: 0, 2, 11, the first scan (previous 11) with the child reset, its 4/5 landing,
        // the 5/5 after it with the reset still there, then the settled list.
        let mut entry = Vec::new();
        for (callback, phase) in ENTRY_CALLBACKS {
            entry.extend([at_rest(callback, (phase, phase), 0), reset(callback, (phase, phase), 0)]);
        }
        // The child alone cannot distinguish the initial scan from the timer scan.
        for top in [(4, 4), (4, 5)] {
            let initial = at_rest(SCAN_CALLBACK, top, 11);
            assert_eq!(rooms_list(&initial, true), None);
            entry.push(initial);
        }
        entry.extend([reset(SCAN_CALLBACK, (4, 4), 11); 50]);
        entry.extend([reset(SCAN_CALLBACK, (4, 5), 11), reset(LIST_CALLBACK, (5, 5), 4), reset(LIST_CALLBACK, (5, 5), 4)]);
        let mut seat = Seat::new(rooms_list);
        for frame in &entry {
            assert!(!seat.frame(frame), "{frame:?}");
            assert_eq!((seat.word, seat.observation.read()), (0, 0));
        }
        assert!(seat.frame(&at_rest(LIST_CALLBACK, (5, 5), 4)));
        // A rebuild after a held waiting-room observation of this visit, but no listed frame
        // in the hook: not the Rooms List.
        let mut seat = Seat::new(rooms_list);
        seat.observation.seen(VISIT, seat.now);
        assert!(!seat.frame(&reset(LIST_CALLBACK, (5, 5), 4)));
        // A listed frame in the hook but no observation of this visit (its draw revoked it).
        let mut seat = Seat::new(rooms_list);
        seat.word = list_word(seat.now, Some(RoomsList::Scan));
        assert!(!seat.frame(&reset(SCAN_CALLBACK, (4, 5), 5)));
    }

    #[test]
    fn a_rebuild_cannot_borrow_a_scan_from_another_visit_or_screen() {
        use std::sync::atomic::{AtomicU64, Ordering::Acquire};
        let mut seat = Seat::new(rooms_list);
        let end = reset(SCAN_CALLBACK, (4, 5), 5);
        let landing = reset(LIST_CALLBACK, (5, 5), 4);
        // A stale list tick and a fresh waiting-room observation are independent.
        // Neither a retained stable stamp nor an expired scan proves a periodic scan.
        seat.word = list_word(seat.now, Some(RoomsList::Stable));
        seat.observation.seen(VISIT, seat.now);
        assert!(!seat.frame(&landing));
        seat.word = list_word(seat.now - FRESH - 1, Some(RoomsList::Scan));
        seat.observation.seen(VISIT, seat.now);
        assert!(!seat.frame(&end));

        for state in [RoomsList::Stable, RoomsList::Scan, RoomsList::Rebuild] {
            let word = list_word(seat.now, Some(state));
            let tick = AtomicU64::new(word);
            // A scene boundary or a waiting-room draw breaks the scan chain, even
            // if both screens were drawn within FRESH and the new room is safe.
            forget_scan(&tick);
            seat.word = tick.load(Acquire);
            assert_eq!(stable_tick(seat.word), stable_tick(word));
            seat.observation.seen(VISIT, seat.now);
            assert!(!seat.frame(&landing));
        }
        // A previous visit's observation cannot sustain a current reset.
        seat.word = list_word(seat.now, Some(RoomsList::Scan));
        seat.observation.seen(VISIT - 2, seat.now);
        assert!(!seat.frame(&end));
        assert!(!seat.frame(&landing));
    }

    #[test]
    fn a_join_edge_revokes_the_permit_at_once() {
        // From the settled list, and from a scan's end.
        for lead in [vec![at_rest(LIST_CALLBACK, (5, 5), 4)],
            vec![at_rest(SCAN_CALLBACK, (4, 4), 5), reset(SCAN_CALLBACK, (4, 5), 5), reset(LIST_CALLBACK, (5, 5), 4)]]
        {
            let mut seat = Seat::new(rooms_list);
            for frame in &lead {
                assert!(seat.frame(frame));
            }
            // The selected room's child leaves 2 for 4, then the top schedules and runs 7.
            let edges = [child(LIST_CALLBACK, (5, 5), 0, (2, 4)), child(LIST_CALLBACK, (5, 5), 7, (4, 4)),
                child(LIST_CALLBACK, (5, 7), 7, (4, 4)), child(JOIN_CALLBACK, (7, 7), 7, (4, 4))];
            for frame in &edges {
                assert!(!seat.frame(frame), "{frame:?}");
                assert_eq!(seat.observation.read(), 0, "revoked on the frame itself");
            }
            assert_eq!(seat.lapses, 1);
        }
    }

    /// A guest's handshake on the creator, frame by frame: it connects on frame `connect`
    /// and is attached `frames` later. Any eligible=0 on the way clears it, as the adapter's
    /// `revoke_waiting` cancels provisional seats and pending handshakes; the verify and the
    /// attach dispatch sample the permit too. Whether the guest was admitted.
    fn guest_admitted(read: Reader, schedule: &[ListFrame], connect: usize, frames: usize) -> bool {
        let mut seat = Seat::new(read);
        let mut alive = false;
        for (n, frame) in schedule.iter().enumerate() {
            let held = seat.frame(frame);
            if n == connect { alive = held; }
            alive &= held;
            if n == connect + frames { return alive; }
        }
        unreachable!()
    }

    #[test]
    fn a_guest_whose_handshake_spans_a_scan_edge_is_admitted() {
        let schedule = idle_schedule(20, true);
        let first = schedule.iter().position(|frame| frame.top == (5, 4)).unwrap();
        let end = schedule.iter().position(|frame| frame.top == (4, 5)).unwrap();
        // About 500 ms of handshake (the seat's connect took 499 ms), connected 4 frames
        // (67 ms) before the scan's start, and across its end and rebuild.
        for connect in [first - 4, end - 10] {
            assert!(guest_admitted(rooms_list, &schedule, connect, 30), "connect {connect}");
            assert!(!guest_admitted(before, &schedule, connect, 30), "66e6688 at {connect}");
        }
        // A handshake that meets a Join edge is not admitted.
        let mut joined = schedule.clone();
        joined[first - 2] = child(JOIN_CALLBACK, (7, 7), 7, (4, 4));
        assert!(!guest_admitted(rooms_list, &joined, first - 4, 30));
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
