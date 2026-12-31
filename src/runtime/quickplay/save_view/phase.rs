use crate::relay::quickplay::service::{switching::Deadline, BoundService};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::{AcqRel, Acquire, Release}};

pub(super) const IDLE: u8 = 0;
pub(super) const PREPARED: u8 = 1;
pub(super) const ATTACHED: u8 = 2;
pub(super) const RETURNING: u8 = 3;
pub(super) const RESTORED: u8 = 4;
pub(super) const UNCERTAIN: u8 = 5;
pub(super) const REFUSED: u8 = 6;
// The first image of a key waits for a copy of the ordinary image, then for its commit.
pub(super) const SEEDING: u8 = 7;
pub(super) const SEED_TAKEN: u8 = 8;

/// The visit entered Online and is back at Main, alive: the title has its own image, the service's
/// waits to be lent again. Its ratings are still the ones lent.
pub(super) const SUSPENDED: u8 = 9;
/// That visit has ended: only the ratings are still to come back.
pub(super) const RELEASING: u8 = 10;

/// What `retired` makes of `phase`.
pub(super) fn retired_in(phase: u8) -> Option<u8> {
    match phase {
        PREPARED | SEEDING | SEED_TAKEN | REFUSED => Some(RESTORED),
        ATTACHED => Some(RETURNING),
        SUSPENDED => Some(RELEASING),
        _ => None,
    }
}

/// What `phase` is once the title has its own image back at Main with the visit still native's.
pub(super) fn given_back_in(phase: u8) -> Option<u8> {
    match phase {
        ATTACHED => Some(SUSPENDED),
        RETURNING => Some(RELEASING),
        _ => None,
    }
}

/// Whether the visit that owns native has been in Online since it last entered, and the player is
/// free at the top of Main again. Fed by hooks that are there anyway; atomics only.
pub(super) struct CameBack { away: AtomicU64, back: AtomicU64, frames: AtomicU32 }

impl CameBack {
    /// Settled frames at the top after which an entry that never left it is over too.
    pub(super) const SETTLED: u32 = 120;
    pub(super) const fn new() -> Self { Self { away: AtomicU64::new(0), back: AtomicU64::new(0), frames: AtomicU32::new(0) } }
    /// The visit enters Online now, or its image is lent for that.
    pub(super) fn entered(&self) {
        self.back.store(0, Release);
        self.away.store(0, Release);
        self.frames.store(0, Release);
    }
    /// `visit` is in Online, left Main, or its entry ended with an error.
    pub(super) fn away(&self, visit: u64) { self.away.store(visit, Release); }
    /// A frame of the top of Main: `free` when nothing is chosen, changing or over it.
    pub(super) fn at_top(&self, visit: u64, free: bool) {
        let frames = if free { self.frames.load(Acquire) + 1 } else { 0 };
        self.frames.store(frames.min(Self::SETTLED), Release);
        if free && (self.away.load(Acquire) == visit || frames >= Self::SETTLED) { self.back.store(visit, Release); }
    }
    /// The side panel is up at Main: that needs a free Main too.
    pub(super) fn panel_up(&self, visit: u64) {
        if self.away.load(Acquire) == visit { self.back.store(visit, Release); }
    }
    pub(super) fn is(&self, visit: u64) -> bool { visit != 0 && self.back.load(Acquire) == visit }
}

pub(super) fn reservation_ready(phase: u8) -> bool {
    matches!(phase, PREPARED | ATTACHED | SUSPENDED)
}

pub(super) fn wants_attach(phase: u8, owner: u64, decision: u64) -> bool {
    matches!(phase, PREPARED | SUSPENDED) && owner != 0 && owner == decision
}

/// One real Online decision, held until the save callback can borrow both native buffers.
pub(super) struct Decision {
    owner: AtomicU64,
    deadline: Deadline,
}

impl Decision {
    pub(super) const fn new() -> Self {
        Self { owner: AtomicU64::new(0), deadline: Deadline::new() }
    }

    pub(super) fn owner(&self) -> u64 { self.owner.load(Acquire) }

    pub(super) fn request(&self, owner: u64, now: u64) {
        self.deadline.start(now);
        self.owner.store(owner, Release);
    }

    pub(super) fn cancel(&self) { self.owner.store(0, Release); }

    /// None: the idle frame is still needed. Only the same, still focused visit may enter.
    pub(super) fn resume(&self, live: Option<u64>, phase: u8, now: u64) -> Option<bool> {
        let owner = self.owner();
        if owner == 0 { return Some(false); }
        let current = live == Some(owner)
            && matches!(self.deadline.banner(now), Some(crate::dashboard_layout::BannerMode::Pending));
        if current && matches!(phase, PREPARED | SUSPENDED) { return None; }
        let consumed = self.owner.compare_exchange(owner, 0, AcqRel, Acquire).is_ok();
        Some(consumed && current && phase == ATTACHED)
    }
}

// The working image is the ordinary one until ATTACHED, so SEEDING does not own it.
pub(super) fn owns_image_in(phase: u8) -> bool {
    matches!(phase, ATTACHED | RETURNING | UNCERTAIN)
}

/// The visit can outlive the Online menu. Back clears the game's activity byte first. A visit
/// that was lost in Online (RETURNING) leaves the menu to the game too: its image is still lent.
pub(super) fn private_online_menu_in(phase: u8, owner: u64, native: u64, visit: Option<BoundService>, active: bool) -> bool {
    // The image names a service and generation. Native holds only that generation.
    matches!(phase, ATTACHED | RETURNING) && active && visit.is_some_and(|bound|
        owner == bound.key() && native == u64::from(bound.generation.get()))
}

pub(super) fn needs_frame_in(phase: u8) -> bool {
    matches!(phase, PREPARED | SEEDING | RETURNING | RELEASING)
}

// A failed seed has never owned native memory or submitted a private job. A pending
// journal still prevents private re-entry until cold recovery. Keep the existing
// fail-closed phase for a settlement error after an image could have been attached.
pub(super) fn settlement_phase(awaiting_seed: bool, settled: bool) -> u8 {
    if settled || awaiting_seed { IDLE } else { UNCERTAIN }
}

// A writer failure keeps input held but cannot authorize another PARK.
pub(super) fn returning_with_native(phase: u8, native_owned: bool) -> bool {
    matches!(phase, RETURNING | RELEASING) && native_owned
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::form_input::{Action, FormRequests};

    #[test]
    fn offline_save_only_the_same_live_decision_enters_once_after_attach() {
        let press = Decision::new();
        press.request(7, 10);
        assert_eq!(press.resume(Some(7), PREPARED, 11), None);
        assert!(wants_attach(PREPARED, 7, press.owner()));
        assert_eq!(press.resume(Some(7), ATTACHED, 12), Some(true));
        assert_eq!(press.resume(Some(7), ATTACHED, 13), Some(false));
        for (live, phase, now) in [(None, ATTACHED, 13), (Some(8), ATTACHED, 14),
            (Some(7), RETURNING, 15), (Some(7), REFUSED, 16), (Some(7), PREPARED, 300_000_000)] {
            press.request(7, 10);
            assert_eq!(press.resume(live, phase, now), Some(false));
            assert_eq!(press.owner(), 0);
        }
        press.request(7, 20);
        press.cancel();
        assert!(!wants_attach(PREPARED, 7, press.owner()));
        assert_eq!(press.resume(Some(7), ATTACHED, 21), Some(false));
    }

    /// Back from Online the own image returns while the visit lives, and every end of the visit
    /// goes through what is still lent.
    #[test]
    fn back_at_main_the_title_has_its_own_image_in_every_phase() {
        assert_eq!((given_back_in(ATTACHED), given_back_in(RETURNING)), (Some(SUSPENDED), Some(RELEASING)));
        for phase in [IDLE, PREPARED, RESTORED, UNCERTAIN, REFUSED, SEEDING, SEED_TAKEN, SUSPENDED, RELEASING] {
            assert_eq!(given_back_in(phase), None);
        }
        for phase in [SUSPENDED, RELEASING] {
            assert!(!owns_image_in(phase), "the title's writes are its own");
        }
        assert_eq!((retired_in(SUSPENDED), retired_in(ATTACHED), retired_in(PREPARED)), (Some(RELEASING), Some(RETURNING), Some(RESTORED)));
        assert!([IDLE, RETURNING, RELEASING, RESTORED, UNCERTAIN].into_iter().all(|phase| retired_in(phase).is_none()));
        // The service goes on, Online asks for the image again, and the old visit still holds an L3.
        assert!(reservation_ready(SUSPENDED) && !reservation_ready(RELEASING));
        assert!(wants_attach(SUSPENDED, 7, 7) && !wants_attach(SUSPENDED, 7, 0) && !wants_attach(RELEASING, 7, 7));
        assert!(needs_frame_in(RELEASING) && returning_with_native(RELEASING, true) && !returning_with_native(SUSPENDED, true));
        let press = Decision::new();
        press.request(7, 10);
        assert_eq!(press.resume(Some(7), SUSPENDED, 11), None, "held until it is lent");
        assert_eq!(press.resume(Some(7), ATTACHED, 12), Some(true));
    }

    /// The entry itself, whose first frames are still at Main, is no return.
    #[test]
    fn only_a_visit_that_was_away_is_back() {
        let visit = CameBack::new();
        visit.entered();
        for _ in 0..CameBack::SETTLED - 1 { visit.at_top(7, true); }
        assert!(!visit.is(7), "the first frames of an entry");
        visit.at_top(7, false);
        for _ in 0..CameBack::SETTLED - 1 { visit.at_top(7, true); }
        assert!(!visit.is(7), "counted without a break");
        visit.panel_up(7);
        assert!(!visit.is(7));
        visit.at_top(7, true);
        assert!(visit.is(7), "an entry that never left Main and ended without a word");
        visit.entered();
        visit.away(7);
        visit.at_top(7, false);
        assert!(!visit.is(7), "still changing");
        visit.at_top(7, true);
        assert!(visit.is(7) && !visit.is(8) && !visit.is(0));
        visit.entered();
        assert!(!visit.is(7));
        visit.away(7);
        visit.panel_up(8);
        assert!(!visit.is(8), "another visit's absence");
        visit.panel_up(7);
        assert!(visit.is(7));
    }

    #[test]
    fn captured_panel_can_back_out_after_a_timed_out_park() {
        let phase = retired_in(given_back_in(ATTACHED).unwrap()).unwrap();
        assert_eq!(phase, RELEASING);
        assert!(!owns_image_in(phase) && returning_with_native(phase, true));

        let requests = FormRequests::new();
        assert!(requests.post(9, Action::IpJoin));
        assert_eq!(requests.take_next(true, true, true), None, "an ordinary request stays queued");

        let panel = include_str!("../../dashboard.rs").split_once("unsafe fn eden_connect_dashboard_frame(")
            .unwrap().1.split_once("\n}\n").unwrap().0;
        let guard = panel.split_once("let Some(selector)").unwrap().0;
        assert!(!guard.contains("if captured != 0 && super::quickplay::save_view::returning() { return; }"),
            "the visit is still retiring but owns no image; the captured panel never reads B");
        assert!(guard.contains("if back_only && !super::quickplay::save_view::releasing() { return; }"));
        assert!(include_str!("../save_view.rs").contains("fn releasing() -> bool { PHASE.load(Acquire) == RELEASING }"));
        let input = panel.split_once("let edge=held & !nav.held; nav.held=held;").unwrap().1;
        let gate = input.split_once("if editor::REQUEST").unwrap().0;
        assert!(gate.contains("back_only") && gate.contains("edge&B==0") && gate.contains("return;"),
            "an unfinished retirement may only let Back through");
    }

    #[test]
    fn online_menu_ends_before_the_visit_and_the_loan_do() {
        use crate::relay::quickplay::service::ServiceId;
        for service in [ServiceId::Internal, ServiceId::OpenSmash, ServiceId::Pando] {
            let visit = BoundService { service, generation: std::num::NonZeroU32::new(7).unwrap() };
            let owner = visit.key();
            let native = u64::from(visit.generation.get());
            let online = |phase, owner, native, active| private_online_menu_in(phase, owner, native, Some(visit), active);
            assert!(online(ATTACHED, owner, native, true), "{service:?}");
            assert!(!online(ATTACHED, owner, native, false));
            assert!(!private_online_menu_in(ATTACHED, owner, native, None, true));
            let other = BoundService { service: ServiceId::File1, ..visit };
            assert!(!online(ATTACHED, other.key(), native, true));
            assert!(owns_image_in(ATTACHED), "Back has not restored the save yet");
            for (owner, native) in [(0, 0), (owner, 0), (owner, 8)] {
                assert!(!online(ATTACHED, owner, native, true));
            }
            for phase in [IDLE, PREPARED, SUSPENDED, RELEASING, UNCERTAIN] {
                assert!(!online(phase, owner, native, true));
            }
        }
    }

    /// The service can go while the player is still in Online. The image is due back then, but
    /// only at Main: until Back the tiles are Online's, whose own error says what happened, and
    /// ZR would start Options or Local Wireless on the service's save.
    #[test]
    fn online_menu_stays_the_games_when_its_service_was_lost_until_back() {
        use crate::relay::quickplay::service::ServiceId;
        let visit = BoundService { service: ServiceId::OpenSmash, generation: std::num::NonZeroU32::new(7).unwrap() };
        let online = |active| private_online_menu_in(retired_in(ATTACHED).unwrap(), visit.key(), 7, Some(visit), active);
        assert!(online(true), "tiles dead without a word, and the panel opens over the service's save");
        assert!(!online(false), "Main waits for the own save as before");
        assert_eq!(given_back_in(retired_in(ATTACHED).unwrap()), Some(RELEASING));
    }

    /// The runtime's side (Switch-only sources).
    fn dashboard_hook(start: &str) -> &'static str {
        include_str!("../../dashboard.rs").split_once(start).unwrap().1.split_once("\n}\n").unwrap().0
    }

    #[test]
    fn online_menu_choices_belong_to_native_not_to_main() {
        // On the four Online tiles, Smash (260) and Main's Online (4) share a selector layout.
        let hook = dashboard_hook("unsafe fn eden_connect_selector_input(");
        let before_hold = hook.split_once("save_view::entry_pending()").unwrap().0;
        assert!(before_hold.contains("if super::quickplay::save_view::private_online_menu()")
            && before_hold.contains("return original!()(selector,input);"),
            "the native decision reaches Main's offline veto even inside private Online");
        let getter = dashboard_hook("unsafe fn main_service_button(");
        let before_main = getter.split_once("save_view::at_top(").unwrap().0;
        assert!(before_main.contains("save_view::private_online_menu()") && before_main.contains("SERVICE_BUTTON.consume("),
            "an Online button edge must not open the Main picker or count as a return");
    }

    #[test]
    fn online_menu_does_not_offer_an_offline_panel_with_the_services_save() {
        let panel = dashboard_hook("unsafe fn eden_connect_dashboard_frame(");
        let before_panel = panel.split_once("save_view::panel_up();").unwrap().0;
        assert!(before_panel.contains("if super::quickplay::save_view::private_online_menu() { return; }"),
            "ZR reached Options with both service buffers still lent, before any return to Main");
    }

    /// The runtime's side (Switch-only sources).
    #[test]
    fn no_offline_mode_starts_with_the_services_image() {
        let part = |source: &'static str, from: &str, to: &str| {
            let rest = &source[source.find(from).unwrap_or_else(|| panic!("{from}"))..];
            &rest[..rest.find(to).unwrap_or(rest.len())]
        };
        const VIEW: &str = include_str!("../save_view.rs");
        const ENTRY: &str = include_str!("../../quickplay.rs");
        const PANEL: &str = include_str!("../../dashboard.rs");
        const TEARDOWN: &str = include_str!("../teardown_native.rs");
        let frame = part(VIEW, "pub(super) fn frame(", "\n}\n");
        let back = frame.find("phase if own_save_due_in(phase) =>").expect("the return");
        assert!(back < frame.find("(RETURNING | RELEASING) if super::NATIVE.load(Acquire) == 0").unwrap());
        assert!(frame[back..].find(".suspend(").unwrap() < frame[back..].find("prefs.publish(view.ordinary_preferences);").unwrap());
        // The frame announces itself and looks again, the entry clears and looks: one of them yields.
        let give = &frame[back..frame[back..].find(".suspend(").unwrap() + back];
        assert!(give.find("GIVING.store(true, Release);").unwrap() < give.find("if !own_save_due_in(phase)").unwrap());
        assert!(!part(VIEW, "pub(super) fn unborrowed()", "\n}\n").contains("lock()"), "a save job never finds the view taken by a press");
        // Lent again: the ratings are lent once a visit, and the return is forgotten.
        assert!(frame.contains("if view.rating_visit == 0 {") && frame.contains("BACK.entered();"));
        assert!(part(VIEW, "fn own_save_due_in(", "\n}\n").contains("DECISION.owner() == 0"));
        assert!(part(VIEW, "pub(super) fn retired(", "\n}\n").contains("retired_in(PHASE.load(Acquire))"));
        // The transport of a visit back at Main goes on; Online itself still needs the image.
        let scope = part(ENTRY, "fn service_scope()", "\n}\n");
        assert!(scope.contains("&& visit_permits(key)"));
        assert!(part(ENTRY, "fn visit_permits(", "\n}\n").contains("save_view::suspended"));
        let take = part(ENTRY, "pub(super) fn take_native_for(", "\n}\n");
        assert!(take.find("save_view::entered();").unwrap() < take.find("if !storage_permits(key) || !save_view::unborrowed() {").unwrap(), "no frame takes the image back under an entry");
        // Every way out of Main: another tile, and the side panel.
        let input = part(PANEL, "unsafe fn eden_connect_selector_input(", "\n}\n");
        assert!(input.contains("decision >= 0 && super::quickplay::save_view::owns_image() && main_owner::top_selector(base, selector)"));
        let panel = part(PANEL, "unsafe fn eden_connect_dashboard_frame(", "\n}\n");
        assert!(panel.find("save_view::stuck() || super::quickplay::save_view::holds_main() { return; }").unwrap() < panel.find("original!()").unwrap());
        assert!(part(PANEL, "unsafe fn main_service_button(", "\n}\n").contains("save_view::at_top(|| top_input()"));
        // Seen away: the Online byte, the scene, and the title's own error.
        assert!(part(TEARDOWN, "unsafe fn ssc_set_sequence_online(", "\n}\n").matches("save_view::away(owner)").count() == 2);
        assert!(part(TEARDOWN, "pub(super) fn show_entry_error(", "\n}\n").contains("save_view::away(u64::from(key));"));
        assert!(part(ENTRY, "pub(super) fn main_transition(", "\n}\n").contains("if owner != 0 { save_view::away(owner); }"));
        // A save that cannot come back says so and keeps offline play closed.
        assert!(part(ENTRY, "fn banner_mode()", "\n}\n").contains("if save_view::stuck() { return BannerMode::RecoveryClosed; }"));
    }

    #[test]
    fn offline_save_native_callbacks_do_not_take_worker_readiness_for_attachment() {
        let entry = include_str!("../../quickplay.rs");
        let scope = entry.split_once("fn service_scope()").unwrap().1.split_once("fn native_scope()").unwrap().0;
        assert!(scope.contains("NATIVE.load(") && scope.contains("&& visit_permits(key)"));
        let storage = entry.split_once("fn storage_permits(").unwrap().1.split_once("fn worker_permitted(").unwrap().0;
        assert!(storage.contains("is_some_and(save_view::attached)") && !storage.contains("save_view::prepared"));
        let decision = entry.split_once("fn take_native_for(").unwrap().1.split_once("fn resume_online_decision(").unwrap().0;
        assert!(decision.find("!storage_permits(key)").unwrap() < decision.find("park::take_native(key)").unwrap());
        assert_eq!(entry.matches("save_view::request_entry(").count(), 1);
        assert!(decision.contains("save_view::request_entry(bound)"));
        let view = include_str!("../save_view.rs");
        assert_eq!(view.matches(".attach(").count(), 1);
        assert!(view.find("if wants_attach(phase, view.binding.service().key(), DECISION.owner())").unwrap()
            < view.find(".attach(").unwrap());
    }

    #[test]
    fn offline_save_preparation_admits_only_the_service_worker() {
        for phase in [IDLE, REFUSED, SEEDING, SEED_TAKEN, RETURNING, RESTORED, UNCERTAIN] {
            assert!(!reservation_ready(phase));
            assert!(!wants_attach(phase, 7, 7));
        }
        assert!(reservation_ready(PREPARED));
        assert!(reservation_ready(ATTACHED));
        assert!(!owns_image_in(PREPARED));
        assert!(!wants_attach(PREPARED, 0, 0));
        assert!(!wants_attach(PREPARED, 7, 8));
        assert!(!wants_attach(PREPARED, 7, (1 << 32) | 7));
        assert!(wants_attach(PREPARED, 7, 7));
        assert!(!wants_attach(ATTACHED, 7, 7));
    }

    #[test]
    fn an_uncertain_save_keeps_l3_queued_even_with_native_at_main() {
        let q = FormRequests::new();
        assert!(q.post(7, Action::NextService));
        // The editor still holds input after a write fails during RETURNING.
        assert_eq!(q.take_next(true, returning_with_native(UNCERTAIN, true), true), None);
        assert_eq!(q.take(), Some((7, Action::NextService as u8)));
        for phase in [IDLE, PREPARED, ATTACHED, RESTORED, UNCERTAIN, REFUSED] {
            assert!(!returning_with_native(phase, true));
        }
        assert!(!returning_with_native(RETURNING, false));
        assert!(returning_with_native(RETURNING, true));
    }

    #[test]
    fn only_an_uncommitted_seed_can_release_the_view_after_settlement_failure() {
        assert_eq!(settlement_phase(true, false), IDLE);
        assert_eq!(settlement_phase(false, false), UNCERTAIN);
        assert!(owns_image_in(settlement_phase(false, false)));
        assert_eq!(settlement_phase(false, true), IDLE);
    }

    #[test]
    fn seeding_needs_a_frame_but_does_not_own_the_image() {
        assert!(needs_frame_in(SEEDING));
        assert!(!owns_image_in(SEEDING));
        assert!(!needs_frame_in(SEED_TAKEN));
        assert!(!owns_image_in(SEED_TAKEN));
        assert!(needs_frame_in(PREPARED) && needs_frame_in(RETURNING));
        assert!(owns_image_in(ATTACHED) && !owns_image_in(PREPARED));
    }
}
