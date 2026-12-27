//! A keyboard field keeps the same form request until the applet returns
//! and the controller that dismissed it is released.
pub(crate) mod main_online;
pub(crate) mod lobby_keys;
pub(crate) mod relay_consent;

use std::sync::atomic::{AtomicU64, Ordering::{Acquire, AcqRel, Relaxed}};

#[derive(Clone,Copy,PartialEq,Eq,Default)]
pub(crate) enum Page { #[default] Native, Button, Menu, Join, Host, Private, PrivateHost, PrivateJoin, Official, Account, Returning, Departing, SoloSettings, Code }

impl Page {
    pub(crate) fn has_keyboard(self) -> bool {
        matches!(self, Self::Join | Self::Host | Self::Account | Self::PrivateJoin | Self::PrivateHost | Self::Official | Self::SoloSettings | Self::Code)
    }
}

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub(crate) enum Action { JoinForm=1, HostForm, Address, Port, Password, Submit, Players, AccountForm, Email, AccountPassword, PrivateJoin, PrivateHost, SignIn, SignOut, FewerSeats, MoreSeats, OfficialForm, Region, CodeForm, CodeCreate, Code, OpenSmashMenu=40, InternalOnline, NextService, SoloSettings=48, SoloService, SoloPrivacy, SoloSave, RelayConsent }

pub(crate) const SOLO_ACTIONS: [Action; 5] = [
    Action::SoloService, Action::Region, Action::SoloPrivacy, Action::Password, Action::SoloSave,
];

pub(crate) const ACCOUNT_ACTIONS: [Action; 4] = [Action::SignIn, Action::SignOut, Action::Email, Action::AccountPassword];

pub(crate) const PRIVATE_ACTIONS: [Action; 4] = [
    Action::PrivateJoin, Action::PrivateHost, Action::OfficialForm, Action::SoloSettings,
];

/// The Room by code page: create a room, type a code, join with it, and the relay consent
/// row after Join (Ruling 803: today's three rows keep their places).
pub(crate) const CODE_ACTIONS: [Action; 4] = [Action::CodeCreate, Action::Code, Action::Submit, Action::RelayConsent];

pub(crate) const ROOM_FIELDS: [Action; 5] = [Action::Address, Action::Port, Action::Password, Action::Players, Action::Submit];

/// Longest first line is a 15-byte IPv4 address; the second line fits
/// the same two-line pane for all seven possible seat counts.
pub(crate) fn host_seat_label(ip: &str, seats: crate::model::RoomSeats) -> [u8; 32] {
    let mut label = [0; 32];
    let address = if ip.is_empty() { "LAN IP unknown" } else { ip };
    let (first, second) = label.split_at_mut(address.len());
    first.copy_from_slice(address.as_bytes());
    let mut suffix = *b"\nRoom seats: 0";
    *suffix.last_mut().unwrap() = b'0' + seats.get();
    second[..suffix.len()].copy_from_slice(&suffix);
    label
}

const APPLET: u64 = 1 << 8;
const RELEASE: u64 = 1 << 9;

pub(crate) struct FormRequests(AtomicU64);
impl FormRequests {
    pub(crate) const fn new() -> Self { Self(AtomicU64::new(0)) }

    pub(crate) fn post(&self, visit: u32, action: Action) -> bool {
        let field = matches!(action, Action::Address | Action::Port | Action::Password | Action::Email | Action::AccountPassword | Action::Code);
        let word = (u64::from(visit) << 32) | if field { APPLET } else { 0 } | action as u64;
        self.0.compare_exchange(0, word, AcqRel, Relaxed).is_ok()
    }

    pub(crate) fn withdraw(&self, visit: u32, action: Action) {
        let word = (u64::from(visit) << 32) | action as u64;
        let _ = self.0.compare_exchange(word, 0, AcqRel, Relaxed);
    }

    pub(crate) fn take(&self) -> Option<(u32, u8)> {
        let word = self.0.load(Acquire);
        let action = word as u8;
        if action == 0 { return None; }
        let next = if word & APPLET != 0 { word & !0xff } else { 0 };
        self.0.compare_exchange(word, next, AcqRel, Relaxed).ok()?;
        Some(((word >> 32) as u32, action))
    }

    /// The editor's next request. While a private save is returning the
    /// editor takes nothing, with one exception: when the old visit still
    /// owns native at Main, only another L3 can resume the park that releases
    /// it, so that one request passes. Every other kind stays queued.
    pub(crate) fn take_next(&self, returning: bool, can_resume_park: bool, at_main: bool) -> Option<(u32, u8)> {
        if !returning { return self.take(); }
        if !can_resume_park || !at_main { return None; }
        let word = self.0.load(Acquire);
        if word & 0xffff_ffff != Action::NextService as u64 { return None; }
        self.0.compare_exchange(word, 0, AcqRel, Relaxed).ok()?;
        Some(((word >> 32) as u32, Action::NextService as u8))
    }

    pub(crate) fn finished(&self, visit: u32) {
        let generation = u64::from(visit) << 32;
        let _ = self.0.compare_exchange(generation | APPLET, generation | RELEASE, AcqRel, Relaxed);
    }

    pub(crate) fn keyboard_owns_input(&self, held: u64) -> bool {
        let word = self.0.load(Acquire);
        if word & RELEASE != 0 && held == 0 {
            let _ = self.0.compare_exchange(word, 0, AcqRel, Relaxed);
        }
        word & (APPLET | RELEASE) != 0
    }
}

/// Where the editor sends a request it took from the queue (after the stale-generation check).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// Pando's "Shown on Pando as" row: the next choice. No keyboard opens.
    PandoShownAs,
    /// Pando's Password row: "Pando uses the PC helper". No keyboard opens.
    PandoHelperNote,
    /// A private visit owns the editor through its terminal cleanup: dropped.
    Owned,
    /// The editor's own handling.
    Editor,
}

impl Route {
    /// The routes that end here without a keyboard: the editor finishes the request at once, so
    /// a field-kind request (Email, Password) does not keep the queue for a keyboard that
    /// never opens.
    pub(crate) const fn finishes_now(self) -> bool { !matches!(self, Self::Editor) }
}

/// The route of `action` on the page now shown, while a private visit does or does not own the
/// editor. "Shown on Pando as" comes first: it only writes SSC's own choice file and two
/// atomics, so it works while Pando's visit is live, which is when its report is sent
/// (Ruling 994 A4). Every other request keeps the visit's ownership.
pub(crate) fn route(action: u8, pando_page: bool, private_owner: bool) -> Route {
    if pando_page && action == Action::Email as u8 { return Route::PandoShownAs; }
    if private_owner && action != Action::OpenSmashMenu as u8 && action != Action::InternalOnline as u8 {
        return Route::Owned;
    }
    if pando_page && action == Action::AccountPassword as u8 { return Route::PandoHelperNote; }
    Route::Editor
}

/// The Account page's rows below its status line, in order (row 2 is the first).
pub(crate) const fn account_action(row: usize) -> Action { ACCOUNT_ACTIONS[row - 2] }

#[cfg(test)]
mod tests {
    use super::*;

    /// One A press on an Account row, as the dashboard and the editor take it: the dashboard
    /// posts the row's action; the editor takes it and routes it; a route that ends without a
    /// keyboard finishes the request. Returns the route, or None if the press was not taken.
    fn press(q: &FormRequests, visit: u32, row: usize, pando_page: bool, private_owner: bool) -> Option<Route> {
        if !q.post(visit, account_action(row)) { return None; }
        let (generation, action) = q.take_next(false, false, true)?;
        assert_eq!(generation, visit);
        let route = route(action, pando_page, private_owner);
        if route.finishes_now() { q.finished(generation); }
        // The dashboard's next frame with the button released.
        let _ = q.keyboard_owns_input(0);
        Some(route)
    }

    /// The seat's finding on fc803f2: on Pando's page, during a live Pando visit (which owns
    /// the editor), A on "Shown on Pando as" did nothing three times. Each press must reach the
    /// row, step the choice Auto -> Eden -> Switch -> Auto with the label following, and leave
    /// the page's input free for the next press.
    #[test]
    fn the_shown_as_row_steps_on_every_press_during_a_live_pando_visit() {
        use crate::https::pando::presence::{step, stored, Choice, Detected, Shown};
        assert!(account_action(4) == Action::Email, "the row's action");
        let root = std::env::temp_dir().join(format!("ssc-shown-as-row-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let shown = Shown::new();
        shown.set_detected(Detected::Eden);
        assert_eq!(shown.row(), "Shown on Pando as: Auto (Eden)");
        for private_owner in [true, false] {
            let q = FormRequests::new();
            for (press_no, (choice, label)) in [
                (Choice::Eden, "Shown on Pando as: Eden"),
                (Choice::Switch, "Shown on Pando as: Switch"),
                (Choice::Auto, "Shown on Pando as: Auto (Eden)"),
            ].into_iter().enumerate() {
                let route = press(&q, 7, 4, true, private_owner);
                assert_eq!(route, Some(Route::PandoShownAs), "press {press_no}, owner {private_owner}");
                let (stepped, written) = step(&root);
                written.unwrap();
                shown.set_choice(stepped);
                assert_eq!((stepped, shown.row()), (choice, label));
                assert!(!q.keyboard_owns_input(0), "the page's input is free again");
            }
        }
        // The choice is on the card: a restart reads it back.
        step(&root).1.unwrap();
        assert_eq!(stored(&root), Choice::Eden);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The other row on Pando's page with the same fault: Password shows the helper note and
    /// opens no keyboard, so it must not keep the queue either.
    #[test]
    fn pandos_password_row_shows_the_note_and_frees_the_page_every_time() {
        let q = FormRequests::new();
        for _ in 0..3 {
            assert_eq!(press(&q, 7, 5, true, false), Some(Route::PandoHelperNote));
            assert!(!q.keyboard_owns_input(0));
        }
        // OpenSmash's page is unchanged: its fields still open the keyboard, and a live private
        // visit still owns every other request.
        assert_eq!(route(Action::Email as u8, false, false), Route::Editor);
        assert_eq!(route(Action::AccountPassword as u8, false, false), Route::Editor);
        assert_eq!(route(Action::SignIn as u8, true, true), Route::Owned);
        assert_eq!(route(Action::AccountPassword as u8, true, true), Route::Owned);
        assert_eq!(route(Action::OpenSmashMenu as u8, true, true), Route::Editor);
        assert_eq!(route(Action::InternalOnline as u8, false, true), Route::Editor);
    }

    #[test]
    fn withdrawal_only_removes_that_switch_message() {
        let q = FormRequests::new();
        assert!(q.post(7, Action::NextService));
        q.withdraw(6, Action::NextService);
        assert_eq!(q.take(), Some((7, Action::NextService as u8)));
        assert!(q.post(8, Action::NextService));
        q.withdraw(8, Action::NextService);
        assert!(q.post(9, Action::Submit));
        q.withdraw(9, Action::NextService);
        assert_eq!(q.take(), Some((9, Action::Submit as u8)));
    }

    const KINDS: [Action; 29] = [
        Action::JoinForm, Action::HostForm, Action::Address, Action::Port, Action::Password,
        Action::Submit, Action::Players, Action::AccountForm, Action::Email, Action::AccountPassword,
        Action::PrivateJoin, Action::PrivateHost, Action::SignIn, Action::SignOut, Action::FewerSeats,
        Action::MoreSeats, Action::OfficialForm, Action::Region, Action::OpenSmashMenu,
        Action::InternalOnline, Action::NextService, Action::SoloSettings, Action::SoloService,
        Action::SoloPrivacy, Action::SoloSave, Action::CodeForm, Action::CodeCreate, Action::Code,
        Action::RelayConsent,
    ];

    #[test]
    fn the_relay_consent_row_is_a_plain_request_after_join() {
        assert_eq!(Action::RelayConsent as u8, Action::SoloSave as u8 + 1);
        assert!(CODE_ACTIONS[..3] == [Action::CodeCreate, Action::Code, Action::Submit]);
        assert!(CODE_ACTIONS[3] == Action::RelayConsent);
        let q = FormRequests::new();
        assert!(q.post(7, Action::RelayConsent));
        // No keyboard: the toggle never holds input.
        assert!(!q.keyboard_owns_input(1));
        assert_eq!(q.take(), Some((7, Action::RelayConsent as u8)));
        assert_eq!(q.take(), None);
    }

    #[test]
    fn a_returning_save_with_native_still_owned_at_main_takes_only_the_next_l3() {
        // The stuck state: save returning, old visit owns native, at Main.
        let q = FormRequests::new();
        assert!(q.post(7, Action::NextService));
        assert_eq!(q.take_next(true, true, true), Some((7, Action::NextService as u8)));
        assert_eq!(q.take(), None);
        // The request a failed switch leaves behind can be claimed again.
        use crate::relay::quickplay::service::switching::{Deadline, Request};
        let (clock, mut request) = (Deadline::new(), Request::new());
        let first = request.start(3, 100, &clock).unwrap();
        assert!(request.claim(first, 3) && request.refuse(first, &clock));
        let again = request.start(3, 200, &clock).unwrap();
        assert!(again != first && request.claim(again, 3) && request.working(again));
    }

    #[test]
    fn room_code_input_keeps_ownership_until_the_keyboard_button_is_released() {
        assert!(Page::Code.has_keyboard());
        assert!(CODE_ACTIONS == [Action::CodeCreate, Action::Code, Action::Submit, Action::RelayConsent]);
        let q = FormRequests::new();
        for action in CODE_ACTIONS {
            assert!(q.post(7, action));
            assert_eq!(q.take(), Some((7, action as u8)));
            assert_eq!(q.keyboard_owns_input(1), action == Action::Code);
            if action == Action::Code {
                q.finished(7);
                assert!(q.keyboard_owns_input(1));
                assert!(!q.post(7, Action::Submit));
                assert!(q.keyboard_owns_input(0));
                assert!(!q.keyboard_owns_input(0));
            }
        }
    }

    #[test]
    fn no_other_request_passes_a_returning_save() {
        for action in KINDS.into_iter().filter(|a| *a != Action::NextService) {
            let q = FormRequests::new();
            assert!(q.post(7, action));
            assert_eq!(q.take_next(true, true, true), None);
            // It stays queued for the pass after the restore.
            assert_eq!(q.take_next(false, true, true), Some((7, action as u8)));
        }
        // A keyboard field waiting on its applet or on the button release.
        let q = FormRequests::new();
        assert!(q.post(7, Action::Password));
        assert_eq!(q.take(), Some((7, Action::Password as u8)));
        assert_eq!(q.take_next(true, true, true), None);
        q.finished(7);
        assert_eq!(q.take_next(true, true, true), None);
    }

    #[test]
    fn nothing_passes_a_returning_save_without_native_or_away_from_main() {
        for (native_owned, at_main) in [(false, true), (true, false), (false, false)] {
            for action in KINDS {
                let q = FormRequests::new();
                assert!(q.post(7, action));
                assert_eq!(q.take_next(true, native_owned, at_main), None);
                assert_eq!(q.take(), Some((7, action as u8)));
            }
        }
        // Without a returning save the editor takes requests as before.
        for (native_owned, at_main) in [(false, false), (true, false), (false, true), (true, true)] {
            let q = FormRequests::new();
            assert!(q.post(7, Action::Submit));
            assert_eq!(q.take_next(false, native_owned, at_main), Some((7, Action::Submit as u8)));
        }
    }

    #[test]
    fn host_ip_and_seats_share_one_pane() {
        for (ip, first) in [("255.255.255.255", "255.255.255.255"), ("", "LAN IP unknown")] {
            for n in 2..=8 {
                let label = host_seat_label(ip, crate::model::RoomSeats::new(n).unwrap());
                let (text, padding) = label.split_at(first.len() + "\nRoom seats: 8".len());
                assert_eq!(text, format!("{first}\nRoom seats: {n}").as_bytes());
                assert!(padding.iter().all(|&b| b == 0));
            }
        }
    }

    #[test]
    fn account_menu_sign_in_and_out() {
        assert!(matches!(ACCOUNT_ACTIONS, [Action::SignIn,Action::SignOut,Action::Email,Action::AccountPassword]));
        let requests=FormRequests::new();
        for action in ACCOUNT_ACTIONS[..2].iter().copied() {
            assert!(requests.post(1,action));
            assert_eq!(requests.take(),Some((1,action as u8)));
            assert!(!requests.keyboard_owns_input(0));
        }
    }
    #[test]
    fn official_rooms_has_a_separate_region_and_keyboard_entry() {
        assert!(matches!(PRIVATE_ACTIONS, [Action::PrivateJoin, Action::PrivateHost, Action::OfficialForm, Action::SoloSettings]));
        assert!(Page::Official.has_keyboard());
        let requests = FormRequests::new();
        assert!(requests.post(2, Action::Region));
        assert_eq!(requests.take(), Some((2, Action::Region as u8)));
    }

    #[test]
    fn one_service_switch_request_stays_with_its_originating_menu_generation() {
        let requests = FormRequests::new();
        assert!(requests.post(7, Action::NextService));
        assert!(!requests.post(7, Action::NextService));
        assert!(!requests.post(8, Action::NextService));
        assert_eq!(requests.take(), Some((7, Action::NextService as u8)));
        assert_eq!(requests.take(), None);
        assert!(!requests.keyboard_owns_input(0));
    }

    #[test]
    fn dashboard_actions() {
        assert!(matches!(ROOM_FIELDS, [Action::Address, Action::Port, Action::Password, Action::Players, Action::Submit]));
        let requests = FormRequests::new();
        for action in [Action::AccountForm, Action::Players, Action::JoinForm, Action::HostForm, Action::PrivateJoin, Action::PrivateHost, Action::OpenSmashMenu, Action::InternalOnline] {
            assert!(requests.post(2,action));
            assert_eq!(requests.take(),Some((2,action as u8)));
        }
    }
    #[test]
    fn every_keyboard_form_keeps_the_applet_and_release_edges() {
        let requests = FormRequests::new();
        for page in [Page::Join, Page::Host, Page::PrivateJoin, Page::PrivateHost, Page::Account] {
            let field = if page == Page::Account { Action::AccountPassword } else { Action::Port };
            assert!(requests.post(4, field));
            assert_eq!(requests.take(), Some((4, field as u8)));
            assert!(page.has_keyboard() && requests.keyboard_owns_input(2));
            requests.finished(4);
            assert!(page.has_keyboard() && requests.keyboard_owns_input(2));
            assert!(requests.keyboard_owns_input(0));
            assert!(!requests.keyboard_owns_input(1));
        }
        for page in [Page::Native, Page::Button, Page::Menu, Page::Private,
                     Page::Returning, Page::Departing] {
            assert!(!page.has_keyboard());
        }
    }

    #[test]
    fn backspacing_and_dismissing_cannot_navigate_the_form_beneath_the_keyboard() {
        let requests = FormRequests::new();
        for field in [Action::Address, Action::Port, Action::Password, Action::Email, Action::AccountPassword] {
            assert!(requests.post(7, field));
            assert!(requests.keyboard_owns_input(1));
            assert_eq!(requests.take(), Some((7, field as u8)));
            for held in [2, 0, 2, 0, 2, 0, 1] {
                assert!(requests.keyboard_owns_input(held));
                assert!(requests.take().is_none());
            }
            requests.finished(6);
            assert!(requests.keyboard_owns_input(0));
            requests.finished(7);
            assert!(requests.keyboard_owns_input(2));
            assert!(!requests.post(7, Action::Submit));
            assert!(requests.keyboard_owns_input(0));
            assert!(!requests.keyboard_owns_input(1));
        }
        for action in [Action::JoinForm, Action::HostForm, Action::Submit, Action::SignIn, Action::FewerSeats, Action::MoreSeats] {
            assert!(requests.post(7, action));
            assert!(!requests.keyboard_owns_input(1));
            assert_eq!(requests.take(), Some((7, action as u8)));
        }
    }
}

#[cfg(test)]
mod solo_tests {
    use super::*;

    #[test]
    fn solo_settings_reuses_the_form_keyboard_and_separate_mode_and_save_actions() {
        assert!(Page::SoloSettings.has_keyboard());
        assert!(PRIVATE_ACTIONS == [Action::PrivateJoin, Action::PrivateHost, Action::OfficialForm, Action::SoloSettings]);
        assert!(SOLO_ACTIONS == [Action::SoloService, Action::Region, Action::SoloPrivacy, Action::Password, Action::SoloSave]);
        let requests = FormRequests::new();
        assert!(requests.post(1, Action::SoloSettings));
        assert!(requests.take() == Some((1, Action::SoloSettings as u8)));
        assert!(requests.post(1, SOLO_ACTIONS[3]));
        assert!(requests.keyboard_owns_input(1));
        assert!(requests.take() == Some((1, Action::Password as u8)));
        requests.finished(1);
        assert!(requests.keyboard_owns_input(0));
        assert!(!requests.keyboard_owns_input(0));
    }
}
