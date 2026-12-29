//! A keyboard field keeps the same form request until the applet returns
//! and the controller that dismissed it is released.
pub(crate) mod main_online;
pub(crate) mod lobby_keys;

use std::sync::atomic::{AtomicU64, Ordering::{Acquire, AcqRel, Relaxed}};

/// Where the side panel is. The menu pages are `menu_model::Page`'s; the rest are the panel's
/// own states around them.
#[derive(Clone,Copy,PartialEq,Eq,Debug,Default)]
pub(crate) enum Page { #[default] Native, Button, Main, Ip, Settings, Picker, Returning, Departing }

impl Page {
    pub(crate) fn has_keyboard(self) -> bool {
        matches!(self, Self::Main | Self::Ip | Self::Settings)
    }
    /// The menu page this panel state draws, if any.
    pub(crate) const fn menu(self) -> Option<crate::menu_model::Page> {
        use crate::menu_model::Page as M;
        match self {
            Self::Main => Some(M::Main), Self::Ip => Some(M::Ip), Self::Settings => Some(M::Settings),
            Self::Picker => Some(M::Picker), _ => None,
        }
    }
    pub(crate) const fn of(page: crate::menu_model::Page) -> Self {
        use crate::menu_model::Page as M;
        match page { M::Main => Self::Main, M::Ip => Self::Ip, M::Settings => Self::Settings, M::Picker => Self::Picker }
    }
}

/// What the panel asks of the editor (`menu_model::press`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(crate) enum Action {
    ConnectBy=1, RoomTypeNext, RoomTypePrev, Volunteer, IpCreate, IpJoin, Address, Port, Password, Submit,
    CodeCreate, CodeJoin, Settings, Service, SignInVia, SignIn, SignOut, Email, AccountPassword,
    RegionNext, RegionPrev, RoomPrivacy, LobbyCode, Browse,
    InternalOnline=41, NextService,
}

impl Action {
    /// The actions that open a keyboard: the request stays until the applet returns.
    pub(crate) const fn opens_keyboard(self) -> bool {
        matches!(self, Self::Address | Self::Port | Self::Password | Self::Email | Self::AccountPassword | Self::LobbyCode | Self::CodeJoin)
    }
}
const APPLET: u64 = 1 << 8;
const RELEASE: u64 = 1 << 9;

pub(crate) struct FormRequests(AtomicU64);
impl FormRequests {
    pub(crate) const fn new() -> Self { Self(AtomicU64::new(0)) }

    pub(crate) fn post(&self, visit: u32, action: Action) -> bool {
        let word = (u64::from(visit) << 32) | if action.opens_keyboard() { APPLET } else { 0 } | action as u64;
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
    /// A private visit owns the editor through its terminal cleanup: dropped.
    Owned,
    /// The editor's own handling.
    Editor,
}

impl Route {
    /// The routes that end here without a keyboard: the editor finishes the request at once, so
    /// a field-kind request does not keep the queue for a keyboard that never opens.
    pub(crate) const fn finishes_now(self) -> bool { !matches!(self, Self::Editor) }
}

/// The route of `action` while a private visit is or is not open (Ruling 1330 A: a private
/// service only armed at Main does not count; the editor passes `quickplay::private_visit_open`).
pub(crate) fn route(action: u8, visit_open: bool) -> Route {
    if visit_open && action != Action::InternalOnline as u8 { return Route::Owned; }
    Route::Editor
}

/// Ruling 1330 A: whether `action` first disarms the private service armed at Main (as B does):
/// Create Room, Join Room and an IP room's submit always; sign-in, sign-out, region, room and
/// its code when the page shows the selected service's own settings. The rest acts at once.
pub(crate) fn disarms(action: u8, shows_selected: bool) -> bool {
    const ROOMS: [Action; 5] = [Action::CodeCreate, Action::CodeJoin, Action::IpCreate, Action::IpJoin, Action::Submit];
    const OWN: [Action; 6] = [Action::SignIn, Action::SignOut, Action::RegionNext, Action::RegionPrev, Action::RoomPrivacy, Action::LobbyCode];
    ROOMS.iter().any(|a| *a as u8 == action) || (shows_selected && OWN.iter().any(|a| *a as u8 == action))
}
#[cfg(test)]
mod tests {
    use super::*;

    /// A private visit owns the editor: every menu request is dropped and finished at once,
    /// so a keyboard row does not keep the page; the switch's InternalOnline still passes.
    #[test]
    fn a_private_owner_drops_menu_requests_and_frees_the_page() {
        let q = FormRequests::new();
        for action in [Action::Email, Action::LobbyCode, Action::SignIn, Action::ConnectBy] {
            assert!(q.post(7, action));
            let (generation, taken) = q.take_next(false, false, true).unwrap();
            let routed = route(taken, true);
            assert_eq!(routed, Route::Owned);
            if routed.finishes_now() { q.finished(generation); }
            let _ = q.keyboard_owns_input(0);
            assert!(!q.keyboard_owns_input(0), "{action:?}");
        }
        assert_eq!(route(Action::InternalOnline as u8, true), Route::Editor);
        assert_eq!(route(Action::Email as u8, false), Route::Editor);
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

    const KINDS: [Action; 26] = [
        Action::ConnectBy, Action::RoomTypeNext, Action::RoomTypePrev, Action::Volunteer, Action::IpCreate,
        Action::IpJoin, Action::Address, Action::Port, Action::Password, Action::Submit, Action::CodeCreate,
        Action::CodeJoin, Action::Settings, Action::Service, Action::SignInVia, Action::SignIn, Action::SignOut,
        Action::Email, Action::AccountPassword, Action::RegionNext, Action::RegionPrev, Action::RoomPrivacy,
        Action::LobbyCode, Action::Browse, Action::InternalOnline, Action::NextService,
    ];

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

    /// Join Room by code opens the code keypad: the request keeps the page's input until the
    /// applet returns and the button is released; Create Room and the value rows do not.
    #[test]
    fn the_code_keypad_keeps_ownership_until_the_keyboard_button_is_released() {
        assert!(Page::Main.has_keyboard());
        let q = FormRequests::new();
        for action in [Action::CodeCreate, Action::CodeJoin, Action::Volunteer, Action::ConnectBy] {
            assert!(q.post(7, action));
            assert_eq!(q.take(), Some((7, action as u8)));
            assert_eq!(q.keyboard_owns_input(1), action == Action::CodeJoin);
            if action == Action::CodeJoin {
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
    fn sign_in_and_out_take_no_keyboard() {
        let requests = FormRequests::new();
        for action in [Action::SignIn, Action::SignOut, Action::Browse, Action::RegionNext, Action::RoomPrivacy] {
            assert!(requests.post(1, action));
            assert_eq!(requests.take(), Some((1, action as u8)));
            assert!(!requests.keyboard_owns_input(0));
        }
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
    fn every_keyboard_page_keeps_the_applet_and_release_edges() {
        let requests = FormRequests::new();
        for (page, field) in [(Page::Ip, Action::Port), (Page::Ip, Action::Address), (Page::Settings, Action::AccountPassword),
                              (Page::Settings, Action::LobbyCode), (Page::Main, Action::CodeJoin)] {
            assert!(requests.post(4, field));
            assert_eq!(requests.take(), Some((4, field as u8)));
            assert!(page.has_keyboard() && requests.keyboard_owns_input(2));
            requests.finished(4);
            assert!(page.has_keyboard() && requests.keyboard_owns_input(2));
            assert!(requests.keyboard_owns_input(0));
            assert!(!requests.keyboard_owns_input(1));
        }
        for page in [Page::Native, Page::Button, Page::Picker, Page::Returning, Page::Departing] {
            assert!(!page.has_keyboard());
        }
    }

    #[test]
    fn backspacing_and_dismissing_cannot_navigate_the_form_beneath_the_keyboard() {
        let requests = FormRequests::new();
        for field in [Action::Address, Action::Port, Action::Password, Action::Email, Action::AccountPassword, Action::LobbyCode, Action::CodeJoin] {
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
        for action in [Action::IpCreate, Action::IpJoin, Action::Submit, Action::SignIn, Action::RoomTypeNext, Action::RoomTypePrev] {
            assert!(requests.post(7, action));
            assert!(!requests.keyboard_owns_input(1));
            assert_eq!(requests.take(), Some((7, action as u8)));
        }
    }

    /// Ruling 1330 A: with a private service armed at Main (no visit open) every panel request
    /// reaches the editor; rooms and changes to the armed service's own account, region or room
    /// disarm it first, the rest acts at once.
    #[test]
    fn an_armed_service_leaves_the_panel_working() {
        for action in KINDS { assert_eq!(route(action as u8, false), Route::Editor, "{action:?}"); }
        for action in [Action::CodeCreate, Action::CodeJoin, Action::IpCreate, Action::IpJoin, Action::Submit] {
            assert!(disarms(action as u8, false) && disarms(action as u8, true), "{action:?}");
        }
        for action in [Action::SignIn, Action::SignOut, Action::RegionNext, Action::RegionPrev, Action::RoomPrivacy, Action::LobbyCode] {
            assert!(disarms(action as u8, true) && !disarms(action as u8, false), "{action:?}");
        }
        for action in [Action::ConnectBy, Action::Volunteer, Action::Settings, Action::Service, Action::Browse, Action::RoomTypeNext, Action::Email] {
            assert!(!disarms(action as u8, true), "{action:?}");
        }
    }

    /// The panel states map to the model's pages and back.
    #[test]
    fn panel_pages_are_the_models_pages() {
        use crate::menu_model::Page as M;
        for page in [M::Main, M::Ip, M::Settings, M::Picker] { assert_eq!(Page::of(page).menu(), Some(page)); }
        for page in [Page::Native, Page::Button, Page::Returning, Page::Departing] { assert_eq!(page.menu(), None); }
    }
}