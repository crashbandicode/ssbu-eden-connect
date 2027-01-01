//! A keyboard field keeps the same form request until the applet returns
//! and the controller that dismissed it is released.
pub(crate) mod main_online;
pub(crate) mod lobby_keys;

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::{Acquire, AcqRel, Relaxed, Release}};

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
    RegionNext, RegionPrev, RoomPrivacy, LobbyCode, Browse, RefreshNext, RefreshPrev,
    InternalOnline=41, NextService,
}

impl Action {
    /// The actions that open a keyboard: the request stays until the applet returns.
    pub(crate) fn opens_keyboard(self) -> bool { Self::KEYBOARD.contains(&self) }
    const KEYBOARD: [Self; 7] = [Self::Address, Self::Port, Self::Password, Self::Email, Self::AccountPassword, Self::LobbyCode, Self::CodeJoin];
}
const APPLET: u64 = 1 << 8;
const RELEASE: u64 = 1 << 9;

pub(crate) struct FormRequests(AtomicU64);
impl FormRequests {
    pub(crate) const fn new() -> Self { Self(AtomicU64::new(0)) }

    pub(crate) fn post(&self, visit: u32, action: Action) -> bool {
        self.put(visit, action as u8, action.opens_keyboard())
    }

    /// A switch keeps the same Settings page. Sign Out may still be queued while the
    /// editor is parking; only carry that exact press, never a stale form or switch id.
    pub(crate) fn switch_form(&self, form: &AtomicU32) {
        let old = form.fetch_add(1, AcqRel);
        let sign_out = |visit| (u64::from(visit) << 32) | Action::SignOut as u64;
        let _ = self.0.compare_exchange(sign_out(old), sign_out(old.wrapping_add(1)), AcqRel, Relaxed);
    }

    /// A request that was taken and had to wait: posted once more, for the form of now.
    pub(crate) fn post_again(&self, visit: u32, action: u8) -> bool {
        self.put(visit, action, Action::KEYBOARD.iter().any(|a| *a as u8 == action))
    }

    fn put(&self, visit: u32, action: u8, keyboard: bool) -> bool {
        let word = (u64::from(visit) << 32) | if keyboard { APPLET } else { 0 } | u64::from(action);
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

/// Who holds native Online and the title's save while the panel asks for something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hold {
    /// No private service is in charge.
    Free,
    /// A private service is armed at Main: admitted or not, nobody entered Online with it. Its
    /// save view is attached; that alone is no visit.
    Armed,
    /// A switch runs, or the chosen service is still opening. Bound by the switch limit.
    Opening,
    /// The player came back from Online and the visit is whole at Main: Online would take it again.
    Back,
    /// Inside Online, or a visit still being taken down, or an interrupted start.
    Visit,
}

/// What `Hold` is read from (`quickplay::hold`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Facts {
    /// The start found a private save that was not given back.
    pub(crate) interrupted: bool,
    /// A private visit is being taken down; a recorded Back alone is not that.
    pub(crate) retiring: bool,
    /// The game entered Online with the private service.
    pub(crate) entered: bool,
    /// That visit is back at Main and still whole.
    pub(crate) back: bool,
    /// A switch is queued, working or opening.
    pub(crate) switching: bool,
    /// A private service is selected at Main.
    pub(crate) armed: bool,
    /// The title's working save is not, or not yet, the player's own.
    pub(crate) save_view: bool,
}

impl Hold {
    pub(crate) const fn of(f: Facts) -> Self {
        if f.interrupted || f.retiring { return Self::Visit; }
        // A switch starts at Main only and Online stays closed until it ends. Its park still
        // holds the old visit for a while.
        if f.switching { return Self::Opening; }
        if f.entered { return if f.back { Self::Back } else { Self::Visit }; }
        if f.armed || f.save_view { Self::Armed } else { Self::Free }
    }
}

/// Where the editor sends a request it took from the queue (after the stale-generation check).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// A private visit owns the editor through its terminal cleanup: nothing changes and the
    /// player reads why.
    Refused,
    /// At once.
    Act,
    /// The armed service is disarmed first, as B does, then at once.
    Disarm,
    /// Kept until `after` lets it act.
    Later,
}

/// The route of `action`. `shows_selected`: the page shows the selected service's own settings.
pub(crate) fn route(action: u8, hold: Hold, shows_selected: bool) -> Route {
    if action == Action::InternalOnline as u8 { return Route::Act; }
    match hold {
        Hold::Visit => Route::Refused,
        _ if !disarms(action, shows_selected) => Route::Act,
        Hold::Free => Route::Act,
        Hold::Armed if action != Action::SignOut as u8 => Route::Disarm,
        _ => Route::Later,
    }
}

/// The next step of a request that waits (`Route::Later`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum After { Wait, Park, Act, Refuse }

/// Sign Out parks the visit, as picking another service does, so that the visit has left its
/// relay and given the save back before its sign-in ends. A visit the player entered cannot be
/// disarmed, so everything that ends it parks it.
pub(crate) fn after(action: u8, hold: Hold) -> After {
    match hold {
        Hold::Visit => After::Refuse,
        Hold::Opening => After::Wait,
        Hold::Free => After::Act,
        Hold::Back => After::Park,
        Hold::Armed => if action == Action::SignOut as u8 { After::Park } else { After::Act },
    }
}

/// Whether `action` ends the private visit at Main before it acts: every room (it goes into
/// Local Wireless, which must find the player's own save), and sign-in, sign-out, region, room
/// and its code when the page shows the selected service's own settings. The rest acts at once.
pub(crate) fn disarms(action: u8, shows_selected: bool) -> bool {
    const ROOMS: [Action; 6] = [Action::CodeCreate, Action::CodeJoin, Action::IpCreate, Action::IpJoin, Action::Submit, Action::Browse];
    const OWN: [Action; 6] = [Action::SignIn, Action::SignOut, Action::RegionNext, Action::RegionPrev, Action::RoomPrivacy, Action::LobbyCode];
    ROOMS.iter().any(|a| *a as u8 == action) || (shows_selected && OWN.iter().any(|a| *a as u8 == action))
}

/// The editor's answer to a request that opens a page. The panel stays where it is until then,
/// so it never shows a page the editor does not serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Answer {
    Waiting,
    Opened,
    Refused,
    /// The form was renewed meanwhile: ask again.
    Stale,
}

pub(crate) struct PageAnswer(AtomicU64);
impl PageAnswer {
    pub(crate) const fn new() -> Self { Self(AtomicU64::new(0)) }
    /// The panel, before it posts a request that opens a page.
    pub(crate) fn ask(&self) { self.0.store(0, Release); }
    /// The editor.
    pub(crate) fn answer(&self, form: u32, answer: Answer) { self.0.store(u64::from(form) << 32 | answer as u64, Release); }
    /// The panel: the answer to the request it posted under `asked`; `form` is the form now.
    pub(crate) fn read(&self, asked: u32, form: u32) -> Answer {
        let word = self.0.load(Acquire);
        if (word >> 32) as u32 == asked {
            for answer in [Answer::Opened, Answer::Refused, Answer::Stale] {
                if word as u8 == answer as u8 { return answer; }
            }
        }
        if asked == form { Answer::Waiting } else { Answer::Stale }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    /// Admitted at Main, as ssc-signout-live read it: visit=admitted, park=none, nobody entered
    /// Online, and the private save view attached.
    const ADMITTED: Facts = Facts { armed: true, save_view: true, interrupted: false, retiring: false, entered: false, back: false, switching: false };

    /// A real visit refuses every menu request and finishes it at once, so a keyboard row does
    /// not keep the page; the switch's InternalOnline still passes.
    #[test]
    fn a_visit_refuses_menu_requests_and_frees_the_page() {
        for facts in [
            Facts { entered: true, ..ADMITTED },
            Facts { retiring: true, ..ADMITTED },
            Facts { retiring: true, entered: true, back: true, ..ADMITTED },
            Facts { interrupted: true, ..Facts::default() },
        ] {
            assert_eq!(Hold::of(facts), Hold::Visit, "{facts:?}");
        }
        for action in KINDS.into_iter().filter(|a| *a != Action::InternalOnline) {
            for shows in [false, true] { assert_eq!(route(action as u8, Hold::Visit, shows), Route::Refused, "{action:?}"); }
            assert_eq!(after(action as u8, Hold::Visit), After::Refuse, "{action:?}");
        }
        for hold in [Hold::Free, Hold::Armed, Hold::Opening, Hold::Back, Hold::Visit] {
            assert_eq!(route(Action::InternalOnline as u8, hold, true), Route::Act);
        }
        let q = FormRequests::new();
        for action in [Action::Email, Action::LobbyCode, Action::SignIn, Action::ConnectBy] {
            assert!(q.post(7, action));
            let (generation, _) = q.take_next(false, false, true).unwrap();
            q.finished(generation);
            let _ = q.keyboard_owns_input(0);
            assert!(!q.keyboard_owns_input(0), "{action:?}");
        }
    }

    /// The fault read live: with OpenSmash admitted at Main every row of Online Settings was
    /// dropped, because its save view was attached. Nothing is refused there.
    #[test]
    fn an_admitted_service_at_main_refuses_nothing() {
        assert_eq!(Hold::of(ADMITTED), Hold::Armed);
        // Disarmed, the save on its way back.
        assert_eq!(Hold::of(Facts { armed: false, ..ADMITTED }), Hold::Armed);
        assert_eq!(Hold::of(Facts { switching: true, ..ADMITTED }), Hold::Opening);
        // Its park: the old visit still owns native, and its entry has ended.
        assert_eq!(Hold::of(Facts { switching: true, entered: true, armed: false, ..ADMITTED }), Hold::Opening);
        // Back from Online, the visit whole.
        assert_eq!(Hold::of(Facts { entered: true, back: true, ..ADMITTED }), Hold::Back);
        assert_eq!(Hold::of(Facts::default()), Hold::Free);
        for hold in [Hold::Free, Hold::Armed, Hold::Opening, Hold::Back] {
            for action in KINDS {
                for shows in [false, true] {
                    let routed = route(action as u8, hold, shows);
                    assert_ne!(routed, Route::Refused, "{hold:?} {action:?}");
                    // Opening the page and the rows that touch no visit have nothing to end.
                    if matches!(action, Action::Settings | Action::Service | Action::SignInVia | Action::Email | Action::ConnectBy) {
                        assert_eq!(routed, Route::Act, "{hold:?} {action:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn review_kept_an_accepted_sign_out_survives_the_park_of_an_open_page() {
        let q = FormRequests::new();
        let form = AtomicU32::new(8);
        assert!(q.post(8, Action::SignOut));
        assert_eq!(q.take_next(true, false, true), None, "save is returning");
        q.switch_form(&form);
        assert_eq!(form.load(Acquire), 9);
        assert_eq!(q.take_next(false, false, true), Some((9, Action::SignOut as u8)));
        assert_eq!(q.take(), None, "exactly once");
        for (old, action) in [(8, Action::SignOut), (10, Action::NextService)] {
            assert!(q.post(old, action));
            q.switch_form(&form);
            assert_eq!(q.take(), Some((old, action as u8)), "no revival after Back or retagging an L3 request");
        }
    }

    /// Sign Out of the selected service parks its visit first and acts once nothing is in charge;
    /// the other service's Sign Out, and one with nothing in charge, act at once.
    #[test]
    fn sign_out_parks_the_visit_first() {
        let out = Action::SignOut as u8;
        for hold in [Hold::Armed, Hold::Opening, Hold::Back] {
            assert_eq!(route(out, hold, true), Route::Later, "{hold:?}");
            assert_eq!(route(out, hold, false), Route::Act, "{hold:?}");
        }
        assert_eq!(route(out, Hold::Free, true), Route::Act);
        assert_eq!([Hold::Opening, Hold::Armed, Hold::Back, Hold::Free, Hold::Visit].map(|hold| after(out, hold)),
            [After::Wait, After::Park, After::Park, After::Act, After::Refuse]);
    }

    /// Anything else that ends the visit: disarmed as B does while armed, parked once the player
    /// had entered (B cannot disarm that one), and not in the middle of a switch, whose end
    /// renews the form and would lose it.
    #[test]
    fn a_change_or_a_room_ends_the_visit_first() {
        for action in [Action::RegionNext, Action::RoomPrivacy, Action::LobbyCode, Action::CodeCreate, Action::Submit, Action::Browse] {
            assert_eq!(route(action as u8, Hold::Free, true), Route::Act, "{action:?}");
            assert_eq!(route(action as u8, Hold::Armed, true), Route::Disarm, "{action:?}");
            for hold in [Hold::Opening, Hold::Back] { assert_eq!(route(action as u8, hold, true), Route::Later, "{action:?}"); }
            assert_eq!([Hold::Opening, Hold::Armed, Hold::Back, Hold::Free].map(|hold| after(action as u8, hold)),
                [After::Wait, After::Act, After::Park, After::Act], "{action:?}");
        }
    }

    /// Browse Rooms goes into Local Wireless like every room: never with a private save attached,
    /// whichever service the page shows.
    #[test]
    fn browse_rooms_gives_the_save_back_first() {
        for shows in [false, true] { assert_eq!(route(Action::Browse as u8, Hold::Armed, shows), Route::Disarm); }
    }

    /// A request that waited keeps the page's input again, as it did when it was first posted.
    #[test]
    fn a_request_that_waited_is_posted_as_it_was() {
        for action in KINDS {
            let (first, again) = (FormRequests::new(), FormRequests::new());
            assert!(first.post(8, action) && again.post_again(8, action as u8));
            assert_eq!(again.keyboard_owns_input(1), first.keyboard_owns_input(1), "{action:?}");
            assert!(!again.post_again(8, action as u8), "one at a time");
            assert_eq!(again.take(), first.take());
        }
    }

    /// The panel turns to a page only on the editor's answer to that very request.
    #[test]
    fn a_page_opens_only_on_the_editors_answer() {
        let pages = PageAnswer::new();
        pages.ask();
        assert_eq!(pages.read(7, 7), Answer::Waiting, "queued is not accepted");
        pages.answer(7, Answer::Refused);
        assert_eq!(pages.read(7, 7), Answer::Refused);
        pages.ask();
        assert_eq!(pages.read(7, 7), Answer::Waiting, "an old answer is not this one's");
        pages.answer(7, Answer::Opened);
        assert_eq!(pages.read(7, 7), Answer::Opened);
        // A renewal keeps the page the editor opened (`service`), so the answer stands.
        assert_eq!(pages.read(7, 8), Answer::Opened);
        // The form was renewed before the editor got to it: ask again, do not wait for ever.
        pages.ask();
        assert_eq!(pages.read(8, 9), Answer::Stale);
        pages.answer(9, Answer::Stale);
        assert_eq!(pages.read(9, 9), Answer::Stale);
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

    const KINDS: [Action; 28] = [
        Action::ConnectBy, Action::RoomTypeNext, Action::RoomTypePrev, Action::Volunteer, Action::IpCreate,
        Action::IpJoin, Action::Address, Action::Port, Action::Password, Action::Submit, Action::CodeCreate,
        Action::CodeJoin, Action::Settings, Action::Service, Action::SignInVia, Action::SignIn, Action::SignOut,
        Action::Email, Action::AccountPassword, Action::RegionNext, Action::RegionPrev, Action::RoomPrivacy,
        Action::LobbyCode, Action::Browse, Action::InternalOnline, Action::NextService,
        Action::RefreshNext, Action::RefreshPrev,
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

    /// What ends the visit first, and what acts at once.
    #[test]
    fn rooms_and_the_services_own_settings_end_the_visit_first() {
        for action in [Action::CodeCreate, Action::CodeJoin, Action::IpCreate, Action::IpJoin, Action::Submit] {
            assert!(disarms(action as u8, false) && disarms(action as u8, true), "{action:?}");
        }
        for action in [Action::SignIn, Action::SignOut, Action::RegionNext, Action::RegionPrev, Action::RoomPrivacy, Action::LobbyCode] {
            assert!(disarms(action as u8, true) && !disarms(action as u8, false), "{action:?}");
        }
        for action in [Action::ConnectBy, Action::Volunteer, Action::Settings, Action::Service, Action::RoomTypeNext, Action::Email, Action::RefreshNext, Action::RefreshPrev] {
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