//! The frame posts a button decision. The room worker owns the form and calls
//! the same dispatch function as the command file. Only the applet thread waits.
mod solo;
use crate::{account::{Account, erase, valid_email}, proxy::Profile};
use crate::model::RoomSeats;
use super::keyboard::{self, Field, KeyboardResult};
use crate::form_state::Outcome;
use super::{model::Command, room_status, last_session};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use crate::helper::{Helper, Poll};

pub(super) use crate::form_input::Action;
use crate::game_integration::smash::new_code_input::NEW_CODE;
pub(super) static REQUEST: crate::form_input::FormRequests = crate::form_input::FormRequests::new();
/// The editor's answers to the requests that open a page (`ask_page`).
static PAGES: crate::form_input::PageAnswer = crate::form_input::PageAnswer::new();
static VISIT: AtomicU32 = AtomicU32::new(1);
// The worker owns the fields and password. Only a form generation crosses
// the frame boundary. A stock dashboard decision never arms this handoff.
static SUBMITTED: AtomicU32 = AtomicU32::new(0);
static DEPARTING: AtomicU32 = AtomicU32::new(0);
/// The generation whose handoff joins a room by code; zero when the last handoff was another
/// entry. The frame shows "Searching for room" for it (`searching`).
static CODE_JOIN: AtomicU32 = AtomicU32::new(0);
static AWAIT_DECISION: AtomicU32 = AtomicU32::new(0);
static ADMITTING: AtomicU64 = AtomicU64::new(0);
static ENTERED: AtomicU64 = AtomicU64::new(0);

pub(super) fn take_native_entry() -> bool {
    // Every room goes into Local Wireless: not before the title has the player's own save back.
    if super::quickplay::save_view::busy() { return false; }
    let generation = VISIT.load(Ordering::Acquire);
    if generation == 0 || SUBMITTED.compare_exchange(generation, 0, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return false;
    }
    DEPARTING.store(generation, Ordering::Release);
    true
}

pub(super) fn command_pending() -> bool {
    AWAIT_DECISION.load(Ordering::Acquire) != 0
}

pub(super) fn pending_transition() -> bool {
    command_pending() || DEPARTING.load(Ordering::Acquire) != 0
}

pub(super) fn deliberate_stock_entry() {
    let generation = VISIT.load(Ordering::Acquire);
    if AWAIT_DECISION.compare_exchange(generation, 0, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        DEPARTING.store(generation, Ordering::Release);
    }
}

pub(super) fn awaiting_admission(visit: std::num::NonZeroU64) -> bool {
    ADMITTING.load(Ordering::Acquire) == visit.get()
}

/// Frame: a join by code has left the main menu, or its parent waits for the search.
pub(super) fn searching(visit: Option<std::num::NonZeroU64>) -> bool {
    crate::dashboard_layout::search::searching(CODE_JOIN.load(Ordering::Acquire), VISIT.load(Ordering::Acquire),
        DEPARTING.load(Ordering::Acquire), visit.is_some_and(awaiting_admission), super::local_scene::main_menu())
}

/// A visit that takes a kept room waits for it (`parked`).
pub(super) fn hold_native(visit: std::num::NonZeroU64) { ADMITTING.store(visit.get(), Ordering::Release); }

/// An entry of the panel that comes to nothing goes back to the panel.
pub(super) static BACK: crate::turn_back::TurnBack = crate::turn_back::TurnBack::new();

pub(super) fn release_native() {
    // The held parent goes on: a search by code can no longer be cancelled from it.
    crate::p2p::cancel::CANCEL.disarm();
    BACK.release();
    ADMITTING.store(0, Ordering::Release);
}

/// Worker: no room for the held parent. An entry of the panel leaves for the main menu once the
/// attempt is closed (`Editor::turn_back`); any other goes on.
pub(super) fn refuse_native() {
    if BACK.refuse() { crate::p2p::cancel::CANCEL.disarm(); } else { release_native(); }
}

pub(super) fn entered_local(visit: std::num::NonZeroU64) {
    let generation = DEPARTING.swap(0, Ordering::AcqRel);
    if generation != 0 && generation == VISIT.load(Ordering::Acquire) {
        BACK.hold(visit.get());
        ADMITTING.store(visit.get(), Ordering::Release);
        ENTERED.store(visit.get(), Ordering::Release);
    }
}

pub(super) fn form_generation() -> u32 { VISIT.load(Ordering::Acquire) }

/// The panel left its page (B, or the panel closed): the next pass forgets the page. A close
/// that only renews the form generation (a service switch, Ruling 1330 B) keeps it.
static LEAVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) fn leave_page() {
    LEAVE.store(true, Ordering::Release);
    BACK.page_left();
    close();
}

pub(super) fn close() { close_form(false); }
pub(super) fn switched() { close_form(true); }
fn close_form(keep_page: bool) {
    super::quickplay::revoke();
    if keep_page { REQUEST.switch_form(&VISIT); }
    else { VISIT.fetch_add(1, Ordering::AcqRel); }
    AWAIT_DECISION.store(0, Ordering::Release);
    release_native();
    SUBMITTED.store(0, Ordering::Release);
    DEPARTING.store(0, Ordering::Release);
    ENTERED.store(0, Ordering::Release);
}
pub(super) fn request(action: Action) -> bool {
    let visit = VISIT.load(Ordering::Acquire);
    REQUEST.post(visit, action)
}

/// Frame: asks for a page. The form it was asked under, for `page_answer`; None: not posted.
pub(super) fn ask_page(action: Action) -> Option<u32> {
    PAGES.ask();
    let form = VISIT.load(Ordering::Acquire);
    REQUEST.post(form, action).then_some(form)
}
pub(super) fn page_answer(asked: u32) -> crate::form_input::Answer { PAGES.read(asked, VISIT.load(Ordering::Acquire)) }

/// What the panel draws: the menu model's view and the font's glyphs. Published by the editor,
/// read by the frame hook with `try_lock`.
#[derive(Clone, Copy)]
pub(super) struct Labels {
    pub view: crate::menu_model::View,
    pub glyphs: crate::menu_model::Glyphs,
}
static LABELS: Mutex<Option<Labels>> = Mutex::new(None);
pub(super) fn prepare_labels() { drop(LABELS.lock().unwrap()); }
pub(super) fn labels() -> Option<Labels> {
    // The pad can change under an open page: the row names the button of the one in use.
    LABELS.try_lock().ok().and_then(|v| *v).map(|mut labels| { labels.view.gamecube = NEW_CODE.gamecube(); labels })
}

/// The page the editor serves (the panel's `Page` without its own states).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Form { #[default] None, Main, Ip, Settings }

/// The menu's own values, from the settings file once and saved on every change.
#[derive(Clone, Copy, Default)]
struct Menu {
    connect: crate::menu_model::ConnectBy,
    room_type: crate::menu_model::RoomType,
    ip_form: crate::menu_model::IpForm,
    service: crate::menu_model::Service,
    via: crate::menu_model::SignInVia,
}
/// A request that waits for the end of the visit in charge (`Route::Later`), with the service it
/// was made for.
#[derive(Clone, Copy)]
struct Waiting { action: u8, service: crate::menu_model::Service }
pub(super) struct Editor {
    visit: u32,
    submitted: bool,
    hosting: bool,
    private:bool,
    /// The Room by code page: `Some(true)` creates a room, `Some(false)` joins with `password`.
    code: Option<bool>,
    official: Option<crate::relay::official::Choice>,
    profile: Profile,
    /// The main-menu sign-in this editor started, and whether it is Pando's (Ruling 1307 B2).
    menu_signin: Option<(crate::https::Visit, bool)>,
    form: Form,
    menu: Menu,
    settings_loaded: bool,
    /// Join Room by code: a confirmed code joins at once.
    join_after_code: bool,
    /// The picker's stamp (`menu_view::stamp`) at the last publication.
    picker_stamp: u64,
    account_initialized: bool,
    pub(super) trial: super::https_probe::Trial,
    online: Option<super::quickplay::Entry>,
    preparing_region: Option<u32>,
    switching: Option<super::quickplay::switch::Change>,
    waiting: Option<Waiting>,
    // Set when a switch failed after retiring its old owner; cleared once
    // the route's service owns the transport registry again.
    unowned: Option<(u32, super::quickplay::BoundService)>,
    solo: Option<crate::relay::quickplay::solo::SoloSelection>,
    lobby_editor: Option<solo::Draft>,
    account: Account,
    account_note: &'static str,
    /// Why the last join came to nothing. The panel shows it while `BACK` says so; what the
    /// service writes meanwhile goes to the message under it.
    reason: &'static str,
    ip: Option<Ipv4Addr>,
    port: u16,
    seats: RoomSeats,
    password: String,
    /// The room code of the last join while it is under way or came to nothing: the keyboard of
    /// the next one starts with it. In memory only.
    tried: String,
    pending: Option<(u32, Field)>,
    keyboard: Helper<(Field, String), KeyboardResult>,
}
fn show((field, initial): (Field, String)) -> KeyboardResult { keyboard::show_native(field, &initial) }
fn label<const N:usize>(value: &str) -> [u8; N] {
    let mut output = [0;N];
    if value.len() < N { output[..value.len()].copy_from_slice(value.as_bytes()); }
    output
}
/// The chosen service did not open, with this message: its own words, if it gave any for it, come
/// up in the panel for a player who asked for it.
fn turned_away(message: &str) {
    use crate::{menu_model::Service, service_notice as notice};
    let Some(service) = super::menu_view::selected().and_then(notice::service_of) else { return };
    let said = match service {
        Service::Pando => message == crate::relay::quickplay::pando::text::NOT_ALLOWED,
        Service::OpenSmash => !notice::get(service).is_empty(),
    };
    notice::POPUP.ended(service, said);
}
/// The route is `service`'s: its visit is the one in charge, whatever is chosen since.
fn in_charge(service: crate::menu_model::Service) -> bool {
    super::quickplay::route_service().and_then(crate::service_notice::service_of) == Some(service)
}
impl Editor {
    pub(super) fn new() -> Self {
        Self {visit:0,submitted:false,hosting:false,menu_signin:None,private:false,code:None,official:None,profile:Profile::Eden,
            form:Form::None,menu:Menu::default(),settings_loaded:false,join_after_code:false,picker_stamp:0,
            trial:Default::default(),online:None,preparing_region:None,switching:None,waiting:None,unowned:None,solo:None,lobby_editor:None,
            account:Account::default(),account_note:"Choose Sign in",account_initialized:false,reason:"",
            ip:None,port:24872,seats:RoomSeats::MAX,password:String::new(),tried:String::new(),pending:None,keyboard:Helper::new("eden-keyboard",None,show)}
    }

    fn initialize_account(&mut self) {
        if self.account_initialized || super::quickplay::fixture_override() {
            return;
        }
        self.account_initialized = true;
        if super::https_probe::clear_handoff().is_err() {
            super::event("emulator handoff cleanup failed");
        }
        const PATH: &std::ffi::CStr = c"sd:/ultimate/smash-switch-connect/account.txt";
        let loaded = super::entry_exists(PATH).and_then(|present| {
            if !present { return Ok(None); }
            Account::read(std::fs::File::open(PATH.to_str().unwrap())?).map(Some)
        });
        if let Ok(Some(account)) = loaded {
            self.account = account;
        }
    }
    fn publish(&mut self, message: &'static str) {
        super::log_status(message);
        self.set_labels(message);
    }
    /// The region row's value: the choice, with Auto's pick this boot.
    fn region_value(&self) -> &'static str {
        let Some(draft) = &self.lobby_editor else { return "Auto" };
        let label = match (draft.region_choice(), crate::net_state::TAPS.auto_shown()) {
            (None, _) => return "Configured internal endpoint",
            (Some(crate::relay::official::Choice::Auto), Some(pick)) => pick.row(),
            (Some(choice), _) => choice.label(),
        };
        label.strip_prefix("Region: ").unwrap_or(label)
    }
    fn set_labels(&mut self, message: &'static str) {
        use crate::menu_model::{Service, View};
        let pando = self.menu.service == Service::Pando;
        // Pando's short text is Pando's wherever it stands; else the page's own service.
        let speaks = if message == crate::relay::quickplay::pando::text::NOT_ALLOWED { Service::Pando } else { self.menu.service };
        // Ruling 1330 B: the sign-in state is service-select's status, not a store read.
        use crate::relay::quickplay::service::ServiceId;
        let (signed_in, account) = if pando {
            (super::menu_view::signed_in(ServiceId::Pando), super::https_probe::pando_account().name())
        } else {
            (super::menu_view::signed_in(ServiceId::OpenSmash), self.trial.name())
        };
        let mut view = View {
            connect: self.menu.connect, room_type: self.menu.room_type, volunteering: crate::p2p::volunteer::enabled(),
            refresh: NEW_CODE.choice(), gamecube: NEW_CODE.gamecube(),
            form: self.menu.ip_form, port: self.port, has_password: !self.password.is_empty(),
            service: self.menu.service, signed_in, via: self.menu.via, account: if signed_in { account } else { Default::default() },
            email_set: !pando && !self.account.email.is_empty(), account_password_set: !pando && !self.account.password.is_empty(),
            region: self.region_value(),
            private: self.lobby_editor.as_ref().is_some_and(|draft| draft.private),
            code_set: self.lobby_editor.as_ref().is_some_and(solo::Draft::has_code),
            message, reason: self.reason, notice: crate::service_notice::get(speaks), ..View::default()
        };
        let address = self.ip.map(|ip| ip.to_string()).unwrap_or_default();
        view.address = label(&address);
        super::menu_view::entries(&mut view);
        let password = self.lobby_editor.as_ref().filter(|_| self.form == Form::Settings).map_or_else(
            || crate::form_state::Facts::password(self.password.len()),
            |draft| crate::form_state::Facts { set: draft.has_code(), len: 0, valid: draft.has_code() });
        crate::form_state::FORM.fields(crate::form_state::Facts::host(self.ip), crate::form_state::Facts::port(self.port), password);
        *LABELS.lock().unwrap_or_else(|e|e.into_inner()) = Some(Labels { view, glyphs: super::menu_view::glyphs() });
    }
    fn edit(&mut self, field: Field) {
        let initial=match field {
            Field::Address => self.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            Field::Port => self.port.to_string(),
            Field::Code => self.tried.clone(),
            Field::Password | Field::AccountPassword | Field::Email => String::new(),
        };
        // The applet runs on the one keyboard helper: no thread starts or ends per field.
        if self.keyboard.post((field,initial)) {
            crate::form_state::FORM.keyboard_shown(field.typed());self.pending=Some((self.visit,field));
        } else {
            // restriction: KEYBOARD
            crate::form_state::FORM.keyboard(field.typed(),Outcome::Fail);REQUEST.finished(self.visit);self.publish("Keyboard unavailable");
        }
    }
    fn complete(&mut self) {
        let Some((visit,field))=self.pending else { return };
        let result=match self.keyboard.take() {
            Poll::Busy => return,
            Poll::Done(result) => Some(result),
            Poll::Idle | Poll::Lost => None,
        };
        self.pending=None;
        REQUEST.finished(visit);
        let Some(result)=result else {
            crate::form_state::FORM.keyboard(field.typed(), Outcome::Fail);
            // restriction: KEYBOARD
            self.publish("Keyboard unavailable");
            return;
        };
        match result {
            KeyboardResult::Confirmed(mut value) => {
                if visit != VISIT.load(Ordering::Acquire) {
                    erase(&mut value);
                    crate::form_state::FORM.keyboard(field.typed(), Outcome::Cancel);
                    return;
                }
                let message=match field {
                    // restriction: ENTRY-CHARSET
                    Field::Address if !field.typed().accepts(&value) => "Use digits and periods",
                    Field::Address => match value.parse() {
                        Ok(ip)=>{self.ip=Some(ip);""},
                        Err(_)=>"Enter an IPv4 address",
                    },
                    // restriction: ENTRY-CHARSET
                    Field::Port if !field.typed().accepts(&value) => "Use digits",
                    Field::Port => match value.parse::<std::num::NonZeroU16>() {
                        Ok(port)=>{self.port=port.get();""},
                        Err(_)=>"Enter a port from 1 to 65535",
                    },
                    // restriction: ENTRY-CHARSET
                    Field::Code if !field.typed().accepts(&value) => "Enter the 8-character room code",
                    Field::Code => {
                        erase(&mut self.password);
                        std::mem::swap(&mut self.password, &mut value);
                        ""
                    }
                    Field::Email => {
                        if valid_email(&value) {
                            erase(&mut self.account.email);
                            std::mem::swap(&mut self.account.email, &mut value);
                            self.account_note = "Local entry";
                            self.account_note
                        } else { "Check email address" }
                    }
                    Field::AccountPassword => {
                        erase(&mut self.account.password);
                        std::mem::swap(&mut self.account.password,&mut value);
                        self.account_note = "Local entry";
                        self.account_note
                    }
                    Field::Password => {
                        let settings = self.form == Form::Settings;
                        if let Some(draft) = self.lobby_editor.as_mut().filter(|_| settings) {
                            draft.replace_code(std::mem::take(&mut value));
                        } else {
                            erase(&mut self.password);
                            std::mem::swap(&mut self.password, &mut value);
                        }
                        ""
                    },
                };
                erase(&mut value);
                let stored = message.is_empty() || message == "Local entry";
                crate::form_state::FORM.keyboard(field.typed(), if stored {Outcome::Ok} else {Outcome::Rejected});
                // Values save themselves (Ruling 1315): the room's address and port, the lobby code.
                let message = match field {
                    Field::Address | Field::Port if stored && self.form == Form::Ip => { self.remember_room(); message }
                    Field::Password if stored && self.form == Form::Settings => self.save_lobby().unwrap_or(message),
                    _ => message,
                };
                self.publish(message);
                // Join Room by code: the confirmed code joins at once.
                if field == Field::Code && stored && std::mem::take(&mut self.join_after_code) { self.submit(visit); }
            }
            KeyboardResult::Cancelled => { self.join_after_code = false; crate::form_state::FORM.keyboard(field.typed(), Outcome::Cancel) }
            KeyboardResult::Failed(code) => {
                crate::form_state::FORM.keyboard(field.typed(), Outcome::Fail);
                if visit==VISIT.load(Ordering::Acquire) {
                    super::event(&format!("keyboard_error rc={code:#x}"));
                    // restriction: KEYBOARD
                    self.publish("Keyboard unavailable");
                }
            }
        }
    }
    fn open_quickplay(&mut self, generation: u32, first: bool) {
        use super::quickplay as qp;
        let result = (|| {
            if qp::interrupted_boot() { return Err("Previous private save has not retired"); }
            let bound = qp::preparing_service(u64::from(generation)).ok_or("Online selection closed")?;
            // A file row keeps no solo preferences, so an earlier service's selection is dropped
            // rather than left to fail the owner check below.
            if bound.service.is_file_row() { self.solo = None; }
            if first && bound.service.descriptor().solo_preferences {
                self.solo = crate::relay::quickplay::solo::SoloSelection::load(bound)
                    .map_err(|_| "Private save or OpenSmash configuration failed validation")?;
            }
            let lobby = self.solo.as_ref().map(|selection| {
                selection.for_owner(qp::preparing_service(u64::from(generation)))
            }).transpose()?;
            // Both Entry constructors can fail while preparing the private image.
            let log_open = |error: &std::io::Error| {
                super::event(&super::event_log::open_failed(error.kind(), error.raw_os_error()));
            };
            let open = match bound.service {
                // A file row opens as the mock does: its own host, port and code come from the boot
                // table (`ServiceId::endpoint`), so no solo code is passed for it.
                qp::ServiceId::Internal | qp::ServiceId::File1 | qp::ServiceId::File2
                    | qp::ServiceId::File3 | qp::ServiceId::File4 => qp::Entry::open(generation, |owner, current| {
                    if owner != bound { return Err(std::io::ErrorKind::Interrupted.into()); }
                    qp::opensmash(owner, current, lobby.map(|(_, code)| code.unwrap_or("smash")))
                }),
                // restriction: INTERNAL-ONLINE
                qp::ServiceId::EdenNso => {
                    return qp::Entry::open_companion(generation).inspect_err(log_open).map(Some)
                        .map_err(|_| "Eden NSO companion or private save unavailable");
                }
                qp::ServiceId::Nintendo => return Err("Private service selection closed"),
                // Pando's own route (P2): the open takes the routes its selection carried.
                qp::ServiceId::Pando => {
                    return qp::Entry::open_pando(generation).map(Some).map_err(|failure| {
                        super::event(failure.line());
                        failure.text()
                    });
                }
                qp::ServiceId::OpenSmash => {
                    let game = qp::regional_game_visit(generation).ok_or("Quickplay selection closed")?;
                    if first {
                        crate::relay::quickplay::private_image::visit::before_private_selection()
                            .map_err(|_| "Previous private save has not retired")?;
                    }
                    use crate::relay::quickplay::solo::Destination;
                    let (choice, code) = match lobby {
                        Some((Destination::Regional(choice), code)) => (choice, code),
                        None => (self.official.unwrap_or_default(), None),
                        _ => return Err("Quickplay selection closed"),
                    };
                    let Some(relay) = self.trial.prepare_native_region(game, choice, code, first)? else {
                        self.preparing_region = Some(generation);
                        return Ok(None);
                    };
                    qp::Entry::open(generation, |owner, _| {
                        if owner == bound { Ok(relay) } else { Err(std::io::ErrorKind::Interrupted.into()) }
                    })
                }
            };
            open.inspect_err(log_open).map(Some).map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => "Private save or OpenSmash configuration missing",
                std::io::ErrorKind::InvalidData => "Private save or OpenSmash configuration failed validation",
                _ => "Unable to open private save and OpenSmash service",
            })
        })();
        match result {
            Ok(Some(entry)) => {
                self.preparing_region = None;
                self.solo = None;
                self.online = Some(entry);
                self.publish("Opening private save");
            }
            Ok(None) if first => self.publish("Preparing OpenSmash sign-in"),
            Ok(None) => (),
            Err(message) => {
                use crate::relay::quickplay::service::switching::Cause;
                // A sign-in still waiting for its answer when the open ends
                // means the service did not answer in time.
                let waiting = self.preparing_region == Some(generation) && self.trial.signing_in();
                let ended = if message == "Sign-in ended" { self.trial.take_ended() } else { None };
                let cause = ended.or(Cause::of(message)).or(waiting.then_some(Cause::Unreachable));
                self.preparing_region = None;
                self.solo = None;
                self.trial.cancel_native_region(generation);
                qp::rejected(generation);
                let _ = self.open_failed(generation, true, cause, message);
                turned_away(message);
                super::socket_error_summary();
            }
        }
    }

    /// An open after an L3 failed. The switch already moved the route to the
    /// private service, so return it to Nintendo and leave the cause on the
    /// banner. An open that was not part of a switch keeps its route.
    fn open_failed(
        &mut self, generation: u32, direct: bool,
        cause: Option<crate::relay::quickplay::service::switching::Cause>, message: &'static str,
    ) -> bool {
        use super::quickplay::switch;
        // Without a known cause the banner could not say why the route came
        // back, so that open stays where it is, as before.
        if let (None, Some(known)) = (&self.switching, cause) {
            if let Some(outcome) = switch::Change::fall_back(generation, known) {
                if let switch::Fallback::Started(change) = outcome { self.switching = Some(change); }
                self.publish(message);
                return true;
            }
        }
        if !switch::failed_open(generation, direct) { return false; }
        match cause {
            Some(cause) => switch::set_cause(cause),
            None => {
                // No known cause: the banner says "Switch failed".
                crate::net_state::TAPS.cause(None);
                switch::clear_cause();
            }
        }
        self.publish(message);
        true
    }

    /// The menu's values from the settings file, once (an unreadable file gives the defaults).
    fn load_settings(&mut self) {
        if self.settings_loaded { return; }
        self.settings_loaded = true;
        super::https_probe::numbers::load();
        let last = last_session().unwrap_or_else(|_| crate::last_session::LastSession::parse(""));
        self.menu.connect = last.connect_by;
        self.menu.room_type = last.room_type;
        self.menu.service = last.settings_service;
        self.menu.via = last.sign_in_via;
        if last.volunteering { crate::p2p::volunteer::set(true); }
        NEW_CODE.choose(last.refresh_button);
    }

    /// Saves the menu's values in the settings file. A failed write keeps today's behaviour
    /// for this file: nothing is said and the value lives for this boot.
    fn save_settings(&self) {
        let menu = self.menu;
        let volunteering = crate::p2p::volunteer::enabled();
        super::remember(|last| {
            last.connect_by = menu.connect;
            last.room_type = menu.room_type;
            last.volunteering = volunteering;
            last.refresh_button = NEW_CODE.choice();
            last.settings_service = menu.service;
            last.sign_in_via = menu.via;
            // Earlier releases read the room's players from these.
            if menu.room_type != crate::menu_model::RoomType::OpenSmash {
                let profile = if menu.room_type == crate::menu_model::RoomType::YuzuRoom { Profile::OpenSmash } else { Profile::Eden };
                last.join_profile = profile;
                last.host_profile = profile;
            }
        });
    }

    /// The IP room's address and port, in the keys the room type has always used.
    fn remember_room(&self) {
        let (hosting, private, ip, port) = (self.hosting, self.private, self.ip, self.port);
        super::remember(|last| match (hosting, private) {
            (true, false) => last.host_port = port,
            (true, true) => last.private_port = port,
            (false, false) => if let Some(ip) = ip { last.join = Some(SocketAddrV4::new(ip, port)); },
            (false, true) => if let Some(ip) = ip { last.private_join = Some(SocketAddrV4::new(ip, port)); },
        });
    }

    /// Region, room and code in the service's own file. A failed save keeps today's message.
    fn save_lobby(&mut self) -> Option<&'static str> {
        let draft = self.lobby_editor.as_mut()?;
        draft.save_quiet().err()
    }

    /// The IP page for the room type, with the address and port it remembers.
    fn open_ip(&mut self, create: bool) {
        use crate::menu_model::{IpForm, RoomType};
        erase(&mut self.password);
        room_status::publish(room_status::Status::Idle);
        self.form = Form::Ip;
        self.official = None;
        self.code = None;
        self.menu.ip_form = if create { IpForm::Create } else { IpForm::Join };
        self.hosting = create;
        self.private = self.menu.room_type == RoomType::OpenSmash;
        self.profile = if self.menu.room_type == RoomType::Eden { Profile::Eden } else { Profile::OpenSmash };
        // Rooms made by IP hold eight (the design has no size row).
        self.seats = RoomSeats::MAX;
        let last = last_session().unwrap_or_else(|_| crate::last_session::LastSession::parse(""));
        let dest = if self.private { last.private_join } else { last.join };
        self.ip = if self.hosting { room_status::lan_address() } else { dest.map(|s| *s.ip()) };
        self.port = match (self.hosting, self.private) {
            (true, true) => last.private_port,
            (true, false) => last.host_port,
            (false, true) => dest.map_or(crate::relay::PORT, |s| s.port()),
            (false, false) => dest.map_or(crate::last_session::DEFAULT_PORT, |s| s.port()),
        };
        self.publish("");
    }

    /// Online Settings: on opening, on the selected service (Nintendo and others: the one last
    /// shown); read again (`opening` false) on the service it shows.
    fn open_settings(&mut self, opening: bool) {
        use crate::menu_model::Service;
        use crate::relay::quickplay::service::ServiceId;
        erase(&mut self.password);
        self.form = Form::Settings;
        self.official = None;
        self.code = None;
        match super::menu_view::selected() {
            _ if !opening => (),
            Some(ServiceId::OpenSmash) => self.menu.service = Service::OpenSmash,
            Some(ServiceId::Pando) => self.menu.service = Service::Pando,
            _ => (),
        }
        super::https_probe::set_pando_page(self.menu.service == Service::Pando);
        self.initialize_account();
        let service = if super::quickplay::fixture_override() { crate::relay::quickplay::service::ServiceId::Internal } else { ServiceId::OpenSmash };
        // As the Solo page before: a file row in charge keeps no OpenSmash room settings.
        let message = if super::quickplay::file_row_selected() { self.lobby_editor = None; "Private save not set up for this service" }
            else { match solo::Draft::open(service) {
            Ok((draft, status)) => { self.lobby_editor = Some(draft); status }
            Err(_) => { self.lobby_editor = None; "Quickplay selection closed" }
        } };
        self.publish(message);
    }

    /// Create, Join, Browse Rooms and a confirmed room code: the checks of each, then the
    /// stock Local Wireless entry carries the room.
    fn submit(&mut self, visit: u32) {
        if self.code.is_some() {
            if crate::p2p::code::normalise(&self.password).is_none() { self.publish("Enter the room code"); return; }
            self.code = Some(false);
        } else if self.official.is_some() {
            if let Err(message) = crate::relay::official::partition(&self.password, super::v3_lobby::enabled()) {
                self.publish(message); return;
            }
        } else if !self.hosting && self.ip.is_none() { self.publish("Enter an IPv4 address"); return; }
        room_status::publish(room_status::Status::Pending);
        self.submitted = true;
        self.hand_over(visit);
    }

    /// The panel may leave for the stock Local Wireless entry with this form.
    fn hand_over(&self, visit: u32) {
        CODE_JOIN.store(if self.code == Some(false) { visit } else { 0 }, Ordering::Release);
        SUBMITTED.store(visit, Ordering::Release);
    }

    /// Worker, once nothing of an entry's attempt is left: the panel says why it ended, and the
    /// parent leaves for the main menu. False: no entry waits for this.
    pub(super) fn turn_back(&mut self) -> bool {
        if !BACK.refused() { return false; }
        self.reason = room_status::failure();
        // An error the service reported during the attempt is still there after the reason.
        let message = LABELS.lock().unwrap_or_else(|e| e.into_inner()).map_or("", |labels| labels.view.message);
        self.set_labels(if crate::menu_model::needs_player(message) { message } else { "" });
        BACK.settle();
        true
    }

    /// A room by code: the editor's state for it (Create Room starts, Join Room types first).
    fn open_code(&mut self, create: bool) {
        erase(&mut self.password);
        room_status::publish(room_status::Status::Idle);
        self.form = Form::Main;
        self.official = None; self.private = false; self.hosting = false;
        self.profile = Profile::Eden;
        self.code = Some(create);
    }

    /// The page again when the picker's services or their sign-in states changed (service-select's
    /// atomics; Ruling 1330 B: no store read on a timer).
    fn refresh_page(&mut self) {
        let stamp = super::menu_view::stamp();
        if stamp == self.picker_stamp { return; }
        self.picker_stamp = stamp;
        if let Some(labels) = labels() {
            let message = labels.view.message;
            self.set_labels(message);
        }
    }

    /// Sign in from the Account page (Ruling 1307 B2): a visit of the page's own, and the job of
    /// the service the page shows. Its line and QR code are drawn on the side panel.
    fn start_menu_signin(&mut self) {
        use super::https_probe::{pando_account, pando_page, MENU};
        if self.menu_signin.is_some() || MENU.is_open() { return; }
        let pando = pando_page();
        let visit = MENU.open(super::dashboard::tick());
        let (running, message) = if pando {
            let mut account = pando_account();
            account.start_menu(visit);
            (account.signing_in(), account.message())
        } else {
            self.trial.start_menu(visit);
            (self.trial.signing_in(), self.trial.message())
        };
        if running { self.menu_signin = Some((visit, pando)); } else { MENU.close(visit); }
        self.publish(message);
    }

    /// The main-menu sign-in's job has ended: close its page and show the account. A sign-in
    /// that ended without an account and was not closed with B shows why it ended.
    fn finish_menu_signin(&mut self) {
        use super::https_probe::{pando_account, MENU};
        let Some((visit, pando)) = self.menu_signin else { return };
        let running = if pando { pando_account().signing_in() } else { self.trial.signing_in() };
        if running { return; }
        self.menu_signin = None;
        let closed = !MENU.holds(visit);
        MENU.close(visit);
        let (signed_in, status, ended) = if pando {
            let mut account = pando_account();
            (account.has_session(), account.account_status(), account.message())
        } else {
            (self.trial.has_session(), self.trial.account_status(), self.trial.message())
        };
        self.account_note = if signed_in || closed { status } else { ended };
        if self.form == Form::Settings { self.publish(self.account_note); }
    }

    /// A room, or a change to the armed service's own account, region or room, disarms it as B
    /// does (Ruling 1330 A); the choice stays and the next settled Main takes it up. Its entry
    /// ends here: found ended on a later pass, it would say that the service closed.
    #[inline(never)]
    fn disarm(&mut self) {
        super::quickplay::revoke();
        if let Some(entry) = self.online.take_if(|entry| super::quickplay::preparing_service(entry.owner()).is_none()) {
            let key = entry.owner();
            drop(entry);
            super::quickplay::teardown::retired(key);
        }
    }

    /// Sign Out on Online Settings, for the service its page showed.
    #[inline(never)]
    fn sign_out(&mut self, service: crate::menu_model::Service) {
        use crate::menu_model::Service;
        self.account_note = if service == Service::Pando {
            super::https_probe::pando_account().sign_out()
        } else {
            erase(&mut self.account.password);
            self.trial.sign_out()
        };
        // The chosen service has no account now: the tile says so, as after a pick of it.
        if super::menu_view::selected().and_then(crate::service_notice::service_of) == Some(service) {
            use crate::relay::quickplay::pando::text;
            super::quickplay::switch::note(if service == Service::Pando { text::SIGN_IN_FIRST } else { text::OPENSMASH_SIGN_IN_FIRST });
        }
        self.publish(self.account_note);
    }

    /// The request that waits (`Route::Later`): the visit in charge is parked, or its opening
    /// waited for, and then the request acts. An error ends the request; nothing was changed.
    #[inline(never)]
    fn after_visit(&mut self) -> Result<(), &'static str> {
        use crate::form_input::After;
        let Some(Waiting { action, service }) = self.waiting else { return Ok(()) };
        let sign_out = action == Action::SignOut as u8;
        let hold = super::quickplay::hold();
        // A pick made meanwhile put another service in charge: this one has left already.
        let gone = sign_out && hold == crate::form_input::Hold::Armed && !in_charge(service);
        match if gone { After::Act } else { crate::form_input::after(action, hold) } {
            After::Wait => (),
            After::Refuse => return Err(super::quickplay::refusal()),
            After::Park => self.switching = Some(super::quickplay::switch::Change::park()?),
            // The entry goes with its relay and its account jobs, and then the sign-in.
            _ if sign_out && !gone && self.online.is_some() => (),
            After::Act => {
                // A page's own request goes the usual way once more, under the form of now.
                if !sign_out && !REQUEST.post_again(VISIT.load(Ordering::Acquire), action) { return Ok(()); }
                self.waiting = None;
                if sign_out { self.sign_out(service); }
            }
        }
        Ok(())
    }

    /// True while a native Online visit forwards datagrams on this loop.
    pub(super) fn forwarding(&self) -> bool {
        self.online.as_ref().is_some_and(super::quickplay::Entry::forwarding)
    }

    pub(super) fn service(&mut self, scratch: &mut [u8], dispatch: impl FnOnce(Command<'_>,Profile)) {
        super::quickplay::save_view::settle();
        super::quickplay::save_view::seed();
        super::quickplay::repeat_notice();
        super::quickplay::pando::service(super::dashboard::tick());
        self.trial.service(scratch);
        super::https_probe::pando_account().service();
        self.load_settings();
        self.finish_menu_signin();
        self.refresh_page();
        if let Some(generation) = self.preparing_region { self.open_quickplay(generation, false); }
        if let Some(online) = &mut self.online {
            match online.service(scratch) {
                Ok(Some(service)) => {
                    super::log_status(service.log_banner());
                    self.set_labels(service.banner());
                }
                Ok(None) => (),
                Err(error) => {
                    super::event(&super::event_log::visit_closed(error.kind(), error.raw_os_error()));
                    crate::net_state::TAPS.closed(error.kind());
                    let key = online.owner();
                    let refusal = online.refusal();
                    let pando_open_failed = online.pando_open_failed();
                    self.online = None;
                    super::quickplay::teardown::retired(key);
                    let message = if pando_open_failed {
                        // Its publication did not finish: the Pando open failed.
                        crate::relay::quickplay::pando::text::OPEN_FAILED
                    } else if error.kind() == std::io::ErrorKind::InvalidData {
                        "Private online records could not be verified"
                    } else if let Some(reason) = refusal {
                        // The server answered the admission with a refusal: say which.
                        super::event(&format!("visit_declined reason={reason}"));
                        if reason == 8 && super::quickplay::on_opensmash() { super::https_probe::numbers::refused(true); }
                        crate::relay::official::refusal_message(reason, "OpenSmash Online closed")
                    } else { "OpenSmash Online closed" };
                    let cause = crate::relay::quickplay::service::switching::Cause::of(message);
                    turned_away(message);
                    if self.switching.is_none() && !self.open_failed(key as u32, false, cause, message)
                        && super::quickplay::switch::banner().is_none() {
                        // A visit that ended after its admission keeps its route.
                        super::quickplay::switch::note(message);
                        self.publish(message);
                    }
                }
            }
        }
        if super::https_probe::numbers::answer(true) == Some(true) { super::quickplay::try_opensmash_again(); }
        if let Some((id, old)) = self.unowned {
            if super::quickplay::switch::restore_owner(id, old) { self.unowned = None; }
        }
        if let Some(change) = &mut self.switching {
            let online = &self.online;
            match change.advance(|old| if let Some(entry) = online { entry.depart(old) }) {
                Ok(None) => return,
                Ok(Some(id)) => {
                    self.switching = None;
                    if id != super::quickplay::ServiceId::Nintendo {
                        let generation = form_generation();
                        self.open_quickplay(generation, true);
                    }
                }
                Err(reason) => {
                    let current = super::quickplay::switch::reject(change.id);
                    if let Some(line) = change.park_timeout_line() { super::event(&line); }
                    self.unowned = change.stranded();
                    self.switching = None;
                    // What waited for this park does not happen: the player reads why.
                    self.waiting = None;
                    crate::service_notice::POPUP.ask(None);
                    if current { super::quickplay::switch::note(reason); self.publish(reason); }
                }
            }
            return;
        }
        let visit=VISIT.load(Ordering::Acquire);
        if self.visit!=visit {
            erase(&mut self.password); erase(&mut self.tried); self.visit=visit; self.submitted=false; self.join_after_code = false;
            // Ruling 1330 B: a switch renewed the generation under an open page: every page stays
            // and reads its rows again; only leaving it (B, the panel closing) forgets it.
            match self.form {
                _ if LEAVE.swap(false, Ordering::AcqRel) => {
                    // A Sign Out the player asked for is still done.
                    self.waiting = self.waiting.filter(|waiting| waiting.action == Action::SignOut as u8);
                    self.lobby_editor = None; self.form = Form::None; self.code = None; self.publish(""); }
                Form::Settings => self.open_settings(false),
                Form::Ip => self.open_ip(self.menu.ip_form == crate::menu_model::IpForm::Create),
                Form::Main | Form::None => { self.code = None; self.publish(""); }
            }
        }
        // The room came about, or the main menu was left.
        if !self.submitted && !self.tried.is_empty() && BACK.idle() { erase(&mut self.tried); }
        if self.submitted {
            if let Some(entered) = std::num::NonZeroU64::new(ENTERED.swap(0, Ordering::AcqRel)) {
                if super::local_scene::MODE.permits(Some(entered)) && visit == VISIT.load(Ordering::Acquire) {
                    if let Some(create) = self.code {
                        if !create { erase(&mut self.tried); self.tried.push_str(&self.password); }
                        dispatch(if create { Command::CodeHost } else { Command::CodeJoin(&self.password) }, Profile::Eden);
                    } else if let Some(region) = self.official {
                        dispatch(Command::OfficialJoin(region, &self.password), Profile::OpenSmash);
                    } else if self.private {
                        if self.hosting {dispatch(Command::PrivateHost(self.port), Profile::OpenSmash);}
                        else if let Some(ip)=self.ip {dispatch(Command::PrivateJoin(SocketAddrV4::new(ip,self.port)),Profile::OpenSmash);}
                    } else if self.hosting { dispatch(Command::Host(self.port,&self.password,self.seats), self.profile); }
                    else if let Some(ip)=self.ip { dispatch(Command::Join(SocketAddrV4::new(ip,self.port),&self.password), self.profile); }
                }
                erase(&mut self.password);
                crate::form_state::FORM.password_cleared();
                self.submitted=false;
            }
            return;
        }
        self.complete();
        if self.pending.is_some() { return; }
        if let Err(reason) = self.after_visit() {
            self.waiting = None;
            super::quickplay::switch::note(reason);
            self.publish(reason);
        }
        if self.switching.is_some() { return; }
        // A returning save holds every request back, except the L3 that
        // resumes a park whose old visit still owns native at Main.
        let Some((generation,action))=REQUEST.take_next(
            super::quickplay::save_view::returning(),
            super::quickplay::save_view::can_resume_park(),
            super::local_scene::main_menu(),
        ) else {return;};
        // NextService carries its request ID. Its captured form generation is
        // checked separately, so a stale delivery cannot consume a later L3.
        if action == Action::NextService as u8 {
            use super::quickplay::switch;
            match switch::Change::begin(generation, || self.trial.has_session(),
                || super::https_probe::pando_account().has_session()) {
                Ok(change) => self.switching = change,
                Err(reason) => {
                    crate::service_notice::POPUP.ask(None);
                    if switch::reject(generation) { switch::note(reason); self.publish(reason); }
                }
            }
            return;
        }
        use crate::form_input::{Answer, Route};
        if generation!=visit {
            REQUEST.finished(generation);
            PAGES.answer(generation, Answer::Stale);
            return;
        }
        self.load_settings();
        use crate::menu_model::{ConnectBy, Service, SignInVia};
        let shows_selected = in_charge(self.menu.service)
            || super::menu_view::selected().and_then(crate::service_notice::service_of) == Some(self.menu.service);
        // Ruling 1330 A: only a visit (or its teardown) refuses the panel's requests; a private
        // service that is only admitted at Main does not. A request that ends or waits here opens
        // no keyboard, so it is finished at once and a field-kind row frees the page.
        match crate::form_input::route(action, super::quickplay::hold(), self.form == Form::Settings && shows_selected) {
            Route::Refused => {
                REQUEST.finished(generation);
                PAGES.answer(generation, Answer::Refused);
                self.publish(super::quickplay::refusal());
                return;
            }
            Route::Later => {
                REQUEST.finished(generation);
                // The first one stands; the next pass begins it.
                if self.waiting.is_none() {
                    self.waiting = Some(Waiting { action, service: self.menu.service });
                    self.publish(crate::dashboard_layout::BannerMode::Pending.label());
                }
                return;
            }
            Route::Disarm => self.disarm(),
            Route::Act => (),
        }
        match action {
            n if n == Action::InternalOnline as u8 => {
                if super::quickplay::interrupted_boot() {
                    self.publish("Previous private save has not retired");
                } else if !self.online.as_ref().is_some_and(|entry| entry.for_generation(visit)) {
                    self.online = None;
                    self.form = Form::None;
                    let qp = crate::relay::quickplay::profile::NativeProfile::OpenSmash;
                    if self.trial.idle_for_private_online() &&
                        (super::quickplay::selected_for(visit) || super::quickplay::reserve_selection(qp, visit)) {
                        self.open_quickplay(visit, true);
                    } else {
                        super::quickplay::rejected(visit);
                        self.publish("Finish the active account or room visit");
                    }
                }
            }
            // Main: values change and save at once.
            n if n == Action::ConnectBy as u8 => {
                self.menu.connect = match self.menu.connect { ConnectBy::Code => ConnectBy::Ip, ConnectBy::Ip => ConnectBy::Code };
                self.save_settings();
                self.publish("");
            }
            n if n == Action::RoomTypeNext as u8 || n == Action::RoomTypePrev as u8 => {
                self.menu.room_type = self.menu.room_type.step(n == Action::RoomTypeNext as u8);
                self.save_settings();
                self.publish("");
            }
            n if n == Action::Volunteer as u8 => {
                // 0.3.2: one atomic store the room worker reads (Ruling 1283), then the file.
                crate::p2p::volunteer::set(!crate::p2p::volunteer::enabled());
                self.save_settings();
                self.publish("");
            }
            n if n == Action::RefreshNext as u8 || n == Action::RefreshPrev as u8 => {
                // One atomic store the two screens read, then the file.
                NEW_CODE.choose(NEW_CODE.choice().step(n == Action::RefreshNext as u8, NEW_CODE.gamecube()));
                self.save_settings();
                self.publish("");
            }
            n if n == Action::CodeCreate as u8 => {
                self.open_code(true);
                room_status::publish(room_status::Status::Pending);
                self.submitted = true;
                self.hand_over(visit);
            }
            n if n == Action::CodeJoin as u8 => {
                self.open_code(false);
                self.join_after_code = true;
                self.edit(Field::Code);
            }
            n if n == Action::IpCreate as u8 || n == Action::IpJoin as u8 => {
                self.open_ip(n == Action::IpCreate as u8);
                PAGES.answer(generation, Answer::Opened);
            }
            n if n == Action::Address as u8 && self.form == Form::Ip && !self.hosting => self.edit(Field::Address),
            n if n == Action::Port as u8 && self.form == Form::Ip => self.edit(Field::Port),
            n if n == Action::Password as u8 && self.form == Form::Ip && !self.private => self.edit(Field::Password),
            n if n == Action::Submit as u8 && self.form == Form::Ip => self.submit(visit),
            // Online Settings.
            n if n == Action::Settings as u8 => {
                self.open_settings(true);
                PAGES.answer(generation, Answer::Opened);
            }
            n if n == Action::Service as u8 && self.form == Form::Settings => {
                self.menu.service = self.menu.service.other();
                super::https_probe::set_pando_page(self.menu.service == Service::Pando);
                self.save_settings();
                self.publish("");
            }
            n if n == Action::SignInVia as u8 && self.form == Form::Settings => {
                self.menu.via = match self.menu.via { SignInVia::Qr => SignInVia::Email, SignInVia::Email => SignInVia::Qr };
                self.save_settings();
                self.publish("");
            }
            // Ruling 1307 B2: the sign-in opens on this page; the game stays at the main menu.
            n if n == Action::SignIn as u8 && self.form == Form::Settings => self.start_menu_signin(),
            n if n == Action::SignOut as u8 && self.form == Form::Settings => self.sign_out(self.menu.service),
            n if n == Action::Email as u8 && self.form == Form::Settings && self.menu.service == Service::OpenSmash => self.edit(Field::Email),
            n if n == Action::AccountPassword as u8 && self.form == Form::Settings && self.menu.service == Service::OpenSmash => self.edit(Field::AccountPassword),
            n if (n == Action::RegionNext as u8 || n == Action::RegionPrev as u8) && self.lobby_editor.is_some() => {
                let draft = self.lobby_editor.as_mut().unwrap();
                draft.step_region(n == Action::RegionNext as u8);
                if let Some(choice) = draft.region_choice() { crate::net_state::TAPS.region_setting(choice); }
                let message = self.save_lobby().unwrap_or("");
                self.publish(message);
            }
            n if n == Action::RoomPrivacy as u8 && self.lobby_editor.is_some() => {
                if let Some(draft) = &mut self.lobby_editor { draft.private = !draft.private; }
                let message = self.save_lobby().unwrap_or("");
                self.publish(message);
            }
            n if n == Action::LobbyCode as u8 && self.lobby_editor.is_some() => self.edit(Field::Password),
            // Browse Rooms: the lobby of the room's code, or the public list (Ruling 1315).
            n if n == Action::Browse as u8 && self.lobby_editor.is_some() => {
                let draft = self.lobby_editor.as_ref().unwrap();
                let region = draft.region_choice().unwrap_or_default();
                erase(&mut self.password);
                let public = match draft.lobby_code() { Some(code) => { self.password.push_str(code); false } None => true };
                super::v3_lobby::set(public);
                self.official = Some(region);
                self.private = false; self.hosting = false; self.code = None;
                self.submit(visit);
            }
            _=>REQUEST.finished(generation),
        }
    }
}
