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
use crate::form_input::relay_consent;
pub(super) static REQUEST: crate::form_input::FormRequests = crate::form_input::FormRequests::new();
static VISIT: AtomicU32 = AtomicU32::new(1);
// The worker owns the fields and password. Only a form generation crosses
// the frame boundary. A stock dashboard decision never arms this handoff.
static SUBMITTED: AtomicU32 = AtomicU32::new(0);
static DEPARTING: AtomicU32 = AtomicU32::new(0);
static AWAIT_DECISION: AtomicU32 = AtomicU32::new(0);
static ADMITTING: AtomicU64 = AtomicU64::new(0);
static ENTERED: AtomicU64 = AtomicU64::new(0);

pub(super) fn take_native_entry() -> bool {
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

pub(super) fn release_native() {
    // The held parent goes on: a search by code can no longer be cancelled from it.
    crate::p2p::cancel::CANCEL.disarm();
    ADMITTING.store(0, Ordering::Release);
}

pub(super) fn entered_local(visit: std::num::NonZeroU64) {
    let generation = DEPARTING.swap(0, Ordering::AcqRel);
    if generation != 0 && generation == VISIT.load(Ordering::Acquire) {
        ADMITTING.store(visit.get(), Ordering::Release);
        ENTERED.store(visit.get(), Ordering::Release);
    }
}

pub(super) fn form_generation() -> u32 { VISIT.load(Ordering::Acquire) }

pub(super) fn close() {
    super::quickplay::revoke();
    VISIT.fetch_add(1, Ordering::AcqRel);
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

#[derive(Clone, Copy, Default)]
pub(super) struct Labels {
    pub address: [u8; 32],
    pub port: [u8; 6],
    pub has_password: bool,
    pub solo_private: bool,
    pub solo_service: Option<crate::relay::quickplay::service::ServiceId>,
    pub profile: Profile,
    pub email_set: bool,
    pub account_password_set: bool,
    pub region: crate::relay::official::Choice,
    pub message: &'static str,
    /// The Room by code page's relay consent, as the card held it at the last read.
    pub relay_consent: bool,
}
static LABELS: Mutex<Labels> = Mutex::new(Labels {
    address:[0;32],port:[0;6],has_password:false,solo_private:false,solo_service:None,profile:Profile::Eden,email_set:false,account_password_set:false,region:crate::relay::official::Choice::Auto,message:"",relay_consent:false,
});
pub(super) fn prepare_labels() { drop(LABELS.lock().unwrap()); }
pub(super) fn labels() -> Option<Labels> { LABELS.try_lock().ok().map(|v| *v) }

pub(super) struct Editor {
    visit: u32,
    submitted: bool,
    hosting: bool,
    private:bool,
    /// The Room by code page: `Some(true)` creates a room, `Some(false)` joins with `password`.
    code: Option<bool>,
    /// Consent to relay for other members of a room by code (`p2p-relay-on`), read from the
    /// card when the page opens, at a room's start and on each toggle. Off by default.
    /// Recorded only: nothing forwards in this step.
    relay_consent: bool,
    official: Option<crate::relay::official::Choice>,
    profile: Profile,
    signin: Option<bool>,
    editing_account: bool,
    account_initialized: bool,
    pub(super) trial: super::https_probe::Trial,
    online: Option<super::quickplay::Entry>,
    preparing_region: Option<u32>,
    switching: Option<super::quickplay::switch::Change>,
    // Set when a switch failed after retiring its old owner; cleared once
    // the route's service owns the transport registry again.
    unowned: Option<(u32, super::quickplay::BoundService)>,
    solo: Option<crate::relay::quickplay::solo::SoloSelection>,
    lobby_editor: Option<solo::Draft>,
    account: Account,
    account_note: &'static str,
    ip: Option<Ipv4Addr>,
    port: u16,
    seats: RoomSeats,
    password: String,
    pending: Option<(u32, Field)>,
    keyboard: Helper<(Field, String), KeyboardResult>,
}
fn show((field, initial): (Field, String)) -> KeyboardResult { keyboard::show_native(field, &initial) }
fn label<const N:usize>(value: &str) -> [u8; N] {
    let mut output = [0;N];
    if value.len() < N { output[..value.len()].copy_from_slice(value.as_bytes()); }
    output
}
impl Editor {
    pub(super) fn new() -> Self {
        Self {visit:0,submitted:false,hosting:false,signin:None,private:false,code:None,relay_consent:false,official:None,profile:Profile::Eden,editing_account:false,trial:Default::default(),online:None,preparing_region:None,switching:None,unowned:None,solo:None,lobby_editor:None,
            account:Account::default(),account_note:"Choose Sign in",account_initialized:false,
            ip:None,port:24872,seats:RoomSeats::MAX,password:String::new(),pending:None,keyboard:Helper::new("eden-keyboard",None,show)}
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
    /// The card's relay consent, on the worker: Off unless the empty flag opens for reading.
    fn read_relay_consent(&mut self) {
        self.relay_consent = relay_consent::stored(std::path::Path::new(super::P2P_ROOT));
    }
    /// The relay consent row's value, for the room this worker runs (step S3).
    pub(super) fn relay_consent(&self) -> bool { self.relay_consent }
    fn publish(&self, message: &'static str) {
        super::log_status(message);
        self.set_labels(message);
    }
    fn set_labels(&self, message: &'static str) {
        let open_account = self.editing_account && !super::https_probe::pando_page();
        let ip=self.ip.map(|ip|ip.to_string()).unwrap_or_default();
        let address=if self.hosting && !self.private {
            crate::form_input::host_seat_label(&ip, self.seats)
        } else {
            label(&ip)
        };
        let password = self.lobby_editor.as_ref().map_or_else(
            || crate::form_state::Facts::password(self.password.len()),
            |draft| crate::form_state::Facts { set: draft.has_code(), len: 0, valid: draft.has_code() });
        crate::form_state::FORM.fields(crate::form_state::Facts::host(self.ip), crate::form_state::Facts::port(self.port), password);
        *LABELS.lock().unwrap_or_else(|e|e.into_inner()) = Labels {
            address,port:label(&self.port.to_string()),has_password:self.lobby_editor.as_ref().map_or(!self.password.is_empty(), solo::Draft::has_code),profile:self.profile,
            solo_private:self.lobby_editor.as_ref().is_some_and(|draft| draft.private),
            solo_service:self.lobby_editor.as_ref().map(|draft| draft.service),
            relay_consent:self.relay_consent,
            email_set:open_account && !self.account.email.is_empty(),account_password_set:open_account && !self.account.password.is_empty(),region:self.lobby_editor.as_ref().and_then(|draft| draft.region_choice()).or(self.official).unwrap_or_default(),message,
        };
    }
    fn edit(&mut self, field: Field) {
        let initial=match field {
            Field::Address => self.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            Field::Port => self.port.to_string(),
            Field::Password | Field::AccountPassword | Field::Email | Field::Code => String::new(),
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
                        if let Some(draft) = &mut self.lobby_editor {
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
                self.publish(message);
            }
            KeyboardResult::Cancelled => crate::form_state::FORM.keyboard(field.typed(), Outcome::Cancel),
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

    /// True while a native Online visit forwards datagrams on this loop.
    pub(super) fn forwarding(&self) -> bool {
        self.online.as_ref().is_some_and(super::quickplay::Entry::forwarding)
    }

    pub(super) fn service(&mut self, scratch: &mut [u8], dispatch: impl FnOnce(Command<'_>,Profile)) {
        super::quickplay::save_view::settle();
        super::quickplay::save_view::seed();
        super::quickplay::pando::service(super::dashboard::tick());
        self.trial.service(scratch);
        super::https_probe::pando_account().service();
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
                        crate::relay::official::refusal_message(reason, "OpenSmash Online closed")
                    } else { "OpenSmash Online closed" };
                    let cause = crate::relay::quickplay::service::switching::Cause::of(message);
                    if self.switching.is_none() && !self.open_failed(key as u32, false, cause, message)
                        && super::quickplay::switch::banner().is_none() {
                        // A visit that ended after its admission keeps its route.
                        super::quickplay::switch::note(message);
                        self.publish(message);
                    }
                }
            }
        }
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
                    if current { super::quickplay::switch::note(reason); self.publish(reason); }
                }
            }
            return;
        }
        let visit=VISIT.load(Ordering::Acquire);
        if self.visit!=visit { self.lobby_editor = None; erase(&mut self.password); self.visit=visit;self.submitted=false;self.publish(""); }
        if self.submitted {
            if let Some(entered) = std::num::NonZeroU64::new(ENTERED.swap(0, Ordering::AcqRel)) {
                if super::local_scene::MODE.permits(Some(entered)) && visit == VISIT.load(Ordering::Acquire) {
                    if let Some(file) = self.signin.take() {
                        dispatch(Command::SignIn {file},Profile::Eden);
                    } else if let Some(create) = self.code {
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
                Err(reason) => { if switch::reject(generation) { switch::note(reason); self.publish(reason); } }
            }
            return;
        }
        if generation!=visit {
            REQUEST.finished(generation); return;
        }
        use crate::form_input::Route;
        let routed = crate::form_input::route(action, super::https_probe::pando_page(), super::quickplay::private_owner_present());
        // A route that opens no keyboard ends the request here, so a field-kind row frees the page.
        if routed.finishes_now() { REQUEST.finished(generation); }
        match routed {
            // The private visit owns this editor through terminal cleanup.
            Route::Owned => return,
            // Ruling 994 A4: on Pando's page the fourth row is "Shown on Pando as". A press writes
            // the next choice; the visit's helper reports it on its next pass.
            Route::PandoShownAs => {
                use crate::https::pando::presence;
                let (choice, written) = presence::step(std::path::Path::new(super::P2P_ROOT));
                presence::SHOWN.set_choice(choice);
                if written.is_err() { super::event("pando presence choice write=error"); }
                self.publish(presence::SHOWN.row());
                return;
            }
            Route::PandoHelperNote => { self.publish("Pando uses the PC helper"); return; }
            Route::Editor => {}
        }
        match action {
            n if n == Action::SoloSettings as u8 || n == Action::SoloService as u8 => {
                use crate::relay::quickplay::service::ServiceId;
                let service = if n == Action::SoloService as u8 {
                    match self.lobby_editor.as_ref().map(|draft| draft.service) {
                        Some(ServiceId::OpenSmash) => ServiceId::Internal,
                        Some(ServiceId::Internal) => ServiceId::OpenSmash,
                        _ => return,
                    }
                } else if super::quickplay::file_row_selected() {
                    self.publish("Private save not set up for this service");
                    return;
                } else if super::quickplay::fixture_override() {
                    ServiceId::Internal
                } else {
                    ServiceId::OpenSmash
                };
                match solo::Draft::open(service) {
                    Ok((draft, status)) => {
                        self.lobby_editor = Some(draft);
                        self.publish(status);
                    }
                    Err(_) => {
                        self.lobby_editor = None;
                        self.publish("Quickplay selection closed");
                    }
                }
            }
            n if n == Action::SoloPrivacy as u8 => {
                if let Some(draft) = &mut self.lobby_editor { draft.private = !draft.private; }
                self.publish("");
            }
            n if n == Action::SoloSave as u8 => {
                if let Some(draft) = &mut self.lobby_editor {
                    let status = draft.save().map_or_else(|reason| reason, |_| "Solo settings saved");
                    self.publish(status);
                }
            }
            n if n == Action::Region as u8 && self.lobby_editor.is_some() => {
                let draft = self.lobby_editor.as_mut().unwrap();
                draft.next_region();
                if let Some(choice) = draft.region_choice() {
                    crate::net_state::TAPS.region_setting(choice);
                }
                self.publish("");
            }
            n if n == Action::OpenSmashMenu as u8 => {
                self.publish("");
            }
            n if n == Action::InternalOnline as u8 => {
                if super::quickplay::interrupted_boot() {
                    self.publish("Previous private save has not retired");
                } else if !self.online.as_ref().is_some_and(|entry| entry.for_generation(visit)) {
                    self.online = None;
                    self.editing_account = false;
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
            n if n==Action::HostForm as u8 || n==Action::JoinForm as u8 || n==Action::PrivateJoin as u8 || n==Action::PrivateHost as u8 => {
                erase(&mut self.password);
                room_status::publish(room_status::Status::Idle);
                self.official=None;
                self.code=None;
                self.editing_account=false;
                self.hosting=n==Action::HostForm as u8 || n==Action::PrivateHost as u8;
                self.private=n==Action::PrivateJoin as u8 || n==Action::PrivateHost as u8;
                let last = last_session().unwrap_or_else(|_| crate::last_session::LastSession::parse(""));
                self.seats = last.host_seats;
                self.profile = if self.private {Profile::OpenSmash} else if self.hosting { last.host_profile } else { last.join_profile };
                let dest=if self.private{last.private_join}else{last.join};
                self.ip = if self.hosting {room_status::lan_address()} else {dest.map(|s|*s.ip())};
                self.port = if self.hosting {if self.private{last.private_port}else{last.host_port}}
                    else{dest.map_or(if self.private{crate::relay::PORT}else{crate::last_session::DEFAULT_PORT},|s|s.port())};
                self.publish("");
            }
            n if n==Action::OfficialForm as u8 => {
                erase(&mut self.password);
                self.editing_account=false; self.private=false; self.hosting=false; self.code=None;
                self.official=Some(Default::default()); self.publish("");
            }
            n if n==Action::Region as u8 => {
                self.official = self.official.map(|r| r.next());
                if let Some(choice) = self.official {
                    crate::net_state::TAPS.region_setting(choice);
                }
                self.publish("");
            }
            n if n==Action::CodeForm as u8 => {
                erase(&mut self.password);
                room_status::publish(room_status::Status::Idle);
                self.official=None; self.editing_account=false; self.private=false; self.hosting=false;
                self.profile=Profile::Eden;
                self.code=Some(false);
                self.read_relay_consent();
                self.publish("");
            }
            n if n==Action::Code as u8 && self.code.is_some() => self.edit(Field::Code),
            n if n==Action::RelayConsent as u8 && self.code.is_some() => {
                let (on, written) = relay_consent::toggle(std::path::Path::new(super::P2P_ROOT));
                self.relay_consent = on;
                super::event(if written.is_ok() { relay_consent::consent_event(on) } else { relay_consent::WRITE_FAILED });
                self.publish("");
            }
            n if n==Action::CodeCreate as u8 && self.code.is_some() => {
                self.signin=None;
                self.read_relay_consent();
                self.code=Some(true);
                room_status::publish(room_status::Status::Pending);
                self.submitted=true;
                SUBMITTED.store(visit,Ordering::Release);
            }
            n if n==Action::AccountForm as u8 => {
                // Back to the menu and Account again toggles OpenSmash / Pando.
                let pando = self.editing_account && !super::https_probe::pando_page();
                super::https_probe::set_pando_page(pando);
                if pando {
                    use crate::https::pando::presence;
                    presence::SHOWN.set_choice(presence::stored(std::path::Path::new(super::P2P_ROOT)));
                }
                self.official=None; self.code=None;
                erase(&mut self.password);
                self.editing_account=true;
                self.initialize_account();
                self.account_note = if pando { super::https_probe::pando_account().account_status() } else { self.trial.account_status() };
                self.publish(self.account_note);
            }
            n if self.editing_account && n==Action::SignIn as u8 => {
                self.signin=Some(false);
                self.submitted=true;
                SUBMITTED.store(visit,Ordering::Release);
            }
            n if n==Action::SignOut as u8 && self.editing_account => {
                self.account_note = if super::https_probe::pando_page() {
                    super::https_probe::pando_account().sign_out()
                } else {
                    erase(&mut self.account.password);
                    self.trial.sign_out()
                };
                self.publish(self.account_note);
            }
            n if n==Action::Email as u8 && self.editing_account => self.edit(Field::Email),
            n if n==Action::AccountPassword as u8 && self.editing_account => self.edit(Field::AccountPassword),
            n if n==Action::FewerSeats as u8 || n==Action::MoreSeats as u8 => {
                self.seats=self.seats.step(n==Action::MoreSeats as u8);
                self.publish("");
            }
            n if n==Action::Players as u8 => {
                self.profile=match self.profile { Profile::Eden=>Profile::OpenSmash,Profile::OpenSmash=>Profile::Eden };
                self.publish("");
            }
            n if n==Action::Address as u8 && !self.hosting =>self.edit(Field::Address),
            n if n==Action::Port as u8 =>self.edit(Field::Port),
            n if n==Action::Password as u8 =>self.edit(Field::Password),
            n if n==Action::Submit as u8 => {
                self.signin=None;
                if self.code.is_some() {
                    if crate::p2p::code::normalise(&self.password).is_none() {self.publish("Enter the room code");return;}
                    self.read_relay_consent();
                    self.code=Some(false);
                } else if self.official.is_some() {
                    if let Err(message) = crate::relay::official::partition(&self.password, super::v3_lobby::enabled()) {
                        self.publish(message); return;
                    }
                } else if !self.hosting && self.ip.is_none() {self.publish("Enter an IPv4 address");return;}
                room_status::publish(room_status::Status::Pending);
                self.submitted=true;
                SUBMITTED.store(visit,Ordering::Release);
            }
            _=>REQUEST.finished(generation),
        }
    }
}
