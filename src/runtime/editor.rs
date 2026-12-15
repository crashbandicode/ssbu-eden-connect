//! The frame posts a button decision. The room worker owns the form and calls
//! the same dispatch function as the command file. Only the applet thread waits.
use crate::{account::{Account, erase, valid_email}, proxy::Profile};
use crate::model::RoomSeats;
use super::keyboard::{self, Field, KeyboardResult};
use super::{model::Command, room_status, last_session};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread::JoinHandle;

pub(super) use crate::form_input::Action;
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
    pub profile: Profile,
    pub email_set: bool,
    pub account_password_set: bool,
    pub region: crate::relay::official::Choice,
    pub message: &'static str,
}
static LABELS: Mutex<Labels> = Mutex::new(Labels {
    address:[0;32],port:[0;6],has_password:false,profile:Profile::Eden,email_set:false,account_password_set:false,region:crate::relay::official::Choice::Auto,message:"",
});
pub(super) fn prepare_labels() { drop(LABELS.lock().unwrap()); }
pub(super) fn labels() -> Option<Labels> { LABELS.try_lock().ok().map(|v| *v) }

pub(super) struct Editor {
    visit: u32,
    submitted: bool,
    hosting: bool,
    private:bool,
    official: Option<crate::relay::official::Choice>,
    profile: Profile,
    signin: Option<bool>,
    editing_account: bool,
    account_initialized: bool,
    pub(super) trial: super::https_probe::Trial,
    online: Option<super::quickplay::Entry>,
    account: Account,
    account_note: &'static str,
    ip: Option<Ipv4Addr>,
    port: u16,
    seats: RoomSeats,
    password: String,
    pending: Option<(u32, Field, JoinHandle<KeyboardResult>)>,
}
fn label<const N:usize>(value: &str) -> [u8; N] {
    let mut output = [0;N];
    if value.len() < N { output[..value.len()].copy_from_slice(value.as_bytes()); }
    output
}
impl Editor {
    pub(super) fn new() -> Self {
        Self {visit:0,submitted:false,hosting:false,signin:None,private:false,official:None,profile:Profile::Eden,editing_account:false,trial:Default::default(),online:None,
            account:Account::default(),account_note:"Choose Sign in",account_initialized:false,
            ip:None,port:24872,seats:RoomSeats::MAX,password:String::new(),pending:None}
    }

    fn initialize_account(&mut self) {
        if self.account_initialized || super::quickplay::FIXTURE_BOOT.load(Ordering::Acquire) {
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
    fn publish(&self, message: &'static str) {
        let ip=self.ip.map(|ip|ip.to_string()).unwrap_or_default();
        let address=if self.hosting && !self.private {
            crate::form_input::host_seat_label(&ip, self.seats)
        } else {
            label(&ip)
        };
        *LABELS.lock().unwrap_or_else(|e|e.into_inner()) = Labels {
            address,port:label(&self.port.to_string()),has_password:!self.password.is_empty(),profile:self.profile,
            email_set:self.editing_account && !self.account.email.is_empty(),account_password_set:self.editing_account && !self.account.password.is_empty(),region:self.official.unwrap_or_default(),message,
        };
    }
    fn edit(&mut self, field: Field) {
        let initial=match field {
            Field::Address => self.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            Field::Port => self.port.to_string(),
            Field::Password | Field::AccountPassword | Field::Email => String::new(),
        };
        let applet=std::thread::Builder::new().name("eden-keyboard".into())
            .spawn(move || keyboard::show_native(field,&initial));
        match applet {
            Ok(thread)=>self.pending=Some((self.visit,field,thread)),
            // restriction: KEYBOARD
            Err(_)=>{REQUEST.finished(self.visit);self.publish("Keyboard unavailable");}
        }
    }
    fn complete(&mut self) {
        if !self.pending.as_ref().is_some_and(|p|p.2.is_finished()) { return; }
        let (visit,field,thread)=self.pending.take().unwrap();
        REQUEST.finished(visit);
        // restriction: KEYBOARD
        let Ok(result)=thread.join() else {self.publish("Keyboard unavailable");return};
        match result {
            KeyboardResult::Confirmed(mut value) => {
                if visit != VISIT.load(Ordering::Acquire) {erase(&mut value);return;}
                let message=match field {
                    Field::Address => match value.parse() {
                        Ok(ip)=>{self.ip=Some(ip);""},
                        Err(_)=>"Enter an IPv4 address",
                    },
                    Field::Port => match value.parse::<std::num::NonZeroU16>() {
                        Ok(port)=>{self.port=port.get();""},
                        Err(_)=>"Enter a port from 1 to 65535",
                    },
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
                        erase(&mut self.password);
                        std::mem::swap(&mut self.password,&mut value);
                        ""
                    },
                };
                erase(&mut value);
                self.publish(message);
            }
            KeyboardResult::Cancelled => (),
            KeyboardResult::Failed(code) => {
                if visit==VISIT.load(Ordering::Acquire) {
                    super::event(&format!("keyboard_error rc={code:#x}"));
                    // restriction: KEYBOARD
                    self.publish("Keyboard unavailable");
                }
            }
        }
    }
    // The command file and dashboard submit share the form, generation, scene
    // handoff and dispatch. Staging never opens a socket or changes the SDK.
    pub(super) fn file_command(&mut self, command: Command<'_>, dispatch: impl FnOnce(Command<'_>)) {
        if matches!(command, Command::PrivateStoreProbe) {
            if self.online.is_none() && self.pending.is_none() && self.trial.idle_for_private_online() {
                super::quickplay::save_probe::command();
            }
            return;
        }
        if matches!(command, Command::PrivateTeardown) {
            super::quickplay::teardown::request();
            return;
        }
        if super::quickplay::private_owner_present() {
            return;
        }
        self.trial.leave_region();
        close();
        erase(&mut self.password);
        self.visit = VISIT.load(Ordering::Acquire);
        self.submitted = false;
        self.signin=None;
        self.official=None;
        self.private=matches!(command,Command::PrivateHost(_)|Command::PrivateJoin(_));
        let (host, ip, port, password) = match command {
            Command::PrivateJoin(to)=>(false,Some(*to.ip()),to.port(),""),
            Command::PrivateHost(port)=>(true,None,port,""),
            Command::OfficialJoin(region,code)=>{self.official=Some(region);(false,None,0,code)}
            Command::SignIn {file} => { self.signin=Some(file); (false,None,0,"") },
            Command::Leave | Command::PrivateTeardown | Command::PrivateStoreProbe => { dispatch(command); return; }
            Command::Host(port, password, default) => {
                self.seats=last_session().map_or(default, |last|last.host_seats);
                (true, None, port, password)
            }
            Command::Join(to, password) => (false, Some(*to.ip()), to.port(), password),
        };
        let in_list = super::local_scene::MODE.visit().is_some();
        if !in_list && !super::dashboard::main_entry_selected() {
            // restriction: LW-SCOPE
            super::room_error("unavailable: not in local wireless");
            return;
        }
        // Existing command-file callers use the v0.1.1 Eden wire format.
        self.profile = Profile::Eden;
        self.editing_account = false;
        self.hosting = host;
        self.ip = ip;
        self.port = port;
        self.password.push_str(password);
        self.submitted = true;
        AWAIT_DECISION.store(self.visit, Ordering::Release);
        room_status::publish(room_status::Status::Pending);
        super::event(if in_list { "pending: re-enter local wireless" } else { "pending: enter local wireless" });
    }
    pub(super) fn service(&mut self, scratch: &mut [u8], dispatch: impl FnOnce(Command<'_>,Profile)) {
        self.trial.service(scratch);
        if let Some(online) = &mut self.online {
            match online.service(scratch) {
                Ok(Some(status)) => self.publish(status),
                Ok(None) => (),
                Err(_) => {
                    let key = online.owner();
                    self.online = None;
                    super::quickplay::teardown::retired(key);
                    self.publish("Internal relay disconnected");
                }
            }
        }
        let visit=VISIT.load(Ordering::Acquire);
        if self.visit!=visit { erase(&mut self.password); self.visit=visit;self.submitted=false;self.publish(""); }
        if self.submitted {
            if let Some(entered) = std::num::NonZeroU64::new(ENTERED.swap(0, Ordering::AcqRel)) {
                if super::local_scene::MODE.permits(Some(entered)) && visit == VISIT.load(Ordering::Acquire) {
                    if let Some(file) = self.signin.take() {
                        dispatch(Command::SignIn {file},Profile::Eden);
                    } else if let Some(region) = self.official {
                        dispatch(Command::OfficialJoin(region, &self.password), Profile::OpenSmash);
                    } else if self.private {
                        if self.hosting {dispatch(Command::PrivateHost(self.port), Profile::OpenSmash);}
                        else if let Some(ip)=self.ip {dispatch(Command::PrivateJoin(SocketAddrV4::new(ip,self.port)),Profile::OpenSmash);}
                    } else if self.hosting { dispatch(Command::Host(self.port,&self.password,self.seats), self.profile); }
                    else if let Some(ip)=self.ip { dispatch(Command::Join(SocketAddrV4::new(ip,self.port),&self.password), self.profile); }
                }
                erase(&mut self.password);
                self.submitted=false;
            }
            return;
        }
        self.complete();
        if self.pending.is_some() { return; }
        let Some((generation,action))=REQUEST.take() else {return;};
        if generation!=visit { REQUEST.finished(generation); return; }
        if super::quickplay::private_owner_present()
            && action != Action::OpenSmashMenu as u8 && action != Action::InternalOnline as u8 {
            // The private visit owns this editor through terminal cleanup.
            REQUEST.finished(generation);
            return;
        }
        match action {
            n if n == Action::OpenSmashMenu as u8 => {
                super::quickplay::show_if_configured();
                self.publish("");
            }
            n if n == Action::InternalOnline as u8 => {
                if !self.online.as_ref().is_some_and(|entry| entry.for_generation(visit)) {
                    self.online = None;
                    self.editing_account = false;
                    if self.trial.idle_for_private_online() {
                        self.online = super::quickplay::Entry::open(visit, super::quickplay::opensmash).ok();
                    }
                    if self.online.is_none() {
                        super::quickplay::rejected(visit);
                    }
                }
                self.publish(if self.online.is_some() { "Joining internal relay" } else { "Check internal settings" });
            }
            n if n==Action::HostForm as u8 || n==Action::JoinForm as u8 || n==Action::PrivateJoin as u8 || n==Action::PrivateHost as u8 => {
                erase(&mut self.password);
                room_status::publish(room_status::Status::Idle);
                self.official=None;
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
                self.editing_account=false; self.private=false; self.hosting=false;
                self.official=Some(Default::default()); self.publish("");
            }
            n if n==Action::Region as u8 => {
                self.official=self.official.map(|r|r.next()); self.publish("");
            }
            n if n==Action::AccountForm as u8 => {
                self.official=None;
                erase(&mut self.password);
                self.editing_account=true;
                self.initialize_account();
                self.account_note = self.trial.account_status();
                self.publish(self.account_note);
            }
            n if self.editing_account && n==Action::SignIn as u8 => {
                self.signin=Some(false);
                self.submitted=true;
                SUBMITTED.store(visit,Ordering::Release);
            }
            n if n==Action::SignOut as u8 && self.editing_account => {
                self.account_note = self.trial.sign_out();
                erase(&mut self.account.password);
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
                if self.official.is_some() {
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
