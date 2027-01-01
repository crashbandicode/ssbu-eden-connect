//! OpenSmash account session. The room worker owns the visit and the
//! authenticated session. The sign-in worker owns the LAN listener and HTTPS calls.
use super::{current, sdk, Attempt, BUSY};
use crate::https::{
    self,
    ending::{self, Next, Queue, Turns, Unsaved},
    login::{Completion, Login},
    official, Response, Scratch, Visit,
};
use std::{
    io::{self, Read, Write},
    net::SocketAddrV4,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};
use crate::helper::Runner;

pub(in crate::runtime) const LAN_MESSAGE: &str = "Opening LAN sign-in";
const STORE: &str = "sd:/ultimate/smash-switch-connect/opensmash";
const HANDOFF: &str = "sd:/ultimate/smash-switch-connect/operator";
pub(in crate::runtime) fn clear_handoff() -> io::Result<()> {
    https::handoff::clear(Path::new(HANDOFF))
}
type Saved = Arc<Mutex<https::store::Store>>;
static SERIAL: AtomicU64 = AtomicU64::new(1);
pub(super) fn serial() -> u64 {
    SERIAL.load(Ordering::Acquire)
}
pub(super) fn valid(serial: u64) -> bool {
    serial == SERIAL.load(Ordering::Acquire)
}

/// The job clears BUSY only after run() drops its listener and peer.
pub(in crate::runtime) fn cancel_and_is_busy() -> bool {
    SERIAL.fetch_add(1, Ordering::AcqRel);
    BUSY.load(Ordering::Acquire)
}

#[derive(Default)]
pub(in crate::runtime) struct Trial {
    login: Login,
    saved: Saved,
    /// The sign-in job, on one helper thread kept for good.
    job: Runner<io::Result<Completion>>,
    /// The sign-ins to end at OpenSmash, on the same helper; a sign-in waits as `start_in`'s arguments.
    turns: Turns<(Visit, bool, bool)>,
    message: Option<&'static str>,
    // Why the last sign-in job ended without a grant, for the Online banner.
    ended: Option<crate::relay::quickplay::service::switching::Cause>,
    region: super::regional::Worker,
    started: Option<Instant>,
    maintenance: Option<Renewal>,
    /// The renewal that `maintenance` describes, on one helper thread kept for good.
    ticket: Runner<(Login, io::Result<()>)>,
    native: Option<NativeAttempt>,
    /// The main-menu sign-in this trial's job and login belong to (Ruling 1307 B2).
    menu: Option<Visit>,
    /// The account's profile name from the last sign-in job, for the menu: RAM only.
    name: crate::menu_model::Name,
}
struct NativeAttempt {
    game: Visit,
    account: Visit,
    resolving: bool,
}
struct Renewal {
    visit: Visit,
    serial: u64,
}

pub(super) fn unix_seconds() -> io::Result<i64> {
    let mut time = skyline::nn::time::PosixTime::default();
    let rc = skyline::nn::time::StandardUserSystemClock::GetCurrentTime(&mut time);
    if rc != 0 { return Err(io::Error::from_raw_os_error(rc as i32)); }
    i64::try_from(time.time).map_err(|_| io::ErrorKind::InvalidData.into())
}

impl Trial {
    pub(in crate::runtime) fn message(&self) -> &'static str {
        self.message.unwrap_or("Opening sign-in")
    }
    /// The editor owns both entry types. Detached DNS and ticket work keep
    /// their original account visit until this worker has collected them.
    pub(in crate::runtime) fn idle_for_private_online(&self) -> bool {
        super::super::local_scene::account_visit().is_none()
            && self.native.is_none() && self.region.idle() && !self.signing_in()
            && self.maintenance.is_none() && !BUSY.load(Ordering::Acquire)
    }

    pub(in crate::runtime) fn account_status(&mut self) -> &'static str {
        let mut store=self.saved.lock().unwrap();
        match store.load(Path::new(STORE)) {
            Ok(Some(_)) if store.persistent(Path::new(STORE)) => "Signed in",
            Ok(Some(_)) => "Signed in for this boot",
            Ok(None) if store.persistent(Path::new(STORE)) => "Choose Sign in",
            Ok(None) => "Sign in for this boot",
            Err(_) => "Account storage error",
        }
    }
    /// A saved (or this-boot) OpenSmash session exists. A storage error counts as none.
    pub(in crate::runtime) fn has_session(&mut self) -> bool {
        self.login.signed_in() || matches!(self.saved.lock().unwrap().load(Path::new(STORE)), Ok(Some(_)))
    }
    /// The account's name for the menu's Account row; empty until a sign-in job read it.
    pub(in crate::runtime) fn name(&self) -> crate::menu_model::Name { self.name }
    pub(in crate::runtime) fn sign_out(&mut self) -> &'static str {
        self.name.clear();
        self.leave_region();
        cancel_and_is_busy();
        self.login.sign_out();
        self.turns.cancel();
        crate::service_notice::clear(crate::menu_model::Service::OpenSmash);
        // Here first, and then at OpenSmash.
        let mut saved = self.saved.lock().unwrap();
        let erased = ending::sign_out(&mut saved, Path::new(STORE), self.turns.queue());
        let files = clear_handoff();
        let message = if erased.and(files).is_ok() {
            "Signed out"
        } else {
            "Sign-out storage error"
        };
        self.message = Some(message);
        crate::runtime::quickplay::selection::signed_out(crate::relay::quickplay::service::ServiceId::OpenSmash);
        message
    }
    pub(in crate::runtime) fn prepare_region(&mut self, region: crate::relay::official::Choice, code: &str, stage: &mut u8)
        -> Result<Option<Box<crate::runtime::private::Private>>, &'static str> {
        match *stage {
            0 => {
                self.start(true, false);
                *stage = 1;
            }
            1 if !self.signing_in() => {
                if !self.login.signed_in() { return Err(self.message()); }
                self.region.start(&self.login, region, code)?;
                *stage = 2;
            }
            2 => {
                if let Some(room) = self.region.admitted_room() { return Ok(Some(room)); }
                if !self.region.busy() {
                    if self.message() != crate::relay::official::UPDATE_NEEDED { return Err(self.message()); }
                    super::numbers::refused(false);
                    *stage = 3;
                }
            }
            // "Update required": once more if OpenSmash's releases have a newer level.
            3 => match super::numbers::answer(false) {
                Some(true) => *stage = 0,
                Some(false) => return Err(crate::relay::official::UPDATE_NEEDED), // restriction: CODED-RELAY
                None => (),
            },
            _ => (),
        }
        Ok(None)
    }

    pub(in crate::runtime) fn prepare_native_region(
        &mut self,
        game: Visit,
        choice: crate::relay::official::Choice,
        code: Option<&str>,
        first: bool,
    ) -> Result<Option<crate::runtime::quickplay::tcp_boundary::Relay>, &'static str> {
        let result = self.poll_native_region(game, choice, code, first);
        if result.is_err() && self.native.as_ref().is_some_and(|attempt| attempt.game == game) {
            self.leave_region();
        }
        result
    }

    fn poll_native_region(
        &mut self,
        game: Visit,
        choice: crate::relay::official::Choice,
        code: Option<&str>,
        first: bool,
    ) -> Result<Option<crate::runtime::quickplay::tcp_boundary::Relay>, &'static str> {
        use super::super::quickplay;
        if quickplay::fixture_override()
            || quickplay::regional_game_visit(game.admission.get() as u32) != Some(game)
        {
            return Err("Quickplay selection closed");
        }
        let account = quickplay::regional_account_visit()
            .filter(|v| Some(*v) == current() && *v != game && v.scene == game.scene)
            .ok_or("Quickplay selection closed")?;
        if first {
            if !self.idle_for_private_online() {
                return Err("Another OpenSmash visit is active");
            }
            self.start(true, false);
            if !self.signing_in() {
                return Err(self.message());
            }
            self.native = Some(NativeAttempt { game, account, resolving: false });
            return Ok(None);
        }
        let attempt = self.native.as_ref().filter(|p| p.game == game && p.account == account)
            .ok_or("Quickplay selection closed")?;
        if !attempt.resolving {
            if self.signing_in() {
                return Ok(None);
            }
            if !self.login.signed_in() {
                return Err(self.message());
            }
            let elapsed = self.started.ok_or("Account unavailable")?.elapsed().as_secs(); // restriction: REGIONAL-QUICKPLAY
            let unix = unix_seconds().map_err(|_| "Clock unavailable")?;
            let (identity, lifetime) = self.login
                .native_installation(account, elapsed, unix, |scope| {
                    if current() != Some(account) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    installation_words(scope)
                })
                .map_err(|error| match error.kind() {
                    io::ErrorKind::PermissionDenied => "Valid lobby ticket required",
                    io::ErrorKind::Interrupted => "Quickplay selection closed",
                    _ => "OpenSmash installation unavailable", // restriction: REGIONAL-QUICKPLAY
                })?;
            self.region.start_native(&self.login, choice, code, game, identity, Instant::now() + lifetime)?;
            self.native.as_mut().unwrap().resolving = true;
        }
        if let Some(relay) = self.region.take_native() {
            self.native = None;
            return Ok(Some(relay));
        }
        if !self.region.busy() {
            return Err(self.message());
        }
        Ok(None)
    }

    /// Only the HTTPS job owns the account while a renewal is in flight.
    /// Heartbeats, native LDN and controller input continue independently.
    pub(in crate::runtime) fn maintain(&mut self, connection: &mut crate::relay::official::Connection, now: u64)
        -> Result<(), &'static str> {
        let visit = current().ok_or("Local Wireless ended")?;
        let serial = serial();
        if self.maintenance.is_some() {
            if !self.ticket.is_finished() { return Ok(()); }
            let job = self.maintenance.take().unwrap();
            let (account, result) = self.ticket.join().ok_or("Ticket renewal failed")?;
            if job.visit != visit || job.serial != serial { return Ok(()); }
            self.login = account;
            if !self.login.signed_in() { return Err("Sign in again"); }
            if result.is_ok() {
                let ticket = self.login.ticket_for(visit).ok_or("Ticket unavailable")?;
                let unix = unix_seconds().map_err(|_| "Clock unavailable")?;
                let ms = u64::try_from(ticket.expires_at() - unix).unwrap_or(0).saturating_mul(1000);
                connection.replace_ticket(ticket.wire(), ms, now).map_err(|_| "Ticket expired")?;
            }
            return Ok(());
        }
        if !connection.renewal_due(now) { return Ok(()); }
        let start = self.started.ok_or("Account unavailable")?;
        let saved = self.saved.clone();
        let generation = saved.lock().unwrap().generation();
        let mut login = std::mem::take(&mut self.login);
        if !self.ticket.start("ssc-ticket", Some(96 * 1024), move || {
                let result = unix_seconds().and_then(|unix| login.refresh_lobby(
                    start.elapsed().as_secs(), unix, official::PUBLIC_CLIENT_KEY,
                    |refresh, q| {
                        let r = request(visit, serial, q, None, refresh);
                        if refresh {
                            saved.lock().unwrap().answered(Path::new(STORE), generation, &r)?;
                        }
                        r
                    },
                    |value| saved.lock().unwrap().rotated(Path::new(STORE), generation, value)
                ));
                (login, result)
            }) { return Err("Ticket renewal unavailable"); }
        self.maintenance = Some(Renewal {visit, serial});
        Ok(())
    }

    pub(in crate::runtime) fn cancel_native_region(&mut self, generation: u32) {
        if self.native.as_ref().is_some_and(|attempt| attempt.game.admission.get() == u64::from(generation)) {
            self.leave_region();
        }
    }

    pub(in crate::runtime) fn leave_region(&mut self) {
        self.native = None;
        self.region.leave();
    }

    pub(in crate::runtime) fn service(&mut self, _scratch: &mut [u8]) {
        // R1321 f: the picker's OpenSmash status, from this account only.
        let running = self.signing_in();
        crate::runtime::quickplay::selection::account_pass(
            crate::relay::quickplay::service::ServiceId::OpenSmash, running, || self.has_session());
        if let Some(message) = self.region.service() {
            self.message = Some(message);
        }

        if self.maintenance.as_ref().is_some_and(|r|
            current() != Some(r.visit) || !valid(r.serial)) && self.ticket.is_finished() {
            self.maintenance.take();
            let _ = self.ticket.join();
        }
        let was = self.login.signed_in();
        // A main-menu sign-in's login lives as long as its page; when the page closes, the
        // saved account stays and nothing says "Signed out".
        let menu = self.menu.filter(|visit| super::live(*visit).is_none());
        let live_menu = self.menu.and_then(super::live);
        self.login.release_closed_visit(|| live_menu.or_else(current));
        if menu.is_some() && !self.signing_in() { self.menu = None; }
        else if was && !self.login.signed_in() && menu.is_none() {
            self.message = Some("Signed out");
        }
        self.next_turn();
        if self.job.is_finished() && !self.turns.ending() {
            use crate::relay::quickplay::service::switching::Cause;
            let result = self.job.join();
            // The console's date (approved text, 2026-12-29) or no network, otherwise today's text.
            let failed = match &result { Some(Err(error)) => https::failure::shown("Sign-in ended", error, crate::runtime::quickplay::emulator()), _ => "Sign-in ended" };
            let ended = match &result {
                Some(Ok(_)) => None,
                Some(Err(error)) => Some(Cause::of_sign_in(Some(error.kind()))),
                None => Some(Cause::of_sign_in(None)),
            };
            let outcome = result.and_then(Result::ok).map(|mut grant| {
                if let Some(name) = grant.take_username() {
                    self.name = crate::menu_model::Name::new(std::str::from_utf8(name.bytes()).unwrap_or(""));
                }
                grant
            });
            let live = self.menu.and_then(super::live).or_else(current);
            let ok=outcome.is_some_and(|grant| self.login.install(grant,live).is_ok());
            self.ended = if ok { None } else { ended.or(Some(Cause::LoginFailed)) };
            // Without a readable device key the record lives in memory only:
            // say so here as the Account status line already does.
            let kept = ok && self.saved.lock().unwrap().persistent(Path::new(STORE));
            self.message=Some(if kept { "Signed in" } else if ok { "Signed in for this boot" }
                else { failed });
        }
    }
    /// Collects a finished ending and, on a free helper, starts the next sign-in to end at
    /// OpenSmash, or a sign-in that waited for one.
    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    fn next_turn(&mut self) {
        if self.turns.ending() && self.job.is_finished() {
            let _ = self.job.join();
            self.turns.finished();
        }
        if self.job.is_some() { return; }
        match self.turns.next() {
            // An ending has no result to show; `next_turn` drops this one.
            Next::End(ending) => if !self.job.start("ssc-account", Some(96 * 1024), move || {
                super::end(&ending);
                Err(io::ErrorKind::Interrupted.into())
            }) { self.turns.finished(); },
            Next::SignIn((visit, require_saved, file)) => self.start_in(Some(visit), require_saved, file),
            // No result to show either.
            Next::Nothing => if let Some(look) = super::numbers::due() {
                if self.job.start("ssc-account", Some(96 * 1024), move || {
                    super::numbers::run(look);
                    Err(io::ErrorKind::Interrupted.into())
                }) { self.turns.occupy(); } else { super::numbers::not_started(); }
            },
        }
    }

    /// True while a sign-in job is running, or waits for an ending.
    pub(in crate::runtime) fn signing_in(&self) -> bool {
        self.turns.waiting() || (self.job.is_some() && !self.turns.ending())
    }

    /// Why the last sign-in job ended without a grant; read once.
    pub(in crate::runtime) fn take_ended(&mut self) -> Option<crate::relay::quickplay::service::switching::Cause> {
        self.ended.take()
    }

    pub(in crate::runtime) fn start(&mut self, require_saved: bool, file: bool) {
        self.menu = None;
        self.start_in(current(), require_saved, file);
    }

    /// A sign-in on the main menu's Account page, in its own visit (Ruling 1307 B2).
    pub(in crate::runtime) fn start_menu(&mut self, visit: Visit) {
        self.menu = Some(visit);
        self.start_in(Some(visit), false, false);
    }

    fn start_in(&mut self, visit: Option<Visit>, require_saved: bool, file: bool) {
        self.ended = None;
        self.leave_region();
        let Some(visit) = visit else { return };
        // A lobby-ticket renewal in flight rotates the same saved record: no
        // second renewal starts from the old record until its answer is saved.
        let ticket_renewal = self.maintenance.is_some() && !self.ticket.is_finished();
        if https::store::renewal_blocked(self.signing_in(), ticket_renewal)
            || BUSY.swap(true, Ordering::AcqRel)
        {
            self.message = Some("Applet already active");
            return;
        }
        let started = Instant::now();
        self.started = Some(started);
        let saved = self.saved.clone();
        let (initial, store_generation) = {
            let mut store = saved.lock().unwrap();
            match store.load(Path::new(STORE)) {
                Ok(token) => (token, store.generation()),
                Err(_) => {
                    self.message = Some("Account storage error");
                    BUSY.store(false, Ordering::Release);
                    return;
                }
            }
        };
        let resuming = initial.is_some();
        if require_saved && !resuming {
            BUSY.store(false, Ordering::Release);
            self.message = Some(crate::relay::quickplay::pando::text::OPENSMASH_SIGN_IN_FIRST);
            return;
        }
        if self.turns.hold((visit, require_saved, file)).is_none() {
            BUSY.store(false, Ordering::Release);
            self.message = Some(if resuming { "Resuming sign-in" } else { LAN_MESSAGE });
            return;
        }
        crate::service_notice::clear(crate::menu_model::Service::OpenSmash);
        // 24 state bytes and two independent port bytes.
        let mut random = [0u8; 24 + 2];
        if crate::entropy::fill(&mut random).is_err() {
            BUSY.store(false, Ordering::Release);
            self.message = Some("Random source unavailable");
            return;
        }
        let port = 49152 + (u16::from_le_bytes([random[24], random[25]]) & 0x3fff);
        let attempt = self
            .login
            .begin(visit, port, *random.first_chunk().unwrap());
        https::wipe(&mut random);
        let (_, generation) = self.login.scope(Some(visit)).unwrap();
        let serial = SERIAL.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let ends = self.turns.queue().clone();
        let started_job = self.job.start("ssc-account", Some(96 * 1024), move || {
                sdk::take_note();
                let result = attempt.and_then(|a| {
                    run(
                        a,
                        visit,
                        port,
                        generation,
                        serial,
                        SavedAttempt {
                            saved,
                            generation: store_generation,
                            initial, file, started, ends,
                        },
                    )
                });
                // Ruling 1308 B: the step and number it ended at, never an address, code or body.
                // A failed handshake under a clock before this build is the console's date.
                let result = result.map_err(|error| {
                    let note = sdk::take_note();
                    let error = https::failure::classify(https::failure::cause(note, unix_seconds().ok()), error);
                    crate::runtime::event(&https::failure::line("opensmash", note, &error));
                    error
                });
                BUSY.store(false, Ordering::Release);
                result
            });
        if started_job {
            self.message = Some(if resuming {
                "Resuming sign-in"
            } else {
                LAN_MESSAGE
            });
        } else {
            BUSY.store(false, Ordering::Release);
            self.message = Some("Sign-in job failed");
        }
    }
}

fn installation_words(scope: &[u8; 32]) -> io::Result<[u64; 2]> {
    use std::fs::{self, File};
    let mut key = [0; 64];
    https::login::hex_state(scope, &mut key);
    let root = Path::new(STORE)
        .join("native-installations")
        .join(std::str::from_utf8(&key).unwrap());
    let path = root.join("id.bin");
    let mut bytes = [0; 16];
    // Switch reports a missing read-only open as Other. Check metadata before first use.
    if path.try_exists()? {
        let mut file = File::open(&path)?;
        if file.metadata()?.len() != bytes.len() as u64 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        file.read_exact(&mut bytes)?;
    } else {
        crate::entropy::fill(&mut bytes)?;
        fs::create_dir_all(&root)?;
        // The editor is the only writer. A temp left by a process exit
        // cannot supply the installation identity on the next boot.
        let temporary = root.join("id.tmp");
        https::store::remove(&temporary)?;
        let mut file = https::store::reserve(&temporary, bytes.len())?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, &path)?;
        https::store::sync_directory(&root)?;
    }
    let (left, right) = bytes.split_at(8);
    let words = [
        u64::from_le_bytes(left.try_into().unwrap()),
        u64::from_le_bytes(right.try_into().unwrap()),
    ];
    https::wipe(&mut bytes);
    Ok(words)
}

// `renewal` is the refresh request that rotates the saved record. Once it has
// left, its answer is read within the same 12 s and saved even if the visit or
// serial is cancelled meanwhile; before it leaves, a cancel sends nothing.
fn request(
    visit: Visit,
    serial: u64,
    q: &Scratch,
    deadline: Option<Instant>,
    renewal: bool,
) -> io::Result<Response> {
    // Same pinned host for DNS, TLS SNI/verification and the HTTP Host header.
    let host = official::SDK_ORIGIN;
    let mut a = Attempt::new(visit, 12);
    a.trial_serial = Some(serial);
    if let Some(end) = deadline {
        a.deadline = a.deadline.min(end);
    }
    let ip = sdk::resolve(&a, host)?;
    let response = sdk::exchange(&mut a, SocketAddrV4::new(ip, 443), host, |stream| {
        stream.send(q.bytes())?;
        if renewal {
            stream.mark_sent();
        }
        https::response(stream)
    });
    super::pando_account::note_status(&response);
    response
}

struct SavedAttempt {
    saved: Saved,
    generation: u64,
    initial: Option<Scratch>,
    file: bool,
    started: Instant,
    ends: Queue,
}

fn run(
    a: https::login::Attempt,
    visit: Visit,
    port: u16,
    generation: u64,
    serial: u64,
    mut storage: SavedAttempt,
) -> io::Result<Completion> {
    let mut budget = Attempt::new(visit, 600);
    budget.trial_serial = Some(serial);
    let deadline = Some(a.deadline);
    budget.deadline = a.deadline;
    budget.check()?;
    let scope = || super::live(visit).filter(|_| valid(serial)).map(|v| (v, generation));
    let started = storage.started;
    let launch = a.launcher_url();
    let resuming = storage.initial.is_some();
    let exchange = |stage: &str, q: &Scratch| {
        let renewal = stage == "refresh";
        let result = request(visit, serial, q, deadline, renewal);
        if renewal {
            storage
                .saved
                .lock()
                .unwrap()
                .initial_answer(Path::new(STORE), storage.generation, resuming, &result)?;
        }
        if let Some(said) = official::said(&result) { crate::service_notice::set(crate::menu_model::Service::OpenSmash, said); }
        result
    };
    let token = if let Some(token) = storage.initial.take() {
        token
    } else if storage.file {
        file_handoff(&a, &budget, &launch, &storage.saved)?
    } else {
        // The console's own address in any range serves the sign-in page (operator order
        // 2026-12-20, coordinator Ruling 502); only one nothing can reach is refused.
        sdk::begin(https::failure::Step::Listen);
        let lan = super::super::room_status::lan_address()
            .filter(|ip| crate::relay::unicast(*ip))
            .ok_or_else(sdk::no_address)?;
        if !(lan.is_private() || lan.is_link_local()) {
            crate::net_state::widened(crate::net_state::Wide::Host);
        }
        let set_line = |text: &str| super::super::room_status::lan_signin_line(visit, serial, LAN_MESSAGE, text);
        budget.check()?;
        // The outer Local Wireless parent also owns Waiting and gameplay. Wait for a frame of
        // this attempt's page (the Rooms List, or the main menu's side panel) before opening a socket.
        use super::super::dashboard::tick;
        let armed_at = tick();
        while super::page_tick(visit) <= armed_at {
            budget.check()?;
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // The same list drops input readiness during each native rescan.
        // After entry the visit and attempt own the FD; Create/Connect
        // cancels the attempt before the game can publish a room.
        budget.check()?;
        let link = launch.bytes();
        let mut seed = [0; 4];
        crate::entropy::fill(&mut seed)?;
        let mut path = https::lan_page::short_path(&seed);
        https::wipe(&mut seed);
        let addr = SocketAddrV4::new(lan, port);
        let returned = sdk::listen(addr).and_then(|listener| {
            https::lan_page::receive(
                addr,
                listener,
                std::str::from_utf8(&path).unwrap(),
                link,
                || budget.check(),
                set_line,
                |raw| a.launcher_return(raw),
            )
        });
        https::wipe(&mut path);
        set_line("Finishing sign-in");
        returned?
    };
    // The browser's credential is an open sign-in at OpenSmash until it is saved or ended.
    let mut unsaved = if resuming { Unsaved::default() } else { Unsaved::new(&token) };
    let grant = a.redeem_saving(
        token,
        scope,
        official::PUBLIC_CLIENT_KEY,
        started.elapsed().as_secs(),
        |q| exchange("refresh", q),
        |new| unsaved.rotated(&mut storage.saved.lock().unwrap(), Path::new(STORE), storage.generation, new, budget.check()),
    );
    let mut grant = match grant {
        Ok(grant) => grant,
        Err(error) => { unsaved.ended(&error, &storage.ends); return Err(error) }
    };
    let checked = grant.trial_checks(
        official::PUBLIC_CLIENT_KEY,
        started.elapsed().as_secs(),
        unix_seconds()?,
        scope,
        |step, q| exchange(step.name(), q),
        |_, _| Ok(()),
    );
    // The response, not the displayed words, decides whether this sign-in was rejected.
    if !resuming && checked.as_ref().is_err_and(ending::service_said_no) {
        // An erase that failed is finished by the store's next load.
        let _ = ending::turned_down(&mut storage.saved.lock().unwrap(), Path::new(STORE), storage.generation, &storage.ends);
    }
    checked?;
    budget.check()?;
    Ok(grant)
}

// An owner-only emulator directory with a private default ACL is provisioned
// by the runner. The normal Account menu always uses the LAN page.
fn file_handoff(a: &https::login::Attempt, budget: &Attempt, launch: &Scratch, saved: &Saved) -> io::Result<Scratch> {
    use std::fs::OpenOptions;
    let directory = Path::new(HANDOFF);
    {
        // Sign out cancels the serial, then acquires this same lock to wipe
        // the files. A cancelled worker cannot publish a link after that wipe.
        let _owner = saved.lock().unwrap();
        budget.check()?;
        clear_handoff()?;
        let mut link = OpenOptions::new()
            .write(true)
            .create(true)
            .create_new(true)
            .open(directory.join("sign-in-link"))?;
        let result = link.set_len(launch.bytes().len() as u64)
            .and_then(|_| link.write_all(launch.bytes())).and_then(|_| link.sync_all());
        drop(link);
        if let Err(error) = result { clear_handoff()?; return Err(error); }
    }
    let result = (|| loop {
        budget.check()?;
        if let Some(raw) = https::handoff::consume(directory)? {
            budget.check()?;
            return a.launcher_return(raw.bytes());
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    })();
    clear_handoff()?;
    result
}
