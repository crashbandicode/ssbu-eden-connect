//! Pando account sign-in on this seat (P2 part 1), with a phone and no PC (Ruling 1252).
//!
//! Inside the Local Wireless account visit the console serves OpenSmash's LAN sign-in page
//! (same page, status line and QR code). Its **Sign in** link is Pando's connect page with
//! PKCE S256, a state and a loopback redirect on a dynamic port where nothing listens. The
//! player signs in on the phone, copies the address the phone lands on, and pastes it into the
//! page. The console checks it, exchanges the code itself with the seat's device id, and saves
//! only the access bearer, sealed (`Store<Pando>`). The seat's device id lives in its own file
//! (`device.id`) beside the session, so signing out does not change it. Eden serves the same
//! page on its host's network address. A session this seat stops keeping is ended at Pando too
//! (`https::ending`).
//!
//! Written from fact documents only; no code of any GPL or AGPL Pando client is used. No log
//! line here names a code, verifier, state, device id, bearer, account or address.
use super::{current, sdk, trial, Attempt, BUSY};
use crate::helper::Runner;
use crate::https::{self, ending::{self, Next, Queue, Turns}, handoff, pando, store::{Pando, Store}, Scratch};
use crate::relay::quickplay::pando::text;
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    net::SocketAddrV4,
    path::Path,
    sync::{atomic::Ordering, Arc, Mutex},
    time::Instant,
};

/// The sealed Pando session and the seat's device id.
pub(in crate::runtime) const ROOT: &str = "sd:/ultimate/smash-switch-connect/pando";
const HANDOFF: &str = "sd:/ultimate/smash-switch-connect/operator";
const DEVICE_FILE: &str = "device.id";

type Saved = Arc<Mutex<Store<Pando>>>;

// Kept outside the editor so that the worker loop's frame (which holds the editor) is
// unchanged. Plugin threads only (editor pass, account visit); never a game hook.
static ACCOUNT: std::sync::LazyLock<Mutex<PandoAccount>> = std::sync::LazyLock::new(Default::default);
static PAGE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The account's name from the last `/api/me`, for the menu's Account row: RAM only, plugin
/// threads only, never logged.
static NAME: Mutex<Option<crate::menu_model::Name>> = Mutex::new(None);

fn keep_name(username: Option<&Scratch>) {
    let name = username.and_then(|n| std::str::from_utf8(n.bytes()).ok()).map(crate::menu_model::Name::new);
    if let Some(name) = name { *NAME.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(name); }
}

/// Pando's words for a refusal, or none: whatever the account jobs found last. A refusal comes up
/// by itself the first time; a job that failed says nothing about it.
fn hear(outcome: &pando::live::Outcome) {
    use crate::service_notice::POPUP;
    use pando::live::Outcome;
    let notice = match outcome { Outcome::Barred(refusal) => refusal.notice, _ => Default::default() };
    crate::service_notice::set(crate::menu_model::Service::Pando, notice);
    match outcome {
        Outcome::Barred(refusal) => POPUP.refused(refusal.class as u8),
        Outcome::Fresh(_) | Outcome::SignedOut => POPUP.over(),
        Outcome::Failed => (),
    }
}

/// The Pando account. Editor/worker threads only.
pub(in crate::runtime) fn account() -> std::sync::MutexGuard<'static, PandoAccount> {
    ACCOUNT.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The Account page acts on the Pando account.
pub(in crate::runtime) fn page() -> bool { PAGE.load(Ordering::Acquire) }
pub(in crate::runtime) fn set_page(pando: bool) { PAGE.store(pando, Ordering::Release); }

#[derive(Default)]
pub(in crate::runtime) struct PandoAccount {
    saved: Saved,
    /// The sign-in job, on one helper thread kept for good.
    job: Runner<io::Result<()>>,
    /// The sign-ins to end at Pando, on the same helper.
    turns: Turns<https::Visit>,
    message: Option<&'static str>,
}

/// Deletes what 0.3.0's PC-helper sign-in left behind (`handoff::LEGACY_PANDO`).
fn clear_files() -> io::Result<()> {
    let dir = Path::new(HANDOFF);
    let mut result = Ok(());
    for name in handoff::LEGACY_PANDO {
        result = result.and(https::store::remove(&dir.join(name)));
    }
    result
}

/// The seat's device id: read from its file, or made once and kept (staged, synced, renamed).
pub(in crate::runtime) fn seat_device() -> io::Result<[u8; 32]> {
    let root = Path::new(ROOT);
    let path = root.join(DEVICE_FILE);
    let mut id = [0; 32];
    if path.try_exists()? {
        let mut file = std::fs::File::open(&path)?;
        if file.metadata()?.len() != id.len() as u64 { return Err(io::ErrorKind::InvalidData.into()); }
        file.read_exact(&mut id)?;
        return if pando::device_id(&id) { Ok(id) } else { Err(io::ErrorKind::InvalidData.into()) };
    }
    let mut random = [0; 16];
    crate::entropy::fill(&mut random)?;
    id = pando::new_device_id(&random);
    https::wipe(&mut random);
    std::fs::create_dir_all(root)?;
    let staged = root.join("device.tmp");
    https::store::remove(&staged)?;
    let mut file = https::store::reserve(&staged, id.len())?;
    file.write_all(&id)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&staged, &path)?;
    https::store::sync_directory(root)?;
    Ok(id)
}

impl PandoAccount {
    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn message(&self) -> &'static str { self.message.unwrap_or(trial::LAN_MESSAGE) }

    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn account_status(&mut self) -> &'static str {
        let mut store = self.saved.lock().unwrap();
        match store.load(Path::new(ROOT)) {
            Ok(Some(_)) if store.persistent(Path::new(ROOT)) => text::STATUS_SIGNED_IN,
            Ok(Some(_)) => text::STATUS_THIS_BOOT,
            Ok(None) => text::STATUS_SIGN_IN,
            Err(_) => text::STATUS_STORAGE,
        }
    }

    /// A saved (or this-boot) Pando session exists. A storage error counts as none.
    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn has_session(&mut self) -> bool {
        matches!(self.saved.lock().unwrap().load(Path::new(ROOT)), Ok(Some(_)))
    }

    /// The account's name for the menu; empty until `/api/me` gave one.
    pub(in crate::runtime) fn name(&self) -> crate::menu_model::Name {
        NAME.lock().unwrap_or_else(std::sync::PoisonError::into_inner).unwrap_or_default()
    }

    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn sign_out(&mut self) -> &'static str {
        *NAME.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        trial::cancel_and_is_busy();
        self.turns.cancel();
        crate::service_notice::clear(crate::menu_model::Service::Pando);
        crate::service_notice::POPUP.over();
        // The seat's device id stays: only the session goes, here first and then at Pando.
        let erased = ending::sign_out(&mut self.saved.lock().unwrap(), Path::new(ROOT), self.turns.queue());
        let message = if erased.and(clear_files()).is_ok() { text::SIGNED_OUT } else { text::STATUS_STORAGE };
        self.message = Some(message);
        crate::runtime::quickplay::selection::signed_out(crate::relay::quickplay::service::ServiceId::Pando);
        message
    }

    /// Editor pass: collect a finished sign-in job.
    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn service(&mut self) {
        // R1321 f: the picker's Pando status, from this account only.
        let running = self.signing_in();
        crate::runtime::quickplay::selection::account_pass(
            crate::relay::quickplay::service::ServiceId::Pando, running, || self.has_session());
        if self.job.is_finished() { self.collect(); }
        self.next_turn();
    }

    /// The helper is free: the next sign-in to end at Pando, or a sign-in that waited for one.
    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    fn next_turn(&mut self) {
        if self.job.is_some() { return; }
        match self.turns.next() {
            Next::End(ending) => if !self.job.start("ssc-pando-account", Some(64 * 1024), move || { super::end(&ending); Ok(()) }) {
                self.turns.finished();
            },
            Next::SignIn(visit) => self.start_in(Some(visit)),
            Next::Nothing => (),
        }
    }

    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    fn collect(&mut self) {
        let result = self.job.join();
        // An ending has nothing to show.
        if self.turns.finished() { return; }
        // Sign-out owns the status even if the helper finished just before it.
        if self.message != Some(trial::LAN_MESSAGE) { return; }
        let ok = matches!(result, Some(Ok(())));
        // Saved, but the account API could not be reached: the session stays.
        let unreachable = matches!(&result, Some(Err(e)) if e.kind() == io::ErrorKind::NotConnected);
        let kept = ok && self.saved.lock().unwrap().persistent(Path::new(ROOT));
        self.message = Some(if kept { text::STATUS_SIGNED_IN } else if ok { text::STATUS_THIS_BOOT }
            else {
                // The console's date (approved text, 2026-12-29) or no network, otherwise today's text.
                let today = if unreachable { text::UNREACHABLE } else { text::SIGN_IN_ENDED };
                match &result { Some(Err(error)) => https::failure::shown(today, error), _ => today }
            });
        crate::runtime::event(if ok { "pando sign-in saved" } else { "pando sign-in ended" });
    }

    /// Opens one sign-in attempt inside the current account visit.
    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn start(&mut self) {
        self.start_in(super::super::local_scene::account_visit().filter(|v| current() == Some(*v)));
    }

    /// A sign-in on the main menu's Account page, in its own visit (Ruling 1307 B2).
    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn start_menu(&mut self, visit: https::Visit) { self.start_in(Some(visit)); }

    /// True while a sign-in job is running, or waits for an ending.
    pub(in crate::runtime) fn signing_in(&self) -> bool {
        self.turns.waiting() || (self.job.is_some() && !self.turns.ending())
    }

    fn start_in(&mut self, visit: Option<https::Visit>) {
        let Some(visit) = visit else { return };
        if self.signing_in() { return; }
        let Some(visit) = self.turns.hold(visit) else { self.message = Some(trial::LAN_MESSAGE); return };
        crate::service_notice::clear(crate::menu_model::Service::Pando);
        crate::service_notice::POPUP.over();
        if BUSY.swap(true, Ordering::AcqRel) {
            self.message = Some("Applet already active");
            return;
        }
        let fail = |this: &mut Self, message| { BUSY.store(false, Ordering::Release); this.message = Some(message); };
        let device = match seat_device() { Ok(d) => d, Err(_) => return fail(self, text::STATUS_STORAGE) };
        // The verifier and state bytes, two port bytes and four page-path bytes.
        let mut random = [0u8; pando::SIGN_IN_RANDOM + 2 + 4];
        // restriction: PANDO-SIGN-IN
        if crate::entropy::fill(&mut random).is_err() { return fail(self, "Random source unavailable"); }
        let (secret, rest) = random.split_first_chunk_mut::<{ pando::SIGN_IN_RANDOM }>().unwrap();
        // One dynamic port for the page and the redirect, as OpenSmash's sign-in.
        let port = 49152 + (u16::from_le_bytes([rest[0], rest[1]]) & 0x3fff);
        let path = https::lan_page::short_path(rest[2..].first_chunk().unwrap());
        let sign_in = pando::SignIn::new(secret, port, Instant::now());
        https::wipe(&mut random);
        // The port is always dynamic, so this cannot fail; if it did, nothing is opened.
        let Ok(sign_in) = sign_in else { return fail(self, text::SIGN_IN_ENDED) };
        let generation = self.saved.lock().unwrap().generation();
        let seat = Seat { saved: self.saved.clone(), generation, ends: self.turns.queue().clone() };
        let serial = trial::serial();
        let started = self.job.start("ssc-pando-account", Some(64 * 1024), move || {
            sdk::take_note();
            let result = run(visit, serial, path, device, sign_in, seat);
            // Ruling 1308 B: the step and number it ended at, never an address, code or body.
            // A failed handshake under a clock before this build is the console's date.
            let result = result.map_err(|error| {
                let note = sdk::take_note();
                let error = https::failure::classify(https::failure::cause(note, unix_seconds().ok()), error);
                crate::runtime::event(&https::failure::line("pando", note, &error));
                error
            });
            BUSY.store(false, Ordering::Release);
            result
        });
        if started { self.message = Some(trial::LAN_MESSAGE); } else { fail(self, "Sign-in job failed") }
    }
}

/// Where a sign-in is saved: the store, its generation at the start, and the sign-ins to end.
struct Seat { saved: Saved, generation: u64, ends: Queue }

fn run(visit: https::Visit, serial: u64, mut path: [u8; 9], device: [u8; 32], sign_in: pando::SignIn, seat: Seat) -> io::Result<()> {
    let Seat { saved, generation, ends } = seat;
    let mut budget = Attempt::new(visit, pando::SIGN_IN_LIMIT.as_secs());
    budget.trial_serial = Some(serial);
    budget.deadline = sign_in.deadline();
    budget.check()?;
    {
        // Sign-out takes this lock after cancelling the serial.
        let _owner = saved.lock().unwrap();
        budget.check()?;
        clear_files()?;
    }
    // As OpenSmash's LAN sign-in (`trial::run`): the console's own address in any range serves
    // the page (Ruling 502); only one nothing can reach is refused.
    sdk::begin(https::failure::Step::Listen);
    let lan = super::super::room_status::lan_address()
        .filter(|ip| crate::relay::unicast(*ip))
        .ok_or_else(sdk::no_address)?;
    if !(lan.is_private() || lan.is_link_local()) {
        crate::net_state::widened(crate::net_state::Wide::Host);
    }
    let set_line = |line: &str| super::super::room_status::lan_signin_line(visit, serial, trial::LAN_MESSAGE, line);
    budget.check()?;
    // Wait for a frame of this attempt's page (the Rooms List, or the main menu's side panel)
    // before opening a socket, as OpenSmash's.
    use super::super::dashboard::tick;
    let armed_at = tick();
    while super::page_tick(visit) <= armed_at {
        budget.check()?;
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    budget.check()?;
    let link = sign_in.link();
    let addr = SocketAddrV4::new(lan, sign_in.port());
    let sign_in = RefCell::new(sign_in);
    let returned = sdk::listen(addr).and_then(|listener| {
        https::lan_page::receive(
            addr, listener, std::str::from_utf8(&path).unwrap(), link.bytes(),
            || budget.check(),
            set_line,
            |raw| sign_in.borrow_mut().take(raw, Instant::now()),
        )
    });
    https::wipe(&mut path);
    drop(link);
    set_line("Finishing sign-in");
    // A denial from Pando ends the attempt.
    let pando::Returned::Code(code) = returned? else { return Err(io::ErrorKind::PermissionDenied.into()) };
    budget.check()?;
    let exchange = sign_in.into_inner().token_request(&code, &device);
    drop(code);
    // Its answer opens a sign-in at Pando: once it has left it is read even if the player signs
    // out or goes back meanwhile, so that sign-in can be ended.
    let bearer = pando::token_answer(&request(visit, serial, &exchange?, true))?;
    let value = pando::Session { origin: pando::ORIGIN.as_bytes(), device: &device, bearer: bearer.bytes() }.encode()?;
    drop(bearer);
    let live = budget.check();
    let generation = ending::keep(&mut saved.lock().unwrap(), Path::new(ROOT), generation, value.bytes(), live, &ends)?;
    // Part 2: the account jobs once, inside this visit, so the first run shows the whole chain.
    let session = pando::Session::parse(value.bytes())?;
    let outcome = refresh(&session, visit, serial)?;
    use pando::live::Outcome;
    hear(&outcome);
    let (line, result) = match outcome {
        Outcome::Fresh(fresh) => { keep_name(fresh.username.as_ref()); ("pando account jobs ok", Ok(())) }
        Outcome::SignedOut => {
            let mut saved = saved.lock().unwrap();
            saved.refused(Path::new(ROOT), generation)?;
            ("pando account jobs signed_out", Err(io::ErrorKind::PermissionDenied.into()))
        }
        // restriction: PANDO-ACCOUNT
        // What passes keeps the sign-in, so that the player need not sign in again for it. It is
        // this seat's one sign-in either way: `keep` ended the one before it.
        Outcome::Barred(refusal) if refusal.passes => (refusal.class.line(), Ok(())),
        // restriction: PANDO-ACCOUNT
        Outcome::Barred(refusal) => {
            // A new sign-in that can never play is not kept, here or at Pando. An erase that failed
            // is finished by the store's next load.
            let _ = ending::turned_down(&mut saved.lock().unwrap(), Path::new(ROOT), generation, &ends);
            (refusal.class.line(), Err(io::ErrorKind::PermissionDenied.into()))
        }
        Outcome::Failed => ("pando account jobs failed", Err(io::ErrorKind::NotConnected.into())),
    };
    crate::runtime::event(line);
    result
}

/// The account jobs once for `session`, every request inside `visit` (and `serial`).
fn refresh(session: &pando::Session<'_>, visit: https::Visit, serial: u64) -> io::Result<pando::live::Outcome> {
    let mut random = [0u8; 64];
    crate::entropy::fill(&mut random)?;
    let chunk = |i: usize| -> [u8; 16] { random[i * 16..(i + 1) * 16].try_into().unwrap() };
    let seeds = pando::envelope::Random { sub: chunk(0), jti: chunk(1), di: chunk(2), did: chunk(3) };
    https::wipe(&mut random);
    Ok(pando::live::refresh(session, unix_seconds()?, None, &seeds,
        super::super::quickplay::pando_seconds, |q| request(visit, serial, q, false)))
}

/// The account jobs for a Pando visit (`quickplay::pando_account_visit`) from the saved
/// session. Plugin threads only. No saved session, or no clock or random source, is Failed:
/// the session stays and nothing is published, as when Pando does not let the account play
/// (`hear` keeps its words for the player). SignedOut clears the session the jobs ran
/// with, as a sign-in's jobs do (a newer sign-in's session is kept).
pub(in crate::runtime) fn visit_refresh(visit: https::Visit, serial: u64) -> pando::live::Outcome {
    let saved = account().saved.clone();
    let (value, generation) = {
        let mut store = saved.lock().unwrap();
        match store.load(Path::new(ROOT)) {
            Ok(Some(value)) => (value, store.generation()),
            _ => return pando::live::Outcome::Failed,
        }
    };
    let Ok(session) = pando::Session::parse(value.bytes()) else { return pando::live::Outcome::Failed };
    let outcome = refresh(&session, visit, serial).unwrap_or(pando::live::Outcome::Failed);
    hear(&outcome);
    if let pando::live::Outcome::Fresh(fresh) = &outcome { keep_name(fresh.username.as_ref()); }
    if let pando::live::Outcome::Barred(refusal) = &outcome { crate::runtime::event(refusal.class.line()); }
    if matches!(outcome, pando::live::Outcome::SignedOut) {
        let _ = saved.lock().unwrap().refused(Path::new(ROOT), generation);
    }
    outcome
}

const API: &std::ffi::CStr = c"pandoproject.net";

fn unix_seconds() -> io::Result<i64> {
    let mut time = skyline::nn::time::PosixTime::default();
    let rc = skyline::nn::time::StandardUserSystemClock::GetCurrentTime(&mut time);
    if rc != 0 { return Err(io::Error::from_raw_os_error(rc as i32)); }
    i64::try_from(time.time).map_err(|_| io::ErrorKind::InvalidData.into())
}

/// Pando's public player counts (Ruling 987 C): one anonymous GET, inside this visit, on the
/// same pinned origin with the same TLS rules as the account jobs. No session is read or
/// sent. At most `counts::READ_LIMIT` bytes are read; a longer answer shows nothing.
///
/// Ruling 996 D: `host` is the address the visit pinned for this origin at its selection, so
/// nothing is looked up here: a blocked lookup would hold the park's permit until it returned,
/// and its helper is the one the account jobs use. The request ends when the game leaves Main.
pub(in crate::runtime) fn visit_counts(visit: https::Visit, serial: u64, host: std::net::Ipv4Addr) -> Option<pando::counts::Counts> {
    let q = pando::counts::request().ok()?;
    let mut a = Attempt::new(visit, 12);
    a.trial_serial = Some(serial);
    a.at_main = true;
    let response = sdk::exchange(&mut a, SocketAddrV4::new(host, 443), API, |stream| {
        stream.send(q.bytes())?;
        https::response(io::Read::take(stream, pando::counts::READ_LIMIT as u64))
    });
    pando::counts::answer(&response)
}

/// One presence report (Ruling 994 A) with the saved session, inside this visit. No saved
/// session is Failed and sends nothing; 401 clears the session it ran with, as the
/// account jobs do. `host` is the address the visit pinned for the origin: nothing is looked up.
pub(in crate::runtime) fn visit_presence(visit: https::Visit, serial: u64, report: pando::presence::Report, host: std::net::Ipv4Addr) -> pando::Answer<()> {
    let saved = account().saved.clone();
    let (value, generation) = {
        let mut store = saved.lock().unwrap();
        match store.load(Path::new(ROOT)) {
            Ok(Some(value)) => (value, store.generation()),
            _ => return pando::Answer::Failed,
        }
    };
    let Ok(session) = pando::Session::parse(value.bytes()) else { return pando::Answer::Failed };
    let Ok(q) = pando::presence::request(&session, report) else { return pando::Answer::Failed };
    let answer = pando::presence::answer(&request_pinned(visit, serial, host, &q));
    if matches!(answer, pando::Answer::SignedOut) {
        let _ = saved.lock().unwrap().refused(Path::new(ROOT), generation);
    }
    answer
}

/// One request to the address the visit pinned for the account origin at its selection: the
/// same TLS name verification and Host header as `request`, inside this visit, 12 s, and no
/// lookup, whose helper would hold the park's permit until the resolver answered.
fn request_pinned(visit: https::Visit, serial: u64, host: std::net::Ipv4Addr, q: &Scratch) -> io::Result<https::Response> {
    let mut a = Attempt::new(visit, 12);
    a.trial_serial = Some(serial);
    sdk::exchange(&mut a, SocketAddrV4::new(host, 443), API, |stream| {
        stream.send(q.bytes())?;
        https::response(stream)
    })
}

/// One account request: the pinned account origin for DNS, TLS name verification (system
/// roots, P2f default) and the Host header; inside this visit, 12 s. The answer of a request that
/// `grants` a sign-in is read once it has left, whatever happens to the visit.
fn request(visit: https::Visit, serial: u64, q: &Scratch, grants: bool) -> io::Result<https::Response> {
    debug_assert_eq!(API.to_bytes(), pando::ORIGIN.as_bytes());
    let mut a = Attempt::new(visit, 12);
    a.trial_serial = Some(serial);
    let ip = sdk::resolve(&a, API)?;
    let response = sdk::exchange(&mut a, SocketAddrV4::new(ip, 443), API, |stream| {
        stream.send(q.bytes())?;
        if grants { stream.mark_sent(); }
        https::response(stream)
    });
    note_status(&response);
    response
}

/// Ruling 1308 B: an answer that is not a success names its status in the failure note.
pub(super) fn note_status(response: &io::Result<https::Response>) {
    if let Some(r) = response.as_ref().ok().filter(|r| !(200..300).contains(&r.status)) {
        sdk::begin(https::failure::Step::Answer);
        sdk::failed(https::failure::Code::Status(r.status));
    }
}
