//! Pando account sign-in on this seat (P2 part 1). The PC helper `tools/pando_sign_in.py`
//! signs in in the operator's browser and hands back `pando1:<code>:<bearer>`; this seat takes
//! one import for its own attempt code and saves it sealed (`Store<Pando>`).
//!
//! Two ways in, both open for the same attempt and whichever answers first is taken once:
//! the emulator handoff file (`<code> <device>` written for the helper, the answer polled) and
//! the LAN page inside the Local Wireless account visit, as the OpenSmash sign-in serves it,
//! whose link carries `#pando-device=<hex>`. The seat's device id lives in its own file
//! (`device.id`) beside the session, so signing out does not change it.
//!
//! Written from fact documents only; no code of any GPL or AGPL Pando client is used. No log
//! line here names a code, device id, bearer, account or address.
use super::{current, sdk, trial, Attempt, BUSY};
use crate::helper::Runner;
use crate::https::{self, handoff, pando, store::{Pando, Store}, Scratch};
use crate::relay::quickplay::pando::text;
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    net::SocketAddrV4,
    path::Path,
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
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
    message: Option<&'static str>,
}

fn clear_files() -> io::Result<()> {
    let dir = Path::new(HANDOFF);
    https::store::remove(&dir.join(handoff::PANDO_CODE))
        .and(https::store::remove(&dir.join(handoff::PANDO_RETURN)))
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
    pub(in crate::runtime) fn message(&self) -> &'static str { self.message.unwrap_or(text::SIGNING_IN) }

    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn account_status(&mut self) -> &'static str {
        let mut store = self.saved.lock().unwrap();
        match store.load(Path::new(ROOT)) {
            Ok(Some(_)) if store.persistent() => text::STATUS_SIGNED_IN,
            Ok(Some(_)) => text::STATUS_THIS_BOOT,
            Ok(None) => text::STATUS_SIGN_IN,
            Err(_) => text::STATUS_STORAGE,
        }
    }

    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn sign_out(&mut self) -> &'static str {
        trial::cancel_and_is_busy();
        // The seat's device id stays: only the session goes.
        let erased = self.saved.lock().unwrap().clear(Path::new(ROOT));
        let message = if erased.and(clear_files()).is_ok() { text::SIGNED_OUT } else { text::STATUS_STORAGE };
        self.message = Some(message);
        message
    }

    /// Editor pass: collect a finished sign-in job.
    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn service(&mut self) {
        if !self.job.is_finished() { return; }
        let ok = matches!(self.job.join(), Some(Ok(())));
        let kept = ok && self.saved.lock().unwrap().persistent();
        self.message = Some(if kept { text::STATUS_SIGNED_IN } else if ok { text::STATUS_THIS_BOOT } else { text::SIGN_IN_ENDED });
        crate::runtime::event(if ok { "pando sign-in saved" } else { "pando sign-in ended" });
    }

    /// Opens one sign-in attempt inside the current account visit.
    // Out of line: the worker loop's frame stays as it was.
    #[inline(never)]
    pub(in crate::runtime) fn start(&mut self) {
        let Some(visit) = current() else { return };
        if self.job.is_some() || BUSY.swap(true, Ordering::AcqRel) {
            self.message = Some("Applet already active");
            return;
        }
        let fail = |this: &mut Self, message| { BUSY.store(false, Ordering::Release); this.message = Some(message); };
        let device = match seat_device() { Ok(d) => d, Err(_) => return fail(self, text::STATUS_STORAGE) };
        let mut seed = [0; 4];
        if crate::entropy::fill(&mut seed).is_err() { return fail(self, "Random source unavailable"); }
        let path = https::lan_page::short_path(&seed);
        https::wipe(&mut seed);
        let generation = self.saved.lock().unwrap().generation();
        let saved = self.saved.clone();
        let serial = trial::serial();
        let started = self.job.start("ssc-pando-account", Some(64 * 1024), move || {
            let result = run(visit, serial, path, device, saved, generation);
            let _ = clear_files();
            BUSY.store(false, Ordering::Release);
            result
        });
        if started { self.message = Some(text::SIGNING_IN); } else { fail(self, "Sign-in job failed") }
    }
}

fn run(visit: https::Visit, serial: u64, mut path: [u8; 9], device: [u8; 32], saved: Saved, generation: u64) -> io::Result<()> {
    let mut budget = Attempt::new(visit, pando::IMPORT_LIMIT.as_secs());
    budget.trial_serial = Some(serial);
    budget.check()?;
    let code: [u8; 8] = path[1..].try_into().unwrap();
    let import = RefCell::new(pando::Import::new(code, device, Instant::now()));
    let directory = Path::new(HANDOFF);
    {
        // Sign-out takes this lock after cancelling the serial: no code file after its wipe.
        let _owner = saved.lock().unwrap();
        budget.check()?;
        clear_files()?;
        std::fs::create_dir_all(directory)?;
        let line = Scratch::concat(&[&code, b" ", &device]);
        let mut file = https::store::reserve(&directory.join(handoff::PANDO_CODE), line.bytes().len())?;
        file.write_all(line.bytes())?;
        file.sync_all()?;
    }
    // One import, from the file or the page, whichever comes first.
    let from_file = || -> io::Result<Option<Scratch>> {
        let Some(raw) = handoff::consume_named(directory, handoff::PANDO_RETURN)? else { return Ok(None) };
        let line = raw.bytes().strip_suffix(b"\n").unwrap_or(raw.bytes());
        // A malformed or foreign import leaves the attempt open, as on the page.
        match import.borrow_mut().take(line, Instant::now()) {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(None),
            Err(error) => Err(error),
        }
    };
    let link = Scratch::concat(&[b"#pando-device=", &device]);
    let lan = super::super::room_status::lan_address().filter(|ip| crate::relay::unicast(*ip));
    let value = match lan.and_then(|ip| {
        let port = 49152 + (u16::from_le_bytes([path[1], path[2]]) & 0x3fff);
        let addr = SocketAddrV4::new(ip, port);
        sdk::listen(addr).ok().map(|listener| (addr, listener))
    }) {
        Some((addr, listener)) => {
            let found = RefCell::new(None);
            let set_line = |text: &str| super::super::room_status::lan_signin_line(visit, serial, text);
            let result = https::lan_page::receive(
                addr, listener, std::str::from_utf8(&path).unwrap(), link.bytes(),
                || {
                    budget.check()?;
                    if found.borrow().is_none() {
                        if let Some(value) = from_file().unwrap_or(None) { *found.borrow_mut() = Some(value); }
                    }
                    if found.borrow().is_some() { return Err(io::ErrorKind::Interrupted.into()); }
                    Ok(())
                },
                set_line,
                |raw| import.borrow_mut().take(raw, Instant::now()),
            );
            match (result, found.into_inner()) {
                (_, Some(value)) | (Ok(value), None) => value,
                (Err(error), None) => return Err(error),
            }
        }
        // No LAN listener (the emulator): the handoff file only.
        None => loop {
            budget.check()?;
            if let Some(value) = from_file()? { break value; }
            std::thread::sleep(Duration::from_millis(150));
        },
    };
    https::wipe(&mut path);
    budget.check()?;
    saved.lock().unwrap().rotated(Path::new(ROOT), generation, value.bytes())
}
