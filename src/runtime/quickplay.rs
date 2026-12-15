//! The developer visit is selected from SSC on Main. Ordinary Online never arms it.
mod account;
pub(super) mod teardown;
mod teardown_native;
use teardown::{Phase, STATE as TEARDOWN};
mod lease;
mod recovery_lease;
mod save_native;
pub(super) mod save_probe;
mod provider;
pub(super) use provider::{opensmash, EntryProvider};
mod retail_tcp;
pub(super) mod retail_udp;
mod tcp_boundary;

use super::{editor, local_scene, BoundUdp};
use crate::relay::quickplay::profile::{Boot, NativeProfile};
use crate::{
    relay::quickplay::{developer, OnlineMode},
};
use std::{
    io,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    sync::{Arc, OnceLock},
    time::Instant,
};

static VISIBLE: AtomicBool = AtomicBool::new(false);
static SELECTED: AtomicU64 = AtomicU64::new(0);

// NATIVE is set only by a second, explicit A on the admitted private seat.
// Keep its ownership on transport loss until leaving the native Online sequence.
pub(super) static FIXTURE_BOOT: AtomicBool = AtomicBool::new(false);
static NATIVE: AtomicU64 = AtomicU64::new(0);
static READY: AtomicU64 = AtomicU64::new(0);
static HOOKS: OnceLock<bool> = OnceLock::new();

// Every private account and socket adapter consults this same decision.
#[inline(never)]
fn native_scope() -> account::Scope {
    let key = NATIVE.load(Ordering::Acquire);
    let Some(visit) = NativeProfile::visit(key) else {
        return if FIXTURE_BOOT.load(Ordering::Acquire) { account::Scope::Closed } else { account::Scope::Stock };
    };
    if SELECTED.load(Ordering::Acquire) == key && READY.load(Ordering::Acquire) == key {
        account::Scope::Internal(visit)
    } else {
        account::Scope::Closed
    }
}

pub(super) fn take_native() -> bool { take_native_for(NativeProfile::OpenSmash) }
pub(super) fn take_native_for(profile: NativeProfile) -> bool {
    let key = profile.key(editor::form_generation());
    !TEARDOWN.busy() && key != 0 && SELECTED.load(Ordering::Acquire) == key && local_scene::main_menu()
        && READY.load(Ordering::Acquire) == key
        && NATIVE.compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

pub(super) fn native_ready() -> bool { native_ready_for(NativeProfile::OpenSmash) }
pub(super) fn native_ready_for(profile: NativeProfile) -> bool {
    let key = profile.key(editor::form_generation());
    key != 0 && READY.load(Ordering::Acquire) == key && SELECTED.load(Ordering::Acquire) == key
}

pub(super) fn main_transition(sequence: u32) {
    // The native transaction owns its old route across scene notifications.
    let owner = NATIVE.load(Ordering::Acquire);
    if TEARDOWN.draining() || teardown_native::owns_secure_session(owner) { return; }
    if owner == 0 || sequence >> 24 != 7 {
        NATIVE.store(0, Ordering::Release);
        revoke();
    }
}

pub(super) fn boot() -> Boot {
    Boot::detect(super::entry_exists).unwrap_or_else(|_| {
        // restriction: INTERNAL-ONLINE
        super::event("Unable to establish native Online boot ownership");
        std::process::exit(1);
    })
}

pub(super) fn install(boot: Boot) {
    if boot.before_selection() == OnlineMode::Nintendo { return; }
    FIXTURE_BOOT.store(true, Ordering::Release);
    let ready = *HOOKS.get_or_init(|| {
        account::install() && retail_tcp::install() &&
            retail_udp::install() && super::game::install().is_ok()
            && (!super::FILE_AUTOMATION.load(Ordering::Relaxed) || teardown_native::install())
    });
    if !ready {
        // restriction: INTERNAL-ONLINE
        super::event("Internal fixture startup stopped: account or socket hooks unavailable");
        std::process::exit(1);
    }
}

pub(super) fn visible() -> bool {
    VISIBLE.load(Ordering::Acquire)
}
pub(super) fn show_if_configured() {
    VISIBLE.store(
        FIXTURE_BOOT.load(Ordering::Acquire) && super::entry_exists(developer::SETTINGS).unwrap_or(false),
        Ordering::Release,
    );
}
pub(super) fn select() -> bool {
    if !visible() || (TEARDOWN.busy() && !teardown::recover_on_selection()) {
        return false;
    }
    select_for(NativeProfile::OpenSmash, editor::Action::InternalOnline)
}
pub(super) fn select_for(profile: NativeProfile, action: editor::Action) -> bool {
    let generation = editor::form_generation();
    if TEARDOWN.busy() || generation == 0 || !local_scene::main_menu() || NATIVE.load(Ordering::Acquire) != 0 {
        return false;
    }
    if SELECTED.fetch_update(Ordering::AcqRel, Ordering::Acquire, |owner| {
        (owner != save_probe::OFFLINE).then_some(profile.key(generation))
    }).is_err() { return false; }
    if editor::request(action) {
        return true;
    }
    revoke();
    false
}
pub(super) fn private_owner_present() -> bool {
    SELECTED.load(Ordering::Acquire) != 0 || NATIVE.load(Ordering::Acquire) != 0 || TEARDOWN.busy()
}

pub(super) fn rejected(generation: u32) {
    let key = NativeProfile::OpenSmash.key(generation);
    let _ = SELECTED.compare_exchange(key, 0, Ordering::AcqRel, Ordering::Acquire);
}

pub(super) fn revoke() {
    if NATIVE.load(Ordering::Acquire) == 0 {
        // An offline store transaction releases its reservation on the editor after restoration.
        let _ = SELECTED.fetch_update(Ordering::AcqRel, Ordering::Acquire, |owner| {
            (owner != save_probe::OFFLINE).then_some(0)
        });
        READY.store(0, Ordering::Release);
    }
}

fn mode(key: u64) -> OnlineMode {
    let native = NATIVE.load(Ordering::Acquire);
    let on_form = editor::form_generation() == key as u32 && local_scene::main_menu();
    if key != 0 && SELECTED.load(Ordering::Acquire) == key
        && (native == key || (native == 0 && on_form))
    {
        return OnlineMode::Internal(NativeProfile::visit(key).unwrap());
    }
    OnlineMode::Closed
}

pub(super) struct Entry<P: EntryProvider = tcp_boundary::Relay> {
    key: u64,
    start: Instant,
    lease: lease::Lease,
    socket: Arc<BoundUdp>,
    forward: Option<tcp_boundary::TcpForward<P>>,
    udp: Option<retail_udp::Forward>,
    relay: P,
    admitted: bool,
}

impl<P: EntryProvider> Entry<P> {
    pub(super) fn open(generation: u32, open_provider: impl FnOnce(&dyn Fn() -> OnlineMode) -> io::Result<P>) -> io::Result<Self> {
        if !FIXTURE_BOOT.load(Ordering::Acquire) { return Err(io::ErrorKind::PermissionDenied.into()); }
        let key = P::PROFILE.key(generation);
        let mut relay = P::PROFILE.prepare_on_mounted_save(mode(key), super::entry_exists, || {
            crate::relay::quickplay::private_image::visit::before_private_selection()?;
            open_provider(&|| mode(key))
        })?;
        if HOOKS.get() != Some(&true) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !matches!(mode(key), OnlineMode::Internal(_)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let start = Instant::now();
        // Retain this reference through join so the descriptor closes on the editor.
        let socket = Arc::new(BoundUdp::bind_socket(0)?);
        let lease = relay.start_lease(key, start, Arc::clone(&socket))?;
        Ok(Self {
            key,
            start,
            lease,
            socket,
            relay,
            forward: None,
            udp: None,
            admitted: false,
        })
    }

    pub(super) fn owner(&self) -> u64 { self.key }

    pub(super) fn for_generation(&self, generation: u32) -> bool {
        self.key == P::PROFILE.key(generation)
    }

    pub(super) fn service(&mut self, scratch: &mut [u8]) -> io::Result<Option<&'static str>> {
        let key = self.key;
        let current = || mode(key);
        let elapsed = self.start.elapsed();
        let ms = elapsed.as_millis() as u64;
        if !matches!(current(), OnlineMode::Internal(_)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.lease.check()?;
        let confirmed = self.relay.confirmed(current(), ms)?;
        if confirmed && !self.admitted {
            self.admitted = true;
            let OnlineMode::Internal(visit) = current() else { return Err(io::ErrorKind::Interrupted.into()) };
            if self.relay.publish_identity(visit, ms).is_err() {
                return Ok(Some("Internal relay admitted; check fixture identity"));
            }
            self.forward = Some(tcp_boundary::TcpForward::bind(current(), self.relay.gateway())?);
            let address = self.relay.address(current(), ms)?.ok_or(io::ErrorKind::NotConnected)?;
            self.udp = Some(retail_udp::Forward::bind(visit, address)?);
            self.lease.check()?;
            if current() != OnlineMode::Internal(visit) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            READY.store(key, Ordering::Release);
            self.lease.check()?;
            return Ok(Some("Enter internal Online"));
        }
        if let Some(forward) = &mut self.forward {
            forward.service(&mut self.relay, || (current(), self.start.elapsed().as_millis() as u64))?;
        }
        if let Some(forward) = &mut self.udp {
            self.lease.drain(|route, bytes| forward.deliver(route, bytes));
            let now = self.start.elapsed().as_millis() as u64;
            forward.service(|route, bytes| {
                self.relay.send(current(), now, route, bytes, scratch, |to, packet| {
                    if !self.lease.accepts_data(to) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    self.socket.write_packet(to, packet)
                })
            })?;
        }
        if TEARDOWN.owner(Phase::Drained).map(u64::from) == Some(key)
            && self.forward.as_ref().is_some_and(|f| f.drained())
            && self.udp.as_ref().is_some_and(|f| f.drained())
        {
            if TEARDOWN.advance(key as u32, Phase::Drained, Phase::Leave) {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
        Ok(None)
    }
}

impl<P: EntryProvider> Drop for Entry<P> {
    fn drop(&mut self) {
        // On deliberate logout the old route still belongs to this lease while it
        // sends LEAVE. Its worker withdraws the account before the join returns.
        self.lease.stop();
        let _ = READY.compare_exchange(self.key, 0, Ordering::AcqRel, Ordering::Acquire);
        let _ = SELECTED.compare_exchange(self.key, 0, Ordering::AcqRel, Ordering::Acquire);
    }
}
