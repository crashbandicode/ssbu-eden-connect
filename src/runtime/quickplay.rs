//! Native private Online is selected at Main on a privately owned boot.
mod account;
pub(super) mod teardown;
mod teardown_native;
use teardown::{Phase, STATE as TEARDOWN};
mod lease;
mod recovery_lease;
mod save_native;
mod default_image;
mod save_preferences;
mod rating;
pub(super) mod save_view;
mod save_writer;
mod play_report;
mod friends_history;
mod provider;
pub(super) use provider::{opensmash, EntryProvider};
mod retail_tcp;
pub(super) mod retail_udp;
pub(super) mod tcp_boundary;

use super::{editor, local_scene, BoundUdp};
use crate::relay::quickplay::profile::{Boot, NativeProfile};
use crate::{
    relay::quickplay::{developer, service::{BoundService, ServiceId, ServiceScope}, OnlineMode},
};
use std::{
    io,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    sync::{Arc, OnceLock},
    time::Instant,
};

static VISIBLE: AtomicBool = AtomicBool::new(false);
static SELECTED: AtomicU64 = AtomicU64::new(0);

// NATIVE is set only by a second, explicit A on the admitted private seat.
// Keep its ownership on transport loss until leaving the native Online sequence.
pub(super) static PRIVATE_BOOT: AtomicBool = AtomicBool::new(false);
const FIXTURE: u8 = 1;
const INTERRUPTED: u8 = 2;
static PRIVATE_ROUTE: AtomicU8 = AtomicU8::new(0);

pub(in crate::runtime) fn fixture_override() -> bool { PRIVATE_ROUTE.load(Ordering::Acquire) == FIXTURE }
pub(super) fn interrupted_boot() -> bool { PRIVATE_ROUTE.load(Ordering::Acquire) == INTERRUPTED }

/// The Phase A account worker requires a visit distinct from every Local Wireless visit.
/// Local Wireless admission numbers originate as u32; native Quickplay uses the high bit.
pub(in crate::runtime) fn regional_account_visit() -> Option<crate::https::Visit> {
    if !PRIVATE_BOOT.load(Ordering::Acquire) || PRIVATE_ROUTE.load(Ordering::Acquire) != 0 { return None; }
    let key = SELECTED.load(Ordering::Acquire);
    if NativeProfile::from_key(key) != Some(NativeProfile::OpenSmash) { return None; }
    let OnlineMode::Internal(mut visit) = preparation_mode(key) else { return None };
    visit.admission = std::num::NonZeroU64::new((1u64 << 63) | key)?;
    Some(visit)
}
static NATIVE: AtomicU64 = AtomicU64::new(0);
static READY: AtomicU64 = AtomicU64::new(0);
static HOOKS: OnceLock<bool> = OnceLock::new();

// Every private account and socket adapter consults this same decision.
#[inline(never)]
fn native_scope() -> account::Scope {
    let key = NATIVE.load(Ordering::Acquire);
    let Some(visit) = NativeProfile::visit(key) else {
        return if PRIVATE_BOOT.load(Ordering::Acquire) { account::Scope::Closed } else { account::Scope::Stock };
    };
    if SELECTED.load(Ordering::Acquire) == key && READY.load(Ordering::Acquire) == key
        && storage_permits(key) {
        account::Scope::Internal(visit)
    } else {
        account::Scope::Closed
    }
}

// Boot-selected providers on the card branch. Both use the same native
// profile; the private fixture and the regional service own distinct records.
fn selected_service(key: u64) -> Option<BoundService> {
    if NativeProfile::from_key(key) != Some(NativeProfile::OpenSmash)
        || key != SELECTED.load(Ordering::Acquire) || interrupted_boot()
    {
        return None;
    }
    let service = if fixture_override() { ServiceId::Internal } else { ServiceId::OpenSmash };
    Some(BoundService { service, generation: std::num::NonZeroU32::new(key as u32)? })
}

pub(super) fn service_scope() -> ServiceScope {
    match native_scope() {
        account::Scope::Stock => ServiceScope::Stock,
        account::Scope::Closed => ServiceScope::Closed,
        account::Scope::Internal(visit) => selected_service(visit.admission.get())
            .map_or(ServiceScope::Closed, ServiceScope::Private),
    }
}

pub(super) fn take_native() -> bool { take_native_for(NativeProfile::OpenSmash) }
pub(super) fn take_native_for(profile: NativeProfile) -> bool {
    let key = profile.key(editor::form_generation());
    !TEARDOWN.busy() && key != 0 && SELECTED.load(Ordering::Acquire) == key && local_scene::main_menu()
        && READY.load(Ordering::Acquire) == key && storage_permits(key)
        && NATIVE.compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

pub(super) fn native_ready() -> bool { native_ready_for(NativeProfile::OpenSmash) }
pub(super) fn native_ready_for(profile: NativeProfile) -> bool {
    let key = profile.key(editor::form_generation());
    key != 0 && READY.load(Ordering::Acquire) == key && SELECTED.load(Ordering::Acquire) == key && storage_permits(key)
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
    let boot = boot.after_restart(crate::relay::quickplay::private_image::visit::recover_cold, super::entry_exists);
    if boot.before_selection() == OnlineMode::Nintendo { return; }
    // Only an explicitly marked lab boot can read the private test endpoint.
    // A marked boot with a missing or invalid fixture never selects the regional service.
    let route = if boot == Boot::Interrupted {
        INTERRUPTED
    } else if super::entry_exists(c"sd:/ultimate/smash-switch-connect/developer-automation")
        .unwrap_or_else(|_| std::process::exit(1)) {
        FIXTURE
    } else { 0 };
    PRIVATE_ROUTE.store(route, Ordering::Release);
    PRIVATE_BOOT.store(true, Ordering::Release);
    let ready = *HOOKS.get_or_init(|| {
        account::install() && retail_tcp::install() &&
            retail_udp::install() && super::game::install().is_ok()
            && teardown_native::install() && rating::install() && save_preferences::supported() && save_native::install() && save_writer::install() && play_report::install() && friends_history::install()
    });
    if !ready {
        // restriction: INTERNAL-ONLINE
        super::event("Private Online startup stopped: required hooks unavailable");
        std::process::exit(1);
    }
}

pub(super) fn visible() -> bool {
    VISIBLE.load(Ordering::Acquire)
}
pub(super) fn show_if_configured() {
    VISIBLE.store(
        PRIVATE_BOOT.load(Ordering::Acquire) && (!fixture_override() || super::entry_exists(developer::SETTINGS).unwrap_or(false)),
        Ordering::Release,
    );
}
pub(super) fn select() -> bool {
    if !visible() { return false; }
    if interrupted_boot() { return editor::request(editor::Action::InternalOnline); }
    if TEARDOWN.busy() {
        if !teardown::recover_on_selection() { return false; }
        if save_view::busy() {
            // The user's request survives the final Main-frame restore. The next
            // generation stays unselected until its predecessor releases storage.
            return editor::request(editor::Action::InternalOnline);
        }
    }
    select_for(NativeProfile::OpenSmash, editor::Action::InternalOnline)
}

pub(super) fn reserve_selection(profile: NativeProfile, generation: u32) -> bool {
    PRIVATE_BOOT.load(Ordering::Acquire) && !interrupted_boot() && !save_view::busy() && !TEARDOWN.busy() && generation != 0 && local_scene::main_menu()
        && NATIVE.load(Ordering::Acquire) == 0 && editor::form_generation() == generation
        && SELECTED.compare_exchange(0, profile.key(generation), Ordering::AcqRel, Ordering::Acquire).is_ok()
}

pub(super) fn select_for(profile: NativeProfile, action: editor::Action) -> bool {
    if !reserve_selection(profile, editor::form_generation()) { return false; }
    if editor::request(action) { return true; }
    revoke();
    false
}

pub(super) fn selected_for(generation: u32) -> bool {
    SELECTED.load(Ordering::Acquire) == NativeProfile::OpenSmash.key(generation) && generation != 0
}

pub(super) fn regional_game_visit(generation: u32) -> Option<crate::https::Visit> {
    let key = NativeProfile::OpenSmash.key(generation);
    let account = regional_account_visit()?;
    let visit = NativeProfile::visit(key)?;
    (account.scene == visit.scene).then_some(visit)
}

pub(super) fn private_owner_present() -> bool {
    interrupted_boot() || SELECTED.load(Ordering::Acquire) != 0 || NATIVE.load(Ordering::Acquire) != 0 || TEARDOWN.busy() || save_view::busy()
}

pub(super) fn rejected(generation: u32) {
    let key = NativeProfile::OpenSmash.key(generation);
    let _ = SELECTED.compare_exchange(key, 0, Ordering::AcqRel, Ordering::Acquire);
}

pub(super) fn revoke() {
    if NATIVE.load(Ordering::Acquire) == 0 {
        SELECTED.store(0, Ordering::Release);
        READY.store(0, Ordering::Release);
    }
}

fn storage_permits(key: u64) -> bool {
    match NativeProfile::from_key(key) {
        Some(NativeProfile::OpenSmash) => save_view::attached(key).unwrap_or(false),
        Some(NativeProfile::Arena) => !save_view::busy(),
        None => false,
    }
}

fn mode(key: u64) -> OnlineMode {
    if !storage_permits(key) { return OnlineMode::Closed; }
    preparation_mode(key)
}

fn preparation_mode(key: u64) -> OnlineMode {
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
    transport: Option<(lease::Lease, Arc<BoundUdp>)>,
    forward: Option<tcp_boundary::TcpForward<P>>,
    udp: Option<retail_udp::Forward>,
    relay: P,
    announced: bool,
}

impl<P: EntryProvider> Entry<P> {
    pub(super) fn open(generation: u32, open_provider: impl FnOnce(&dyn Fn() -> OnlineMode) -> io::Result<P>) -> io::Result<Self> {
        if !PRIVATE_BOOT.load(Ordering::Acquire) { return Err(io::ErrorKind::PermissionDenied.into()); }
        let key = P::PROFILE.key(generation);
        let prepare = || {
            crate::relay::quickplay::private_image::visit::before_private_selection()?;
            open_provider(&|| preparation_mode(key))
        };
        let mut relay = if P::PROFILE == NativeProfile::OpenSmash && !fixture_override() {
            if !matches!(preparation_mode(key), OnlineMode::Internal(_)) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            prepare()?
        } else {
            P::PROFILE.prepare_on_mounted_save(preparation_mode(key), super::entry_exists, prepare)?
        };
        if HOOKS.get() != Some(&true) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !matches!(preparation_mode(key), OnlineMode::Internal(_)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let start = Instant::now();
        let transport = if P::PROFILE == NativeProfile::OpenSmash {
            // The gameplay relay opens only after the native frame publishes the complete store view.
            let binding = relay.image_binding(preparation_mode(key))?;
            save_view::open(key, binding)?;
            None
        } else {
            let socket = Arc::new(BoundUdp::bind_socket(0)?);
            let lease = relay.start_lease(key, start, Arc::clone(&socket))?;
            Some((lease, socket))
        };
        Ok(Self {
            key,
            start,
            transport,
            relay,
            forward: None,
            udp: None,
            announced: false,
        })
    }

    pub(super) fn owner(&self) -> u64 { self.key }

    pub(super) fn for_generation(&self, generation: u32) -> bool {
        self.key == P::PROFILE.key(generation)
    }

    pub(super) fn service(&mut self, scratch: &mut [u8]) -> io::Result<Option<&'static str>> {
        let key = self.key;
        if self.transport.is_none() {
            if preparation_mode(key) == OnlineMode::Closed {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if !save_view::attached(key)? { return Ok(None); }
            // The view is published only after its stores and writer belong to this visit.
            self.start = Instant::now();
            let socket = Arc::new(BoundUdp::bind_socket(0)?);
            let lease = self.relay.start_lease(key, self.start, Arc::clone(&socket))?;
            self.transport = Some((lease, socket));
        }
        let (lease, socket) = self.transport.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        let current = || mode(key);
        let elapsed = self.start.elapsed();
        let ms = elapsed.as_millis() as u64;
        if !matches!(current(), OnlineMode::Internal(_)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        lease.check()?;
        let confirmed = self.relay.confirmed(current(), ms)?;
        if confirmed && !self.announced {
            self.announced = true;
            let OnlineMode::Internal(visit) = current() else { return Err(io::ErrorKind::Interrupted.into()) };
            self.relay.publish_identity(visit, ms)?;
            self.forward = Some(tcp_boundary::TcpForward::bind(current(), self.relay.gateway())?);
            let address = self.relay.address(current(), ms)?.ok_or(io::ErrorKind::NotConnected)?;
            self.udp = Some(retail_udp::Forward::bind(visit, address)?);
            lease.check()?;
            if current() != OnlineMode::Internal(visit) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            READY.store(key, Ordering::Release);
            lease.check()?;
            return Ok(Some("Ready to enter OpenSmash Online"));
        }
        if let Some(forward) = &mut self.forward {
            forward.service(&mut self.relay, || (current(), self.start.elapsed().as_millis() as u64))?;
        }
        if let Some(forward) = &mut self.udp {
            lease.drain(|route, bytes| forward.deliver(route, bytes));
            let now = self.start.elapsed().as_millis() as u64;
            forward.service(|route, bytes| {
                self.relay.send(current(), now, route, bytes, scratch, |to, packet| {
                    if !lease.accepts_data(to) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    socket.write_packet(to, packet)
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
        if let Some((lease, _)) = &mut self.transport { lease.stop(); }
        self.forward.take();
        self.udp.take();
        self.transport.take();
        if P::PROFILE == NativeProfile::OpenSmash { save_view::retired(self.key); }
        let _ = READY.compare_exchange(self.key, 0, Ordering::AcqRel, Ordering::Acquire);
        let _ = SELECTED.compare_exchange(self.key, 0, Ordering::AcqRel, Ordering::Acquire);
    }
}
