//! Native Online service ownership across Main selection, admission and retirement.
mod account;
pub(in crate::runtime) use account::now_seconds as pando_seconds;
mod eden_nso;
pub(in crate::runtime) mod pando;
mod pando_visit;
mod platform_facts;
pub(super) mod teardown;
mod teardown_native;
mod nat_pair;
use teardown::{Phase, STATE as TEARDOWN};
pub(in crate::runtime) mod switch;
/// The picker's four calls and the stored choice (Rulings 1319, 1321).
pub(in crate::runtime) mod selection;
mod lease;
pub(in crate::runtime) mod park;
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
mod game_view;
mod udp_gate;
pub(super) mod enum_udp;
pub(super) mod enum_serial;
pub(super) mod tcp_boundary;

use super::{editor, local_scene, BoundUdp};
use crate::relay::quickplay::profile::{Boot, NativeProfile};
pub(in crate::runtime) use crate::relay::quickplay::service::{BoundService, ServiceId, ServiceScope};
use std::num::NonZeroU32;
/// The socket layer's errno for a datagram too long to send.
const MESSAGE_SIZE: i32 = 90;
use crate::relay::quickplay::OnlineMode;
use std::{
    io,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    sync::{Arc, OnceLock},
    time::Instant,
};

static SELECTED: AtomicU64 = AtomicU64::new(0);

// Native A on the eligible Online tile commits an already admitted visit.
// Keep its ownership on transport loss until leaving the native Online sequence.
pub(super) static PRIVATE_BOOT: AtomicBool = AtomicBool::new(false);

/// Ruling 1307 B1: tell the account stores whether SSC runs on an emulator. SSC's worker, once,
/// before its first pass; out of line so the worker loop's frame stays as it was.
#[inline(never)]
pub(in crate::runtime) fn publish_store_host() { platform_facts::publish(platform_facts::read_host()); }
/// Whether a read of the platform facts said emulator (one relaxed load).
pub(in crate::runtime) fn emulator() -> bool { platform_facts::emulator() }

#[inline]
pub(in crate::runtime) fn private_selected_this_boot() -> bool {
    PRIVATE_BOOT.load(Ordering::Acquire)
}

/// The hooks are installed and warm: SSC can close Nintendo (`PRIVATE_BOOT`) when a private
/// service is chosen. Written once by `install`; without it no private choice is taken (R1321-3).
static FENCEABLE: AtomicBool = AtomicBool::new(false);

pub(super) fn fenceable() -> bool { FENCEABLE.load(Ordering::Acquire) }

/// Title reports and mesh history keep Nintendo out while a private owner is present, and also
/// while a private service is chosen but not yet in charge (R1321 b).
pub(super) fn nintendo_fenced() -> bool {
    private_owner_present() || !selection::nintendo_selected()
}

/// SSC worker only: the events.log line once the birthday hook wrote the neutral date (Ruling
/// 1308 A), once per boot; never the value.
pub(in crate::runtime) fn birthday_line() -> Option<&'static str> {
    account::birthday_filled_once().then_some("account birthday filled")
}

/// SSC worker only: the events.log line for a rating write outcome not logged yet.
pub(in crate::runtime) fn rating_write_line(seen: &mut u64) -> Option<String> {
    rating::write_line(seen)
}
// Adapter residency outlives a private visit. Destination and generation,
// rather than residency, determine which account/store may be used.
const INTERRUPTED: u8 = u8::MAX;
static PRIVATE_ROUTE: AtomicU8 = AtomicU8::new(ServiceId::Nintendo as u8);

/// The selected row, for `ssc.net/1`: the route's service. A Pando visit has its own route.
pub(in crate::runtime) fn route_service() -> Option<ServiceId> { destination() }

fn destination() -> Option<ServiceId> {
    crate::relay::quickplay::service::SERVICES.get(PRIVATE_ROUTE.load(Ordering::Acquire) as usize)
        .map(|descriptor| descriptor.id)
}

/// The route names a file-defined row.
pub(in crate::runtime) fn file_row_selected() -> bool {
    destination().is_some_and(ServiceId::is_file_row)
}

pub(in crate::runtime) fn fixture_override() -> bool {
    destination().is_some_and(|service| service.descriptor().fixture_settings)
}

pub(super) fn interrupted_boot() -> bool {
    PRIVATE_ROUTE.load(Ordering::Acquire) == INTERRUPTED
}

/// The Phase A account worker requires a visit distinct from every Local Wireless visit.
/// Local Wireless admission numbers originate as u32; native Quickplay uses the high bit.
pub(in crate::runtime) fn regional_account_visit() -> Option<crate::https::Visit> {
    if !PRIVATE_BOOT.load(Ordering::Acquire) || destination() != Some(ServiceId::OpenSmash) { return None; }
    let key = SELECTED.load(Ordering::Acquire);
    if NativeProfile::from_key(key) != Some(NativeProfile::OpenSmash) { return None; }
    preparing_service(key)?;
    let OnlineMode::Internal(mut visit) = preparation_mode(key) else { return None };
    visit.admission = std::num::NonZeroU64::new((1u64 << 63) | key)?;
    Some(visit)
}

/// The key of the live `Entry::open_pando` attempt; 0 when none. Begun by the open, ended by a
/// failed open or by the entry's retirement, before its withdrawal.
static PANDO_ATTEMPT: crate::relay::quickplay::pando::visit::AttemptCell =
    crate::relay::quickplay::pando::visit::AttemptCell::new();

/// The Pando visit's account worker: the same admission-bit scheme as the regional visit,
/// for the Pando route only, and only while an open attempt for the selected key is live.
pub(in crate::runtime) fn pando_account_visit() -> Option<crate::https::Visit> {
    if !PRIVATE_BOOT.load(Ordering::Acquire) || destination() != Some(ServiceId::Pando) { return None; }
    let key = SELECTED.load(Ordering::Acquire);
    if !PANDO_ATTEMPT.is(key)
        || NativeProfile::from_key(key) != Some(NativeProfile::OpenSmash) { return None; }
    preparing_service(key)?;
    let OnlineMode::Internal(mut visit) = preparation_mode(key) else { return None };
    visit.admission = std::num::NonZeroU64::new((1u64 << 63) | key)?;
    Some(visit)
}
static NATIVE: AtomicU64 = AtomicU64::new(0);
static READY: AtomicU64 = AtomicU64::new(0);
static HOOKS: OnceLock<bool> = OnceLock::new();

/// The editor retains this pair before starting a provider operation. A
/// generation alone is never sufficient to choose a store or destination.
pub(in crate::runtime) fn preparing_service(key: u64) -> Option<BoundService> {
    if !switch::opening_permitted(u32::try_from(key).ok()?) { return None; }
    let service = destination()?;
    if !service.descriptor().private
        || !matches!(preparation_mode(key), OnlineMode::Internal(_)) {
        return None;
    }
    let bound = BoundService { service, generation: NonZeroU32::new(u32::try_from(key).ok()?)? };
    park::allows(bound).then_some(bound)
}

/// Editor worker: the repeating disconnect notice of a private visit (rating::repeat_notice).
pub(in crate::runtime) fn repeat_notice() {
    if private_selected_this_boot() {
        rating::repeat_notice();
    }
}

pub(in crate::runtime) fn service_scope() -> ServiceScope {
    let key = NATIVE.load(Ordering::Acquire);
    if key != 0 && READY.load(Ordering::Acquire) == key && visit_permits(key) {
        if let Some(bound) = preparing_service(key) {
            return ServiceScope::Private(bound);
        }
    }
    // Nintendo's row requires a finished check that found the retail path not redirected: a
    // redirected, pending or unknown path stays closed. Pando never opens Stock (its own route).
    // Rulings 1319/1321: and only while Nintendo is the SELECTED service; a private choice keeps
    // it closed from the start, through every failed arm, until the player picks Nintendo.
    if destination() == Some(ServiceId::Nintendo) && !private_owner_present() && pando::retail_open()
        && selection::nintendo_selected()
        && park::owner().is_some_and(|b| b.service == ServiceId::Nintendo && park::allows(b)) {
        ServiceScope::Stock
    } else {
        ServiceScope::Closed
    }
}

#[inline(never)]
fn native_scope() -> account::Scope {
    match service_scope() {
        ServiceScope::Stock => account::Scope::Stock,
        ServiceScope::Closed => account::Scope::Closed,
        ServiceScope::Private(bound) => {
            let key = u64::from(bound.generation.get());
            account::Scope::Internal(NativeProfile::visit(key).unwrap())
        }
    }
}

pub(in crate::runtime) fn needs_stock_reference() -> bool {
    teardown_native::STOCK_HISTORY.collecting() && destination() == Some(ServiceId::Nintendo)
}

pub(in crate::runtime) fn freeze_stock_reference() {
    teardown_native::STOCK_HISTORY.freeze();
    // R1319 e: the first settled Main, with the reference the Nintendo park needs frozen: the
    // stored private choice is taken up now. Stays due if it cannot be posted yet.
    let _ = switch::auto_request();
}

/// SSC worker only: writes the choice file after a change and gives its events.log line.
pub(in crate::runtime) fn selection_line() -> Option<&'static str> { selection::worker_turn() }

/// Only OpenSmash's own lobbies have regions.
pub(in crate::runtime) fn on_opensmash() -> bool {
    destination() == Some(ServiceId::OpenSmash)
}

/// OpenSmash's lobby let this console in, and it is at the main menu.
pub(in crate::runtime) fn opensmash_admitted() -> bool { on_opensmash() && native_ready() && local_scene::main_menu() }

/// "Update required" came first and a newer level is known now: the chosen service is taken up as
/// after a sign-in. Editor only.
pub(in crate::runtime) fn try_opensmash_again() {
    if selection::selected() == Some(ServiceId::OpenSmash) { selection::SELECTION.request_take_up(); }
}

/// Pando is the selected service (its counts may stand in its banner, Ruling 987 C).
pub(in crate::runtime) fn on_pando() -> bool {
    destination() == Some(ServiceId::Pando)
}

pub(in crate::runtime) fn banner_mode() -> crate::dashboard_layout::BannerMode {
    use crate::dashboard_layout::BannerMode;
    use crate::relay::quickplay::service::switching::Cause;
    // Offline play stays closed then: what is done there could not be saved.
    if save_view::stuck() { return BannerMode::RecoveryClosed; }
    let refused = || Cause::refused_banner(
        switch::cause(), switch::cause_name(), save_view::returning() && save_view::can_resume_park(),
    );
    if let Some(mode) = switch::banner() {
        if matches!(mode, BannerMode::Refused) && destination() == Some(ServiceId::Nintendo)
            && !teardown_native::STOCK_HISTORY.unopened()
        {
            return BannerMode::RestartForSwitch;
        }
        if matches!(mode, BannerMode::Refused) { return refused(); }
        return mode;
    }
    // R1321: a private choice not in charge. A running switch has its own banner above; here
    // nothing runs, and the tile names the service that a highlight of Online takes up.
    if let Some(id) = selection::selected().filter(|_| selection::waits() && !private_owner_present()) {
        return crate::relay::quickplay::service::selection::waiting_banner(id, selection::status(id));
    }
    // Nintendo's row is closed by the choice, not by the check: the cause says why.
    if destination() == Some(ServiceId::Nintendo) && !selection::nintendo_selected() { return refused(); }
    // Nintendo's row while no private visit owns it: a seen redirect, or a check without a
    // definite answer (`Cause::nintendo_check_banner`).
    if destination() == Some(ServiceId::Nintendo) && !private_owner_present() {
        if let Some(mode) = Cause::nintendo_check_banner(pando::redirect_active(), pando::retail_open(), switch::cause(), pando::turned_away()) {
            return mode;
        }
    }
    match destination() {
        None => BannerMode::RecoveryClosed,
        // After an open failed and the route came back, the cause is shown
        // for three seconds; then, as at any other time on Nintendo, nothing is painted.
        Some(ServiceId::Nintendo) if service_scope() == ServiceScope::Stock => switch::restored_banner(),
        // Only a private service is painted by its name.
        Some(id) if id != ServiceId::Nintendo
            && (native_ready() || matches!(service_scope(), ServiceScope::Private(_))) => {
            BannerMode::Private(id.banner())
        }
        _ => refused(),
    }
}

/// OpenSmash is chosen, and the player has not been told about its new simulation number. Atomics only.
pub(super) fn untested_waits() -> bool {
    selection::selected() == Some(ServiceId::OpenSmash) && crate::service_notice::UNTESTED.waits()
}

/// Authorize the genuine Online decision before the Main script consumes it.
pub(super) fn allow_online_decision(owns_input: bool) -> bool {
    // Not before the panel about an untested simulation number, which comes up on the next frames.
    // restriction: OPENSMASH-UNTESTED
    if untested_waits() { return false; }
    let open = online_decision(owns_input);
    // R1319 a: a press that finds the chosen service not in charge is turned away (its texts as
    // before) and takes the choice up again. Never a fall back to Nintendo.
    if !open && selection::needs_take_up() { let _ = switch::request(); }
    open
}

fn online_decision(owns_input: bool) -> bool {
    match switch::banner() {
        None => (),
        // A switch that was refused before it cut anything leaves the private visit
        // whole. Its Online entry stays open; the refusal stays latched for the next L3.
        Some(crate::dashboard_layout::BannerMode::Refused)
            if destination().is_some_and(|id| id != ServiceId::Nintendo) && native_ready() => (),
        Some(_) => return false,
    }
    match destination() {
        Some(ServiceId::Nintendo) if service_scope() == ServiceScope::Stock => {
            teardown_native::STOCK_HISTORY.opened();
            crate::net_state::TAPS.visit(crate::net_state::Visit::Entered);
            switch::clear_cause();
            true
        }
        Some(ServiceId::Nintendo) => {
            // Ruling 1062 C4: the press ends here. If the check is why, its text is shown.
            if !private_owner_present() { pando::note_turned_away(); }
            false
        }
        // Only the chosen service opens: a private service left in charge by another choice
        // does not (R1321-1).
        Some(route) => selection::selected() == Some(route) && owns_input && take_native_for(NativeProfile::OpenSmash),
        None => false,
    }
}
pub(super) fn take_native_for(profile: NativeProfile) -> bool {
    let key = profile.decision_key(NATIVE.load(Ordering::Acquire), editor::form_generation());
    if key == 0 || SELECTED.load(Ordering::Acquire) != key || !local_scene::main_menu()
        || READY.load(Ordering::Acquire) != key { return false; }
    save_view::entered();
    if !storage_permits(key) || !save_view::unborrowed() {
        let native = NATIVE.load(Ordering::Acquire);
        if native != 0 { save_view::away(native); }
        if profile == NativeProfile::OpenSmash && (native == 0 || teardown::whole_at_main()) {
            if let Some(bound) = preparing_service(key) { save_view::request_entry(bound); }
        }
        return false;
    }
    // `take_native` refuses a first entry during a retirement and re-admits only this visit.
    park::take_native(key)
}

pub(super) fn resume_online_decision(owns_input: bool) -> bool {
    if save_view::returning() { return false; }
    let key = SELECTED.load(Ordering::Acquire);
    let live = preparing_service(key).filter(|bound| owns_input && READY.load(Ordering::Acquire) == key
        && selection::selected() == Some(bound.service));
    match save_view::resume_entry(live) {
        None => false,
        Some(true) if online_decision(true) => true,
        // Nothing entered. Retire a swap that raced a takeover before returning control to stock.
        Some(_) => {
            if save_view::owns_image() && key != 0 { revoke(); }
            // A visit that was in Online before is not revoked: its image goes back once more.
            let native = NATIVE.load(Ordering::Acquire);
            if native != 0 { save_view::away(native); }
            false
        }
    }
}

pub(super) fn native_ready() -> bool { native_ready_for(NativeProfile::OpenSmash) }
pub(super) fn native_ready_for(profile: NativeProfile) -> bool {
    let key = profile.decision_key(NATIVE.load(Ordering::Acquire), editor::form_generation());
    key != 0 && READY.load(Ordering::Acquire) == key && SELECTED.load(Ordering::Acquire) == key && worker_permitted(key)
}

pub(super) fn main_transition(sequence: u32) {
    save_view::cancel_entry();
    // The native transaction owns its old route across scene notifications.
    let owner = NATIVE.load(Ordering::Acquire);
    if owner != 0 { save_view::away(owner); }
    if TEARDOWN.draining() || teardown::back_owner().map(u64::from) == Some(owner) || teardown_native::owns_secure_session(owner) { return; }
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
    // Ruling 1308 A: the emulator verdict is published before any game code can load the
    // account cache (the birthday hook below only reads it).
    platform_facts::publish_at_start();
    // The file's defining lines are read once, here on the plugin thread, never in a hook.
    // They fix which row index belongs to which token for the whole boot.
    crate::relay::quickplay::service::init_boot_table(switch::SERVICE_LIST.as_ref());
    // Pando's first redirect check, on its own helper thread; nothing here waits for it.
    pando::boot(super::dashboard::tick());
    switch::warm();
    let recovered = boot.after_restart(crate::relay::quickplay::private_image::visit::recover_cold);
    if recovered == Boot::Interrupted {
        PRIVATE_ROUTE.store(INTERRUPTED, Ordering::Release);
    }

    // Install while the plugin starts. Never patch a native task or its import
    // while the player is switching services. Cold callbacks pass through.
    let prepared = *HOOKS.get_or_init(|| {
        park::boot() && teardown_native::install() && account::install() && retail_tcp::install()
            && retail_udp::install() && game_view::install() && super::shared_game_hooks().is_ok() && rating::install()
            && save_preferences::supported() && save_native::install() && save_writer::install()
            && play_report::install() && friends_history::install()
    });
    if !recovered.fence_recovery(&PRIVATE_BOOT, || prepared && warm_preinstalled()) {
        // restriction: INTERNAL-ONLINE
        super::event("Private Online recovery stopped: required hooks unavailable");
        std::process::exit(1);
    }
    let fenceable = prepared && warm_preinstalled();
    FENCEABLE.store(fenceable, Ordering::Release);
    // Rulings 1319/1321: the stored choice, read here on the plugin thread before the game's own
    // code runs. A private choice closes Nintendo from the first game instruction: the fence, as
    // `fence_recovery` sets it, and the Stock rule in `service_scope`. Without the hooks SSC
    // cannot close Nintendo, so the choice is Nintendo for this start and the file stays.
    // Ruling 1330 C: only "hooks not ready" reads Nintendo. A stored row the list does not offer
    // stays the choice (its switch holds it); a private choice that is no row this start, or a
    // file that could not be read (`held`), is held unnamed with the fence up and its file kept.
    let (stored, held) = selection::read_stored();
    if stored != ServiceId::Nintendo || held {
        if fenceable {
            PRIVATE_BOOT.store(true, Ordering::Release);
            if held {
                selection::hold_unnamed();
                // restriction: INTERNAL-ONLINE
                switch::note("Private Online unavailable");
            } else {
                selection::adopt(stored);
            }
        } else {
            // restriction: INTERNAL-ONLINE
            switch::note("Private Online unavailable");
            // The file stays as it is (R1321-3): Nintendo's status does not write over it.
            selection::keep_file();
            super::event("stored service not taken up: hooks unavailable");
        }
    }
}

fn warm_preinstalled() -> bool {
    if HOOKS.get() != Some(&true) { return false; }
    if private_selected_this_boot() { return true; }
    if !account::warm() || !retail_tcp::warm() { return false; }
    rating::warm();
    true
}

pub(super) fn reserve_selection(profile: NativeProfile, generation: u32) -> bool {
    let Some(service) = destination().filter(|s| *s != ServiceId::Nintendo) else { return false };
    let Some(epoch) = NonZeroU32::new(generation) else { return false };
    let key = profile.key(generation);
    if !PRIVATE_BOOT.load(Ordering::Acquire) || interrupted_boot() || save_view::busy() || TEARDOWN.busy()
        || !local_scene::main_menu() || NATIVE.load(Ordering::Acquire) != 0 || editor::form_generation() != generation
        || SELECTED.compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return false;
    }
    if park::activate(BoundService { service, generation: epoch }) { return true; }
    let _ = SELECTED.compare_exchange(key, 0, Ordering::AcqRel, Ordering::Acquire);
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

/// Who holds native Online and the title's save, for the menu's requests (Ruling 1330 A). The
/// reservation of a service that is only admitted at Main is not a native visit.
/// Editor only; atomics and one try_lock.
pub(super) fn hold() -> crate::form_input::Hold {
    crate::form_input::Hold::of(crate::form_input::Facts {
        interrupted: interrupted_boot(),
        // A recorded Back alone is no teardown: that visit is whole at Main.
        retiring: TEARDOWN.busy() && teardown::back_owner().is_none(),
        entered: NATIVE.load(Ordering::Acquire) != 0,
        back: teardown::whole_at_main(),
        switching: switch::running(),
        armed: SELECTED.load(Ordering::Acquire) != 0,
        save_view: save_view::busy(),
    })
}

/// Why a visit (`Hold::Visit`) refuses the menu's request, in the switch's own texts.
pub(super) fn refusal() -> &'static str {
    if interrupted_boot() { "Previous private save has not retired" }
    else if TEARDOWN.busy() { "Previous Online visit has not retired" }
    else { "Previous Online visit is still open" }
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
        let armed = SELECTED.swap(0, Ordering::AcqRel) != 0;
        READY.store(0, Ordering::Release);
        // Ruling 1330 A: a disarmed service stays chosen and the next settled Main takes it up
        // again (`switch::auto_request`), not only an Online press. Only when something was
        // armed: a revoke that clears nothing asks for nothing. One atomic store; hooks call this.
        if armed && !selection::nintendo_selected() { selection::SELECTION.request_take_up(); }
    }
}

/// Ruling 1330 B: a pick the switch did not take may be taken on a later frame: a switch or a
/// teardown is running. Anything else (hooks not ready, an interrupted start) will not change by
/// waiting, and the picker closes. try_lock and atomics only.
pub(super) fn pick_waits() -> bool {
    !interrupted_boot() && (switch::running() || TEARDOWN.busy() || save_view::busy() || super::parked::held())
}

fn storage_permits(key: u64) -> bool {
    match NativeProfile::from_key(key) {
        Some(NativeProfile::OpenSmash) => preparing_service(key)
            .is_some_and(save_view::attached),
        Some(NativeProfile::Arena) => !save_view::busy(),
        None => false,
    }
}

// The connection of a visit that was in Online lives on at Main and through an offline mode, on
// the title's own save. Online itself still needs the service's (`storage_permits`).
fn visit_permits(key: u64) -> bool {
    storage_permits(key) || NativeProfile::from_key(key) == Some(NativeProfile::OpenSmash)
        && preparing_service(key).is_some_and(save_view::suspended)
}

// An SSC transport may run with a reserved file. Native title callbacks still require
// visit_permits and NATIVE; PREPARED never lends a save, ratings or preferences.
fn worker_permitted(key: u64) -> bool {
    if NativeProfile::from_key(key) == Some(NativeProfile::OpenSmash) && NATIVE.load(Ordering::Acquire) == 0 {
        return preparing_service(key).is_some_and(|bound| save_view::prepared(bound).unwrap_or(false));
    }
    visit_permits(key)
}

fn mode(key: u64) -> OnlineMode {
    if !worker_permitted(key) { return OnlineMode::Closed; }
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

enum Provider<P> {
    Relay(P),
    Companion(Option<Box<(crate::relay::quickplay::eden_nso::Admitted,
                          crate::relay::quickplay::eden_nso::seat::Seat)>>),
    /// A Pando visit: its routes and fresh envelope, published once the private image is ready.
    Pando(crate::relay::quickplay::pando::visit::Stage<Box<pando_visit::Prepared>>),
}

pub(super) struct Entry<P: EntryProvider = tcp_boundary::Relay> {
    bound: BoundService,
    key: u64,
    start: Instant,
    transport: Option<(lease::Lease, Arc<BoundUdp>)>,
    forward: Option<tcp_boundary::TcpForward<P>>,
    udp: Option<retail_udp::Forward>,
    provider: Provider<P>,
    announced: bool,
}

impl Entry {
    /// Before the park seals old: free this visit's seat on its relay.
    pub(super) fn depart(&self, old: BoundService) {
        if let (Some((lease, socket)), Provider::Relay(relay)) = (&self.transport, &self.provider) {
            lease.depart(old, socket, relay);
        }
    }

    pub(super) fn open_companion(generation: u32) -> io::Result<Self> {
        let key = NativeProfile::OpenSmash.key(generation);
        let bound = preparing_service(key).filter(|b| b.service == ServiceId::EdenNso)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if HOOKS.get() != Some(&true) { return Err(io::ErrorKind::Unsupported.into()); }
        crate::relay::quickplay::private_image::visit::before_private_selection()?;
        let start = Instant::now();
        // Use the existing online admission worker's 12-second network budget.
        let prepared = eden_nso::Prepared::open(bound, start + std::time::Duration::from_secs(12))?;
        if preparing_service(key) != Some(bound) { return Err(io::ErrorKind::Interrupted.into()); }
        save_view::open(key, prepared.image)?;
        Ok(Self { bound, key, start, transport: None, forward: None, udp: None,
            provider: Provider::Companion(Some(Box::new((prepared.routes, prepared.seat)))), announced: false })
    }

    /// A Pando visit (stage P2), on Pando's own private route. Editor thread only.
    #[inline(never)]
    pub(super) fn open_pando(generation: u32) -> Result<Self, crate::relay::quickplay::pando::visit::OpenFailure> {
        use crate::relay::quickplay::pando::visit::{OpenFailure, Stage};
        let key = NativeProfile::OpenSmash.key(generation);
        let bound = preparing_service(key).filter(|b| b.service == ServiceId::Pando).ok_or(OpenFailure::Closed)?;
        if HOOKS.get() != Some(&true) { return Err(OpenFailure::Closed); }
        crate::relay::quickplay::private_image::visit::before_private_selection().map_err(|_| OpenFailure::Save)?;
        let prepared = pando_visit::Prepared::open(bound, key)?;
        Ok(Self { bound, key, start: Instant::now(), transport: None, forward: None, udp: None,
            provider: Provider::Pando(Stage::Pending(prepared)), announced: false })
    }
}

impl<P: EntryProvider> Entry<P> {
    pub(super) fn open(generation: u32, open_provider: impl FnOnce(BoundService, &dyn Fn() -> Option<BoundService>) -> io::Result<P>) -> io::Result<Self> {
        if !PRIVATE_BOOT.load(Ordering::Acquire) { return Err(io::ErrorKind::PermissionDenied.into()); }
        let key = P::PROFILE.key(generation);
        let bound = preparing_service(key).ok_or(io::ErrorKind::PermissionDenied)?;
        let prepare = || {
            crate::relay::quickplay::private_image::visit::before_private_selection()?;
            open_provider(bound, &|| preparing_service(key).filter(|current| *current == bound))
        };
        // The captured row decides the fixture exclusion, even if selection changes during I/O.
        let mut relay = P::PROFILE.prepare_visit(
            preparation_mode(key), bound.service.descriptor().fixture_settings, super::entry_exists, prepare,
        )?;
        if HOOKS.get() != Some(&true) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if preparing_service(key) != Some(bound) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let start = Instant::now();
        let transport = if P::PROFILE == NativeProfile::OpenSmash {
            // Reserve the service file before the relay opens. The title still owns its save.
            let binding = relay.image_binding(bound, preparation_mode(key))?;
            save_view::open(key, binding)?;
            None
        } else {
            let socket = Arc::new(BoundUdp::bind_private(0, bound)?);
            let lease = relay.start_lease(key, start, Arc::clone(&socket))?;
            Some((lease, socket))
        };
        Ok(Self {
            bound,
            key,
            start,
            transport,
            provider: Provider::Relay(relay),
            forward: None,
            udp: None,
            announced: false,
        })
    }

    pub(super) fn owner(&self) -> u64 { self.key }

    /// The reason byte of the server's refusal, if that is what ended this visit.
    pub(super) fn refusal(&self) -> Option<u8> {
        self.transport.as_ref().and_then(|(lease, _)| lease.refusal())
    }

    /// A Pando visit that ended before its publication finished: its open failed.
    pub(super) fn pando_open_failed(&self) -> bool {
        matches!(&self.provider, Provider::Pando(stage) if !stage.is_published())
    }

    /// True while this visit forwards native datagrams.
    pub(super) fn forwarding(&self) -> bool { self.udp.is_some() }

    pub(super) fn for_generation(&self, generation: u32) -> bool {
        self.key == P::PROFILE.key(generation) && preparing_service(self.key) == Some(self.bound)
    }

    pub(super) fn service(&mut self, scratch: &mut [u8]) -> io::Result<Option<ServiceId>> {
        let key = self.key;
        let bound = self.bound;
        let relay = match &mut self.provider {
            Provider::Relay(relay) => relay,
            Provider::Companion(pending) => {
                if preparing_service(key) != Some(bound) { return Err(io::ErrorKind::Interrupted.into()); }
                if save_view::prepared(bound)? && pending.is_some() {
                    let (routes, seat) = *pending.take().unwrap();
                    routes.publish_fixture_seat(seat)?;
                    if preparing_service(key) != Some(bound) { return Err(io::ErrorKind::Interrupted.into()); }
                    switch::publish_ready(key)?;
                    return Ok(Some(bound.service));
                }
                return Ok(None);
            }
            Provider::Pando(stage) => return pando_visit::service(bound, key, stage),
        };
        if self.transport.is_none() {
            if preparing_service(key) != Some(bound) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if !save_view::prepared(bound)? { return Ok(None); }
            self.start = Instant::now();
            let socket = Arc::new(BoundUdp::bind_private(0, bound)?);
            let lease = relay.start_lease(key, self.start, Arc::clone(&socket))?;
            self.transport = Some((lease, socket));
        }
        let (lease, socket) = self.transport.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        let current = || {
            if preparing_service(key) == Some(bound) { mode(key) } else { OnlineMode::Closed }
        };
        let elapsed = self.start.elapsed();
        let ms = elapsed.as_millis() as u64;
        if !matches!(current(), OnlineMode::Internal(_)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        lease.check()?;
        let confirmed = relay.confirmed(current(), ms)?;
        if confirmed && !self.announced {
            self.announced = true;
            let OnlineMode::Internal(visit) = current() else { return Err(io::ErrorKind::Interrupted.into()) };
            relay.publish_bound_identity(bound, visit, ms)?;
            self.forward = Some(tcp_boundary::TcpForward::bind(current(), relay.gateway())?);
            let address = relay.address(current(), ms)?.ok_or(io::ErrorKind::NotConnected)?;
            self.udp = Some(retail_udp::Forward::bind(visit, address)?);
            lease.check()?;
            if current() != OnlineMode::Internal(visit) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            lease.check()?;
            switch::publish_ready(key)?;
            return Ok(Some(bound.service));
        }
        // The log stamps this pass's sends, deliveries and stream reads (coordinator Order R555).
        crate::net_state::ARRIVALS.tick(super::mode_provider::now_ms());
        if let Some(forward) = &mut self.forward {
            forward.service(relay, || (current(), self.start.elapsed().as_millis() as u64))?;
        }
        if let Some(forward) = &mut self.udp {
            let delivery = forward.delivery();
            lease.drain(ms, &delivery, |serial, route, bytes| {
                let outcome = forward.deliver(serial, route, bytes);
                crate::net_state::ARRIVALS.delivery(*route.from.ip(), bytes, outcome);
                outcome
            });
            let now = self.start.elapsed().as_millis() as u64;
            forward.service(now, |route, bytes| {
                // The relay retires on a send error, so a full outer socket
                // is reported beside the result and the datagram is kept.
                let mut blocked = false;
                relay.send(current(), now, route, bytes, scratch, |to, packet| {
                    if !lease.accepts_data(to) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    // A short count or a size error is counted for events.log; the result is unchanged.
                    let faults = &crate::net_state::ARRIVALS;
                    match socket.write_unlogged(to, packet) {
                        Ok(0) => { blocked = true; Ok(()) }
                        Ok(n) if n == packet.len() => Ok(()),
                        Ok(_) => { faults.send_fault(*route.to.ip(), false); Err(io::ErrorKind::WriteZero.into()) }
                        Err(error) => {
                            if error.raw_os_error() == Some(MESSAGE_SIZE) { faults.send_fault(*route.to.ip(), true); }
                            Err(error)
                        }
                    }
                })?;
                Ok(if blocked { crate::outbox::Offer::Retry } else { crate::outbox::Offer::Delivered })
            })?;
        }
        Ok(None)
    }
}

impl<P: EntryProvider> Drop for Entry<P> {
    fn drop(&mut self) {
        // Join the local lease worker before releasing the socket and save view.
        if let Some((lease, _)) = &mut self.transport { lease.stop(); }
        self.forward.take();
        self.udp.take();
        self.transport.take();
        if matches!(self.provider, Provider::Companion(_)) { account::withdraw(self.bound); }
        // The Pando account visit ends before the withdrawal clears its routes and envelope.
        if matches!(self.provider, Provider::Pando(_)) {
            crate::relay::quickplay::pando::visit::retire(&PANDO_ATTEMPT, self.key, || account::withdraw(self.bound));
            pando_visit::retired(self.key);
        }
        if P::PROFILE == NativeProfile::OpenSmash { save_view::retired(self.bound); }
        let _ = READY.compare_exchange(self.key, 0, Ordering::AcqRel, Ordering::Acquire);
        let _ = SELECTED.compare_exchange(self.key, 0, Ordering::AcqRel, Ordering::Acquire);
        crate::net_state::TAPS.peers(0);
        crate::net_state::TAPS.visit(crate::net_state::Visit::Closed);
        // Both UDP sockets have now closed, even if setup failed before forwarding.
        super::socket_error_summary();
    }
}
