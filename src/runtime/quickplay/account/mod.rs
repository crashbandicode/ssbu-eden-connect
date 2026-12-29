//! Account callbacks for the explicitly selected internal visit.
use crate::{https::Visit, relay::quickplay::{profile::NativeProfile, service::{BoundService, ServiceId, ServiceScope}}};
use crate::relay::quickplay::eden_nso::{Admitted, seat::Seat};
use std::{ffi::CStr, io, sync::{Arc, Mutex, atomic::{AtomicU64, AtomicUsize, Ordering}}};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Scope<T = Visit> {
    Stock,
    Internal(T),
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    Service(BoundService),
    Arena(Visit),
}

#[cfg(test)]
impl std::fmt::Debug for Owner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Service(bound) => bound.fmt(f),
            Self::Arena(_) => f.write_str("Arena visit"),
        }
    }
}

impl From<Visit> for Owner {
    fn from(visit: Visit) -> Self { Self::Arena(visit) }
}

impl From<BoundService> for Owner {
    fn from(bound: BoundService) -> Self { Self::Service(bound) }
}

type AccountScope = Scope<Owner>;

impl Owner {
    // The native worker stores two words. Arena retains both original Visit words.
    // A service key uses the otherwise impossible zero scene.
    fn words(self) -> (u64, u64) {
        match self {
            Self::Service(bound) => (0, bound.key()),
            Self::Arena(visit) => (visit.scene.get(), visit.admission.get()),
        }
    }
}

impl From<ServiceScope> for AccountScope {
    fn from(scope: ServiceScope) -> Self {
        match scope {
            ServiceScope::Stock => Self::Stock,
            ServiceScope::Closed => Self::Closed,
            ServiceScope::Private(bound) => Self::Internal(Owner::Service(bound)),
        }
    }
}

const FREE: usize = 0;
const RESERVED: usize = 1;

struct Worker {
    owner: AtomicUsize,
    scene: AtomicU64,
    admission: AtomicU64,
}

impl Worker {
    const fn new() -> Self {
        Self {
            owner: AtomicUsize::new(FREE),
            scene: AtomicU64::new(0),
            admission: AtomicU64::new(0),
        }
    }

    fn bind(&self, worker: usize, visit: Owner) -> bool {
        if worker <= RESERVED
            || self
                .owner
                .compare_exchange(FREE, RESERVED, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return false;
        }
        let (scene, admission) = visit.words();
        self.scene.store(scene, Ordering::Relaxed);
        self.admission.store(admission, Ordering::Relaxed);
        self.owner.store(worker, Ordering::Release);
        true
    }

    fn take(&self, worker: usize, current: impl FnOnce() -> AccountScope) -> Option<AccountScope> {
        if worker <= RESERVED
            || self
                .owner
                .compare_exchange(worker, RESERVED, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return None;
        }
        let scene = self.scene.load(Ordering::Relaxed);
        let admission = self.admission.load(Ordering::Relaxed);
        self.owner.store(FREE, Ordering::Release);
        let scope = current();
        Some(match scope {
            Scope::Internal(owner) if owner.words() == (scene, admission) => scope,
            _ => Scope::Closed,
        })
    }
}

// An unbound ordinary Utility job can use stock. A retained job has to match
// the current account even when the title has returned to an ordinary service.
fn utility_route(binding: Result<Option<Owner>, ()>, scope: AccountScope) -> Route<Owner> {
    match (binding, scope) {
        (Ok(None), Scope::Stock) => Route::Stock,
        (Ok(Some(bound)), Scope::Internal(current)) if bound == current => Route::Fixture(bound),
        _ => Route::Closed,
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Route<T> {
    Stock,
    Fixture(T),
    Closed,
}

// Maximum fixture string, including the native fixed-width name and final NUL.
const CACHE_CAPACITY: usize = b"ssbu-port.1.".len() + 16 + 1 + 32 + 1;

struct Companion {
    seat: Arc<Seat>,
    routes: Admitted,
}

impl Drop for Companion {
    fn drop(&mut self) {
        // The title may still own a read reference for a synchronous NEX copy.
        // Invalidate it before withdrawal returns or the next visit can publish.
        self.seat.retire();
    }
}

enum Cache {
    Relay([u8; CACHE_CAPACITY]),
    Companion(Arc<Companion>),
    /// A Pando login pins the envelope in `Provider::pando` for its generation.
    Pando,
}

/// Seconds of the system tick: the one clock both the Pando publisher and the hooks read.
#[cfg(target_os = "switch")]
pub(in crate::runtime) fn now_seconds() -> u64 {
    (unsafe { skyline::nn::os::GetSystemTick() } as u64) / 19_200_000
}

struct Fixture {
    visit: Owner,
    cache: Cache,
    length: usize,
    id: u64,
    country: Option<[u8; 4]>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Cache::Relay(bytes) = &mut self.cache { crate::https::wipe(bytes); }
        if let Some(country) = &mut self.country {
            crate::https::wipe(country);
        }
        unsafe { std::ptr::write_volatile(&mut self.id, 0) };
    }
}

impl Fixture {
    fn load(
        visit: Owner,
        country: Option<[u8; 4]>,
        fill: impl FnOnce(&mut [u8], &mut usize, &mut [u8; 8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut fixture = Self {
            visit,
            cache: Cache::Relay([0; CACHE_CAPACITY]),
            length: 0,
            id: 0,
            country,
        };
        let mut id = [0; 8];
        let Cache::Relay(cache) = &mut fixture.cache else { unreachable!() };
        let filled = fill(cache, &mut fixture.length, &mut id);
        fixture.id = u64::from_le_bytes(id);
        crate::https::wipe(&mut id);
        filled?;
        let filled = cache
            .get(..=fixture.length)
            .ok_or(io::ErrorKind::InvalidData)?;
        CStr::from_bytes_with_nul(filled).map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(fixture)
    }
}

pub(super) struct Provider {
    fixture: Mutex<Option<Fixture>>,
    arena_fixture: Mutex<Option<Fixture>>,
    // Only station_ip reads this view. A concurrent native send holds
    // fixture, sometimes across the peer's only station conversion.
    // Publication and withdrawal always take fixture before station.
    station: Mutex<Option<Arc<Companion>>>,
    /// The live Pando visit's envelope: written by its plugin worker, read lock-free.
    pando: crate::https::pando::live::Published,
    /// The live Pando visit's addresses, keyed by its `BoundService` key, read lock-free.
    routes: crate::relay::quickplay::pando::routes::PandoRoutes,
}

impl Provider {
    pub(super) const fn new() -> Self {
        Self {
            fixture: Mutex::new(None),
            arena_fixture: Mutex::new(None),
            station: Mutex::new(None),
            pando: crate::https::pando::live::Published::new(),
            routes: crate::relay::quickplay::pando::routes::PandoRoutes::new(),
        }
    }

    /// Publishes (or renews) the live Pando visit's envelope. Plugin worker only. `current`
    /// is checked under the publication lock, as withdrawal takes the same lock.
    ///
    /// `account` becomes the native login's account id. ASSUMPTION (to confirm on the
    /// first run): the NEX login takes Pando's pid from `/api/me` as its account id.
    /// `country` (two uppercase letters from `/api/me`) answers the title's utility country job.
    pub(super) fn publish_pando(&self, bound: BoundService, account: u64, country: [u8; 2], envelope: &[u8],
                                expires_at: u64, current: impl Fn() -> bool) -> io::Result<()> {
        if bound.service != ServiceId::Pando { return Err(io::ErrorKind::InvalidInput.into()); }
        let owner = Owner::Service(bound);
        let mut active = self.fixture.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
        if !current() { return Err(io::ErrorKind::Interrupted.into()); }
        if active.as_ref().is_some_and(|fixture| fixture.visit != owner) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let generation = u64::from(bound.generation.get());
        if !self.pando.publish(generation, expires_at, account, envelope) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let [first, second] = country;
        *active = Some(Fixture { visit: owner, cache: Cache::Pando, length: 0, id: account,
            country: Some([first, second, 0, 0]) });
        Ok(())
    }

    /// Publishes the Pando visit's auth and NAT addresses for the hooks. Editor thread, at
    /// visit entry. `current` is checked under the publication lock, which withdrawal also
    /// takes after clearing the routes, so a publication racing withdrawal cannot outlive it.
    pub(super) fn publish_pando_routes(&self, bound: BoundService, routes: crate::relay::quickplay::pando::RouteSet,
                                       current: impl Fn() -> bool) -> io::Result<()> {
        if bound.service != ServiceId::Pando { return Err(io::ErrorKind::InvalidInput.into()); }
        let _active = self.fixture.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
        if !current() { return Err(io::ErrorKind::Interrupted.into()); }
        if !self.routes.publish_visit(bound.key(), routes) { return Err(io::ErrorKind::AlreadyExists.into()); }
        Ok(())
    }

    /// The editor publishes routes, then the envelope, once. On failure, close account
    /// admission before withdrawing this visit's publication, just as on normal retirement.
    pub(super) fn publish_pando_visit(&self, bound: BoundService, routes: crate::relay::quickplay::pando::RouteSet,
                                      fresh: &crate::https::pando::live::Fresh, expires_at: u64,
                                      attempt: &crate::relay::quickplay::pando::visit::AttemptCell,
                                      current: impl Fn() -> bool) -> io::Result<()> {
        if bound.service != ServiceId::Pando { return Err(io::ErrorKind::InvalidInput.into()); }
        let key = u64::from(bound.generation.get());
        let live = || attempt.is(key) && current();
        let result = self.publish_pando_routes(bound, routes, live).and_then(|()|
            self.publish_pando(bound, fresh.account, fresh.country, fresh.envelope.bytes(), expires_at, live));
        if result.is_err() {
            crate::relay::quickplay::pando::visit::retire(attempt, key, || self.withdraw(Owner::Service(bound)));
        }
        result
    }

    /// Editor only. A terminal renewal stops new logins immediately, but the live
    /// visit keeps its routes and country. A pinned native copy can still finish.
    pub(super) fn revoke_pando_login(&self, bound: BoundService) {
        if bound.service != ServiceId::Pando { return; }
        let current = self.fixture.lock().unwrap_or_else(|error| error.into_inner());
        if current.as_ref().is_some_and(|fixture| fixture.visit == Owner::Service(bound)) {
            self.pando.clear();
        }
    }

    /// Only publish_pando writes this cell, and only after verifying the visit.
    /// Neither native call needs the fixture mutex or the heap allocator.
    fn pando_login(&self, scope: AccountScope, now: u64) -> Option<crate::https::pando::live::Login<'_>> {
        let Scope::Internal(Owner::Service(bound)) = scope else { return None };
        if bound.service != ServiceId::Pando { return None; }
        self.pando.login(u64::from(bound.generation.get()), now)
    }

    fn store(&self, visit: Owner) -> Option<&Mutex<Option<Fixture>>> {
        match visit {
            Owner::Service(bound) if bound.service.descriptor().private || bound.service == ServiceId::Pando
                => Some(&self.fixture),
            Owner::Arena(raw) if NativeProfile::from_key(raw.admission.get()) == Some(NativeProfile::Arena) => Some(&self.arena_fixture),
            _ => None,
        }
    }

    /// Called by the relay owner after confirmation and on refresh. Leases and
    /// visit invalidation are owned by the caller, which withdraws on exit.
    pub(super) fn publish(
        &self,
        visit: Owner,
        country: Option<[u8; 4]>,
        fill: impl FnOnce(&mut [u8], &mut usize, &mut [u8; 8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if matches!(visit, Owner::Service(bound) if matches!(bound.service, ServiceId::EdenNso | ServiceId::Pando)) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let store = self.store(visit).ok_or(io::ErrorKind::InvalidInput)?;
        let mut current = store.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
        if current.as_ref().is_some_and(|fixture| fixture.visit != visit) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        // Admission can retire on the outer worker while this fixture is being filled.
        // Keep lease validation and publication under the same lock as withdrawal.
        match Fixture::load(visit, country, fill) {
            Ok(fixture) => {
                *current = Some(fixture);
                Ok(())
            }
            Err(error) => {
                if current
                    .as_ref()
                    .is_some_and(|fixture| fixture.visit == visit)
                {
                    *current = None;
                }
                Err(error)
            }
        }
    }

    fn publish_companion(&self, verified: Admitted, seat: Seat,
                         current: impl Fn() -> Option<BoundService>) -> io::Result<()> {
        let bound = verified.owner();
        let owner = Owner::Service(bound);
        let mut active = self.fixture.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
        if current() != Some(bound) || !seat.available(bound) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if active.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let mut station = self.station.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
        let visit = Arc::new(Companion { seat: Arc::new(seat), routes: verified });
        *station = Some(Arc::clone(&visit));
        *active = Some(Fixture { visit: owner, cache: Cache::Companion(visit),
            country: None, length: 0, id: 0 });
        Ok(())
    }

    // The hook borrows the same routes and flags as datagram(), with one
    // try-lock. No reference count operations or network I/O under this guard.
    fn convert_station(&self, bound: BoundService, text: Option<&str>, native: Option<std::net::Ipv4Addr>)
        -> crate::relay::quickplay::eden_nso::Conversion
    {
        use crate::relay::quickplay::eden_nso::{kept_literal, station_conversion, STATION_LITERALS};
        text.and_then(|text| {
            let station = self.station.try_lock().ok()?;
            let visit = station.as_ref()?;
            if visit.routes.owner() != bound || !visit.seat.available(bound) {
                return None;
            }
            let route = visit.routes.stream_address(bound, text, None);
            let conversion = station_conversion(STATION_LITERALS, route, native);
            if let Some(ip) = kept_literal(conversion, native) { visit.routes.matched(bound, ip); }
            Some(conversion)
        }).unwrap_or_else(|| station_conversion(STATION_LITERALS, None, native))
    }

    // Borrow a stable view across the title's synchronous native copy, without
    // holding the publication lock or adding a 3 KiB array to the hook's frame.
    fn companion_seat(&self, scope: AccountScope) -> Option<Arc<Seat>> {
        let Scope::Internal(Owner::Service(bound)) = scope else { return None };
        if bound.service != ServiceId::EdenNso { return None; }
        match self.access(scope, |fixture| match &fixture.cache {
            Cache::Companion(visit) => Route::Fixture(Arc::clone(&visit.seat)),
            Cache::Relay(_) | Cache::Pando => Route::Closed,
        }) {
            Route::Fixture(seat) => Some(seat),
            _ => None,
        }
    }

    fn with_companion<T>(&self, bound: BoundService, read: impl FnOnce(&Admitted) -> Option<T>) -> Option<T> {
        match self.access(Scope::Internal(Owner::Service(bound)), |fixture| match &fixture.cache {
            Cache::Companion(companion) if companion.seat.available(bound) => read(&companion.routes)
                .map_or(Route::Closed, Route::Fixture),
            _ => Route::Closed,
        }) {
            Route::Fixture(address) => Some(address),
            _ => None,
        }
    }

    /// Only the relay owner withdraws, after invalidating admission. Wait for
    /// any callback copying the fixture so that close always finishes the wipe.
    pub(super) fn withdraw(&self, visit: Owner) {
        // Pando: the routes' owner goes to 0 first, so every hook refuses from here on. A
        // late withdrawal clears nothing of the next visit (the key differs).
        let pando = match visit {
            Owner::Service(bound) if bound.service == ServiceId::Pando => Some(bound.key()),
            _ => None,
        };
        if let Some(key) = pando { self.routes.clear(key); }
        let Some(store) = self.store(visit) else {
            return;
        };
        let mut current = store.lock().unwrap_or_else(|error| error.into_inner());
        // Again under the lock: a publication that was already past its check has now finished.
        if let Some(key) = pando { self.routes.clear(key); }
        if current
            .as_ref()
            .is_some_and(|fixture| fixture.visit == visit)
        {
            if matches!(visit, Owner::Service(bound) if bound.service == ServiceId::EdenNso) {
                *self.station.lock().unwrap_or_else(|error| error.into_inner()) = None;
            }
            // An old worker can finish after the next visit has published.
            if matches!(visit, Owner::Service(bound) if bound.service == ServiceId::Pando) {
                self.pando.clear();
            }
            *current = None;
        }
    }

    fn access<T>(&self, scope: AccountScope, f: impl FnOnce(&Fixture) -> Route<T>) -> Route<T> {
        let visit = match scope {
            Scope::Stock => return Route::Stock,
            Scope::Internal(visit) => visit,
            Scope::Closed => return Route::Closed,
        };
        let Some(store) = self.store(visit) else {
            return Route::Closed;
        };
        let Ok(current) = store.try_lock() else {
            return Route::Closed;
        };
        match current.as_ref() {
            Some(fixture) if fixture.visit == visit => {
                if let (Cache::Companion(companion), Owner::Service(bound)) = (&fixture.cache, visit) {
                    if !companion.seat.available(bound) { return Route::Closed; }
                }
                f(fixture)
            },
            _ => Route::Closed,
        }
    }

    pub(super) fn availability(&self, scope: AccountScope, output: &mut bool) -> Route<()> {
        self.access(scope, |_| {
            *output = true;
            Route::Fixture(())
        })
    }

    fn arena_descriptor_id(&self, scope: ServiceScope, native_id: u64) -> u64 {
        match self.access(scope.into(), |fixture| Route::Fixture(fixture.id)) {
            Route::Stock => native_id,
            Route::Fixture(id) => id,
            Route::Closed => 0,
        }
    }

    fn utility_country(&self, visit: Owner) -> Route<[u8; 4]> {
        if !matches!(visit, Owner::Service(_)) {
            return Route::Closed;
        }
        self.access(Scope::Internal(visit), |fixture| {
            if let (Cache::Companion(companion), Owner::Service(bound)) = (&fixture.cache, visit) {
                return companion.seat.country(bound).map_or(Route::Closed, Route::Fixture);
            }
            fixture.country.map_or(Route::Closed, Route::Fixture)
        })
    }

    fn load_outputs(&self, scope: AccountScope, output: &mut [u8], length: &mut usize) -> Route<u64> {
        self.access(scope, |fixture| {
            let cache = match &fixture.cache {
                Cache::Relay(cache) => cache,
                Cache::Companion(companion) => {
                    let Owner::Service(bound) = fixture.visit else { return Route::Closed };
                    let Some((len, id)) = companion.seat.read_acquisition(bound, output)
                        else { return Route::Closed };
                    *length = len;
                    return Route::Fixture(id);
                }
                // The envelope never fits the cache: `pando_login` only.
                Cache::Pando => return Route::Closed,
            };
            let Some(dest) = output.get_mut(..=fixture.length) else {
                return Route::Closed;
            };
            dest.copy_from_slice(&cache[..=fixture.length]);
            *length = fixture.length;
            Route::Fixture(fixture.id)
        })
    }
}

#[cfg(target_os = "switch")]
mod hooks;
#[cfg(target_os = "switch")]
mod stock;
#[cfg(target_os = "switch")]
pub(super) use hooks::{birthday_filled_once, convert_station, with_companion, install, publish, publish_companion, publish_pando,
    publish_pando_visit, pando_revoke_handoff, pando_clears_verification, pando_auth, pando_convert, pando_datagram, pando_outbound, pando_external, pando_external_port, pando_login_live, pando_observe_nat, pando_nat, pando_record_secure, pando_record_mapped_secure, pando_secure_target, pando_secure, pando_station_name, pando_stream, pando_stream_check, revoke_pando_login, warm,
    withdraw};

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;

    fn visit(generation: u32) -> Owner {
        Owner::Service(BoundService {
            service: ServiceId::Internal,
            generation: std::num::NonZeroU32::new(generation).unwrap(),
        })
    }

    #[test]
    fn arena_descriptor_uses_only_the_admitted_service_and_generation() {
        let provider = Provider::new();
        let bound = BoundService {
            service: ServiceId::OpenSmash,
            generation: std::num::NonZeroU32::new(1).unwrap(),
        };
        provider.publish(bound.into(), None, |_, _, id| {
            *id = 42u64.to_le_bytes();
            Ok(())
        }).unwrap();

        assert_eq!(provider.arena_descriptor_id(ServiceScope::Private(bound), 7), 42);
        for other in [
            BoundService { generation: std::num::NonZeroU32::new(2).unwrap(), ..bound },
            BoundService { service: ServiceId::Internal, ..bound },
            BoundService { service: ServiceId::EdenNso, ..bound },
        ] {
            assert_eq!(provider.arena_descriptor_id(ServiceScope::Private(other), 7), 0);
        }
        let _reader = provider.fixture.lock().unwrap();
        assert_eq!(provider.arena_descriptor_id(ServiceScope::Private(bound), 7), 0);
        assert_eq!(provider.arena_descriptor_id(ServiceScope::Closed, 7), 0);
        assert_eq!(provider.arena_descriptor_id(ServiceScope::Stock, 7), 7);
    }

    #[test]
    fn routes_only_the_published_visit_and_preserves_failed_outputs() {
        let provider = Provider::new();
        let mut token = [0xa5; CACHE_CAPACITY];
        token[..4].copy_from_slice(b"abc\0");
        *provider.fixture.lock().unwrap() = Some(Fixture {
            visit: visit(1),
            cache: Cache::Relay(token),
            length: 3,
            id: 0xff00_0102_0304_0506,
            country: None,
        });

        let mut available = false;
        assert_eq!(
            provider.availability(Scope::Stock, &mut available),
            Route::Stock
        );
        assert_eq!(
            provider.availability(Scope::Internal(visit(2)), &mut available),
            Route::Closed
        );
        assert!(!available);
        assert_eq!(
            provider.availability(Scope::Internal(visit(1)), &mut available),
            Route::Fixture(())
        );
        assert!(available);

        let admission_only_changed = Owner::Arena(Visit {
            admission: NonZeroU64::new(2).unwrap(),
            scene: NonZeroU64::new(1).unwrap(),
        });
        let mut bytes = [0xa5; 5];
        let mut length = 7;
        assert_eq!(
            provider.load_outputs(
                Scope::Internal(admission_only_changed),
                &mut bytes,
                &mut length
            ),
            Route::Closed
        );
        assert_eq!(
            provider.load_outputs(Scope::Closed, &mut bytes, &mut length),
            Route::Closed
        );
        assert_eq!(
            provider.load_outputs(Scope::Internal(visit(1)), &mut bytes[..3], &mut length),
            Route::Closed
        );
        assert_eq!((bytes, length), ([0xa5; 5], 7));
        assert_eq!(
            provider.load_outputs(Scope::Internal(visit(1)), &mut bytes, &mut length),
            Route::Fixture(0xff00_0102_0304_0506)
        );
        assert_eq!((&bytes, length), (b"abc\0\xa5", 3));

        let active_reader = provider.fixture.lock().unwrap();
        assert_eq!(
            provider.load_outputs(Scope::Internal(visit(1)), &mut bytes, &mut length),
            Route::Closed
        );
        drop(active_reader);
        provider.withdraw(visit(2));
        assert_eq!(
            provider.load_outputs(Scope::Internal(visit(1)), &mut bytes, &mut length),
            Route::Fixture(0xff00_0102_0304_0506)
        );
        provider.withdraw(visit(1));
        assert_eq!(
            provider.load_outputs(Scope::Internal(visit(1)), &mut bytes, &mut length),
            Route::Closed
        );
    }

    #[test]
    fn a_station_literal_seen_once_during_a_nat_send_opens_only_that_visits_peer() {
        use crate::relay::quickplay::eden_nso::{tests::peer_visit, Conversion, Role};
        use std::{net::{Ipv4Addr, SocketAddrV4}, num::NonZeroU32};

        let provider = Provider::new();
        let bound = BoundService { service: ServiceId::EdenNso, generation: NonZeroU32::MIN };
        let peer = Ipv4Addr::new(192, 168, 88, 60);
        let target = SocketAddrV4::new(peer, 50000);
        let publish = |owner| {
            let seat = Seat::new(owner, NonZeroU32::MIN, *b"CA", &[b'x'; 256]).unwrap();
            provider.publish_companion(peer_visit(owner, &[peer]), seat, || Some(owner)).unwrap();
        };
        let open = |owner| [false, true].map(|inbound| {
            provider.with_companion(owner, |v| v.datagram(owner, target, inbound)) == Some(target)
        });
        publish(bound);
        assert_eq!(open(bound), [false; 2]);

        // send_guest keeps its read through the native send. Run the one
        // station conversion on a second thread entirely inside that window.
        let text = peer.to_string();
        let kept = provider.with_companion(bound, |v| {
            let ip = v.resolve_role(bound, Role::NatPrimary, "nat1.example")?;
            v.datagram(bound, SocketAddrV4::new(ip, 102), false)?;
            Some(std::thread::scope(|s| {
                s.spawn(|| provider.convert_station(bound, Some(&text), Some(peer))).join().unwrap()
            }))
        });
        assert!(matches!(kept, Some(Conversion::Native)));
        assert_eq!(open(bound), [true; 2]);
        provider.withdraw(bound.into());
        assert_eq!(open(bound), [false; 2]);
        let next = BoundService { generation: NonZeroU32::new(2).unwrap(), ..bound };
        assert!(provider.station.lock().unwrap().is_none());
        publish(next);
        provider.convert_station(bound, Some(&text), Some(peer));
        assert_eq!(open(next), [false; 2]);
    }

    #[test]
    fn companion_publication_requires_verified_owner_and_retires_with_account() {
        use crate::relay::quickplay::eden_nso::tests::admitted_fixture;
        use std::num::NonZeroU32;
        let bound = BoundService { service: ServiceId::EdenNso, generation: NonZeroU32::MIN };
        let other = BoundService { service: ServiceId::Internal, ..bound };
        let seat = || Seat::new(bound, NonZeroU32::MIN, *b"CA", &[b'x'; 256]).unwrap();
        use crate::relay::quickplay::eden_nso::Role;
        let provider = Provider::new();
        let scope = Scope::Internal(Owner::Service(bound));
        assert!(provider.publish(Owner::Service(bound), None, |_, _, _| panic!("wrong publisher")).is_err());
        assert!(provider.publish_companion(admitted_fixture(bound), seat(), || Some(other)).is_err());
        assert!(provider.companion_seat(scope).is_none());
        provider.publish_companion(admitted_fixture(bound), seat(), || Some(bound)).unwrap();
        assert_eq!(provider.utility_country(Owner::Service(bound)), Route::Fixture(*b"CA\0\0"));
        assert!(provider.with_companion(bound, |visit| visit.resolve_role(bound, Role::NatPrimary, "nat1.example")).is_some());
        assert!(provider.with_companion(bound, |visit| visit.resolve_role(bound, Role::NatSecondary, "nat1.example")).is_none());
        assert!(provider.publish_companion(admitted_fixture(bound), seat(), || Some(bound)).is_err());
        let borrowed = provider.companion_seat(scope).unwrap();
        assert!(borrowed.native_login(bound).is_some_and(|(_, text)| text.to_bytes().len() == 256));
        let mut out = [0; 257];
        let mut length = 0;
        assert!(matches!(provider.load_outputs(scope, &mut out, &mut length), Route::Fixture(1)));
        assert!(length == 256 && out[256] == 0);
        provider.withdraw(Owner::Service(other));
        assert!(provider.companion_seat(scope).is_some());
        provider.withdraw(Owner::Service(bound));
        assert!(borrowed.native_login(bound).is_none());
        assert!(provider.with_companion(bound, |visit| visit.resolve_role(bound, Role::NatPrimary, "nat1.example")).is_none());
        assert!(provider.companion_seat(scope).is_none());
        assert!(matches!(provider.load_outputs(scope, &mut out, &mut length), Route::Closed));
    }

    #[test]
    fn close_waits_for_an_account_reader_and_clears_the_fixture() {
        use std::{sync::mpsc, thread, time::Duration};

        let provider = Provider::new();
        let visit = visit(1);
        provider
            .publish(visit, Some(*b"US\0\0"), |_, _, _| Ok(()))
            .unwrap();
        let reader = provider.fixture.lock().unwrap();
        thread::scope(|scope| {
            let (started, start) = mpsc::sync_channel(0);
            let (finished, finish) = mpsc::sync_channel(1);
            let owner = &provider;
            scope.spawn(move || {
                started.send(()).unwrap();
                owner.withdraw(visit);
                finished.send(()).unwrap();
            });
            start.recv().unwrap();
            let before_release = finish.recv_timeout(Duration::from_millis(50));
            drop(reader);
            assert_eq!(before_release, Err(mpsc::RecvTimeoutError::Timeout));
            finish.recv().unwrap();
        });
        assert!(provider.fixture.lock().unwrap().is_none());
    }

    #[test]
    fn retirement_serializes_with_fixture_publication() {
        use std::{sync::mpsc, thread, time::Duration};

        let provider = Provider::new();
        let visit = visit(1);
        let owner = &provider;
        thread::scope(|scope| {
            let (filling, began) = mpsc::sync_channel(0);
            let (resume, released) = mpsc::sync_channel(0);
            scope.spawn(move || {
                owner.publish(visit, None, |_, _, _| {
                    filling.send(()).unwrap();
                    released.recv().unwrap();
                    Ok(())
                }).unwrap();
            });
            began.recv().unwrap();
            let (closing, started) = mpsc::sync_channel(0);
            let (closed, finished) = mpsc::sync_channel(1);
            scope.spawn(move || {
                closing.send(()).unwrap();
                owner.withdraw(visit);
                closed.send(()).unwrap();
            });
            started.recv().unwrap();
            let before_release = finished.recv_timeout(Duration::from_millis(50));
            resume.send(()).unwrap();
            assert_eq!(before_release, Err(mpsc::RecvTimeoutError::Timeout));
            finished.recv().unwrap();
        });
        assert!(provider.fixture.lock().unwrap().is_none());
    }

    #[test]
    fn retained_account_and_cache_use_service_even_when_generations_match() {
        let generation = std::num::NonZeroU32::new(7).unwrap();
        for (first, second) in [(ServiceId::Internal, ServiceId::OpenSmash),
                                (ServiceId::OpenSmash, ServiceId::Internal)] {
            let provider = Provider::new();
            let bound = |service| BoundService { service, generation };
            let old = Owner::Service(bound(first));
            let new = Owner::Service(bound(second));
            let live = AccountScope::from(ServiceScope::Private(bound(second)));
            let worker = Worker::new();
            assert!(worker.bind(0x10, old));
            assert_eq!(worker.take(0x10, || live), Some(Scope::Closed));
            assert!(worker.bind(0x10, new));
            assert_eq!(worker.take(0x10, || live), Some(live));
            assert_eq!(utility_route(Ok(Some(old)), live), Route::Closed);
            assert_eq!(utility_route(Ok(Some(old)), Scope::Stock), Route::Closed);
            assert_eq!(utility_route(Ok(Some(new)), live), Route::Fixture(new));
            let publish = |owner, byte, country| provider.publish(owner, Some(country), |cache, length, id| {
                cache[0] = byte;
                *length = 1;
                *id = u64::from(byte).to_le_bytes();
                Ok(())
            });
            publish(old, b'a', *b"CA\0\0").unwrap();
            assert!(publish(new, b'b', *b"US\0\0").is_err());
            provider.withdraw(old);
            publish(new, b'b', *b"US\0\0").unwrap();

            // A delayed old publisher cannot fill or invalidate the new cache.
            assert!(provider.publish(old, None, |_, _, _| panic!("foreign fill")).is_err());
            provider.withdraw(old);
            let mut available = false;
            let mut bytes = [0xa5; 2];
            let mut length = 3;
            assert_eq!(provider.availability(Scope::Internal(old), &mut available), Route::Closed);
            assert!(!available);
            assert_eq!(provider.load_outputs(Scope::Internal(old), &mut bytes, &mut length), Route::Closed);
            assert_eq!((bytes, length), ([0xa5; 2], 3));
            assert_eq!(provider.utility_country(old), Route::Closed);
            assert_eq!(provider.availability(live, &mut available), Route::Fixture(()));
            assert!(available);
            assert_eq!(provider.load_outputs(live, &mut bytes, &mut length), Route::Fixture(u64::from(b'b')));
            assert_eq!((bytes, length), (*b"b\0", 1));
            assert_eq!(provider.utility_country(new), Route::Fixture(*b"US\0\0"));
        }
    }

    #[test]
    fn provider_domains_keep_identity_and_revocation_independent() {
        let provider = Provider::new();
        let opensmash = visit(3);
        let arena = Owner::Arena(NativeProfile::visit((1 << 32) | 3).unwrap());
        let unknown = Owner::Arena(Visit {
            admission: NonZeroU64::new((2 << 32) | 3).unwrap(),
            scene: NonZeroU64::new(3).unwrap(),
        });
        for (visit, label, user_id) in [(opensmash, b"room", 1u64), (arena, b"rank", 2u64)] {
            provider
                .publish(
                    visit,
                    (visit == opensmash).then_some(*b"US\0\0"),
                    |cache, length, id| {
                        cache[..4].copy_from_slice(label);
                        *length = 4;
                        *id = user_id.to_le_bytes();
                        Ok(())
                    },
                )
                .unwrap();
        }
        assert!(
            provider
                .publish(unknown, None, |_, _, _| panic!("foreign domain was loaded"))
                .is_err()
        );

        assert_eq!(
            provider.utility_country(opensmash),
            Route::Fixture(*b"US\0\0")
        );
        assert_eq!(provider.utility_country(visit(4)), Route::Closed);
        assert_eq!(provider.utility_country(arena), Route::Closed);
        assert_eq!(provider.utility_country(unknown), Route::Closed);

        let mut cache = [0xa5; 6];
        let mut length = 9;
        let opensmash_reader = provider.fixture.lock().unwrap();
        assert_eq!(
            provider.load_outputs(Scope::Internal(arena), &mut cache, &mut length),
            Route::Fixture(2)
        );
        assert_eq!((&cache, length), (b"rank\0\xa5", 4));
        assert_eq!(
            provider.load_outputs(Scope::Internal(opensmash), &mut cache, &mut length),
            Route::Closed
        );
        drop(opensmash_reader);

        assert_eq!(
            provider.load_outputs(Scope::Stock, &mut cache, &mut length),
            Route::Stock
        );
        assert_eq!(
            provider.load_outputs(Scope::Closed, &mut cache, &mut length),
            Route::Closed
        );
        assert_eq!(
            provider.load_outputs(Scope::Internal(unknown), &mut cache, &mut length),
            Route::Closed
        );

        // An invalid C string revokes this visit only.
        assert!(
            provider
                .publish(arena, None, |cache, length, _| {
                    cache[..5].copy_from_slice(b"r\0nk\0");
                    *length = 4;
                    Ok(())
                })
                .is_err()
        );
        provider.withdraw(arena);
        assert_eq!(
            provider.load_outputs(Scope::Internal(arena), &mut cache, &mut length),
            Route::Closed
        );
        assert_eq!(
            provider.load_outputs(Scope::Internal(opensmash), &mut cache, &mut length),
            Route::Fixture(1)
        );
        assert_eq!((&cache, length), (b"room\0\xa5", 4));
        provider.withdraw(opensmash);
        assert_eq!(provider.utility_country(opensmash), Route::Closed);
    }

    fn pando(generation: u32) -> BoundService {
        BoundService { service: ServiceId::Pando, generation: std::num::NonZeroU32::new(generation).unwrap() }
    }

    #[test]
    fn a_live_pando_visit_lends_its_whole_envelope_for_its_generation_only() {
        let provider = Provider::new();
        let bound = pando(5);
        let envelope = vec![b'e'; crate::https::pando::envelope::ENVELOPE_LIMIT];
        assert!(envelope.len() >= CACHE_CAPACITY, "the envelope never fits the cache");
        provider.publish_pando(bound, 0x1234, *b"CA", &envelope, 100, || true).unwrap();
        let live = Scope::Internal(Owner::Service(bound));
        {
            let _busy = provider.fixture.lock().unwrap();
            let login = provider.pando_login(live, 10).unwrap();
            let (account, bytes) = login.credentials(10).unwrap();
            assert_eq!(account, 0x1234);
            assert_eq!(bytes.strip_suffix(&[0]), Some(envelope.as_slice()));
            assert!(login.credentials(100).is_none(), "expired at argument use");
        }
        // The 63 B cache path never serves it, truncated or otherwise.
        let mut cache = [0; CACHE_CAPACITY];
        assert_eq!(provider.load_outputs(live, &mut cache, &mut 0), Route::Closed);
        // Availability and the account id ride on the same fixture.
        assert_eq!(provider.availability(live, &mut false), Route::Fixture(()));
        // Another generation, another service, an expired proof: closed.
        assert!(provider.pando_login(Scope::Internal(Owner::Service(pando(6))), 10).is_none());
        assert!(provider.pando_login(Scope::Internal(visit(5)), 10).is_none());
        assert!(provider.pando_login(live, 100).is_none());
        for scope in [Scope::Stock, Scope::Closed] {
            assert!(provider.pando_login(scope, 10).is_none());
        }
        let mut small = [0xa5; 64];
        assert_eq!(crate::https::pando::live::fill(&provider.pando, 5, 10, &mut small), None);
        assert_eq!(small, [0; 64]);
    }

    #[test]
    fn a_pando_publication_needs_its_current_visit_and_retires_with_it() {
        let provider = Provider::new();
        let bound = pando(5);
        let live = Scope::Internal(Owner::Service(bound));
        assert_eq!(provider.publish_pando(bound, 1, *b"CA", b"env", 100, || false).unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(provider.publish_pando(visit_bound(5), 1, *b"CA", b"env", 100, || true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        // The relay cache path never takes a Pando visit.
        assert!(provider.publish(Owner::Service(bound), None, |_, _, _| panic!("loaded")).is_err());
        provider.publish_pando(bound, 1, *b"CA", b"env", 100, || true).unwrap();
        // Renewal for the same visit replaces the envelope.
        provider.publish_pando(bound, 1, *b"CA", b"renewed", 200, || true).unwrap();
        let login = provider.pando_login(live, 150).unwrap();
        assert_eq!(login.credentials(150), Some((1, &b"renewed\0"[..])));
        // Another visit cannot publish over it.
        assert_eq!(provider.publish_pando(pando(6), 1, *b"CA", b"x", 100, || true).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        provider.withdraw(Owner::Service(bound));
        assert!(login.credentials(150).is_none());
        assert!(provider.pando_login(live, 150).is_none());
        assert_eq!(provider.availability(live, &mut false), Route::Closed);
        // Even with a fixture back for this visit, the retired envelope stays unreadable.
        *provider.fixture.lock().unwrap() = Some(Fixture { visit: Owner::Service(bound), cache: Cache::Pando, length: 0, id: 1, country: None });
        assert!(provider.pando_login(live, 150).is_none());
    }

    #[test]
    fn a_late_pando_withdrawal_cannot_revoke_the_next_login() {
        let provider = Provider::new();
        let old = Owner::Service(pando(5));
        provider.publish_pando(pando(5), 1, *b"CA", b"old", 100, || true).unwrap();
        provider.withdraw(old);
        provider.publish_pando(pando(6), 2, *b"CA", b"new", 200, || true).unwrap();
        provider.withdraw(old);
        let live = Scope::Internal(Owner::Service(pando(6)));
        let login = provider.pando_login(live, 150).unwrap();
        assert_eq!(login.credentials(150), Some((2, &b"new\0"[..])));
    }

    #[test]
    fn renewal_revokes_the_old_arguments_but_pins_storage_until_native_return() {
        let provider = Provider::new();
        let bound = pando(5);
        let live = Scope::Internal(Owner::Service(bound));
        provider.publish_pando(bound, 1, *b"CA", b"first", 100, || true).unwrap();
        let login = provider.pando_login(live, 10).unwrap();
        let (_, borrowed) = login.credentials(10).unwrap();
        provider.publish_pando(bound, 1, *b"CA", b"second", 110, || true).unwrap();
        assert!(login.credentials(11).is_none());
        assert_eq!(provider.publish_pando(bound, 1, *b"CA", b"third", 120, || true).unwrap_err().kind(),
                   io::ErrorKind::WouldBlock);
        assert_eq!(borrowed, b"first\0");
        drop(login);
        provider.publish_pando(bound, 1, *b"CA", b"third", 120, || true).unwrap();
    }

    #[test]
    fn pando_utility_country_is_published_country() {
        let provider = Provider::new();
        let live = Owner::Service(pando(5));
        assert_eq!(provider.utility_country(live), Route::Closed, "nothing published");
        provider.publish_pando(pando(5), 1, *b"JP", b"env", 100, || true).unwrap();
        assert_eq!(provider.utility_country(live), Route::Fixture(*b"JP\0\0"));
        assert_eq!(provider.utility_country(Owner::Service(pando(6))), Route::Closed);
        provider.publish_pando(pando(5), 1, *b"CA", b"renewed", 200, || true).unwrap();
        assert_eq!(provider.utility_country(live), Route::Fixture(*b"CA\0\0"), "renewal carries its own");
        provider.withdraw(live);
        assert_eq!(provider.utility_country(live), Route::Closed);
    }

    #[test]
    fn ending_renewal_revokes_only_the_matching_login_before_expiry() {
        use crate::relay::quickplay::pando::visit::{Jobs, Renewal};
        use std::net::Ipv4Addr;
        for reason in [Jobs::SignedOut, Jobs::Barred] {
            let provider = Provider::new();
            let bound = pando(5);
            let scope = Scope::Internal(Owner::Service(bound));
            let mut renewal = Renewal::new(40, 100);
            let routes = crate::relay::quickplay::pando::RouteSet::fixture(Ipv4Addr::new(203, 0, 113, 10),
                [Ipv4Addr::new(203, 0, 113, 11), Ipv4Addr::UNSPECIFIED]);
            provider.publish_pando_routes(bound, routes, || true).unwrap();
            provider.publish_pando(bound, 1, *b"US", b"env", 100, || true).unwrap();
            let pending = provider.pando_login(scope, 40).unwrap();
            let (_, borrowed) = pending.credentials(40).unwrap();
            provider.revoke_pando_login(pando(4));
            provider.revoke_pando_login(visit_bound(5));
            assert!(pending.credentials(41).is_some());
            assert_eq!(renewal.ended(reason, || provider.revoke_pando_login(bound)), Some(reason.line()));
            assert!(renewal.stopped());
            assert!(provider.pando_login(scope, 42).is_none());
            assert!(pending.credentials(42).is_none());
            assert_eq!(borrowed, b"env\0");
            assert!(provider.routes.owner_is(bound.key()));
            assert_eq!(provider.utility_country(Owner::Service(bound)), Route::Fixture(*b"US\0\0"));
        }
    }

    #[test]
    fn withdraw_pando_clears_routes_and_envelope() {
        use std::net::Ipv4Addr;
        const AUTH: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
        const NAT: [Ipv4Addr; 2] = [Ipv4Addr::new(203, 0, 113, 11), Ipv4Addr::UNSPECIFIED];
        const ROUTES: crate::relay::quickplay::pando::RouteSet = crate::relay::quickplay::pando::RouteSet::fixture(AUTH, NAT);
        let provider = Provider::new();
        let bound = pando(5);
        let key = bound.key();
        let live = Scope::Internal(Owner::Service(bound));
        assert_eq!(provider.publish_pando_routes(bound, ROUTES, || false).unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(provider.publish_pando_routes(visit_bound(5), ROUTES, || true).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(provider.routes.auth(key), None);
        provider.publish_pando_routes(bound, ROUTES, || true).unwrap();
        assert_eq!(provider.publish_pando_routes(pando(6), ROUTES, || true).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        provider.publish_pando(bound, 1, *b"US", b"env", 100, || true).unwrap();
        assert_eq!((provider.routes.auth(key), provider.routes.nat(key, 0), provider.routes.nat(key, 1)),
                   (Some(AUTH), Some(NAT[0]), None));
        assert!(provider.pando_login(live, 10).is_some());
        // Another visit's (late) withdrawal touches neither.
        provider.withdraw(Owner::Service(pando(4)));
        provider.withdraw(Owner::Service(visit_bound(5)));
        assert_eq!(provider.routes.auth(key), Some(AUTH));
        assert!(provider.pando_login(live, 10).is_some());
        provider.withdraw(Owner::Service(bound));
        assert!(!provider.routes.owner_is(key));
        assert_eq!((provider.routes.auth(key), provider.routes.nat(key, 0)), (None, None));
        assert!(provider.pando_login(live, 10).is_none());
        assert_eq!(provider.utility_country(Owner::Service(bound)), Route::Closed);
        // Routes published without an envelope are withdrawn too, and the next visit can publish.
        provider.publish_pando_routes(pando(6), ROUTES, || true).unwrap();
        provider.withdraw(Owner::Service(pando(6)));
        assert!(!provider.routes.owner_is(pando(6).key()));
        provider.publish_pando_routes(pando(7), ROUTES, || true).unwrap();
        assert!(provider.routes.owner_is(pando(7).key()));
    }

    /// P2 C21 (operator 2026-12-27): the fence keeps each service's data at its own service; the
    /// game's own datagrams pass. Only Pando's preflight answer supplies service routes, and a
    /// withdrawn (parked or switched) visit passes nothing.
    #[test]
    fn game_udp_is_independent_of_service_names_until_the_visit_is_withdrawn() {
        use crate::relay::quickplay::pando::{Addresses, visit_routes, routes::DatagramMiss, visit::AttemptCell};
        use std::net::{Ipv4Addr, SocketAddrV4};

        let mut retail = Addresses::default();
        let mut own = Addresses::default();
        let retail_ips = [Ipv4Addr::new(198, 51, 101, 9), Ipv4Addr::new(198, 51, 101, 10)];
        for ip in retail_ips { retail.push(ip); }
        let host = Ipv4Addr::new(203, 0, 114, 1);
        own.push(host);
        let routes = visit_routes(&retail, &own).unwrap();
        assert!(!retail_ips.contains(&routes.auth()) && routes.nat().iter().all(|ip| !retail_ips.contains(ip)));
        let provider = Provider::new();
        let attempt = AttemptCell::new();
        let visit = pando(5);
        let key = visit.key();
        assert!(attempt.begin(5));
        let fresh = crate::https::pando::live::Fresh { account: 1, country: *b"US", requested_at: 0,
            envelope: crate::https::Scratch::concat(&[&b"env"[..]]), lifetime: 3600, username: None };
        provider.publish_pando_visit(visit, routes, &fresh, 100, &attempt, || true).unwrap();
        // A game endpoint can share an IP with a retail name checked during preflight.
        for ip in retail_ips {
            let peer = SocketAddrV4::new(ip, 4000);
            assert_eq!(provider.routes.datagram_check(key, peer), Ok(peer));
        }
        assert!(provider.routes.record_mapped_handoff(key, Ipv4Addr::LOCALHOST, 60002).is_some());
        for ip in retail_ips {
            let peer = SocketAddrV4::new(ip, 4000);
            assert_eq!(provider.routes.datagram_check(key, peer), Ok(peer));
        }
        // Opponents pass both ways with no admission, any number of them, before and after
        // a second Secure handoff in the same visit.
        let opponent = |i: u8| SocketAddrV4::new(Ipv4Addr::new(198, 51, 102, i), 4000 + u16::from(i));
        for i in 1..=64 { assert_eq!(provider.routes.datagram(key, opponent(i)), Some(opponent(i))); }
        assert!(provider.routes.record_mapped_handoff(key, Ipv4Addr::LOCALHOST, 60002).is_some());
        for i in 1..=64 { assert_eq!(provider.routes.datagram(key, opponent(i)), Some(opponent(i))); }
        // Sign-out does not cut the game's own traffic; parking (withdrawal) closes everything.
        provider.revoke_pando_login(visit);
        assert_eq!(provider.routes.datagram(key, opponent(1)), Some(opponent(1)));
        provider.withdraw(Owner::Service(visit));
        assert_eq!(provider.routes.datagram_check(key, opponent(1)), Err(DatagramMiss::Visit));
        // A Nintendo selection publishes no Pando table: no Pando key passes anything.
        assert_eq!(provider.routes.datagram_check(pando(6).key(), opponent(1)), Err(DatagramMiss::Visit));
    }
    #[test]
    fn a_pando_visit_publication_unwinds_on_error_and_is_tried_once() {
        use crate::relay::quickplay::pando::{visit::{AttemptCell, retire}, RouteSet};
        use std::{cell::Cell, net::Ipv4Addr};
        const ROUTES: RouteSet = RouteSet::fixture(Ipv4Addr::new(203, 0, 113, 10),
            [Ipv4Addr::new(203, 0, 113, 11), Ipv4Addr::UNSPECIFIED]);
        let fresh = crate::https::pando::live::Fresh { account: 1, country: *b"US", requested_at: 0,
            envelope: crate::https::Scratch::concat(&[&b"env"[..]]), lifetime: 3600, username: None };
        let live = |bound: BoundService| Scope::Internal(Owner::Service(bound));
        // The envelope step fails after the routes were published: the routes are unwound,
        // each step's check ran once, and nothing was tried again.
        let provider = Provider::new();
        let attempt = AttemptCell::new();
        assert!(attempt.begin(5));
        let checks = Cell::new(0);
        let current = || { checks.set(checks.get() + 1); checks.get() == 1 };
        assert_eq!(provider.publish_pando_visit(pando(5), ROUTES, &fresh, 100, &attempt, current).unwrap_err().kind(),
                   io::ErrorKind::Interrupted);
        assert_eq!(checks.get(), 2);
        assert!(!attempt.is(5), "failure ends account admission before returning to the editor");
        assert!(!provider.routes.owner_is(pando(5).key()));
        assert!(provider.pando_login(live(pando(5)), 10).is_none());
        // Another visit's fixture refuses the envelope: only this visit's routes are unwound.
        assert!(attempt.begin(5));
        provider.publish_pando(pando(4), 2, *b"CA", b"other", 100, || true).unwrap();
        assert_eq!(provider.publish_pando_visit(pando(5), ROUTES, &fresh, 100, &attempt, || true).unwrap_err().kind(),
                   io::ErrorKind::AlreadyExists);
        assert!(!attempt.is(5), "failure ends account admission before returning to the editor");
        assert!(!provider.routes.owner_is(pando(5).key()));
        assert!(provider.pando_login(live(pando(4)), 10).is_some(), "the other visit stays");
        provider.withdraw(Owner::Service(pando(4)));
        // A mistaken non-Pando call must not withdraw that service's own fixture.
        assert!(attempt.begin(6));
        provider.publish(visit(5), Some(*b"CA\0\0"), |_, _, _| Ok(())).unwrap();
        assert_eq!(provider.publish_pando_visit(visit_bound(5), ROUTES, &fresh, 100, &attempt, || true).unwrap_err().kind(),
                   io::ErrorKind::InvalidInput);
        assert_eq!(provider.utility_country(visit(5)), Route::Fixture(*b"CA\0\0"));
        provider.withdraw(visit(5));
        // Both steps: the routes and the envelope of this visit, with the country.
        provider.publish_pando_visit(pando(6), ROUTES, &fresh, 100, &attempt, || true).unwrap();
        // A stale publisher cannot close the next attempt or clear its publication.
        assert_eq!(provider.publish_pando_visit(pando(5), ROUTES, &fresh, 100, &attempt, || true).unwrap_err().kind(),
                   io::ErrorKind::Interrupted);
        assert!(attempt.is(6));
        let key = pando(6).key();
        assert_eq!((provider.routes.auth(key), provider.routes.nat(key, 0)), (Some(ROUTES.auth()), Some(ROUTES.nat()[0])));
        assert_eq!(provider.pando_login(live(pando(6)), 10).unwrap().credentials(10), Some((1, &b"env\0"[..])));
        assert_eq!(provider.utility_country(Owner::Service(pando(6))), Route::Fixture(*b"US\0\0"));
        retire(&attempt, 6, || provider.withdraw(Owner::Service(pando(6))));
        assert!(!provider.routes.owner_is(key) && provider.pando_login(live(pando(6)), 10).is_none());
    }

    fn visit_bound(generation: u32) -> BoundService {
        let Owner::Service(bound) = visit(generation) else { unreachable!() };
        bound
    }
}

#[cfg(any(target_os = "switch", test))]
mod login;
