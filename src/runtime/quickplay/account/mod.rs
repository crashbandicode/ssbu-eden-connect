//! Account callbacks for the explicitly selected internal visit.
use crate::{https::Visit, relay::quickplay::{profile::NativeProfile, service::{BoundService, ServiceId, ServiceScope}}};
use std::{ffi::CStr, io, sync::{Mutex, atomic::{AtomicU64, AtomicUsize, Ordering}}};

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

struct Fixture {
    visit: Owner,
    cache: [u8; CACHE_CAPACITY],
    length: usize,
    id: u64,
    country: Option<[u8; 4]>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        crate::https::wipe(&mut self.cache);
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
            cache: [0; CACHE_CAPACITY],
            length: 0,
            id: 0,
            country,
        };
        let mut id = [0; 8];
        let filled = fill(&mut fixture.cache, &mut fixture.length, &mut id);
        fixture.id = u64::from_le_bytes(id);
        crate::https::wipe(&mut id);
        filled?;
        let filled = fixture
            .cache
            .get(..=fixture.length)
            .ok_or(io::ErrorKind::InvalidData)?;
        CStr::from_bytes_with_nul(filled).map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(fixture)
    }
}

pub(super) struct Provider {
    fixture: Mutex<Option<Fixture>>,
    arena_fixture: Mutex<Option<Fixture>>,
}

impl Provider {
    pub(super) const fn new() -> Self {
        Self {
            fixture: Mutex::new(None),
            arena_fixture: Mutex::new(None),
        }
    }

    fn store(&self, visit: Owner) -> Option<&Mutex<Option<Fixture>>> {
        match visit {
            Owner::Service(bound) if matches!(bound.service, ServiceId::Internal | ServiceId::OpenSmash) => Some(&self.fixture),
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

    /// Only the relay owner withdraws, after invalidating admission. Wait for
    /// any callback copying the fixture so that close always finishes the wipe.
    pub(super) fn withdraw(&self, visit: Owner) {
        let Some(store) = self.store(visit) else {
            return;
        };
        let mut current = store.lock().unwrap_or_else(|error| error.into_inner());
        if current
            .as_ref()
            .is_some_and(|fixture| fixture.visit == visit)
        {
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
            Some(fixture) if fixture.visit == visit => f(fixture),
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
            fixture.country.map_or(Route::Closed, Route::Fixture)
        })
    }

    fn load_outputs(&self, scope: AccountScope, output: &mut [u8], length: &mut usize) -> Route<u64> {
        self.access(scope, |fixture| {
            let Some(dest) = output.get_mut(..=fixture.length) else {
                return Route::Closed;
            };
            dest.copy_from_slice(&fixture.cache[..=fixture.length]);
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
pub(super) use hooks::{install, publish, withdraw};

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
            cache: token,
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
}
