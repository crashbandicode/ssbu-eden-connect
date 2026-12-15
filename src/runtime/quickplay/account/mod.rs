//! Account callbacks for the explicitly selected internal visit.
use crate::{https::Visit, relay::quickplay::profile::NativeProfile};
use std::{ffi::CStr, io, sync::Mutex};

#[derive(Clone, Copy)]
pub(super) enum Scope {
    Stock,
    Internal(Visit),
    Closed,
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
    visit: Visit,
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
        visit: Visit,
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

    fn store(&self, visit: Visit) -> Option<&Mutex<Option<Fixture>>> {
        match NativeProfile::from_key(visit.admission.get())? {
            NativeProfile::OpenSmash => Some(&self.fixture),
            NativeProfile::Arena => Some(&self.arena_fixture),
        }
    }

    /// Called by the relay owner after confirmation and on refresh. Leases and
    /// visit invalidation are owned by the caller, which withdraws on exit.
    pub(super) fn publish(
        &self,
        visit: Visit,
        country: Option<[u8; 4]>,
        fill: impl FnOnce(&mut [u8], &mut usize, &mut [u8; 8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let store = self.store(visit).ok_or(io::ErrorKind::InvalidInput)?;
        let mut current = store.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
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
    pub(super) fn withdraw(&self, visit: Visit) {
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

    fn access<T>(&self, scope: Scope, f: impl FnOnce(&Fixture) -> Route<T>) -> Route<T> {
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

    pub(super) fn availability(&self, scope: Scope, output: &mut bool) -> Route<()> {
        self.access(scope, |_| {
            *output = true;
            Route::Fixture(())
        })
    }

    fn utility_country(&self, visit: Visit) -> Route<[u8; 4]> {
        if NativeProfile::from_key(visit.admission.get()) != Some(NativeProfile::OpenSmash) {
            return Route::Closed;
        }
        self.access(Scope::Internal(visit), |fixture| {
            fixture.country.map_or(Route::Closed, Route::Fixture)
        })
    }

    fn load_outputs(&self, scope: Scope, output: &mut [u8], length: &mut usize) -> Route<u64> {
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

    fn visit(generation: u64) -> Visit {
        let generation = NonZeroU64::new(generation).unwrap();
        Visit {
            scene: generation,
            admission: generation,
        }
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

        let admission_only_changed = Visit {
            admission: NonZeroU64::new(2).unwrap(),
            ..visit(1)
        };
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
    fn provider_domains_keep_identity_and_revocation_independent() {
        let provider = Provider::new();
        let opensmash = visit(3);
        let arena = Visit {
            admission: NonZeroU64::new((1 << 32) | 3).unwrap(),
            ..opensmash
        };
        let unknown = Visit {
            admission: NonZeroU64::new((2 << 32) | 3).unwrap(),
            ..opensmash
        };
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
