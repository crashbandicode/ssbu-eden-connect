//! What each of the two retail account-cache consumers can read for this visit.
//! The input is the fixture's memory-only token. No title, console or file cache is consulted.
use super::super::service::{BoundService, ServiceId};
use crate::https::Scratch;
use std::{io, num::NonZeroU32, time::Instant};

// Main+0x3755dd8 supplies 0xc00 for preflight and +0x24a0ac supplies
// 0xc01 for the worker that consumes a NUL-terminated string.
const PAYLOAD_MAX: usize = 0xc00;

pub struct Seat {
    owner: BoundService,
    number: NonZeroU32,
    country: [u8; 2],
    token: Scratch,
    expires: Instant,
    retired: std::sync::atomic::AtomicBool,
    // Retail has one pending preflight on its account manager. Its private
    // equivalent lives with this seat and is discarded at retirement.
    preflight_task: std::sync::atomic::AtomicUsize,
}

impl Seat {
    pub fn new(
        owner: BoundService,
        number: NonZeroU32,
        country: [u8; 2],
        token: &[u8],
        expires: Instant,
    ) -> io::Result<Self> {
        if owner.service != ServiceId::EdenNso
            || !country.iter().all(u8::is_ascii_uppercase)
            || token.is_empty()
            || token.len() > PAYLOAD_MAX
            || token.contains(&0)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            owner,
            number,
            country,
            token: Scratch::concat(&[token, &[0]]),
            expires,
            retired: std::sync::atomic::AtomicBool::new(false),
            preflight_task: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn retire(&self) {
        self.retired.store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn available(&self, owner: BoundService, now: Instant) -> bool {
        self.owner == owner && now < self.expires && !self.retired.load(std::sync::atomic::Ordering::Acquire)
    }

    /// First invocation starts the task. Later invocations can read the
    /// cache only for that same native task and visit. The original dispatch
    /// increments task+0x21c after the callback returns.
    pub fn poll_preflight(
        &self,
        owner: BoundService,
        now: Instant,
        task: usize,
        first: bool,
    ) -> io::Result<Option<&std::ffi::CStr>> {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        if task == 0 || !self.available(owner, now) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if first {
            self.preflight_task
                .compare_exchange(0, task, AcqRel, Acquire)
                .map_err(|_| io::ErrorKind::AlreadyExists)?;
            return Ok(None);
        }
        self.preflight_task
            .compare_exchange(task, 0, AcqRel, Acquire)
            .map_err(|_| io::ErrorKind::Interrupted)?;
        Ok(Some(
            std::ffi::CStr::from_bytes_with_nul(self.token.bytes())
                .map_err(|_| io::ErrorKind::InvalidData)?,
        ))
    }

    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn native_login(
        &self,
        owner: BoundService,
        now: Instant,
    ) -> Option<(u64, &std::ffi::CStr)> {
        if !self.available(owner, now) {
            return None;
        }
        let text = std::ffi::CStr::from_bytes_with_nul(self.token.bytes()).ok()?;
        Some((u64::from(self.number.get()), text))
    }

    pub fn country(&self, owner: BoundService, now: Instant) -> Option<[u8; 4]> {
        self.available(owner, now)
            .then_some([self.country[0], self.country[1], 0, 0])
    }

    /// LoadNetworkServiceAccountIdTokenCache reports content length separately.
    pub fn read_preflight(
        &self,
        owner: BoundService,
        now: Instant,
        out: &mut [u8],
    ) -> Option<usize> {
        if !self.available(owner, now) {
            return None;
        }
        let data = self.token.bytes();
        let length = data.len() - 1;
        out.get_mut(..length)?.copy_from_slice(&data[..length]);
        if let Some(end) = out.get_mut(length) {
            *end = 0;
        }
        Some(length)
    }

    /// AcquireNsaIdTokenClient needs a C string and a distinct numeric account
    /// value. Both are taken from the same snapshot; short output stays untouched.
    pub fn read_acquisition(
        &self,
        owner: BoundService,
        now: Instant,
        out: &mut [u8],
    ) -> Option<(usize, u64)> {
        if !self.available(owner, now) {
            return None;
        }
        let data = self.token.bytes();
        out.get_mut(..data.len())?.copy_from_slice(data);
        Some((data.len() - 1, u64::from(self.number.get())))
    }
}
