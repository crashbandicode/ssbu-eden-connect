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
        })
    }

    pub fn available(&self, owner: BoundService, now: Instant) -> bool {
        self.owner == owner && now < self.expires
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
