//! Inputs to the retail account-cache callback for the selected internal seat.
use super::{invalid, Name, NativeRelay, OnlineMode};
use crate::https::{json, Scratch};
use std::io;

pub(super) struct Install {
    port_string: Scratch,
}

impl Install {
    /// The rig provisions its own stable installation ID in the private profile.
    /// The transient cache value is never saved or derived from the HOS user.
    pub(super) fn from_config(quoted_id: &[u8], nick: &Name) -> io::Result<Self> {
        let id = json::string(quoted_id)?;
        let id = id.bytes();
        if id.len() != 16 || !id.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(invalid());
        }
        let len = nick.iter().position(|b| *b == 0).unwrap_or(nick.len());
        let label = nick
            .get(..len)
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?;
        Ok(Self {
            port_string: Scratch::concat(&[b"ssbu-port.1.", id, b".", label]),
        })
    }
}

impl<S> NativeRelay<S> {
    /// Write one complete ASCIIZ cache value; native Load reports content bytes only.
    /// A failed load leaves the caller's buffer and length unchanged.
    pub fn load_account_cache(
        &mut self,
        mode: OnlineMode,
        now_ms: u64,
        output: &mut [u8],
        length: &mut usize,
    ) -> io::Result<()> {
        if !self.confirmed(mode, now_ms)? {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let identity = self.identity.as_ref().ok_or(io::ErrorKind::NotFound)?;
        let bytes = identity.port_string.bytes();
        let dest = output
            .get_mut(..=bytes.len())
            .ok_or(io::ErrorKind::InvalidInput)?;
        dest[..bytes.len()].copy_from_slice(bytes);
        dest[bytes.len()] = 0;
        *length = bytes.len();
        Ok(())
    }
}
