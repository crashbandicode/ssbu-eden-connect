//! Inputs to the retail account-cache callback for the selected internal seat.
use super::{invalid, Name, NativeRelay, OnlineMode};
use crate::https::{json, Scratch};
use std::io;

pub(super) struct Install {
    port_string: Scratch,
    number_le: [u8; 8],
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
        let number = u64::from_str_radix(std::str::from_utf8(id).map_err(|_| invalid())?, 16)
            .map_err(|_| invalid())?;
        let id = if number == 0 { b"0000000000000001" } else { id };
        let len = nick.iter().position(|b| *b == 0).unwrap_or(nick.len());
        let label = nick
            .get(..len)
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?;
        Ok(Self {
            number_le: number.max(1).to_le_bytes(),
            port_string: Scratch::concat(&[b"ssbu-port.1.", id, b".", label]),
        })
    }
}

#[cfg(any(test, target_os = "switch"))]
impl Install {
    pub(super) fn image_scope(&self) -> [u8; 32] {
        // This number is the installed private account's canonical synthetic ID.
        // The label and physical listener can change without changing the account.
        let input = Scratch::concat(&[b"SSC/OpenSmash/title-image/v1", &self.number_le]);
        crate::https::store::digest(input.bytes())
    }
}

impl Drop for Install {
    fn drop(&mut self) {
        crate::https::wipe(&mut self.number_le);
    }
}

impl<S> NativeRelay<S> {
    fn account_install(&mut self, mode: OnlineMode, now_ms: u64) -> io::Result<&Install> {
        if !self.confirmed(mode, now_ms)? {
            return Err(io::ErrorKind::NotConnected.into());
        }
        self.identity.as_ref().ok_or(io::ErrorKind::NotFound.into())
    }

    /// The provider's NSA value is a little-endian u64 in the guest buffer.
    pub fn load_account_id(
        &mut self,
        mode: OnlineMode,
        now_ms: u64,
        output: &mut [u8; 8],
    ) -> io::Result<()> {
        *output = self.account_install(mode, now_ms)?.number_le;
        Ok(())
    }
    /// Write one complete ASCIIZ cache value; native Load reports content bytes only.
    /// A failed load leaves the caller's buffer and length unchanged.
    pub fn load_account_cache(
        &mut self,
        mode: OnlineMode,
        now_ms: u64,
        output: &mut [u8],
        length: &mut usize,
    ) -> io::Result<()> {
        let identity = self.account_install(mode, now_ms)?;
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
