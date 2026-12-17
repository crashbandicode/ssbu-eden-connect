//! Inputs to the retail account-cache callback for the selected internal seat.
use super::{invalid, Name, NativeRelay, OnlineMode};
#[cfg(any(target_os = "switch", test))]
use super::service::ServiceId;
use crate::https::{json, Scratch};
use std::io;

pub(crate) struct Install {
    port_string: Scratch,
    number_le: [u8; 8],
    #[cfg(any(target_os = "switch", test))]
    signed_image_scope: Option<[u8; 32]>,
}

impl Install {
    #[cfg(any(target_os = "switch", test))]
    pub(crate) fn from_signed_account(
        account_scope: &[u8; 32],
        words: [u64; 2],
        nick: &Name,
    ) -> io::Result<Self> {
        let [left, right] = words;
        let mut install = Self::from_number(left ^ right, nick)?;
        let image = Scratch::concat(&[
            b"SSC/Regional/title-image/v1",
            account_scope,
            &left.to_le_bytes(),
            &right.to_le_bytes(),
        ]);
        install.signed_image_scope = Some(crate::https::store::digest(image.bytes()));
        Ok(install)
    }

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
        Self::from_number(number, nick)
    }

    fn from_number(number: u64, nick: &Name) -> io::Result<Self> {
        let number = number.max(1);
        let mut id = [0; 16];
        crate::https::login::hex_state(&number.to_be_bytes(), &mut id);
        let len = nick.iter().position(|b| *b == 0).unwrap_or(nick.len());
        let label = nick
            .get(..len)
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?;
        Ok(Self {
            number_le: number.to_le_bytes(),
            port_string: Scratch::concat(&[b"ssbu-port.1.", &id, b".", label]),
            #[cfg(any(target_os = "switch", test))]
            signed_image_scope: None,
        })
    }
}

#[cfg(any(test, target_os = "switch"))]
impl Install {
    /// A file row's scope: its own domain, the row's token and the installation number, so two
    /// rows never share a scope and neither shares the mock's.
    fn file_scope(token: &[u8], number_le: &[u8; 8]) -> [u8; 32] {
        let input = Scratch::concat(&[b"SSC/File/title-image/v1\0", token, number_le]);
        crate::https::store::digest(input.bytes())
    }

    pub(super) fn image_scope(&self, service: ServiceId) -> io::Result<[u8; 32]> {
        use super::service::ImageScope;
        let domain: &[u8] = match (service.descriptor().image_scope, self.signed_image_scope) {
            (ImageScope::Signed, Some(scope)) => return Ok(scope),
            (ImageScope::Fixture(domain), None) => domain,
            (ImageScope::FileToken, None) => {
                // A row the boot file did not define has no token and no scope.
                let token = service.token().as_bytes();
                if token.is_empty() { return Err(io::ErrorKind::PermissionDenied.into()); }
                return Ok(Self::file_scope(token, &self.number_le));
            }
            _ => return Err(io::ErrorKind::PermissionDenied.into()),
        };
        // Labels and listeners can change without changing this service's account.
        let input = Scratch::concat(&[domain, &self.number_le]);
        Ok(crate::https::store::digest(input.bytes()))
    }
}

impl Drop for Install {
    fn drop(&mut self) {
        crate::https::wipe(&mut self.number_le);
    }
}

#[cfg(test)]
#[test]
fn regional_native_token_uses_xor_and_normalizes_zero() {
    let name = super::super::name("Native");
    let ordinary = Install::from_signed_account(&[3; 32], [0x7121, 0x717b], &name).unwrap();
    assert_eq!(ordinary.number_le, 0x5a_u64.to_le_bytes());
    assert_eq!(ordinary.port_string.bytes(), b"ssbu-port.1.000000000000005a.Native");
    let zero = Install::from_signed_account(&[3; 32], [0x1212, 0x1212], &name).unwrap();
    assert_eq!(zero.number_le, 1_u64.to_le_bytes());
    assert_eq!(zero.port_string.bytes(), b"ssbu-port.1.0000000000000001.Native");
}

#[cfg(test)]
#[test]
fn equal_signed_and_fixture_installation_numbers_require_their_own_source() {
    let name = super::super::name("Native");
    let signed = Install::from_signed_account(&[3; 32], [0, 7], &name).unwrap();
    let fixture = Install::from_config(br#""0000000000000007""#, &name).unwrap();
    assert_eq!(signed.number_le, fixture.number_le);
    assert_ne!(
        signed.image_scope(ServiceId::OpenSmash).unwrap(),
        fixture.image_scope(ServiceId::Internal).unwrap(),
    );
    assert!(signed.image_scope(ServiceId::Internal).is_err());
    assert!(fixture.image_scope(ServiceId::OpenSmash).is_err());
    assert!(signed.image_scope(ServiceId::EdenNso).is_err());
    assert!(fixture.image_scope(ServiceId::EdenNso).is_err());
}

#[cfg(test)]
#[test]
fn image_scope_sources_are_pinned_for_the_builtin_services() {
    let name = super::super::name("Native");
    let signed = Install::from_signed_account(&[3; 32], [0, 7], &name).unwrap();
    let fixture = Install::from_config(br#""0000000000000007""#, &name).unwrap();
    assert_eq!(signed.image_scope(ServiceId::OpenSmash).unwrap(), signed.signed_image_scope.unwrap());
    let input = Scratch::concat(&[b"SSC/OpenSmash-Internal/title-image/v1", &7u64.to_le_bytes()]);
    assert_eq!(fixture.image_scope(ServiceId::Internal).unwrap(), crate::https::store::digest(input.bytes()));
    for install in [&signed, &fixture] {
        assert!(install.image_scope(ServiceId::Nintendo).is_err());
    }
}

#[cfg(test)]
#[test]
fn a_file_rows_image_scope_is_keyed_by_its_token_and_matches_no_built_in() {
    let name = super::super::name("Native");
    let signed = Install::from_signed_account(&[3; 32], [0, 7], &name).unwrap();
    let fixture = Install::from_config(br#""0000000000000007""#, &name).unwrap();
    let number = 7u64.to_le_bytes();
    let one = Install::file_scope(b"aa", &number);
    assert_eq!(one, Install::file_scope(b"aa", &number));
    for other in [&b"ab"[..], b"a", b"aa-", b""] {
        assert_ne!(one, Install::file_scope(other, &number), "{other:?}");
    }
    assert_ne!(one, Install::file_scope(b"aa", &8u64.to_le_bytes()));
    // Not the mock's or the signed scope for the same installation number.
    assert_ne!(one, fixture.image_scope(ServiceId::Internal).unwrap());
    assert_ne!(one, signed.image_scope(ServiceId::OpenSmash).unwrap());
    // A file row never takes the signed source, and a row the file did not define has no scope.
    for id in [ServiceId::File1, ServiceId::File4] {
        assert!(signed.image_scope(id).is_err(), "{id:?}");
    }
    // The built-in scopes are unchanged by the new arm.
    let input = Scratch::concat(&[b"SSC/OpenSmash-Internal/title-image/v1", &number]);
    assert_eq!(fixture.image_scope(ServiceId::Internal).unwrap(), crate::https::store::digest(input.bytes()));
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
