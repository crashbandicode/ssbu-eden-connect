//! SSC v2: authenticated magic/version, random CCM nonce, ciphertext, 128-bit tag.
//! Each provider derives its own key (its label), so one provider's record never opens as
//! another's.
use crate::https::{invalid, Scratch, HEAD_LIMIT};
use std::io;

#[cfg(target_os="switch")]
#[path="protection_switch.rs"]
mod platform;
#[cfg(all(test,not(target_os="switch")))]
#[path="protection_host.rs"]
mod platform;

pub(crate) fn digest(input: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    platform::hash(input, &mut out);
    out
}

const HEADER: &[u8; 4] = b"SSC\x02";
const NONCE: usize = 12;
const TAG: usize = 16;
pub(super) const OVERHEAD: usize = HEADER.len() + NONCE + TAG;
pub(super) const OPENSMASH_LABEL: &[u8] = b"Smash Switch Connect/OpenSmash/session/v2";
pub(super) const PANDO_LABEL: &[u8] = b"Smash Switch Connect/Pando/session/v1";
pub(super) struct Key(Scratch);
#[derive(Default)]
pub(super) enum Binding {
    #[default] Unchecked,
    Unavailable,
    Available(Key),
}
impl Binding {
    pub(super) fn from_id(mut id: [u8;16], label: &[u8]) -> Self {
        if id == [0;16] { return Self::Unavailable; }
        let input = Scratch::concat(&[&id, label]);
        crate::https::wipe(&mut id);
        let mut digest = [0;32];
        platform::hash(input.bytes(), &mut digest);
        let key = Key(Scratch::concat(&[&digest[..16]]));
        crate::https::wipe(&mut digest);
        Self::Available(key)
    }

    /// The device key has not been looked up yet (this store's first use this boot).
    pub(super) fn unchecked(&self) -> bool { matches!(self, Self::Unchecked) }

    pub(super) fn key(&mut self, label: &[u8]) -> Option<&Key> {
        if matches!(self, Self::Unchecked) {
            *self=platform::identity().map_or(Self::Unavailable, |id| Self::from_id(id, label));
        }
        match self { Self::Available(key) => Some(key), _ => None }
    }
}

/// A record whose header and length passed `envelope`.
pub(super) struct Record<'a>(&'a [u8]);

pub(super) fn envelope(bytes: &[u8]) -> io::Result<Record<'_>> {
    if !bytes.starts_with(HEADER) || !(OVERHEAD+1..=OVERHEAD+HEAD_LIMIT).contains(&bytes.len()) {
        return Err(invalid());
    }
    Ok(Record(bytes))
}

/// The length class of a record read back, for the envelope reason line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Len { Empty, Short, Ok, Long }
impl Len {
    pub(super) fn word(self) -> &'static str {
        match self { Self::Empty => "empty", Self::Short => "short", Self::Ok => "ok", Self::Long => "long" }
    }
}

/// Whether `bytes` starts with the record header, and its length class: `empty` (0), `short`
/// (no room for a value), `ok` (the envelope's range) or `long`. Nothing else of the bytes.
pub(super) fn shape(bytes: &[u8]) -> (bool, Len) {
    let len = match bytes.len() {
        0 => Len::Empty,
        n if n <= OVERHEAD => Len::Short,
        n if n <= OVERHEAD + HEAD_LIMIT => Len::Ok,
        _ => Len::Long,
    };
    (bytes.starts_with(HEADER), len)
}

/// The step at which a record that passed the envelope did not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unopened {
    /// The CCM call did not process the whole ciphertext.
    Count,
    /// The authentication tag did not match.
    Tag,
    /// The tag matched; the value failed the provider's validator.
    Check,
}
impl Unopened {
    pub(super) fn word(self) -> &'static str {
        match self { Self::Count => "decrypt_count", Self::Tag => "decrypt_tag", Self::Check => "check" }
    }
}

/// The CCM decrypt's result from its two checks, the count first.
pub(super) fn decrypted(count_ok: bool, tag_ok: bool) -> Result<(), Unopened> {
    if !count_ok { Err(Unopened::Count) } else if !tag_ok { Err(Unopened::Tag) } else { Ok(()) }
}

/// The class of the thread that resolved the device key: `editor` (SSC's worker),
/// `signin` (an account job's helper) or `other`.
pub(super) fn thread_class(name: Option<&[u8]>) -> &'static str {
    match name {
        Some(b"smash-switch-connect") => "editor",
        Some(b"ssc-pando-account" | b"ssc-account" | b"ssc-ticket") => "signin",
        _ => "other",
    }
}
pub(super) fn thread() -> &'static str { platform::thread() }

pub(super) fn seal(key: &Key, plain: &[u8]) -> io::Result<Vec<u8>> {
    let mut out=vec![0;OVERHEAD+plain.len()];
    let (prefix, rest)=out.split_at_mut(4+NONCE);
    prefix[..4].copy_from_slice(HEADER);
    let nonce: &mut [u8;NONCE]=(&mut prefix[4..]).try_into().unwrap();
    platform::nonce(nonce)?;
    let (cipher, tag)=rest.split_at_mut(plain.len());
    platform::encrypt(key, nonce, plain, cipher, tag.try_into().unwrap())?;
    Ok(out)
}

pub(super) fn open(key:&Key, record:Record<'_>, check: fn(&[u8]) -> io::Result<()>) -> Result<Scratch, Unopened> {
    let bytes=record.0;
    let nonce=bytes[4..4+NONCE].try_into().unwrap();
    let (cipher,tag)=bytes[4+NONCE..].split_at(bytes.len()-OVERHEAD);
    let mut plain=Scratch(vec![0;cipher.len()]);
    platform::decrypt(key, nonce, cipher, &mut plain.0, tag.try_into().unwrap())?;
    check(plain.bytes()).map_err(|_| Unopened::Check)?;
    Ok(plain)
}
