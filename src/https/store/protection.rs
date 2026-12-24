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

    pub(super) fn key(&mut self, label: &[u8]) -> Option<&Key> {
        if matches!(self, Self::Unchecked) {
            *self=platform::identity().map_or(Self::Unavailable, |id| Self::from_id(id, label));
        }
        match self { Self::Available(key) => Some(key), _ => None }
    }
}

pub(super) fn envelope(bytes: &[u8]) -> io::Result<&[u8]> {
    if !bytes.starts_with(HEADER) || !(OVERHEAD+1..=OVERHEAD+HEAD_LIMIT).contains(&bytes.len()) {
        return Err(invalid());
    }
    Ok(bytes)
}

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

pub(super) fn open(key:&Key, bytes:&[u8], check: fn(&[u8]) -> io::Result<()>) -> io::Result<Scratch> {
    let bytes=envelope(bytes)?;
    let nonce=bytes[4..4+NONCE].try_into().unwrap();
    let (cipher,tag)=bytes[4+NONCE..].split_at(bytes.len()-OVERHEAD);
    let mut plain=Scratch(vec![0;cipher.len()]);
    platform::decrypt(key, nonce, cipher, &mut plain.0, tag.try_into().unwrap())?;
    check(plain.bytes())?;
    Ok(plain)
}
