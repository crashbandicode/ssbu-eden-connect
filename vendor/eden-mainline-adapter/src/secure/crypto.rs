use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use pakery_core::crypto::CpaceGroup;
use pakery_crypto::{P256Group, Spake2P256};
use pakery_spake2::{PartyA, PartyAState, PartyB, Spake2Output};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use sha2::Sha256;
use std::{io, net::SocketAddrV4};
use zeroize::Zeroizing;

use super::keys::{EpochSecret, Side};
use super::wire::{Context, Cookie, Nonce, MAGIC};

const GUEST: &[u8] = b"EDP3-guest";
const HOST: &[u8] = b"EDP3-host";

pub trait Entropy {
    fn fill(&mut self, bytes: &mut [u8]) -> io::Result<()>;
}

impl<F: FnMut(&mut [u8]) -> io::Result<()>> Entropy for F {
    fn fill(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        self(bytes)
    }
}

#[derive(Debug)]
pub enum HandshakeError {
    Entropy(io::Error),
    InvalidProof,
}

pub(super) type StartGuest = PartyAState<Spake2P256>;

fn rng(entropy: &mut impl Entropy) -> Result<ChaCha20Rng, HandshakeError> {
    let mut seed = Zeroizing::new([0; 32]);
    entropy
        .fill(&mut seed[..])
        .map_err(HandshakeError::Entropy)?;
    Ok(ChaCha20Rng::from_seed(*seed))
}

#[inline(never)]
pub(super) fn start_guest(
    keys: &EpochSecret,
    context: Context,
    entropy: &mut impl Entropy,
) -> Result<(Vec<u8>, StartGuest), HandshakeError> {
    let mut rng = rng(entropy)?;
    let scalar = Zeroizing::new(
        P256Group::scalar_from_wide_bytes(&keys.password_material()[..])
            .map_err(|_| HandshakeError::InvalidProof)?,
    );
    PartyA::<Spake2P256>::start(
        &scalar,
        GUEST,
        HOST,
        &context.aad(&keys.main_id(Side::Host)),
        &mut rng,
    )
    .map_err(|_| HandshakeError::InvalidProof)
}

#[inline(never)]
pub(super) fn start_host(
    keys: &EpochSecret,
    context: Context,
    share: &[u8],
    entropy: &mut impl Entropy,
) -> Result<(Vec<u8>, Spake2Output), HandshakeError> {
    let mut rng = rng(entropy)?;
    let scalar = Zeroizing::new(
        P256Group::scalar_from_wide_bytes(&keys.password_material()[..])
            .map_err(|_| HandshakeError::InvalidProof)?,
    );
    let (host_share, state) = PartyB::<Spake2P256>::start(
        &scalar,
        GUEST,
        HOST,
        &context.aad(&keys.main_id(Side::Host)),
        &mut rng,
    )
    .map_err(|_| HandshakeError::InvalidProof)?;
    let output = state
        .finish(share)
        .map_err(|_| HandshakeError::InvalidProof)?;
    Ok((host_share, output))
}

/// Consume the SPAKE2 output and return the application key only after verification.
pub(super) fn confirm(
    output: Spake2Output,
    peer_mac: &[u8],
    keys: &EpochSecret,
    context: Context,
) -> Result<Zeroizing<[u8; 32]>, HandshakeError> {
    output
        .verify_peer_confirmation(peer_mac)
        .map_err(|_| HandshakeError::InvalidProof)?;
    let secret = output.into_session_key();
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, secret.as_bytes())
        .expand_multi_info(
            &[
                b"EDP3 game transport",
                &context.aad(&keys.main_id(Side::Host)),
            ],
            &mut key[..],
        )
        .expect("fixed HKDF output length");
    Ok(key)
}

pub(super) fn cookie(
    key: &[u8; 32],
    source: SocketAddrV4,
    context: Context,
    serial: u64,
    slot: u64,
) -> Cookie {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC permits any key length");
    mac.update(b"EDP3 invite reachability");
    mac.update(MAGIC);
    mac.update(&[context.slot]);
    mac.update(&context.guest_offer.to_be_bytes());
    mac.update(&context.host_offer.to_be_bytes());
    mac.update(&serial.to_be_bytes());
    mac.update(&context.epoch.to_be_bytes());
    mac.update(&source.ip().octets());
    mac.update(&source.port().to_be_bytes());
    mac.update(&context.guest);
    mac.update(&context.host);
    mac.update(&slot.to_be_bytes());
    let tag = mac.finalize().into_bytes();
    let mut truncated = [0; 16];
    truncated.copy_from_slice(&tag[..16]);
    truncated
}

pub(super) fn nonce(entropy: &mut impl Entropy) -> Result<Nonce, HandshakeError> {
    let mut value = [0; 16];
    entropy.fill(&mut value).map_err(HandshakeError::Entropy)?;
    Ok(value)
}
