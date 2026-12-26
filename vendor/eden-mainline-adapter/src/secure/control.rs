use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::roster_limits::{MAX_ROOM_CAPACITY, MIN_ROOM_CAPACITY};

pub const GRANT_BYTES: usize = 99;
pub const JOIN_FIELDS_MAX: usize = 512;
const HEADER: usize = 64;
const TAG: usize = HEADER + 3;
const ATTACH_MS: u16 = 5_000;
const GRANT: u8 = 1;
const FULL: u8 = 2;
const GRANT_CAPABILITIES: u16 = 3;
const PRIVATE_TRANSFER: u16 = 4;

/// Immutable authorization rule for the lifetime of one room.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TransferPolicy {
    #[default]
    Strict = 0,
    PrivateVoluntary = 1,
}

impl TransferPolicy {
    pub(crate) fn decode(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Strict),
            1 => Some(Self::PrivateVoluntary),
            _ => None,
        }
    }
}

pub(crate) type FlightHash = [u8; 32];

pub(crate) fn flight_hash(aad: &[u8; 90], guest_share: &[u8], host_share: &[u8]) -> FlightHash {
    let mut hash = Sha256::new();
    hash.update(b"multi/v6/flight");
    hash.update(aad);
    hash.update(guest_share);
    hash.update(host_share);
    hash.finalize().into()
}

/// The authenticated room and provisional membership sent by the hub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub room: [u8; 16],
    pub member: [u8; 16],
    pub coordinator_generation: u64,
    pub roster_generation: u64,
    pub capacity: u8,
    pub transfer_policy: TransferPolicy,
}

pub(crate) enum Decision {
    Grant(Grant, AttachProof),
    Full,
}

/// A proof capability for this Grant, usable only within the attach window.
/// The host consumes it against one exact route and connection incarnation.
pub struct AttachProof {
    key: Zeroizing<[u8; 32]>,
}

impl AttachProof {
    fn mac(&self, challenge: &[u8; 16], join_fields: &[u8]) -> Option<Hmac<Sha256>> {
        if join_fields.is_empty() || join_fields.len() > JOIN_FIELDS_MAX {
            return None;
        }
        let mut mac = keyed(&self.key);
        mac.update(challenge);
        mac.update(&(join_fields.len() as u16).to_be_bytes());
        mac.update(join_fields);
        Some(mac)
    }

    pub fn sign(&self, challenge: &[u8; 16], join_fields: &[u8]) -> Option<[u8; 32]> {
        Some(self.mac(challenge, join_fields)?.finalize().into_bytes().into())
    }

    pub fn check(&self, challenge: &[u8; 16], join_fields: &[u8], proof: &[u8; 32]) -> bool {
        self.mac(challenge, join_fields).is_some_and(|mac| mac.verify_slice(proof).is_ok())
    }
}

pub(crate) fn seal(
    grant: Grant, exporter: &[u8; 32], flight: &FlightHash,
) -> ([u8; GRANT_BYTES], Option<AttachProof>) {
    let full = grant.member == [0; 16];
    let mut data = [0; GRANT_BYTES];
    data[..5].copy_from_slice(b"EDMC\x06");
    data[5] = if full { FULL } else { GRANT };
    let capabilities = GRANT_CAPABILITIES
        | if grant.transfer_policy == TransferPolicy::PrivateVoluntary { PRIVATE_TRANSFER } else { 0 };
    data[6..8].copy_from_slice(&capabilities.to_be_bytes());
    data[8..24].copy_from_slice(&grant.room);
    data[24..32].copy_from_slice(&grant.coordinator_generation.to_be_bytes());
    data[32..40].copy_from_slice(&grant.roster_generation.to_be_bytes());
    data[40..56].copy_from_slice(&grant.member);
    data[56..64].copy_from_slice(&1u64.to_be_bytes());
    data[64] = grant.capacity;
    let lifetime = if full { 0 } else { ATTACH_MS };
    data[65..67].copy_from_slice(&lifetime.to_be_bytes());
    let mac = decision_mac(exporter, flight, &data[..TAG], full);
    data[TAG..].copy_from_slice(&mac.finalize().into_bytes());
    let proof = (!full).then(|| attach(exporter, flight, &data));
    (data, proof)
}

pub(crate) fn open(
    wire: &[u8], exporter: &[u8; 32], flight: &FlightHash, expected_capacity: u8,
) -> Option<Decision> {
    let wire: &[u8; GRANT_BYTES] = wire.try_into().ok()?;
    let capabilities = u16::from_be_bytes(wire[6..8].try_into().ok()?);
    if &wire[..5] != b"EDMC\x06"
        || capabilities & !PRIVATE_TRANSFER != GRANT_CAPABILITIES
        || wire[56..64] != 1u64.to_be_bytes()
        || !(MIN_ROOM_CAPACITY..=MAX_ROOM_CAPACITY).contains(&expected_capacity)
        || wire[64] != expected_capacity
    {
        return None;
    }
    let full = match wire[5] {
        GRANT if wire[65..67] == ATTACH_MS.to_be_bytes() && wire[40..56] != [0; 16] => false,
        FULL if wire[65..67] == [0; 2] && wire[40..56] == [0; 16] => true,
        _ => return None,
    };
    decision_mac(exporter, flight, &wire[..TAG], full).verify_slice(&wire[TAG..]).ok()?;
    let coordinator_generation = u64::from_be_bytes(wire[24..32].try_into().ok()?);
    if coordinator_generation == 0 || wire[8..24] == [0; 16] {
        return None;
    }
    if full {
        return Some(Decision::Full);
    }
    let grant = Grant {
        room: wire[8..24].try_into().ok()?,
        member: wire[40..56].try_into().ok()?,
        coordinator_generation,
        roster_generation: u64::from_be_bytes(wire[32..40].try_into().ok()?),
        capacity: expected_capacity,
        transfer_policy: if capabilities & PRIVATE_TRANSFER == 0 {
            TransferPolicy::Strict
        } else {
            TransferPolicy::PrivateVoluntary
        },
    };
    Some(Decision::Grant(grant, attach(exporter, flight, wire)))
}

fn decision_mac(
    exporter: &[u8; 32], flight: &FlightHash, header_body: &[u8], full: bool,
) -> Hmac<Sha256> {
    let label: &[u8] = if full { b"multi/v6/full" } else { b"multi/v6/grant" };
    let key = subkey(exporter, flight, &[label]);
    let mut mac = keyed(&key);
    mac.update(header_body);
    mac.update(flight);
    mac
}

fn attach(exporter: &[u8; 32], flight: &FlightHash, wire: &[u8; GRANT_BYTES]) -> AttachProof {
    let grant_hash = Sha256::digest(wire);
    let key = subkey(exporter, flight, &[b"multi/v6/attach", &grant_hash]);
    AttachProof { key }
}

fn subkey(exporter: &[u8; 32], flight: &FlightHash, info: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(flight), exporter)
        .expand_multi_info(info, &mut key[..])
        .expect("fixed output size");
    key
}

fn keyed(key: &[u8; 32]) -> Hmac<Sha256> {
    Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts this key length")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_authenticates_each_byte_and_issues_connection_bound_proof() {
        let exporter = [0x42; 32];
        let flight = flight_hash(&[0x11; 90], &[0x22; 65], &[0x33; 65]);
        let grant = Grant {
            room: [0x51; 16], member: [0x52; 16],
            coordinator_generation: 1, roster_generation: 9, capacity: 8,
            transfer_policy: TransferPolicy::Strict,
        };
        let (wire, host) = seal(grant, &exporter, &flight);
        assert_eq!(flight, [0x66, 0x83, 0x58, 0x04, 0x36, 0x30, 0x59, 0xb5, 0x70, 0xb1, 0xb6, 0x4a, 0x07, 0xcc, 0x11, 0x1d, 0x67, 0x85, 0xd2, 0x0e, 0x21, 0xa0, 0x7a, 0x77, 0xb5, 0xe2, 0x7c, 0xe5, 0x73, 0x1e, 0xe5, 0x69]);
        assert_eq!(wire, [0x45, 0x44, 0x4d, 0x43, 0x06, 0x01, 0x00, 0x03, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x13, 0x88, 0xe7, 0xd0, 0xc2, 0x33, 0xa7, 0xc5, 0xdf, 0xd9, 0x84, 0x2e, 0x06, 0x55, 0x47, 0xe7, 0x82, 0xb7, 0x7b, 0xbe, 0x38, 0x5a, 0x2c, 0x58, 0xe6, 0x50, 0x11, 0x72, 0xdb, 0xa8, 0x8f, 0x1f, 0x14, 0x6b]);
        let Some(Decision::Grant(witnessed, guest)) = open(&wire, &exporter, &flight, 8) else {
            panic!("grant verification");
        };
        assert_eq!(grant, witnessed);
        for offset in 0..wire.len() {
            let mut corrupted = wire;
            corrupted[offset] ^= 1;
            assert!(open(&corrupted, &exporter, &flight, 8).is_none());
        }
        assert!(open(&wire, &exporter, &[0; 32], 8).is_none());
        assert!(open(&wire, &exporter, &flight, 4).is_none());
        let host = host.unwrap();
        let challenge = [0x84; 16];
        let proof = guest.sign(&challenge, b"canonical join").unwrap();
        assert_eq!(proof, [0x7f, 0x44, 0x6e, 0x9a, 0x39, 0xf6, 0x5f, 0x3e, 0xb9, 0xaf, 0xbf, 0x2e, 0xdf, 0x0b, 0xd0, 0xe7, 0x28, 0xf0, 0x52, 0x19, 0xa2, 0x76, 0xb1, 0x01, 0x8a, 0xf9, 0x66, 0x30, 0x1a, 0x3b, 0xf1, 0x3e]);
        assert!(host.check(&challenge, b"canonical join", &proof));
        assert!(!host.check(&[0x85; 16], b"canonical join", &proof));
        assert!(!host.check(&challenge, b"modified join", &proof));

        let (full, credential) = seal(Grant { member: [0; 16], ..grant }, &exporter, &flight);
        assert!(credential.is_none());
        assert_eq!(full, [0x45, 0x44, 0x4d, 0x43, 0x06, 0x02, 0x00, 0x03, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00, 0xc9, 0x68, 0x64, 0x33, 0xeb, 0x50, 0x3c, 0x7c, 0x3e, 0xf7, 0xcb, 0x88, 0xf7, 0xbf, 0x05, 0x46, 0xe0, 0x59, 0xe2, 0x95, 0x26, 0x61, 0x6b, 0xc9, 0x8a, 0x03, 0x78, 0x6b, 0x2d, 0x39, 0x49, 0xc7]);
        assert!(matches!(open(&full, &exporter, &flight, 8), Some(Decision::Full)));
        assert!(open(&full, &[0; 32], &flight, 8).is_none());
    }
}
