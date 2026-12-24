use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const GRANT_BYTES: usize = 99;
pub const JOIN_FIELDS_MAX: usize = 512;
const HEADER: usize = 64;
const TAG: usize = HEADER + 3;
const ATTACH_MS: u16 = 5_000;
const GRANT: u8 = 1;
const FULL: u8 = 2;

pub(crate) type FlightHash = [u8; 32];

pub(crate) fn flight_hash(aad: &[u8; 90], guest_share: &[u8], host_share: &[u8]) -> FlightHash {
    let mut hash = Sha256::new();
    hash.update(b"multi/v5/flight");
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
    data[..5].copy_from_slice(b"EDMC\x05");
    data[5] = if full { FULL } else { GRANT };
    data[6..8].copy_from_slice(&3u16.to_be_bytes());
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
    if &wire[..5] != b"EDMC\x05"
        || wire[6..8] != 3u16.to_be_bytes()
        || wire[56..64] != 1u64.to_be_bytes()
        || !(2..=8).contains(&expected_capacity)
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
    };
    Some(Decision::Grant(grant, attach(exporter, flight, wire)))
}

fn decision_mac(
    exporter: &[u8; 32], flight: &FlightHash, header_body: &[u8], full: bool,
) -> Hmac<Sha256> {
    let label: &[u8] = if full { b"multi/v5/full" } else { b"multi/v5/grant" };
    let key = subkey(exporter, flight, &[label]);
    let mut mac = keyed(&key);
    mac.update(header_body);
    mac.update(flight);
    mac
}

fn attach(exporter: &[u8; 32], flight: &FlightHash, wire: &[u8; GRANT_BYTES]) -> AttachProof {
    let grant_hash = Sha256::digest(wire);
    let key = subkey(exporter, flight, &[b"multi/v5/attach", &grant_hash]);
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
        };
        let (wire, host) = seal(grant, &exporter, &flight);
        assert_eq!(flight, [0x38, 0x2f, 0x19, 0xf2, 0xba, 0xc7, 0x53, 0x1c, 0x82, 0xa5, 0x9b, 0xa5, 0x1a, 0xf0, 0xc0, 0xe8, 0x5d, 0xa3, 0x5b, 0x5f, 0xeb, 0x03, 0xe7, 0x43, 0xae, 0x14, 0x4b, 0xc8, 0xfd, 0xd8, 0xc5, 0xd6]);
        assert_eq!(wire, [0x45, 0x44, 0x4d, 0x43, 0x05, 0x01, 0x00, 0x03, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x13, 0x88, 0x42, 0xce, 0x54, 0xfb, 0x7b, 0x5c, 0x2d, 0x1d, 0xb6, 0x89, 0x02, 0xbe, 0x20, 0x46, 0xd4, 0x43, 0x75, 0x7e, 0xb8, 0x6d, 0x2d, 0x0e, 0x77, 0x3c, 0xa8, 0xd9, 0x8b, 0xbc, 0x17, 0xdb, 0x52, 0xe4]);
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
        assert_eq!(proof, [0xd4, 0x99, 0x02, 0x8b, 0xf0, 0xa9, 0x05, 0x0b, 0x00, 0x16, 0xa1, 0xfd, 0x96, 0x64, 0x2b, 0x07, 0x59, 0xaf, 0x29, 0xf1, 0x4c, 0xbc, 0xb7, 0x7e, 0x91, 0x90, 0xa6, 0x90, 0x8c, 0x40, 0x70, 0x0c]);
        assert!(host.check(&challenge, b"canonical join", &proof));
        assert!(!host.check(&[0x85; 16], b"canonical join", &proof));
        assert!(!host.check(&challenge, b"modified join", &proof));

        let (full, credential) = seal(Grant { member: [0; 16], ..grant }, &exporter, &flight);
        assert!(credential.is_none());
        assert_eq!(full, [0x45, 0x44, 0x4d, 0x43, 0x05, 0x02, 0x00, 0x03, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00, 0x66, 0xcc, 0x57, 0xd8, 0xc1, 0x2c, 0xe7, 0xa4, 0x94, 0xca, 0x1d, 0x4d, 0xbd, 0x76, 0x85, 0x25, 0xc1, 0x59, 0xe2, 0x9c, 0x37, 0x2b, 0x61, 0xd6, 0x58, 0xdb, 0xda, 0xf3, 0xe5, 0xd1, 0xee, 0x6b]);
        assert!(matches!(open(&full, &exporter, &flight, 8), Some(Decision::Full)));
        assert!(open(&full, &[0; 32], &flight, 8).is_none());
    }
}
