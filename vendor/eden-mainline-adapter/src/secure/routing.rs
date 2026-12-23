//! Bounded, byte-oriented routing cache. Contents are only bootstrap hints.

use mainline::Id;
use std::cmp::Reverse;
use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

/// Maximum number of input or output bytes a caller needs to allocate.
pub const ROUTING_CACHE_MAX: usize = 2048;
const HEADER: usize = 16;
const RECORD: usize = 35;
pub(crate) const CONTACTS_MAX: usize = 48;
const VERSION: u16 = 2;
pub(crate) const MAX_MISSES: u8 = 3;
const FUTURE_SKEW: u64 = 120;

/// Select persistence explicitly before the first tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoutingStart {
    /// Import usable contacts and allow export from this attempt.
    UseCache,
    /// Permanently disable import and export for this attempt.
    Cold,
}

#[derive(Clone, Copy)]
pub(crate) struct Contact {
    pub(crate) address: SocketAddrV4,
    pub(crate) id: Id,
    pub(crate) seen: u64,
    pub(crate) misses: u8,
}

fn crc32(header: &[u8], records: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in header.iter().chain(records) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

pub(crate) fn decode(input: &[u8], utc: u64) -> Vec<Contact> {
    if !(HEADER..=ROUTING_CACHE_MAX).contains(&input.len())
        || &input[..4] != b"EDRC"
        || u16::from_le_bytes([input[4], input[5]]) != VERSION
        || usize::from(u16::from_le_bytes([input[6], input[7]])) != RECORD
        || input[10..12] != [0, 0]
    {
        return Vec::new();
    }
    let count = usize::from(u16::from_le_bytes([input[8], input[9]]));
    if count > CONTACTS_MAX
        || input.len() != HEADER + count * RECORD
        || crc32(&input[..12], &input[HEADER..])
            != u32::from_le_bytes(input[12..16].try_into().unwrap())
    {
        return Vec::new();
    }
    let mut contacts: Vec<Contact> = Vec::with_capacity(count);
    for bytes in input[HEADER..].as_chunks::<RECORD>().0 {
        let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[..4]).unwrap());
        let address = SocketAddrV4::new(ip, u16::from_be_bytes([bytes[4], bytes[5]]));
        let id = Id::from(<[u8; 20]>::try_from(&bytes[6..26]).unwrap());
        let seen = u64::from_le_bytes(bytes[26..34].try_into().unwrap());
        let misses = bytes[34];
        if misses >= MAX_MISSES {
            return Vec::new();
        }
        if seen == 0
            || seen.saturating_sub(utc) > FUTURE_SKEW
            || !crate::room::public(address)
            || !id.is_valid_for_ip(ip)
        {
            continue;
        }
        if let Some(old) = contacts
            .iter_mut()
            .find(|old| old.address == address || old.id == id)
        {
            if old.address != address || old.id != id {
                return Vec::new();
            }
            if (misses, Reverse(seen)) < (old.misses, Reverse(old.seen)) {
                old.misses = misses;
                old.seen = seen;
            }
            continue;
        }
        contacts.push(Contact { address, id, seen, misses });
    }
    contacts.sort_by_key(|contact| (contact.misses, Reverse(contact.seen)));
    let mut ips = HashSet::new();
    contacts.retain(|contact| ips.insert(*contact.address.ip()));
    contacts
}

pub(crate) fn encode(out: &mut [u8], contacts: &[Contact]) -> io::Result<Option<usize>> {
    debug_assert!(contacts.len() <= CONTACTS_MAX);
    let size = HEADER + contacts.len() * RECORD;
    let out = out.get_mut(..size).ok_or(io::ErrorKind::InvalidInput)?;
    out[..4].copy_from_slice(b"EDRC");
    out[4..6].copy_from_slice(&VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&(RECORD as u16).to_le_bytes());
    out[8..10].copy_from_slice(&(contacts.len() as u16).to_le_bytes());
    out[10..12].fill(0);
    for (bytes, contact) in out[HEADER..].as_chunks_mut::<RECORD>().0.iter_mut().zip(contacts) {
        bytes[..4].copy_from_slice(&contact.address.ip().octets());
        bytes[4..6].copy_from_slice(&contact.address.port().to_be_bytes());
        bytes[6..26].copy_from_slice(contact.id.as_bytes());
        bytes[26..34].copy_from_slice(&contact.seen.to_le_bytes());
        bytes[34] = contact.misses;
    }
    let crc = crc32(&out[..12], &out[HEADER..]);
    out[12..16].copy_from_slice(&crc.to_le_bytes());
    Ok(Some(size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(seen: u64) -> Contact {
        let ip = Ipv4Addr::new(8, 8, 8, 8);
        Contact {
            address: SocketAddrV4::new(ip, 4000),
            id: Id::from_ipv4(ip),
            seen,
            misses: 0,
        }
    }

    #[test]
    fn bounded_versioned_codec_and_age_independent_validation() {
        let now = 100_000;
        let nodes = [contact(now)];
        let mut bytes = vec![0u8; ROUTING_CACHE_MAX];
        let size = encode(&mut bytes, &nodes).unwrap().unwrap();
        assert_eq!(size, HEADER + RECORD);
        assert_eq!(crc32(b"1234", b"56789"), 0xcbf4_3926);
        assert!(decode(&[], now).is_empty());
        assert!(decode(&bytes, now).is_empty());
        assert!(decode(&vec![0; ROUTING_CACHE_MAX + 1], now).is_empty());
        assert_eq!(decode(&bytes[..size], now + 30 * 86_400)[0].seen, now);
        assert!(decode(&bytes[..size], now - FUTURE_SKEW - 1).is_empty());
        assert_eq!(decode(&bytes[..size], now)[0].address, nodes[0].address);
        assert_eq!(decode(&bytes[..size], now)[0].id, nodes[0].id);
        bytes[4] ^= 1;
        assert!(decode(&bytes[..size], now).is_empty());
        bytes[4] ^= 1;
        bytes[size - 1] ^= 1;
        assert!(decode(&bytes[..size], now).is_empty());
        let mut short = [0x22; 16];
        assert_eq!(
            encode(&mut short, &nodes).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(short, [0x22; 16]);
    }

    #[test]
    fn duplicate_conflicts_and_one_contact_per_ip() {
        let now = 100_000;
        let node = contact(now);
        let mut other = contact(now - 86_401);
        let mut bytes = vec![0u8; ROUTING_CACHE_MAX];
        let size = encode(&mut bytes, &[node, node]).unwrap().unwrap();
        assert_eq!(decode(&bytes[..size], now).len(), 1);
        other.address.set_port(node.address.port() + 1);
        // Multiple historical routes on one IP do not occupy multiple flights.
        other.id = Id::from_ipv4(*other.address.ip());
        encode(&mut bytes, &[other, node]).unwrap();
        assert_eq!(decode(&bytes[..size], now)[0].address, node.address);
        other.id = node.id;
        encode(&mut bytes, &[node, other]).unwrap();
        assert!(decode(&bytes[..size], now).is_empty());
    }
}

#[cfg(test)]
#[path = "routing_fixture.rs"]
mod routing_fixture;
