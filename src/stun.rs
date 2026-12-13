//! RFC 5389 IPv4 Binding request and success response.
use std::net::{Ipv4Addr, SocketAddrV4};

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

pub(crate) fn request(transaction: &[u8; 12]) -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes[1] = 1;
    bytes[4..8].copy_from_slice(&COOKIE);
    bytes[8..].copy_from_slice(transaction);
    bytes
}

pub(crate) fn mapped(bytes: &[u8], transaction: &[u8; 12]) -> Option<SocketAddrV4> {
    let header = bytes.get(..20)?;
    let length = u16::from_be_bytes([header[2], header[3]]) as usize;
    if header[..2] != [1, 1] || header[4..8] != COOKIE || header[8..] != *transaction
        || !length.is_multiple_of(4) || length != bytes.len() - 20 {
        return None;
    }
    let mut attrs = &bytes[20..];
    let mut endpoint = None;
    while !attrs.is_empty() {
        let field = attrs.get(..4)?;
        let size = u16::from_be_bytes([field[2], field[3]]) as usize;
        let value = attrs.get(4..4 + size)?;
        if field[..2] == [0, 0x20] && endpoint.is_none() {
            if value.len() != 8 || value[..2] != [0, 1] { return None; }
            let port = u16::from_be_bytes([value[2] ^ COOKIE[0], value[3] ^ COOKIE[1]]);
            let ip = Ipv4Addr::new(value[4] ^ COOKIE[0], value[5] ^ COOKIE[1],
                                   value[6] ^ COOKIE[2], value[7] ^ COOKIE[3]);
            if port == 0 || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
                return None;
            }
            endpoint = Some(SocketAddrV4::new(ip, port));
        }
        attrs = attrs.get(4 + size.next_multiple_of(4)..)?;
    }
    endpoint
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: [u8; 12] = *b"transaction1";

    fn response() -> Vec<u8> {
        let mut wire = request(&ID).to_vec();
        wire[0] = 1;
        wire[3] = 12;
        wire.extend([0, 32, 0, 8, 0, 1, 0x21 ^ 0xab, 0x12 ^ 0xcd,
                     203 ^ 0x21, 0x12, 113 ^ 0xa4, 7 ^ 0x42]);
        wire
    }

    #[test]
    fn binding_request_and_mapped_ipv4() {
        assert_eq!(&request(&ID)[..8], &[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(mapped(&response(), &ID), Some("203.0.113.7:43981".parse().unwrap()));
    }

    #[test]
    fn spoofed_transaction_and_malformed_attributes_are_ignored() {
        let wire = response();
        assert_eq!(mapped(&wire, &[0; 12]), None);
        for end in 0..wire.len() { assert_eq!(mapped(&wire[..end], &ID), None); }
        for (offset, bad) in [(0, 0), (3, 8), (4, 0), (23, 7), (25, 2)] {
            let mut bad_wire = wire.clone();
            bad_wire[offset] = bad;
            assert_eq!(mapped(&bad_wire, &ID), None);
        }
        let mut trailing = wire;
        trailing[3] += 4;
        trailing.extend([0, 2, 0, 8]);
        assert_eq!(mapped(&trailing, &ID), None);
    }

    #[test]
    fn skips_padded_optional_attribute() {
        let mut wire = response();
        wire.splice(20..20, [0x80, 1, 0, 1, 0xaa, 0, 0, 0]);
        wire[3] += 8;
        assert!(mapped(&wire, &ID).is_some());
    }
}
