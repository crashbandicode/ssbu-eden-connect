//! Bounds of the current shared room profile.
//!
//! A product chooses the capacity of a room it creates (SSC four, Eden eight).
//! The authenticated room capacity governs admission and follows the room on
//! hand-over. Fixed-width legacy wire frames and ABI buffers reserve room for
//! the largest supported roster regardless of its actual occupancy. Carrier
//! byte limits and traffic budgets are independent of these slot counts.

pub(crate) const MAX_ROOM_MEMBERS: usize = 8;
pub(crate) const MAX_ROOM_PEERS: usize = MAX_ROOM_MEMBERS - 1;
pub(crate) const MAX_ROOM_CAPACITY: u8 = MAX_ROOM_MEMBERS as u8;
pub(crate) const MIN_ROOM_CAPACITY: u8 = 2;
pub(crate) const MAX_CERTIFICATE_VOTES: usize = MAX_ROOM_MEMBERS / 2 + 1;

// Legacy roster bitmaps and the fixed C layouts use all eight slots. Changing
// the profile requires changing their representation as well.
const _: () = assert!(MAX_ROOM_MEMBERS == u8::BITS as usize);

#[cfg(test)]
#[test]
fn legacy_wire_sizes_are_fixed() {
    use super::{
        member_control::{
            PLANNED_VOTER_ROSTER_FRAME_LEN, ROSTER_ADDRESSES_FRAME_LEN, VOTER_ROSTER_FRAME_LEN,
        },
        migration::SNAPSHOT_BYTES,
        planned_handover::{MANIFEST_BYTES, PREPARE_MESSAGE_BYTES},
        reachability::REPORT_BYTES,
        relay::{RELAY_RELEASE_BYTES, ROUTE_REPORT_BYTES},
    };

    assert_eq!(ROSTER_ADDRESSES_FRAME_LEN, 72);
    assert_eq!(VOTER_ROSTER_FRAME_LEN, 296);
    assert_eq!(PLANNED_VOTER_ROSTER_FRAME_LEN, 328);
    assert_eq!(SNAPSHOT_BYTES, 252);
    assert_eq!(MANIFEST_BYTES, 258);
    assert_eq!(PREPARE_MESSAGE_BYTES, 402);
    assert_eq!(REPORT_BYTES, 184);
    assert_eq!(ROUTE_REPORT_BYTES, 74);
    assert_eq!(RELAY_RELEASE_BYTES, 72);
}
