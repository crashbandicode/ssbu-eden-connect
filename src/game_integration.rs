//! Game integration: what one title on one platform tells the networking, kept out of
//! `p2p/` so that the room protocol, its admission permit and its migration know no game.
//! The networking defines the interfaces (`p2p::admission::{AdmissionClock, AdmissionScene}`,
//! `p2p::addressing::Addressing`);
//! each title here implements them. Its frame hooks stay in `runtime/`, which reads the
//! game's memory and calls into this tree.
pub(crate) mod smash;

/// The title whose room packets the pair transport addresses (`p2p::addressing`).
pub(crate) type RoomAddressing = smash::Smash;
