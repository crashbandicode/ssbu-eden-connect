//! Game integration: what one title on one platform tells the networking, kept out of
//! `p2p/` so that the room protocol, its admission permit and its migration know no game.
//! The networking defines the interfaces (`p2p::admission::{AdmissionClock, AdmissionScene}`);
//! each title here implements them. Its frame hooks stay in `runtime/`, which reads the
//! game's memory and calls into this tree.
pub(crate) mod smash;
