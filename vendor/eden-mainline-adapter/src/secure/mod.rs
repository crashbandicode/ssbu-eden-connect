//! Shared room-code, bounded discovery epoch and direct authentication.
pub mod authority;
pub mod authority_control;
pub mod certification;
mod admission;
mod control;
pub(crate) mod clock;
mod crypto;
mod driver;
mod guest;
mod host;
mod marks;
pub mod member_control;
pub mod former_chair;
pub mod migration;
pub mod planned_handover;
pub mod reachability;
pub mod recovery;
pub(crate) mod roster_limits;
pub mod relay;
mod replay;
pub mod shadow_control;
mod pair_delivery;
mod pair_stream;
pub mod pair_session;
pub mod pair_handover;
pub mod pairs;
mod seats;
mod code;
mod keys;
mod wire;
pub mod wire_view;
pub mod timing;
pub(crate) mod routing;

pub use admission::Availability;
pub use control::{AttachProof, Grant, GRANT_BYTES, JOIN_FIELDS_MAX, TransferPolicy};
pub use crypto::{Entropy, HandshakeError};
pub use driver::{preferred_lan_port, CodeDisplay, Handoff, HostDerivation, HostDerived, HostReopen, LanConfig, Progress, SecureRendezvous};
#[cfg(all(
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub use driver::witness_fixture;
pub use guest::Guest;
pub use host::{Attachment, Authenticated, ConfirmationReplay, Host};
pub use keys::{
    EpochSecret, EpochWindow, Side, Workspace, EPOCH_SECONDS, EPOCH_SKEW_SECONDS,
};
pub use code::RoomCode;
#[cfg(not(target_os = "switch"))]
pub(crate) use keys::room_password;
pub use marks::{mark, RoomFullCounts, RoomFullObservation, StepMark};
pub use seats::{SeatCounts, SeatId};
#[cfg(not(target_os = "switch"))]
pub(crate) use marks::Observer;
pub use routing::{RoutingStart, ROUTING_CACHE_MAX};
pub use wire::{Packet, PACKET_LEN};

pub mod local_pair;

#[cfg(all(
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub use driver::recertification_fixture;

#[cfg(all(
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub use driver::private_transfer_fixture;
