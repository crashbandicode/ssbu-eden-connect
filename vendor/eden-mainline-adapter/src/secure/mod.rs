//! Shared room-code, bounded discovery epoch and direct authentication.
mod admission;
pub(crate) mod clock;
mod crypto;
mod driver;
mod guest;
mod host;
mod marks;
mod code;
mod keys;
mod wire;
pub(crate) mod routing;

pub use admission::Availability;
pub use crypto::{Entropy, HandshakeError};
pub use driver::{preferred_lan_port, CodeDisplay, Handoff, LanConfig, Progress, SecureRendezvous};
pub use guest::Guest;
pub use host::{Authenticated, ConfirmationReplay, Host};
pub use keys::{
    EpochSecret, EpochWindow, Side, Workspace, EPOCH_SECONDS, EPOCH_SKEW_SECONDS,
};
pub use code::RoomCode;
#[cfg(not(target_os = "switch"))]
pub(crate) use keys::room_password;
pub use marks::{mark, StepMark};
#[cfg(not(target_os = "switch"))]
pub(crate) use marks::Marks;
pub use routing::{RoutingStart, ROUTING_CACHE_MAX};
pub use wire::{Packet, PACKET_LEN};
