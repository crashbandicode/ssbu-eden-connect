//! Shared room-code, bounded discovery epoch and direct authentication.
mod admission;
mod crypto;
mod driver;
mod guest;
mod host;
mod keys;
mod wire;

pub use admission::Availability;
pub use crypto::{Entropy, HandshakeError};
pub use driver::{preferred_lan_port, CodeDisplay, Handoff, LanConfig, Progress, SecureRendezvous};
pub use guest::Guest;
pub use host::{Authenticated, ConfirmationReplay, Host};
pub use keys::{
    EpochSecret, EpochWindow, RoomCode, Side, Workspace, EPOCH_SECONDS, EPOCH_SKEW_SECONDS,
};
pub use wire::{Packet, PACKET_LEN};
