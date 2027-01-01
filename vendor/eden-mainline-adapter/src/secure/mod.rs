//! Shared room-code, bounded discovery epoch and direct authentication.
pub mod authority;
pub mod authority_control;
pub mod certification;
mod admission;
mod admission_wire;
mod admission_tunnel;
pub(crate) use admission_tunnel::RENEW_WIRE;
mod admission_creator;
mod admission_carrier;
mod admission_endpoint;
mod volunteer_decision;
mod volunteer_ticket;
mod volunteer_renewal;
mod volunteer_carrier;
mod volunteer_creator;
pub use admission_endpoint::{AdmissionEndpoint, ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX};
mod member_resume;
pub use member_resume::{MemberResume, MemberResumeStep};
pub use host::session_paths::{SeatInbound, SeatSession};
/// Largest sealed EDMI authentication flight carried on a member control.
pub const ADMISSION_CONTROL_MAX: usize =
    admission_wire::FLIGHT_BODY_MAX + member_control::CONTROL_OVERHEAD;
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
/// Batch 2: the state of a session kept across paths (DESIGN-paths.md).
mod session_state;
/// Batch 2: the sealed framing of a seat's room connection off its first tuple.
mod seat_path;
mod code;
mod keys;
/// How two sides get through the routers between them, for every path.
#[allow(dead_code, unused_imports)] // until every path uses it
mod traversal;
mod wire;
pub mod wire_view;
pub mod timing;
pub(crate) mod routing;

pub use admission::Availability;
pub use control::{AttachProof, Grant, GRANT_BYTES, JOIN_FIELDS_MAX, TransferPolicy};
pub use crypto::{Entropy, HandshakeError};
pub use driver::{preferred_lan_port, CodeDisplay, Handoff, HostDerivation, HostDerived, HostReopen, LanConfig, Progress, ResumeStep, SecureRendezvous, VolunteerActivity};
#[cfg(all(
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub use driver::witness_fixture;
/// Ruling 1267: one completed join through an admitted member, for product host tests.
#[cfg(all(
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub use driver::admission_fixture;
pub use guest::Guest;
pub use host::{Attachment, Authenticated, CarriedAttachment, ConfirmationReplay, Host, OutsideAttachment};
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
