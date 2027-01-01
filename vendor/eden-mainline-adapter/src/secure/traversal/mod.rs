//! How this side and another one get through the routers between them: one implementation for a joiner and its host, a
//! joiner or a volunteer and the other, a member that carries somebody, and the recovery of a path that was lost.
//!
//! - `candidates`: the addresses that may be the right one take turns.
//! - `order`: who speaks first, and how the other one opens only its own routers meanwhile.
//! - `endpoint`: where the other side is. It changes only with a proof that the role made.
//! - `leg`: the three together for one visit to one helper.
//! - `pace`: when the same is sent again.
//!
//! Nothing here sends, reads a clock, draws random numbers, holds a key or knows a packet. The role asks where the next
//! datagram of ITS budget goes and when, checks what comes back with its own proof, and tells the result. Who may join,
//! which helper is asked, tickets, seats and credits stay with the roles.
mod candidates;
mod endpoint;
mod leg;
mod order;
mod pace;

pub(crate) use candidates::Turns;
pub(crate) use endpoint::{Endpoint, Evidence, Proven};
pub(crate) use leg::{Leg, Words};
pub(crate) use order::{Facts, Order};
pub(crate) use pace::{Pace, Retry};
