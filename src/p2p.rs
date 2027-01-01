//! Rooms by code (Eden mode, Local Wireless only). The adapter's SecureRendezvous (EDP3,
//! its revision set by the adapter, SPAKE2, rotating code, mark queue, room password exporter) does discovery and the
//! handshake on the room worker; this module is SSC's side of it. Nothing here may log or
//! publish the code, the session key, the password, ids, nonces, addresses or ports.
pub(crate) mod addressing;
pub(crate) mod cancel;
/// What a host asks of its adapter for a change of the host.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) mod chair;
pub(crate) mod code;
pub(crate) mod findable;
pub(crate) mod admission;
pub(crate) mod authority;
pub(crate) mod gate;
pub(crate) mod handover;
pub(crate) mod lan_look;
pub(crate) mod lan_online;
// The worker that reads it is built for the Switch only.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
pub(crate) mod ports;
pub(crate) mod local_pair;
/// 0.3.2 admission: a joining guest's room connection through a carrying member.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) mod tunnel;
/// 0.3.2 admission, creator side: the room connections of guests that joined through a carrier.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) mod carried;
/// 0.3.2 admission (Ruling 1333 C): the sending ends' mirror of a carrier's window.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) mod tunnel_budget;
/// Ruling 1366: the application's busiest-window figures for a helper's acceptance.
pub(crate) mod peaks;
// 0.3.2 admission: a carrying member's kept DHT worker (Ruling 1270 A).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod member_dht;
// 0.3.2: volunteering for other rooms (CONTRACT-volunteer.md, Ruling 1283).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod volunteer;
#[cfg(test)]
mod joiners;
/// The players a host of a room by code missed, for `events.log`.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
pub(crate) mod missed;
pub(crate) mod pairs;
pub(crate) mod participant;
// Eden test seats only (feature `test-block-direct`, Ruling 799); absent from every release build.
#[cfg(feature = "test-block-direct")]
pub(crate) mod test_block;
// The member seam on the adapter's real private-transfer fixture (host debug tests).
#[cfg(all(test, debug_assertions))]
mod private_rows;
pub(crate) mod routing_cache;
pub(crate) mod state;
pub(crate) mod transfer_policy;
