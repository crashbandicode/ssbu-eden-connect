//! Rooms by code (Eden mode, Local Wireless only). The adapter's SecureRendezvous (EDP3,
//! its revision set by the adapter, SPAKE2, rotating code, mark queue, room password exporter) does discovery and the
//! handshake on the room worker; this module is SSC's side of it. Nothing here may log or
//! publish the code, the session key, the password, ids, nonces, addresses or ports.
pub(crate) mod cancel;
pub(crate) mod code;
#[cfg(test)]
pub(crate) mod admission;
pub(crate) mod gate;
pub(crate) mod seats;
pub(crate) mod routing_cache;
pub(crate) mod state;
