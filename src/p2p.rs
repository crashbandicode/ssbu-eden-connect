//! Rooms by code (Eden mode, Local Wireless only). The adapter's SecureRendezvous (R635: EDP3
//! revision 3, SPAKE2, rotating code) does discovery and the handshake on the room worker; this
//! module is SSC's side of it. Nothing here may log or publish the code, the session key, ids,
//! nonces, addresses or ports.
pub(crate) mod blake2b;
pub(crate) mod cancel;
pub(crate) mod code;
pub(crate) mod state;
