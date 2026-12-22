//! Eden's decentralized two-peer rooms (EDP2 v1): the same wire protocol as Eden's
//! `src/network/p2p/PROTOCOL.md`, in our own code. Reached only from Local Wireless in Eden mode.
//! Nothing here may log or publish the code, the secret, ids, nonces, addresses or ports.
pub(crate) mod argon2id;
pub(crate) mod auth;
pub(crate) mod blake2b;
pub(crate) mod cancel;
pub(crate) mod code;
pub(crate) mod nat;
pub(crate) mod session;
pub(crate) mod state;