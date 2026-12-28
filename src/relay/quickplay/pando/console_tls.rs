//! H1/Pando-HW: the TLS setup SSC gives a live Pando visit's own WebSockets, and a host model of
//! the three rules a console's SSL service enforces that Eden does not:
//! 1. `SetVerifyOption` refuses a mask without PeerCa and HostName unless SkipDefaultVerify is set
//!    (libnx `ssl.h:134`, [5.0.0+]); the title (Main+0x267f8 → 0x26824) then ends the connection
//!    with curl 35 before any TLS byte is sent.
//! 2. No certificate is returned by the handshake when PeerCa is not set (`ssl.h:547`).
//! 3. In non-blocking mode the certificate buffer is filled once, on an earlier call than the one
//!    that succeeds (`ssl.h:551`).
//!
//! Eden's `ssl.cpp` forces every mask to 0 and returns certificates whatever the mask, so none of
//! them shows there. The hooks (`fixed_tls.rs`) read `PANDO_TLS` only; the model lets host tests
//! run that setup through the console's rules. Pure: no allocation, no lock.

/// nn::ssl `VerifyOption` bits.
pub const PEER_CA: u32 = 1;
pub const HOST_NAME: u32 = 2;
pub const DATE_CHECK: u32 = 4;

/// The TLS name a Pando WebSocket sends (SNI) and verifies against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Name {
    /// The title's own name, unchanged.
    Title,
    /// The retail auth name (`super::AUTH_NAME`): the name the Pando host's CA-chained leaf
    /// carries, for every Pando WebSocket of the visit.
    Auth,
}

/// What SSC writes on a live Pando visit's own WebSocket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsSetup {
    /// The value written at Main+0x267bc (`SetOption(SkipDefaultVerify, …)`).
    pub skip_default_verify: bool,
    /// The mask written at Main+0x267f8 (`SetVerifyOption`).
    pub verify_mask: u32,
    /// Whether the visit context imports Pando's root (`PANDO_ROOT_DER`) at the context callback.
    pub import_root: bool,
    /// The name passed to `SetHostName`.
    pub name: Name,
}

/// The OpenSmash shape at the same sites: Pando's root imported into that one context,
/// SkipDefaultVerify off, PeerCa|HostName|DateCheck, the auth name (which the CA-chained leaf
/// names), then the same key pin (`key_pin::PANDO_KEY_PIN`). 56895faf had SkipDefaultVerify off
/// with mask 0 (R774's cleared verification), which a console refuses (rule 1).
pub const PANDO_TLS: TlsSetup = TlsSetup {
    skip_default_verify: false,
    verify_mask: PEER_CA | HOST_NAME | DATE_CHECK,
    import_root: true,
    name: Name::Auth,
};

/// The Pando host's root certificate (DER), the issuer of the leaf it presents for the auth name.
/// Measured 2026-12-28 from the Pando host only (`artifacts/phase23/ssc-pando/hw-tls/ca_facts.py`):
/// self-signed, v3, CA:TRUE (critical), RSA, valid about 9.9 more years. A public certificate.
pub static PANDO_ROOT_DER: &[u8] = include_bytes!("pando_root.der");

/// SHA-256 of `PANDO_ROOT_DER`: the hooks import it only when the bytes still hash to this.
pub const PANDO_ROOT_SHA256: [u8; 32] = [
    0x76, 0xb7, 0x0f, 0x4b, 0x1e, 0xda, 0x18, 0x74, 0xe4, 0xa0, 0x96, 0x28, 0xbf, 0x54, 0xb9, 0x9e,
    0xf1, 0xa2, 0x24, 0xf5, 0xb9, 0x5c, 0x42, 0xeb, 0xcb, 0xed, 0xbf, 0x0f, 0xa8, 0x03, 0xaa, 0x21,
];

/// The console's rules, for host tests.
pub mod console {
    use super::{HOST_NAME, PEER_CA};

    /// Rule 1: whether `SetVerifyOption(mask)` succeeds after `SetOption(SkipDefaultVerify, skip)`.
    pub const fn set_verify_option(skip_default_verify: bool, mask: u32) -> bool {
        skip_default_verify || mask & (PEER_CA | HOST_NAME) == PEER_CA | HOST_NAME
    }

    /// Rule 2: whether the handshake returns the server certificate at all.
    pub const fn delivers_certificate(mask: u32) -> bool { mask & PEER_CA != 0 }

    /// The service's own verification for the mask bits, against the context's imported roots
    /// only (the built-in store does not hold Pando's root): `chains` = the leaf chains to an
    /// imported root; `name_matches` = the leaf names the name the connection set.
    pub const fn verifies(mask: u32, chains: bool, name_matches: bool) -> bool {
        (mask & PEER_CA == 0 || chains) && (mask & HOST_NAME == 0 || name_matches)
    }
}

#[cfg(test)]
mod tests;
