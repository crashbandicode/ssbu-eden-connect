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
    /// Whether the visit context imports Pando's root (`PANDO_ROOT_PEM`) at the context callback.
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

/// The Pando host's root certificate, the issuer of the leaf it presents for the auth name, as
/// PEM: the form `import_retail_ca` already imports on a real Switch for OpenSmash (nn::ssl
/// CertificateFormat 1). Measured 2026-12-28 from the Pando host only
/// (`artifacts/phase23/ssc-pando/hw-tls/ca_facts.py`): self-signed, v3, CA:TRUE (critical), RSA,
/// valid until December 2036; its DER is 1371 bytes, SHA-256 76b70f4b... (`tests.rs`). A public
/// certificate. The file is marked `-text` in `.gitattributes`: its bytes are pinned.
pub static PANDO_ROOT_PEM: &[u8] = include_bytes!("pando_root.pem");

/// SHA-256 of `PANDO_ROOT_PEM`, the embedded bytes themselves: the hooks import them only while
/// they still hash to this.
pub const PANDO_ROOT_SHA256: [u8; 32] = [
    0x5b, 0x5d, 0x72, 0x9f, 0xc1, 0x6a, 0xf5, 0xd6, 0x80, 0xd2, 0x35, 0xde, 0x19, 0x9a, 0x0a, 0x3d,
    0x4b, 0x6f, 0x95, 0xe8, 0x0b, 0xfb, 0xf7, 0x33, 0xea, 0xb9, 0x22, 0x09, 0x5c, 0x1e, 0x4a, 0xac,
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
