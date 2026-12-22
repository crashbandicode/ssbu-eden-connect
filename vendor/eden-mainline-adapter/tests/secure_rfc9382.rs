use pakery_core::crypto::CpaceGroup;
use pakery_crypto::Spake2P256;
use pakery_spake2::{ciphersuite::Spake2Ciphersuite, PartyA, PartyB};

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
}

type Group = <Spake2P256 as Spake2Ciphersuite>::Group;

fn scalar(hex: &str) -> <Group as CpaceGroup>::Scalar {
    let mut wide = [0; 64];
    wide[32..].copy_from_slice(&bytes::<32>(hex));
    Group::scalar_from_wide_bytes(&wide).unwrap()
}

#[test]
fn p256_sha256_hkdf_hmac_rfc9382_appendix_b() {
    // First public test vector from RFC 9382 Appendix B. Fixed scalars are test-only.
    let w = scalar("2ee57912099d31560b3a44b1184b9b4866e904c49d12ac5042c97dca461b1a5f");
    let x = scalar("43dd0fd7215bdcb482879fca3220c6a968e66d70b1356cac18bb26c84a78d729");
    let y = scalar("dcb60106f276b02606d8ef0a328c02e4b629f84f89786af5befb0bc75b6e66be");
    let (pa, a) =
        PartyA::<Spake2P256>::start_with_scalar(&w, &x, b"server", b"client", b"").unwrap();
    let (pb, b) =
        PartyB::<Spake2P256>::start_with_scalar(&w, &y, b"server", b"client", b"").unwrap();
    assert_eq!(
        pa,
        bytes::<65>(concat!(
            "04a56fa807caaa53a4d28dbb9853b9815c61a411118a6fe516a8798434751470",
            "f9010153ac33d0d5f2047ffdb1a3e42c9b4e6be662766e1eeb4116988ede5f912c"
        ))
    );
    assert_eq!(
        pb,
        bytes::<65>(concat!(
            "0406557e482bd03097ad0cbaa5df82115460d951e3451962f1eaf4367a420676",
            "d09857ccbc522686c83d1852abfa8ed6e4a1155cf8f1543ceca528afb591a1e0b7"
        ))
    );
    let a = a.finish(&pb).unwrap();
    let b = b.finish(&pa).unwrap();
    let a_mac = bytes::<32>("58ad4aa88e0b60d5061eb6b5dd93e80d9c4f00d127c65b3b35b1b5281fee38f0");
    let b_mac = bytes::<32>("d3e2e547f1ae04f2dbdbf0fc4b79f8ecff2dff314b5d32fe9fcef2fb26dc459b");
    assert_eq!(a.confirmation_mac, a_mac);
    assert_eq!(b.confirmation_mac, b_mac);
    a.verify_peer_confirmation(&b_mac).unwrap();
    b.verify_peer_confirmation(&a_mac).unwrap();
    let key = bytes::<16>("0e0672dc86f8e45565d338b0540abe69");
    assert_eq!(a.session_key.as_bytes(), &key);
    assert_eq!(b.session_key.as_bytes(), &key);
}
