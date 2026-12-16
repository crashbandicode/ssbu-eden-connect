//! Validate the independent retail default before creating an account's first image.
use crate::relay::quickplay::private_image::IMAGE_SIZE;
use std::io;

const SAVE_UUID: usize = 0x424070;

/// Retail 13.0.5 defaults reproduced on two empty private title mounts. The
/// neutral payload stays outside the plugin and the source repository.
#[cfg(target_os = "switch")]
pub(super) fn initialize(
    service: crate::relay::quickplay::service::ServiceId,
    image: &mut [u8],
) -> io::Result<()> {
    use crate::relay::quickplay::service::ServiceId;
    use std::{fs::File, io::Read};
    let path = match service {
        ServiceId::OpenSmash => "sd:/ultimate/smash-switch-connect/opensmash/default-13.0.5.zst",
        ServiceId::Internal => "sd:/ultimate/smash-switch-connect/opensmash-internal/default-13.0.5.zst",
        ServiceId::EdenNso => "sd:/ultimate/smash-switch-connect/eden-nso/default-13.0.5.zst",
        ServiceId::Nintendo => return Err(io::ErrorKind::PermissionDenied.into()),
    };
    const PACKED_SIZE: usize = 2070;
    const SHA256: [u8; 32] = [
        0x59, 0xc5, 0x4e, 0x6f, 0x2d, 0x23, 0xcc, 0x1a, 0x2f, 0x56, 0xbc, 0x4c, 0x67, 0xac, 0xd6,
        0x27, 0x0b, 0x46, 0xa2, 0x73, 0x22, 0x94, 0xb8, 0xd0, 0x18, 0xef, 0xe4, 0x6e, 0xf2, 0x70,
        0x98, 0x11,
    ];

    let mut file = File::open(path)?;
    let mut frame = vec![0; PACKED_SIZE];
    file.read_exact(&mut frame)?;
    if file.read(&mut [0])? != 0 || crate::proxy::decode_into(&frame, image) != Some(IMAGE_SIZE) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    personalize(image, &SHA256, new_uuid)
}

fn personalize(
    image: &mut [u8],
    expected: &[u8; 32],
    fresh: impl FnOnce() -> [u8; 16],
) -> io::Result<()> {
    if image.len() != IMAGE_SIZE || crate::https::store::digest(image) != *expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let field = &mut image[SAVE_UUID..SAVE_UUID + 16];
    if field != [0; 16] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let uuid = fresh();
    if uuid == [0; 16] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    field.copy_from_slice(&uuid);
    Ok(())
}

#[cfg(target_os = "switch")]
fn new_uuid() -> [u8; 16] {
    #[repr(C)]
    struct NativeUuid {
        low: u64,
        high: u64,
    }
    unsafe extern "C" {
        #[link_name = "_ZN2nn4util12GenerateUuidEv"]
        fn generate() -> NativeUuid;
    }
    // The title calls this SDK routine at +1972010 and stores X0 and X1 in order.
    let uuid = unsafe { generate() };
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&uuid.low.to_le_bytes());
    bytes[8..].copy_from_slice(&uuid.high.to_le_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_before_assigning_a_new_save_uuid() {
        let mut canonical = vec![0; IMAGE_SIZE];
        canonical[..4].copy_from_slice(&(IMAGE_SIZE as u32).to_le_bytes());
        let hash = crate::https::store::digest(&canonical);
        assert!(personalize(&mut canonical, &[0; 32], || panic!("unverified input")).is_err());
        for value in [17, 31] {
            let mut first = canonical.clone();
            personalize(&mut first, &hash, || [value; 16]).unwrap();
            assert_eq!(&first[SAVE_UUID..SAVE_UUID + 16], &[value; 16]);
            assert!(first[..SAVE_UUID] == canonical[..SAVE_UUID]);
            assert!(first[SAVE_UUID + 16..] == canonical[SAVE_UUID + 16..]);
            let foreign = crate::https::store::digest(&first);
            assert!(personalize(&mut first, &foreign, || panic!("reused UUID")).is_err());
        }
    }
}
