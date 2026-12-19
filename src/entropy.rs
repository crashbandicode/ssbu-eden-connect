//! Fallible Horizon cryptographic random bytes. Call only on an owned worker.
use std::io;

// Horizon csrng command 0: one mapped output, no input data or handles.
// The eight CMIF data words include the alignment padding before SFCI.
fn entropy_request(address: u64, size: u32) -> [u32; 13] {
    let descriptor = ((address >> 36) as u32) << 2 | ((address >> 32) as u32) << 28;
    [4 | (1 << 24), 8, size, address as u32, descriptor, 0, 0, 0,
        u32::from_le_bytes(*b"SFCI"), 0, 0, 0, 0]
}

fn entropy_reply(words: &[u32; 8]) -> io::Result<()> {
    // No descriptors or handles; the complete SFCO header is at offset 16
    // inside the 256-byte thread IPC area.
    if words[0] >> 16 != 0 || !(6..=62).contains(&words[1])
        || words[4] != u32::from_le_bytes(*b"SFCO")
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if words[6] != 0 {
        return Err(io::Error::from_raw_os_error(words[6] as i32));
    }
    Ok(())
}

/// The SDK's os RNG uses TinyMT. Its crypto wrapper aborts on a service
/// error. Use the same csrng service directly so callers can fail closed.
#[cfg(target_os = "switch")]
pub(crate) fn fill(out: &mut [u8]) -> io::Result<()> {
    unsafe extern "C" {
        #[link_name = "_ZN2nn2sm16GetServiceHandleEPNS_3svc6HandleEPKcm"]
        fn get_service(handle: *mut u32, name: *const u8, length: usize) -> u32;
    }
    let size = u32::try_from(out.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut handle = 0;
    unsafe {
        let open_rc = get_service(&mut handle, b"csrng".as_ptr(), 5);
        if open_rc != 0 {
            crate::https::wipe(out);
            return Err(io::Error::from_raw_os_error(open_rc as i32));
        }
        let tls: *mut u32;
        core::arch::asm!("mrs {}, tpidrro_el0", out(reg) tls, options(nostack, nomem));
        let request = entropy_request(out.as_mut_ptr() as u64, size);
        tls.copy_from_nonoverlapping(request.as_ptr(), request.len());
        // A kernel return may clear volatile registers (including x8).
        // LLVM must preserve the reply pointer and other live values across both SVCs.
        let send_rc: u32;
        core::arch::asm!("svc 0x21", inlateout("w0") handle => send_rc, clobber_abi("C"), options(nostack));
        let reply = if send_rc == 0 {
            entropy_reply(&*tls.cast())
        } else {
            Err(io::Error::from_raw_os_error(send_rc as i32))
        };
        let close_rc: u32;
        core::arch::asm!("svc 0x16", inlateout("w0") handle => close_rc, clobber_abi("C"), options(nostack));
        let result = reply.and_then(|_| match close_rc {
            0 => Ok(()),
            rc => Err(io::Error::from_raw_os_error(rc as i32)),
        });
        if result.is_err() {
            crate::https::wipe(out);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrng_maps_the_exact_output_length() {
        for size in [8, 16, 18, 24, 26, 58] {
            let words = entropy_request(0x5a_1234_5678, size);
            assert_eq!(&words[..5], &[0x0100_0004, 8, size, 0x1234_5678, 0xa000_0014]);
            assert_eq!(&words[5..], &[0, 0, 0, u32::from_le_bytes(*b"SFCI"), 0, 0, 0, 0]);
        }
    }

    #[test]
    fn csrng_requires_a_complete_success_reply() {
        let success = [0, 8, 0, 0, u32::from_le_bytes(*b"SFCO"), 0, 0, 0];
        assert!(entropy_reply(&success).is_ok());
        for (index, value) in [(0, 1 << 24), (1, 5), (1, 63), (1, 1 << 31), (4, 0), (6, 7)] {
            let mut bad = success;
            bad[index] = value;
            assert!(entropy_reply(&bad).is_err());
        }
    }
}
