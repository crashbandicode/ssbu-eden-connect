//! Fallible Horizon cryptographic random bytes. Call only on an owned worker.
//!
//! The system's bytes are not used as they come. On an emulator the csrng service is one
//! generator seeded with the second its game started: two that start in the same second
//! give the same bytes in the same order, and two players then draw the same join identity,
//! which a room's first player takes for one player trying twice. Every draw is therefore
//! XORed with a mask made from what only this console has at that moment. The mask does
//! not depend on the system's bytes, so it takes nothing away from them on a console.
use std::io;

/// One draw's mask over `out`: SHA-256 of the moment and the block's number, for every 32
/// bytes. `moment` is the system tick, the count of draws since boot, and where the bytes go.
#[cfg(any(test, target_os = "switch"))]
fn blend(out: &mut [u8], moment: [u64; 3], digest: impl Fn(&[u8; 32]) -> [u8; 32]) {
    let mut input = [0; 32];
    for (word, value) in input.as_chunks_mut::<8>().0.iter_mut().zip(moment) { *word = value.to_le_bytes(); }
    for (block, chunk) in out.chunks_mut(32).enumerate() {
        input[24..].copy_from_slice(&(block as u64).to_le_bytes());
        for (byte, mask) in chunk.iter_mut().zip(digest(&input)) { *byte ^= mask; }
    }
}

/// The UDP port the room socket of a room by code is bound to, 0 before the first. Two
/// emulators on one computer can share a tick and a draw count; they cannot share a port.
/// It only ever enters the mask: it is not sent, logged or stored anywhere else.
#[cfg(any(test, target_os = "switch"))]
static BOUND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The room worker bound a room by code's socket to `port`. Draws from here on carry it.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn bound(port: u16) { BOUND.store(port.into(), std::sync::atomic::Ordering::Relaxed); }

/// A draw's moment: the system tick, the count of draws since boot with the bound port
/// above it, and where the bytes go.
#[cfg(any(test, target_os = "switch"))]
fn moment(tick: u64, draws: u64, address: u64) -> [u64; 3] {
    [tick, draws & ((1 << 48) - 1) | BOUND.load(std::sync::atomic::Ordering::Relaxed) << 48, address]
}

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
            return result;
        }
        static DRAWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let moment = moment(skyline::nn::os::GetSystemTick() as u64, DRAWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed), out.as_ptr() as u64);
        blend(out, moment, |input| {
            let mut digest = [0; 32];
            skyline::nn::crypto::GenerateSha256Hash(digest.as_mut_ptr(), 32, input.as_ptr(), input.len() as _);
            digest
        });
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stands in for SHA-256: every input bit moves the whole mask.
    fn digest(input: &[u8; 32]) -> [u8; 32] {
        let mut state = input.iter().fold(0x9e37_79b9_7f4a_7c15u64, |state, byte| (state ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3));
        std::array::from_fn(|_| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 56) as u8
        })
    }

    #[test]
    fn two_consoles_that_get_the_same_system_bytes_draw_different_ones() {
        // The same generator on both: the same 48 bytes for the same draw of the boot.
        let system = [0x5a; 48];
        let (mut first, mut second, mut later) = (system, system, system);
        blend(&mut first, [1_000, 7, 0x4000], digest);
        blend(&mut second, [1_001, 7, 0x4000], digest);
        blend(&mut later, [1_000, 8, 0x4000], digest);
        assert_ne!(first, second);
        assert_ne!(first, later);
        // A join identity is the first eight bytes of one draw.
        assert_ne!(first[..8], second[..8]);
        // Every block of one draw has its own mask.
        assert_ne!(first[..16], first[32..]);
    }

    #[test]
    fn two_emulators_on_one_computer_with_the_same_tick_and_count_differ_by_their_bound_port() {
        // Before a room socket is bound the moment is what it was.
        assert_eq!(moment(1_000, 7, 0x4000), [1_000, 7, 0x4000]);
        let system = [0x5a; 48];
        let (mut first, mut second) = (system, system);
        bound(52_362);
        let one = moment(1_000, 7, 0x4000);
        blend(&mut first, one, digest);
        bound(52_363);
        let other = moment(1_000, 7, 0x4000);
        blend(&mut second, other, digest);
        // Same tick, same draw, same address: only the port tells them apart, and it does.
        assert_eq!((one[0], one[2]), (other[0], other[2]));
        assert_ne!(first[..8], second[..8]);
        // The port sits above the count and never runs into it.
        assert_eq!(other[1], 7 | 52_363 << 48);
        assert_eq!(moment(1, u64::MAX, 2)[1] >> 48, 52_363);
        bound(0);
    }

    #[test]
    fn the_mask_takes_nothing_from_the_system_bytes() {
        // It is the same for whatever bytes it covers, and applied twice it is gone.
        let (mut ones, mut zeros) = ([0xff; 40], [0; 40]);
        blend(&mut ones, [3, 4, 5], digest);
        blend(&mut zeros, [3, 4, 5], digest);
        assert!(ones.iter().zip(zeros).all(|(one, zero)| *one == !zero));
        blend(&mut ones, [3, 4, 5], digest);
        assert_eq!(ones, [0xff; 40]);
    }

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
