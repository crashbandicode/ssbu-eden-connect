//! The retail Pia enum imports are also used by Local Wireless.
use crate::thread_gate::{BIND_RETURN, SOCKET_RETURN};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operand {
    Device,
    // Offset below the retail caller's frame pointer.
    SendSerial(usize),
}

fn operand(index: usize, pc: usize) -> Option<Operand> {
    match (index, pc) {
        (15, SOCKET_RETURN) | (16, BIND_RETURN) | (19, 0xba4d4) | (21, 0xba034) => Some(Operand::Device),
        (18, 0xba64c) => Some(Operand::SendSerial(0x48)),
        (18, 0xba7fc) => Some(Operand::SendSerial(0x60)),
        _ => None,
    }
}

// `None` means the registry was busy when its answer was needed: the caller
// reports would-block instead of guessing an owner.
fn local_socket(
    open: bool, local: bool, booked: bool, serial: u64, untracked: impl FnOnce() -> Option<bool>,
) -> Option<bool> {
    if open {
        return Some(local);
    }
    // A send which entered on an Online object can never be handed to LDN,
    // even if it resumes after its fd number was recycled.
    if serial != 0 || !(local || booked) {
        return Some(false);
    }
    untracked()
}

#[cfg(target_os = "switch")]
pub(in crate::runtime) use native::{dispatch, install, supported};

#[cfg(target_os = "switch")]
mod native {
    use super::{local_socket, operand, Operand};
    use super::super::{enum_serial::{send_route, SendRoute}, retail_udp, save_native, HOOKS};
    use crate::relay::park_transport::{Error as RegistryError, Handle, REGISTRY};
    use skyline::hooks::InlineCtx;

    pub(in crate::runtime) fn supported() -> bool {
        // Verify the source registers, both SendTo frames and the six use sites.
        save_native::windows_match_or_report(&[
            (0xb9f60, 0x49ca13eb), (0xba010, 0x3ea75776), (0xba0cc, 0xd97f715d),
            (0xba144, 0x4f066fa4), (0xba45c, 0x78e7ad48), (0xba4a0, 0x62911d91),
            (0xba5c0, 0x67037e79), (0xba600, 0x4d9d4da2), (0xba630, 0x6cfa28c8),
            (0xba740, 0x430775c8), (0xba7c8, 0xfb92a53c),
        ], |pc| crate::runtime::event(&format!("Pia enum socket guard mismatch at Main+{pc:#x}")))
    }

    pub(in crate::runtime) fn install() {
        skyline::install_hooks!(ssc_park_pia_single_send, ssc_park_pia_batch_send);
    }

    unsafe fn capture(ctx: &InlineCtx, offset: usize) {
        let device = ctx.registers[0].x() as usize;
        let frame = ctx.registers[29].x() as *mut u8;
        // Both retail methods receive their live device in X0. Neither uses
        // this word again before SendTo. The batch retains it for every item.
        let serial = unsafe { retail_udp::enum_serial(device) };
        unsafe { frame.sub(offset).cast::<u64>().write(serial) };
    }

    #[skyline::hook(offset = 0xba5e0, inline)]
    unsafe fn ssc_park_pia_single_send(ctx: &mut InlineCtx) {
        unsafe { capture(ctx, 0x48) };
    }

    #[skyline::hook(offset = 0xba75c, inline)]
    unsafe fn ssc_park_pia_batch_send(ctx: &mut InlineCtx) {
        unsafe { capture(ctx, 0x60) };
    }

    pub(in crate::runtime) unsafe fn dispatch(
        index: usize, pc: usize, args: *const usize, originals: &[usize], local: impl FnOnce() -> bool,
    ) -> Option<usize> {
        let op = operand(index, pc)?;
        // The original LDN entries may already be installed during plugin startup.
        if HOOKS.get() != Some(&true) { return None; }
        let fd = unsafe { args.read() } as i32;
        let saved = unsafe { args.add(8).read() };
        let (device, word) = match op {
            Operand::Device => (saved, 0),
            Operand::SendSerial(offset) => (0, unsafe { ((saved - offset) as *const u64).read() }),
        };
        let route = send_route(word);
        // Contention while the hook sampled the serial is transient.
        if route == SendRoute::WouldBlock {
            return Some(retail_udp::would_block());
        }
        let booked = index != 15 && crate::runtime::BOOK.held() != 0 && crate::runtime::BOOK.owns(fd);
        let owned = local_socket(index == 15, local(), booked, word, || {
            match REGISTRY.lookup(Handle::Fd(fd)) {
                Ok(None) => Some(true),
                Err(RegistryError::Busy) => None,
                _ => Some(false),
            }
        });
        match owned {
            Some(true) => return None,
            Some(false) => {}
            None => return Some(retail_udp::would_block()),
        }
        // An indeterminate snapshot has no valid ticket and cannot take the LDN return.
        let serial = match route {
            SendRoute::Online(serial) => serial,
            _ => 0,
        };
        Some(unsafe { retail_udp::enum_io(index, args, originals[index], device, serial, originals[16]) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_both_native_send_wrappers_and_only_the_matching_import() {
        for (index, pc) in [(15, SOCKET_RETURN), (16, BIND_RETURN), (19, 0xba4d4), (21, 0xba034)] {
            assert_eq!(operand(index, pc), Some(Operand::Device));
            assert_eq!(operand(index, pc + 4), None);
        }
        assert_eq!(operand(18, 0xba64c), Some(Operand::SendSerial(0x48)));
        assert_eq!(operand(18, 0xba7fc), Some(Operand::SendSerial(0x60)));
        assert_eq!(operand(19, 0xba64c), None);
        assert_eq!(operand(16, 0x1bd744), None);
    }

    #[test]
    fn local_wireless_and_pending_online_sends_keep_their_owner() {
        assert_eq!(local_socket(true, true, false, 0, || panic!()), Some(true));
        assert_eq!(local_socket(true, false, true, 0, || panic!()), Some(false));
        assert_eq!(local_socket(false, true, false, 0, || Some(true)), Some(true));
        assert_eq!(local_socket(false, false, true, 0, || Some(true)), Some(true));
        assert_eq!(local_socket(false, true, false, 0, || Some(false)), Some(false));
        assert_eq!(local_socket(false, true, true, 7, || panic!()), Some(false));
        assert_eq!(local_socket(false, true, true, u64::MAX, || panic!()), Some(false));
        assert_eq!(local_socket(false, false, false, 0, || panic!()), Some(false));
    }

    #[test]
    fn a_busy_registry_is_would_block_not_an_online_owner() {
        // The untracked answer is needed only for an unowned local/booked send.
        assert_eq!(local_socket(false, true, false, 0, || None), None);
        assert_eq!(local_socket(false, false, true, 0, || None), None);
        // Opens and sends that already know their owner never ask.
        assert_eq!(local_socket(true, true, false, 0, || None), Some(true));
        assert_eq!(local_socket(false, true, true, 7, || None), Some(false));
        assert_eq!(local_socket(false, false, false, 0, || None), Some(false));
    }
}
