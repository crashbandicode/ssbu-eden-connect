//! Retail PlayReport keeps its event ID in the first bytes of the report itself.
//! Save(Uid) checks that ID before reading the UID or dispatching to PREPO.

/// An empty ID takes the SDK's native non-submission path (Result 0xa81).
/// Keeping it in the report also covers a delayed Save after its visit retires.
unsafe fn fence_event_id(report: *mut u8, private_owner: bool) {
    // restriction: INTERNAL-ONLINE
    if private_owner && !report.is_null() {
        unsafe { report.write(0) };
    }
}

/// Leave the title's stored timestamp alone. Only the current comparison sees
/// no elapsed time while the private owner is selected, returning or uncertain.
fn defer_flush(private_owner: bool, set_elapsed: impl FnOnce(u64)) {
    // restriction: INTERNAL-ONLINE
    if private_owner {
        set_elapsed(0);
    }
}

#[cfg(target_os = "switch")]
mod hooks {
    use super::{defer_flush, fence_event_id};
    // R1321 b: also while a private service is chosen but not in charge yet.
    use crate::runtime::quickplay::{nintendo_fenced, save_native};
    use skyline::hooks::InlineCtx;

    // In all 30 title producers the shared factory constructs the report and
    // sets its ID. X0 is the live PlayReport just before SetBuffer, which only
    // initializes its buffer and count. No later title call sets the ID.
    #[skyline::hook(offset = 0x375abac, inline)]
    unsafe fn ssc_bind_play_report(ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        unsafe { fence_event_id(ctx.registers[0].x() as *mut u8, nintendo_fenced()) };
    }

    // X0 is the same PlayReport at the one title Save(Uid) import. Also fence
    // an ordinary-created or directly supplied report submitted during a visit.
    // The real SDK validates and returns its own Result; no UID is inspected.
    #[skyline::hook(offset = 0x39c5fb0, inline)]
    unsafe fn ssc_submit_play_report(ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        unsafe { fence_event_id(ctx.registers[0].x() as *mut u8, nintendo_fenced()) };
    }

    // CMP X8 (elapsed), X9 (positive retail interval); the following B.LT
    // skips both RequestImmediateTransmission and the last-flush timestamp store.
    #[skyline::hook(offset = 0x173f6f8, inline)]
    unsafe fn ssc_defer_play_report_flush(ctx: &mut InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        defer_flush(nintendo_fenced(), |elapsed| ctx.registers[8].set_x(elapsed));
    }

    pub(super) fn install() -> bool {
        if !save_native::windows_match(&[
            (0x173f6d0, 0x574a1ae5), // elapsed/threshold, CMP, B.LT and SDK call
            (0x173f718, 0x153d4c27), // last-flush store and the native not-due target
            (0x375ab74, 0x34e3b7ff), // constructor, SetEventId and X0 at SetBuffer
            (0x375abac, 0x11245acc), // factory hook and native publication/return
            (0x39c5fb0, 0x237e425c), // exact title Save(Uid) PLT and adjacent imports
        ]) {
            return false;
        }
        skyline::install_hooks!(ssc_bind_play_report, ssc_submit_play_report, ssc_defer_play_report_flush);
        true
    }
}

#[cfg(target_os = "switch")]
pub(super) fn install() -> bool { hooks::install() }

#[cfg(test)]
mod tests {
    use super::{defer_flush, fence_event_id};

    #[test]
    fn private_origin_survives_retirement_and_private_submission_fences_older_reports() {
        // Save validates the first byte of the name. The title frees each report
        // after Save. A new ordinary instance can use the same storage normally.
        for (at_creation, at_save, submitted_name) in [
            (false, false, b'm'), // unowned before selection and after completed restore
            (true, false, 0),     // old private report presented after return to Main
            (false, true, 0),     // earlier or direct report at private/uncertain submission
            (true, true, 0),      // attached or returning owner across both boundaries
        ] {
            let mut report = *b"match_end\0";
            unsafe {
                fence_event_id(report.as_mut_ptr(), at_creation);
                fence_event_id(report.as_mut_ptr(), at_save);
            }
            assert_eq!(report[0], submitted_name);
            assert_eq!(&report[1..], b"atch_end\0");
        }
    }

    #[test]
    fn due_flush_remains_due_after_private_retirement() {
        const INTERVAL: u64 = 601_000_000_000;
        let last_flush = 10_000;
        for now in [last_flush + INTERVAL - 1, last_flush + INTERVAL, last_flush + INTERVAL + 1] {
            let mut elapsed = now - last_flush;
            defer_flush(true, |value| elapsed = value);
            assert!(elapsed < INTERVAL);

            // The native not-due arm never writes last_flush. When the owner
            // retires, the next check uses the original elapsed time unchanged.
            let elapsed = now - last_flush;
            defer_flush(false, |_| panic!("ordinary flush comparison changed"));
            assert_eq!(elapsed >= INTERVAL, now >= last_flush + INTERVAL);
        }
    }
}
