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

#[cfg(target_os = "switch")]
mod hooks {
    use super::fence_event_id;
    use crate::runtime::quickplay::{private_owner_present, save_native};
    use skyline::hooks::InlineCtx;

    // In all 30 title producers the shared factory constructs the report and
    // sets its ID. X0 is the live PlayReport just before SetBuffer, which only
    // initializes its buffer and count. No later title call sets the ID.
    #[skyline::hook(offset = 0x375abac, inline)]
    unsafe fn ssc_bind_play_report(ctx: &InlineCtx) {
        unsafe { fence_event_id(ctx.registers[0].x() as *mut u8, private_owner_present()) };
    }

    // X0 is the same PlayReport at the one title Save(Uid) import. Also fence
    // an ordinary-created or directly supplied report submitted during a visit.
    // The real SDK validates and returns its own Result; no UID is inspected.
    #[skyline::hook(offset = 0x39c5fb0, inline)]
    unsafe fn ssc_submit_play_report(ctx: &InlineCtx) {
        unsafe { fence_event_id(ctx.registers[0].x() as *mut u8, private_owner_present()) };
    }

    pub(super) fn install() -> bool {
        if !save_native::windows_match(&[
            (0x375ab74, 0x34e3b7ff), // constructor, SetEventId and X0 at SetBuffer
            (0x375abac, 0x11245acc), // factory hook and native publication/return
            (0x39c5fb0, 0x237e425c), // exact title Save(Uid) PLT and adjacent imports
        ]) {
            return false;
        }
        skyline::install_hooks!(ssc_bind_play_report, ssc_submit_play_report);
        true
    }
}

#[cfg(target_os = "switch")]
pub(super) fn install() -> bool { hooks::install() }

#[cfg(test)]
mod tests {
    use super::fence_event_id;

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
}
