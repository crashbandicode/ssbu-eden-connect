use std::ptr;

use crate::secure::timing::{
    ACK_STRIKES, ACK_WAIT_MS, DIRECT_WINDOW, PLANNED_TRANSFER_MS, STEADY_WINDOW_MS,
    SUCCESSOR_ASK_AGAIN_MS, SUCCESSOR_TURN_MS, TimingConfig,
};

use super::{INVALID, OK};

#[repr(C)]
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Timing {
    probe_interval_ms: u32,
    introduction_lifetime_ms: u32,
    ack_wait_ms: u32,
    ack_strikes: u32,
    direct_window: u32,
    successor_turn_ms: u32,
    successor_ask_again_ms: u32,
    planned_transfer_ms: u32,
    steady_window_ms: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_timing_config(
    probe_interval_ms: u32,
    introduction_lifetime_ms: u32,
    out: *mut Timing,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    let Some(config) = TimingConfig::new(probe_interval_ms, introduction_lifetime_ms) else {
        unsafe { ptr::write(out, Timing::default()) };
        return INVALID;
    };
    let timing = Timing {
        probe_interval_ms: config.probe_interval_ms(),
        introduction_lifetime_ms: config.introduction_lifetime_ms(),
        ack_wait_ms: ACK_WAIT_MS as u32,
        ack_strikes: ACK_STRIKES.into(),
        direct_window: DIRECT_WINDOW as u32,
        successor_turn_ms: SUCCESSOR_TURN_MS as u32,
        successor_ask_again_ms: SUCCESSOR_ASK_AGAIN_MS as u32,
        planned_transfer_ms: PLANNED_TRANSFER_MS as u32,
        steady_window_ms: STEADY_WINDOW_MS as u32,
    };
    unsafe { ptr::write(out, timing) };
    OK
}

#[cfg(test)]
mod tests {
    use std::mem::MaybeUninit;

    use super::*;

    #[test]
    fn timing_abi_writes_fresh_and_clears_rejected_outputs() {
        let mut out = MaybeUninit::uninit();
        assert_eq!(
            unsafe { eden_room_timing_config(200, 10_000, out.as_mut_ptr()) },
            OK
        );
        let mut out = unsafe { out.assume_init() };
        assert_eq!(
            out,
            Timing {
                probe_interval_ms: 200,
                introduction_lifetime_ms: 10_000,
                ack_wait_ms: 250,
                ack_strikes: 2,
                direct_window: 8,
                successor_turn_ms: 1_000,
                successor_ask_again_ms: 2_000,
                planned_transfer_ms: 20_000,
                steady_window_ms: 60_000,
            }
        );
        assert_eq!(
            unsafe { eden_room_timing_config(500, 12_000, &mut out) },
            OK
        );
        assert_eq!(
            (out.probe_interval_ms, out.introduction_lifetime_ms),
            (500, 12_000)
        );
        assert_eq!(
            unsafe { eden_room_timing_config(200, 12_001, &mut out) },
            INVALID
        );
        assert_eq!(out, Timing::default());
        assert_eq!(
            unsafe { eden_room_timing_config(200, 10_000, ptr::null_mut()) },
            INVALID
        );
    }
}
