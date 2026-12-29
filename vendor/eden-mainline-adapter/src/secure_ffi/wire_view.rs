use std::{ptr, slice};

use crate::secure::wire_view::{classify, FrameView, RELAY_FRAME_MAX};

use super::{INVALID, NO_RESULT, OK};

#[repr(C)]
#[derive(Default)]
pub struct WireFields {
    family: u8,
    kind: u8,
    reserved: [u8; 6],
    sequence: u64,
    term: u64,
    pair: [u8; 16],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_wire_view(
    wire: *const u8,
    wire_len: usize,
    out: *mut WireFields,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    let mut fields = WireFields::default();
    let status = if wire.is_null() || wire_len > RELAY_FRAME_MAX {
        INVALID
    } else {
        let bytes = unsafe { slice::from_raw_parts(wire, wire_len) };
        if let Some(frame) = classify(bytes) {
            (fields.family, fields.kind) = match frame {
                FrameView::Probe(kind) => (1, kind as u8),
                FrameView::Recovery(kind) => (2, kind as u8),
                FrameView::HandoverReachability { flight, pair, term } => {
                    fields.pair = *pair;
                    fields.term = term;
                    (7, flight as u8)
                }
                FrameView::Pair(pair) => {
                    fields.pair = *pair.pair;
                    fields.sequence = pair.sequence;
                    fields.term = pair.term;
                    (3, pair.kind as u8)
                }
                FrameView::Member(kind) => (4, kind as u8),
                FrameView::Authority(kind) => (5, kind as u8),
                FrameView::Relay(kind) => (6, kind as u8),
                FrameView::Admission(kind) => (8, kind),
            };
            OK
        } else {
            NO_RESULT
        }
    };
    unsafe { ptr::write(out, fields) };
    status
}
