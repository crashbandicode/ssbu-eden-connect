//! STUB of ssc-service-select's four calls (inbox 13:14Z, Ruling 1319), exactly as posted, until
//! its `runtime::quickplay::selection` lands; then this file goes and the one `use` in
//! `menu_view` points there. Lock-free like the real calls. The stub lists OpenSmash, Pando
//! and Nintendo, keeps the choice in RAM and starts no switch.
#![allow(dead_code)]
use crate::relay::quickplay::service::ServiceId;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::runtime) enum Status { SignedIn, SignedOut, Checking, Unknown }

/// The rows the console offers, in display order. Copy, at most 9 rows.
#[derive(Clone, Copy)]
pub(in crate::runtime) struct Offered { rows: [ServiceId; 9], len: u8 }

impl Offered {
    pub(in crate::runtime) fn as_slice(&self) -> &[ServiceId] { &self.rows[..usize::from(self.len)] }
    /// Row of `id` in the list, for the cursor default.
    pub(in crate::runtime) fn position(&self, id: ServiceId) -> Option<usize> { self.as_slice().iter().position(|r| *r == id) }
}

static SELECTED: AtomicU8 = AtomicU8::new(ServiceId::Nintendo as u8);

const ROWS: [ServiceId; 3] = [ServiceId::OpenSmash, ServiceId::Pando, ServiceId::Nintendo];

pub(in crate::runtime) fn offered() -> Offered {
    let mut rows = [ServiceId::Nintendo; 9];
    rows[..ROWS.len()].copy_from_slice(&ROWS);
    Offered { rows, len: ROWS.len() as u8 }
}

pub(in crate::runtime) fn selected() -> ServiceId {
    let n = SELECTED.load(Relaxed);
    ROWS.into_iter().find(|id| *id as u8 == n).unwrap_or(ServiceId::Nintendo)
}

pub(in crate::runtime) fn status(id: ServiceId) -> Status {
    match id { ServiceId::OpenSmash | ServiceId::Pando => Status::Checking, _ => Status::Unknown }
}

pub(in crate::runtime) fn select(id: ServiceId) -> bool {
    // ssc-service-select retires the L3 cycle (`switch::request`) in its own branch; until then
    // it stays referenced here and is never called.
    let _ = super::quickplay::switch::request as fn() -> bool;
    if !ROWS.contains(&id) { return false; }
    SELECTED.store(id as u8, Relaxed);
    true
}
