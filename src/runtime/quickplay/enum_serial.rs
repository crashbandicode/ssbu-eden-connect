//! Lock-free publication of the retail UDP device serials.
//!
//! The Pia send hooks run on the game's send thread and must learn which
//! enrollment owns a device without taking the plugin's device-table lock.
//! `retail_udp` writes one seqlock slot per device while it holds that lock
//! (so there is a single writer at a time); the hooks only read.
use std::sync::atomic::{fence, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Same capacity as the device table the slots mirror.
const SLOTS: usize = 32;
/// Reads per slot before a writer in flight is reported as busy.
const ATTEMPTS: usize = 8;

/// Frame word: an untracked Local Wireless send.
pub(super) const LOCAL: u64 = 0;
/// Frame word: the fd and device do not belong to one enrollment.
pub(super) const MISMATCH: u64 = u64::MAX;
/// Frame word: the answer was not available yet; the caller retries.
pub(super) const BUSY: u64 = u64::MAX - 1;

/// Frame word for a live enrollment. Tickets carry nonzero serials.
pub(super) fn live(serial: u32) -> u64 {
    u64::from(serial)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SendRoute {
    /// Untracked Local Wireless operation.
    Local,
    /// Online enrollment with this ticket serial.
    Online(u32),
    /// Transient: report would-block so the game retries.
    WouldBlock,
    /// Genuine mismatch: report not connected.
    NotConnected,
}

/// Decode the word the send hooks stored in the caller's frame.
pub(super) fn send_route(word: u64) -> SendRoute {
    match word {
        LOCAL => SendRoute::Local,
        BUSY => SendRoute::WouldBlock,
        _ => match u32::try_from(word) {
            Ok(serial) => SendRoute::Online(serial),
            Err(_) => SendRoute::NotConnected,
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lookup {
    Serial(u32),
    Mismatch,
    Absent,
    Busy,
}

struct Slot {
    seq: AtomicU32,
    native: AtomicUsize,
    // The fd in the high half and the ticket serial in the low half.
    word: AtomicU64,
}

impl Slot {
    const fn new() -> Self {
        Self { seq: AtomicU32::new(0), native: AtomicUsize::new(0), word: AtomicU64::new(0) }
    }

    fn read(&self) -> Option<(usize, u64)> {
        for _ in 0..ATTEMPTS {
            let first = self.seq.load(Ordering::Acquire);
            if first & 1 == 0 {
                let native = self.native.load(Ordering::Relaxed);
                let word = self.word.load(Ordering::Relaxed);
                fence(Ordering::Acquire);
                if self.seq.load(Ordering::Relaxed) == first {
                    return Some((native, word));
                }
            }
            std::hint::spin_loop();
        }
        None
    }

    fn write(&self, native: usize, word: u64) {
        let seq = self.seq.load(Ordering::Relaxed) & !1;
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.native.store(native, Ordering::Relaxed);
        self.word.store(word, Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }
}

pub(super) struct DeviceSerials {
    slots: [Slot; SLOTS],
}

impl DeviceSerials {
    pub(super) const fn new() -> Self {
        Self { slots: [const { Slot::new() }; SLOTS] }
    }

    /// Callers hold the device-table lock, so writes never overlap.
    pub(super) fn publish(&self, index: usize, native: usize, fd: i32, serial: u32) {
        if let Some(slot) = self.slots.get(index) {
            slot.write(native, (u64::from(fd as u32) << 32) | u64::from(serial));
        }
    }

    /// Callers hold the device-table lock, so writes never overlap.
    pub(super) fn clear(&self, index: usize) {
        if let Some(slot) = self.slots.get(index) {
            slot.write(0, 0);
        }
    }

    pub(super) fn lookup(&self, native: usize, fd: i32) -> Lookup {
        let mut miss = Lookup::Absent;
        for slot in &self.slots {
            let Some((slot_native, word)) = slot.read() else {
                // A writer on another row cannot hide an exact live match.
                miss = Lookup::Busy;
                continue;
            };
            if slot_native == 0 { continue; }
            let slot_fd = (word >> 32) as u32 as i32;
            let serial = word as u32;
            if slot_fd == fd {
                return if slot_native == native && serial != 0 {
                    Lookup::Serial(serial)
                } else {
                    Lookup::Mismatch
                };
            }
            if slot_native == native { return Lookup::Mismatch; }
        }
        miss
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn send_route_maps_every_frame_word() {
        assert_eq!(send_route(LOCAL), SendRoute::Local);
        assert_eq!(send_route(BUSY), SendRoute::WouldBlock);
        assert_eq!(send_route(MISMATCH), SendRoute::NotConnected);
        assert_eq!(send_route(7), SendRoute::Online(7));
        assert_eq!(send_route(live(7)), SendRoute::Online(7));
        assert_eq!(send_route(u64::from(u32::MAX)), SendRoute::Online(u32::MAX));
        for word in [u64::from(u32::MAX) + 1, 1 << 40, BUSY - 1] {
            assert_eq!(send_route(word), SendRoute::NotConnected);
        }
    }

    #[test]
    fn contention_is_would_block_not_not_connected() {
        // Before this change a busy table stored u64::MAX, which dispatch
        // turned into serial 0 and so ENOTCONN, ending the session.
        assert_eq!(u32::try_from(BUSY).unwrap_or(0), 0);
        assert_eq!(send_route(BUSY), SendRoute::WouldBlock);
        assert_ne!(send_route(BUSY), SendRoute::NotConnected);
        assert_eq!(send_route(MISMATCH), SendRoute::NotConnected);
    }

    #[test]
    fn publishes_and_clears_a_device() {
        let table = DeviceSerials::new();
        assert_eq!(table.lookup(0x1000, 5), Lookup::Absent);
        table.publish(3, 0x1000, 5, 9);
        assert_eq!(table.lookup(0x1000, 5), Lookup::Serial(9));
        assert_eq!(table.lookup(0x2000, 5), Lookup::Mismatch);
        assert_eq!(table.lookup(0x1000, 6), Lookup::Mismatch);
        assert_eq!(table.lookup(0x2000, 6), Lookup::Absent);
        table.clear(3);
        assert_eq!(table.lookup(0x1000, 5), Lookup::Absent);
    }

    #[test]
    fn finds_a_device_in_any_slot_and_keeps_the_negative_fd() {
        let table = DeviceSerials::new();
        table.publish(0, 0x1000, 4, 1);
        table.publish(31, 0x3000, -1, 2);
        assert_eq!(table.lookup(0x3000, -1), Lookup::Serial(2));
        assert_eq!(table.lookup(0x1000, 4), Lookup::Serial(1));
        table.publish(0, 0x5000, 8, u32::MAX);
        assert_eq!(table.lookup(0x5000, 8), Lookup::Serial(u32::MAX));
        assert_eq!(table.lookup(0x1000, 4), Lookup::Absent);
        table.publish(99, 0x6000, 1, 1);
        assert_eq!(table.lookup(0x6000, 1), Lookup::Absent);
    }

    #[test]
    fn serial_zero_is_never_returned() {
        let table = DeviceSerials::new();
        table.publish(1, 0x1000, 5, 0);
        assert_eq!(table.lookup(0x1000, 5), Lookup::Mismatch);
    }

    #[test]
    fn sw1_an_unrelated_writer_does_not_hide_a_live_device() {
        let table = DeviceSerials::new();
        table.publish(3, 0x1000, 5, 9);
        table.slots[0].seq.store(1, Ordering::Relaxed);
        assert_eq!(table.lookup(0x1000, 5), Lookup::Serial(9));
    }

    #[test]
    fn a_write_in_flight_is_busy_after_the_retry_bound() {
        let table = DeviceSerials::new();
        table.publish(0, 0x1000, 5, 9);
        table.slots[2].seq.store(1, Ordering::Relaxed);
        assert_eq!(table.lookup(0x1000, 5), Lookup::Serial(9));
        assert_eq!(table.lookup(0x9000, 77), Lookup::Busy);
        table.slots[0].seq.store(3, Ordering::Relaxed);
        assert_eq!(table.lookup(0x1000, 5), Lookup::Busy);
    }

    #[test]
    fn concurrent_readers_never_see_a_torn_device() {
        const N: u32 = 20_000;
        let table = DeviceSerials::new();
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    let mut k = 1u32;
                    while !stop.load(Ordering::Relaxed) {
                        k = k % N + 1;
                        match table.lookup(0x1000 + k as usize, k as i32) {
                            Lookup::Serial(serial) => assert_eq!(serial, k + 1),
                            Lookup::Absent | Lookup::Busy => {}
                            Lookup::Mismatch => panic!("torn read for {k}"),
                        }
                    }
                });
            }
            for k in 1..=N {
                table.publish(3, 0x1000 + k as usize, k as i32, k + 1);
                table.clear(3);
            }
            stop.store(true, Ordering::Relaxed);
        });
    }
}
