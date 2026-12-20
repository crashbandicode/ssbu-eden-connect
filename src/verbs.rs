//! First occurrence per admission and outcome, not a chronological packet trace.
//! Hooks publish only a monotonically increasing epoch. Only the worker logs.
use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! verbs {
    ($($name:ident),+) => {
        #[derive(Clone, Copy, Debug)]
        pub enum Verb { $($name),+ }
        const ALL: &[Verb] = &[$(Verb::$name),+];
    }
}
verbs!(InvalidRecord, ConnectQueued, ConnectQueueFailed, SyncAccepted, SyncRejected, ConnectOk,
       ConnectFailed, CompletionCleanup, GameDisconnectOk, GameDisconnectFailed,
       SocketTagged, SocketFailed, SocketNative, BindOk, BindFailed, SendQueued,
       SendFailed, SendProducerBusy, SendOutboxFull, ProxyQueued, ProxyQueueFailed, ProxyDelivered, ProxyDropped, ProxyDeferred, DeferredDelivered, IngressFull,
       ConnectEntry, ConnectElapsedMs, RecvOk, RecvFailed, Initialize, Finalize,
       GetState, Restrict, AttachEvent, GetNetworkInfo, GetDisconnectReason,
       GetIpv4Address, OpenStation, CloseStation, Scan, GetNetworkConfig, GetSecurityParameter);

impl Verb {
    /// Worker only. Keep size, count and timing measurements. Other values can be
    /// native handles, result words or internal diagnostic codes.
    pub fn observation(self, value: u32) -> String {
        match self {
            Self::SendQueued | Self::RecvOk => format!("{self:?} bytes={value}"),
            Self::InvalidRecord => format!("{self:?} count={value}"),
            Self::ConnectElapsedMs => format!("{self:?} elapsed_ms={value}"),
            _ => format!("{self:?}"),
        }
    }
}

pub struct Marks([AtomicU64; ALL.len()]);
impl Marks {
    pub const fn new() -> Self { Self([const { AtomicU64::new(0) }; ALL.len()]) }
    pub fn mark(&self, epoch: u64, verb: Verb) {
        self.value(epoch, verb, 0);
    }
    pub fn value(&self, epoch: u64, verb: Verb, value: u32) {
        if epoch == 0 || epoch > u64::from(u32::MAX) { return; }
        let slot = &self.0[verb as usize];
        let mut old = slot.load(Ordering::Relaxed);
        while epoch > old >> 32 {
            match slot.compare_exchange(old,(epoch<<32)|u64::from(value),Ordering::Relaxed,Ordering::Relaxed) {
                Ok(_) => return, Err(actual) => old = actual,
            }
        }
    }
    pub fn has(&self, epoch: u64, verb: Verb) -> bool {
        epoch != 0 && self.0[verb as usize].load(Ordering::Relaxed) >> 32 == epoch
    }
    pub fn cursor(&self) -> [u32; ALL.len()] { [0; ALL.len()] }
    pub fn drain(&self, seen: &mut [u32; ALL.len()], mut emit: impl FnMut(u32, Verb, u32)) {
        for (i, &verb) in ALL.iter().enumerate() {
            let raw = self.0[i].load(Ordering::Relaxed); let e = (raw >> 32) as u32;
            if e > seen[i] { seen[i] = e; emit(e, verb, raw as u32); }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn station_values_are_allowlisted() {
        assert_eq!(Verb::SocketTagged.observation(42), "SocketTagged");
        assert_eq!(Verb::ConnectFailed.observation(42), "ConnectFailed");
        assert_eq!(Verb::SendQueued.observation(42), "SendQueued bytes=42");
    }
    #[test]
    fn stale_epochs_and_repeated_outcomes_do_not_relog() {
        let marks = Marks::new(); let mut seen = marks.cursor();
        marks.mark(2, Verb::ConnectOk); marks.mark(2, Verb::ConnectOk);
        marks.mark(1, Verb::ConnectOk); marks.mark(u64::MAX, Verb::BindOk);
        let mut rows = Vec::new();
        assert!(marks.has(2,Verb::ConnectOk));
        marks.drain(&mut seen, |e,v,_| rows.push((e,v as usize)));
        marks.drain(&mut seen, |_,_,_| panic!());
        assert_eq!(rows, [(2, Verb::ConnectOk as usize)]);
        marks.mark(3, Verb::ConnectOk); marks.mark(3, Verb::BindFailed);
        marks.drain(&mut seen, |e,v,_| rows.push((e,v as usize)));
        assert_eq!(&rows[1..], &[(3, Verb::ConnectOk as usize),(3, Verb::BindFailed as usize)]);
    }
}
