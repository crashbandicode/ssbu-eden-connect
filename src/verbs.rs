//! First occurrence per admission and outcome, not a chronological packet trace.
//! Hooks publish only a monotonically increasing epoch. Only the worker logs.
use std::sync::atomic::{AtomicU32, Ordering};

macro_rules! verbs {
    ($($name:ident),+) => {
        #[derive(Clone, Copy, Debug)]
        pub enum Verb { $($name),+ }
        const ALL: &[Verb] = &[$(Verb::$name),+];
    }
}
verbs!(ConnectQueued, ConnectQueueFailed, SyncAccepted, SyncRejected, ConnectOk,
       ConnectFailed, CompletionCleanup, GameDisconnectOk, GameDisconnectFailed,
       SocketTagged, SocketFailed, SocketNative, BindOk, BindFailed, SendQueued,
       SendFailed, ProxyQueued, ProxyQueueFailed, ProxyDelivered, ProxyDropped);

pub struct Marks([AtomicU32; ALL.len()]);
impl Marks {
    pub const fn new() -> Self { Self([const { AtomicU32::new(0) }; ALL.len()]) }
    pub fn mark(&self, epoch: u64, verb: Verb) {
        if let Ok(epoch) = u32::try_from(epoch) {
            let slot = &self.0[verb as usize];
            if epoch > slot.load(Ordering::Relaxed) { slot.fetch_max(epoch, Ordering::Relaxed); }
        }
    }
    pub fn drain(&self, seen: &mut [u32; ALL.len()], mut emit: impl FnMut(u32, Verb)) {
        for (i, &verb) in ALL.iter().enumerate() {
            let e = self.0[i].load(Ordering::Relaxed);
            if e > seen[i] { seen[i] = e; emit(e, verb); }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_epochs_and_repeated_outcomes_do_not_relog() {
        let marks = Marks::new(); let mut seen = Default::default();
        marks.mark(2, Verb::ConnectOk); marks.mark(2, Verb::ConnectOk);
        marks.mark(1, Verb::ConnectOk); marks.mark(u64::MAX, Verb::BindOk);
        let mut rows = Vec::new();
        marks.drain(&mut seen, |e,v| rows.push((e,v as usize)));
        marks.drain(&mut seen, |_,_| panic!());
        assert_eq!(rows, [(2, Verb::ConnectOk as usize)]);
        marks.mark(3, Verb::ConnectOk); marks.mark(3, Verb::BindFailed);
        marks.drain(&mut seen, |e,v| rows.push((e,v as usize)));
        assert_eq!(&rows[1..], &[(3, Verb::ConnectOk as usize),(3, Verb::BindFailed as usize)]);
    }
}
