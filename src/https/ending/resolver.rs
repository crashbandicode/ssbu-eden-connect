//! One persistent SDK lookup worker for both accounts.
use crate::helper::Runner;
use std::{io, net::Ipv4Addr, sync::{Mutex, TryLockError, atomic::{AtomicBool, Ordering::Relaxed}}};

pub(crate) struct Resolver {
    dns: Mutex<Runner<io::Result<Ipv4Addr>>>,
    ending: AtomicBool,
}

impl Resolver {
    pub(crate) const fn new() -> Self {
        Self { dns: Mutex::new(Runner::new()), ending: AtomicBool::new(false) }
    }

    pub(crate) fn resolve(&self, ending: bool, check: impl Fn() -> io::Result<()>,
        lookup: impl FnOnce() -> io::Result<Ipv4Addr> + Send + 'static, wait: impl Fn()) -> io::Result<Ipv4Addr> {
        // Keep the caller's claim through collection. Only once it has returned can a
        // completed job still in the slot be an abandoned lookup. Never wait past check().
        let mut dns = loop {
            check()?;
            let mut dns = match self.dns.try_lock() {
                Ok(dns) => dns,
                Err(TryLockError::Poisoned(error)) => error.into_inner(),
                Err(TryLockError::WouldBlock) => { wait(); continue; }
            };
            if dns.discard_finished() { break dns; }
            if !ending && !self.ending.load(Relaxed) { return Err(io::ErrorKind::WouldBlock.into()); }
            drop(dns);
            wait();
        };
        self.ending.store(ending, Relaxed);
        if !dns.start("ssc-https-dns", Some(32 * 1024), lookup) {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        loop {
            check()?;
            if dns.is_finished() { return dns.join().ok_or(io::ErrorKind::BrokenPipe)?; }
            wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Resolver;
    use std::{cell::Cell, io, net::Ipv4Addr, thread, time::{Instant, Duration}};

    #[test]
    fn an_overlapping_lookup_cannot_collect_another_accounts_answer() {
        let dns = Resolver::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        let polls = Cell::new(0);
        let result = dns.resolve(false, || {
            let phase = polls.get();
            polls.set(phase + 1);
            if phase == 1 {
                while dns.dns.try_lock().is_ok_and(|job| !job.is_finished()) {
                    assert!(Instant::now() < deadline);
                    thread::yield_now();
                }
                let expired = Cell::new(false);
                let second = dns.resolve(true, || {
                    if expired.get() { Err(io::ErrorKind::TimedOut.into()) } else { Ok(()) }
                }, || Ok(Ipv4Addr::UNSPECIFIED), || expired.set(true));
                assert_eq!(second.unwrap_err().kind(), io::ErrorKind::TimedOut);
            }
            assert!(Instant::now() < deadline);
            Ok(())
        }, || Ok(Ipv4Addr::LOCALHOST), thread::yield_now);
        assert_eq!(result.unwrap(), Ipv4Addr::LOCALHOST);
    }
}
