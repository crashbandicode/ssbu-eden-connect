//! One helper thread, kept for the life of its owner, for a call that can block (an SDK name
//! lookup, the software keyboard). The owner hands it one job at a time and polls for the
//! answer; nothing waits on it. No thread is started or ended per job: a thread that ends
//! tears down per-thread state of the game's allocator and of the SDK resolver, so SSC ends
//! none while the game runs. Plugin threads only: the owner takes a short lock that the
//! helper never holds across its blocking call.
use std::sync::{Arc, Condvar, Mutex, PoisonError};

pub enum Poll<R> {
    /// No job is out.
    Idle,
    /// The job is still running.
    Busy,
    Done(R),
    /// The helper ended without an answer. The next job starts a new one.
    Lost,
}

enum Slot<J, R> { Empty, Job(J), Running, Answer(R), Dead }

struct Shared<J, R>(Mutex<Slot<J, R>>, Condvar);

/// Marks the slot dead if the job unwinds, so the owner is told once instead of polling for good.
struct Alive<'a, J, R>(&'a Shared<J, R>, bool);

impl<J, R> Drop for Alive<'_, J, R> {
    fn drop(&mut self) {
        if !self.1 { *self.0 .0.lock().unwrap_or_else(PoisonError::into_inner) = Slot::Dead; }
    }
}

pub struct Helper<J, R> {
    name: &'static str,
    stack: Option<usize>,
    run: fn(J) -> R,
    shared: Option<Arc<Shared<J, R>>>,
    busy: bool,
}

impl<J: Send + 'static, R: Send + 'static> Helper<J, R> {
    pub const fn new(name: &'static str, stack: Option<usize>, run: fn(J) -> R) -> Self {
        Self { name, stack, run, shared: None, busy: false }
    }

    fn serve(shared: &Shared<J, R>, run: fn(J) -> R) {
        loop {
            let mut slot = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
            let job = loop {
                match std::mem::replace(&mut *slot, Slot::Running) {
                    Slot::Job(job) => break job,
                    other => {
                        *slot = other;
                        slot = shared.1.wait(slot).unwrap_or_else(PoisonError::into_inner);
                    }
                }
            };
            drop(slot);
            let mut alive = Alive(shared, false);
            let answer = run(job);
            alive.1 = true;
            *shared.0.lock().unwrap_or_else(PoisonError::into_inner) = Slot::Answer(answer);
        }
    }

    /// Hand over one job. False when one is still out or no helper could be started.
    pub fn post(&mut self, job: J) -> bool {
        if self.busy { return false; }
        if self.shared.is_none() {
            let shared = Arc::new(Shared(Mutex::new(Slot::Empty), Condvar::new()));
            let (theirs, run) = (shared.clone(), self.run);
            let mut builder = std::thread::Builder::new().name(self.name.into());
            if let Some(stack) = self.stack { builder = builder.stack_size(stack); }
            // The handle is dropped and the helper never returns: it is kept for good.
            if builder.spawn(move || Self::serve(&theirs, run)).is_err() { return false; }
            self.shared = Some(shared);
        }
        let Some(shared) = &self.shared else { return false };
        *shared.0.lock().unwrap_or_else(PoisonError::into_inner) = Slot::Job(job);
        shared.1.notify_one();
        self.busy = true;
        true
    }

    /// The answer of the job that is out, once. Never waits for the job.
    pub fn take(&mut self) -> Poll<R> {
        if !self.busy { return Poll::Idle; }
        let Some(shared) = self.shared.clone() else { self.busy = false; return Poll::Lost };
        let mut slot = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
        match std::mem::replace(&mut *slot, Slot::Empty) {
            Slot::Answer(answer) => { self.busy = false; Poll::Done(answer) }
            Slot::Dead => {
                drop(slot);
                self.busy = false;
                self.shared = None;
                Poll::Lost
            }
            other => { *slot = other; Poll::Busy }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::ThreadId;

    fn answer<J: Send + 'static, R: Send + 'static>(helper: &mut Helper<J, R>) -> Option<R> {
        loop {
            match helper.take() {
                Poll::Busy => std::thread::yield_now(),
                Poll::Done(answer) => return Some(answer),
                Poll::Idle | Poll::Lost => return None,
            }
        }
    }

    #[test]
    fn every_job_runs_on_the_same_thread_one_at_a_time() {
        let mut helper: Helper<u32, (u32, ThreadId)> = Helper::new("test-helper", None, |n| (n + 1, std::thread::current().id()));
        assert!(matches!(helper.take(), Poll::Idle));
        assert!(helper.post(1));
        assert!(!helper.post(5), "a second job while one is out");
        let (first, thread) = answer(&mut helper).unwrap();
        assert_eq!(first, 2);
        assert_ne!(thread, std::thread::current().id());
        for n in 10..20 {
            assert!(helper.post(n));
            assert_eq!(answer(&mut helper), Some((n + 1, thread)));
        }
        assert!(matches!(helper.take(), Poll::Idle));
    }

    #[test]
    fn a_helper_that_died_is_reported_once_and_the_next_job_starts_another() {
        let mut helper: Helper<bool, u8> = Helper::new("test-helper", None, |fail| if fail { panic!("job failed") } else { 7 });
        assert!(helper.post(true));
        assert!(answer(&mut helper).is_none());
        assert!(matches!(helper.take(), Poll::Idle));
        assert!(helper.post(false));
        assert_eq!(answer(&mut helper), Some(7));
    }
}
