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
        if !self.1 {
            *self.0 .0.lock().unwrap_or_else(PoisonError::into_inner) = Slot::Dead;
            self.0 .1.notify_all();
        }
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
            shared.1.notify_all();
        }
    }

    /// A job is out: running, or finished and not yet taken.
    pub fn out(&self) -> bool { self.busy }

    /// The job that is out has ended; `take` will not answer `Busy`.
    pub fn finished(&self) -> bool {
        self.busy && self.shared.as_ref().is_none_or(|shared| {
            matches!(*shared.0.lock().unwrap_or_else(PoisonError::into_inner), Slot::Answer(_) | Slot::Dead)
        })
    }

    /// As `take`, but waits for the job that is out, as a join would. Plugin threads only.
    pub fn wait(&mut self) -> Poll<R> {
        if let (true, Some(shared)) = (self.busy, self.shared.clone()) {
            let mut slot = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
            while matches!(*slot, Slot::Job(_) | Slot::Running) {
                slot = shared.1.wait(slot).unwrap_or_else(PoisonError::into_inner);
            }
        }
        self.take()
    }

    fn ensure_started(&mut self) -> bool {
        if self.shared.is_none() {
            let shared = Arc::new(Shared(Mutex::new(Slot::Empty), Condvar::new()));
            let (theirs, run) = (shared.clone(), self.run);
            let mut builder = std::thread::Builder::new().name(self.name.into());
            if let Some(stack) = self.stack { builder = builder.stack_size(stack); }
            // The handle is dropped and the helper never returns: it is kept for good.
            if builder.spawn(move || Self::serve(&theirs, run)).is_err() { return false; }
            self.shared = Some(shared);
        }
        true
    }

    /// Hand over one job. False when one is still out or no helper could be started.
    pub fn post(&mut self, job: J) -> bool {
        if self.busy || !self.ensure_started() { return false; }
        let Some(shared) = &self.shared else { return false };
        *shared.0.lock().unwrap_or_else(PoisonError::into_inner) = Slot::Job(job);
        shared.1.notify_all();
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

type Boxed<R> = Box<dyn FnOnce() -> R + Send>;

fn call<R>(job: Boxed<R>) -> R { job() }

/// A helper whose jobs carry their own state. It stands where an `Option<JoinHandle<R>>`
/// stood, with the same questions, but its thread is kept for good.
pub struct Runner<R>(Helper<Boxed<R>, R>);

impl<R: Send + 'static> Runner<R> {
    pub const fn new() -> Self { Self(Helper::new("ssc-helper", None, call::<R>)) }
    /// Reserve the helper before taking work that cannot be returned on a spawn failure.
    pub fn ready(&mut self, name: &'static str, stack: Option<usize>) -> bool {
        if self.0.shared.is_none() { (self.0.name, self.0.stack) = (name, stack); }
        !self.0.out() && self.0.ensure_started()
    }

    /// Poll once for abandoned work. A replacement must not allocate alongside it.
    pub fn discard_finished(&mut self) -> bool {
        !matches!(self.0.take(), Poll::Busy)
    }

    /// False when a job is still out or no helper could be started; the job is dropped then.
    /// The name and stack size are those of the first job: the thread is started once.
    pub fn start(&mut self, name: &'static str, stack: Option<usize>, job: impl FnOnce() -> R + Send + 'static) -> bool {
        if self.0.shared.is_none() { (self.0.name, self.0.stack) = (name, stack); }
        self.0.post(Box::new(job))
    }
    pub fn is_some(&self) -> bool { self.0.out() }
    pub fn is_none(&self) -> bool { !self.0.out() }
    pub fn is_finished(&self) -> bool { self.0.finished() }
    /// The answer of a finished job, once; `None` if the helper died on it or the job still runs.
    pub fn join(&mut self) -> Option<R> {
        match self.0.take() { Poll::Done(answer) => Some(answer), _ => None }
    }
    /// Waits for the job that is out, then its answer as `join`.
    pub fn wait(&mut self) -> Option<R> {
        match self.0.wait() { Poll::Done(answer) => Some(answer), _ => None }
    }
}

impl<R: Send + 'static> Default for Runner<R> {
    fn default() -> Self { Self::new() }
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
    fn a_new_owner_cannot_overlap_or_keep_the_abandoned_result() {
        let mut runner = Runner::new();
        let gate = Arc::new(std::sync::Barrier::new(2));
        let theirs = gate.clone();
        let arena = Arc::new(());
        let probe = Arc::downgrade(&arena);
        assert!(runner.ready("test-drain", None));
        assert!(runner.start("test-drain", None, move || { theirs.wait(); arena }));
        assert!(!runner.discard_finished());
        assert!(!runner.ready("test-drain", None));
        gate.wait();
        while !runner.discard_finished() { std::thread::yield_now(); }
        assert!(probe.upgrade().is_none());
        assert!(runner.ready("test-drain", None));
    }

    #[test]
    fn a_runner_answers_like_a_thread_handle_and_keeps_one_thread() {
        let mut runner: Runner<(u32, ThreadId)> = Runner::new();
        assert!(runner.is_none() && !runner.is_finished() && runner.join().is_none());
        let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
        let theirs = gate.clone();
        assert!(runner.start("test-runner", None, move || { theirs.wait(); (1, std::thread::current().id()) }));
        assert!(runner.is_some() && !runner.is_finished() && runner.join().is_none());
        assert!(!runner.start("test-runner", None, || (9, std::thread::current().id())), "a second job while one is out");
        gate.wait();
        let (first, thread) = runner.wait().unwrap();
        assert_eq!(first, 1);
        assert!(runner.is_none());
        assert!(runner.start("test-runner", None, move || (2, std::thread::current().id())));
        while !runner.is_finished() { std::thread::yield_now(); }
        assert_eq!(runner.join(), Some((2, thread)));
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
