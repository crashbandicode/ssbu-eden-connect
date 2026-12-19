//! Positive stock ownership evidence for a failed developer teardown.
//! A closed witness never grants socket authority.
use std::sync::{
    atomic::{AtomicU64, Ordering::SeqCst},
    Mutex,
};

#[derive(Clone, Copy)]
struct Descriptor {
    key: u64,
    client: usize,
    connection: usize,
    fd: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct NativeClose {
    thread: usize,
    frame: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Connecting,
    Bound,
    CallingClose(NativeClose),
    InClose(NativeClose),
    CloseReturned,
    Closed,
    Unqualified,
}

struct Observed {
    old: Descriptor,
    revision: u64,
    phase: Phase,
}

impl Observed {
    fn connect_returned(&mut self, key: u64, accepted: bool) {
        if key == self.old.key && self.phase == Phase::Connecting {
            self.phase = if accepted { Phase::Bound } else { Phase::Unqualified };
        }
    }

    fn published(&mut self, client: usize, fd: i32) {
        if client == self.old.client || (self.phase != Phase::Closed && fd == self.old.fd) {
            self.phase = Phase::Unqualified;
        }
    }

    fn close_call(&mut self, fd: i32, connection: usize, frame: NativeClose) {
        if fd == self.old.fd && connection == self.old.connection
            && self.phase == Phase::Bound && frame.thread != 0 && frame.frame != 0
        {
            self.phase = Phase::CallingClose(frame);
        }
    }

    fn closing(&mut self, fd: i32, frame: NativeClose) -> bool {
        if fd != self.old.fd || self.phase == Phase::Closed {
            return false;
        }
        if self.phase == Phase::CallingClose(frame) {
            self.phase = Phase::InClose(frame);
            return true;
        }
        self.phase = Phase::Unqualified;
        false
    }

    fn close_returned(&mut self, frame: NativeClose, result: i32) {
        if self.phase == Phase::InClose(frame) {
            self.phase = if result == 0 { Phase::CloseReturned } else { Phase::Unqualified };
        }
    }

    fn invalidated(&mut self, client: usize, easy: usize, fd: i32) {
        if client == self.old.client && self.phase != Phase::Closed {
            self.phase = if self.phase == Phase::CloseReturned && easy == 0 && fd == -1 {
                Phase::Closed
            } else {
                Phase::Unqualified
            };
        }
    }
}

struct Witness {
    state: Mutex<Option<Observed>>,
    missed_registration: AtomicU64,
    revision: AtomicU64,
}

impl Witness {
    const fn new() -> Self {
        Self {
            state: Mutex::new(None),
            missed_registration: AtomicU64::new(0),
            revision: AtomicU64::new(0),
        }
    }

    fn remember(&self, old: Descriptor, current: impl Fn() -> bool) {
        if !current() { return; }
        let revision = self.revision.load(SeqCst);
        let Ok(mut state) = self.state.try_lock() else {
            self.missed_registration.store(old.key, SeqCst);
            self.revision.fetch_add(1, SeqCst);
            return;
        };
        if !current() || old.client == 0 || old.connection == 0 || old.fd < 0
            || old.key == self.missed_registration.load(SeqCst)
        {
            return;
        }
        if let Some(entry) = state.as_mut().filter(|entry| entry.old.key == old.key) {
            // A second Secure socket makes the visit ambiguous, including
            // reuse of the same native address or descriptor number.
            entry.phase = Phase::Unqualified;
            return;
        }
        *state = Some(Observed { old, revision, phase: Phase::Connecting });
    }

    fn observe<T>(&self, observe: impl FnOnce(&mut Observed) -> T) -> Option<T> {
        let Ok(mut state) = self.state.try_lock() else {
            // A missed native event cannot be used to release this visit.
            self.revision.fetch_add(1, SeqCst);
            return None;
        };
        let entry = state.as_mut()?;
        (entry.revision == self.revision.load(SeqCst)).then(|| observe(entry))
    }

    fn closed(&self, key: u64) -> bool {
        self.state.try_lock().ok().is_some_and(|state| {
            state.as_ref().is_some_and(|entry| {
                entry.old.key == key && entry.phase == Phase::Closed
                    && entry.revision == self.revision.load(SeqCst)
            })
        })
    }

    fn forget(&self, key: u64) {
        self.observe(|entry| {
            if entry.old.key == key {
                entry.old = Descriptor { key, client: 0, connection: 0, fd: -1 };
                entry.phase = Phase::Unqualified;
            }
        });
    }
}

#[cfg(target_os = "switch")]
mod native {
    use super::{NativeClose, Descriptor, Witness};
    use crate::relay::quickplay::profile::NativeProfile;
    use skyline::{hooks::InlineCtx, nn};

    static WITNESS: Witness = Witness::new();

    pub(in crate::runtime) fn closed(key: u64) -> bool {
        WITNESS.closed(key)
    }

    pub(in crate::runtime) fn forget(key: u64) {
        WITNESS.forget(key);
    }

    pub(in crate::runtime) fn remember(key: u64, client: usize, connection: usize, fd: i32) -> bool {
        if NativeProfile::from_key(key) != Some(NativeProfile::OpenSmash) { return false; }
        WITNESS.remember(Descriptor { key, client, connection, fd }, || {
            matches!(crate::runtime::quickplay::native_scope(),
                crate::runtime::quickplay::account::Scope::Internal(visit) if visit.admission.get() == key)
        });
        true
    }

    pub(in crate::runtime) fn connect_returned(key: u64, accepted: bool) {
        WITNESS.observe(|entry| entry.connect_returned(key, accepted));
    }

    #[skyline::hook(offset=0x225d20, inline)]
    unsafe fn fd_published(ctx: &mut InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        // The stock SOCKOPTFUNCTION is about to publish w1 into client+8.
        WITNESS.observe(|entry| entry.published(ctx.registers[0].x() as usize, ctx.registers[1].x() as i32));
    }

    fn context(frame: usize) -> NativeClose {
        NativeClose {
            thread: unsafe { nn::os::GetCurrentThread() } as usize,
            frame,
        }
    }

    #[skyline::hook(offset=0x3698, inline)]
    unsafe fn close_call(ctx: &mut InlineCtx) {
        // Only the direct SDK-close path for a nonnull connection reaches this
        // instruction. The null path jumps to +0x36a4; a custom closer tail-calls.
        let fd = ctx.registers[19].x() as i32;
        let connection = ctx.registers[20].x() as usize;
        let frame = ctx.registers[29].x() as usize;
        super::super::park_io::note_close(fd, connection, frame);
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        WITNESS.observe(|entry| {
            if entry.old.fd == fd && entry.old.connection == connection {
                entry.close_call(fd, connection, context(frame));
            }
        });
    }

    #[skyline::hook(offset=0x225c8c, inline)]
    unsafe fn cleanup_end(ctx: &mut InlineCtx) {
        let Some(retail) = super::super::RETAIL.get() else { return };
        // A return from curl_easy_cleanup leaves LR at +0x225c80 through
        // both stock stores. The branch for a null incoming handle skips them.
        if ctx.registers[30].x() as usize != retail.base + 0x225c80 { return; }
        let client = ctx.registers[19].x() as usize;
        super::super::park_io::finish_easy(client);
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        WITNESS.observe(|entry| {
            if entry.old.client == client {
                let easy = unsafe { (client as *const usize).read() };
                let fd = unsafe { ((client + 8) as *const i32).read() };
                entry.invalidated(client, easy, fd);
            }
        });
    }

    #[unsafe(naked)]
    pub(in crate::runtime) unsafe extern "C" fn close_entry() {
        core::arch::naked_asm!("mov x1, x30", "mov x2, x29", "b {dispatch}", dispatch=sym close);
    }

    unsafe extern "C" fn close(fd: i32, caller: usize, frame: usize) -> i32 {
        let Some(retail) = super::super::RETAIL.get() else { return super::super::fail(107) };
        let Some(original) = retail.curl_close else { return super::super::fail(107) };
        if !crate::runtime::quickplay::private_selected_this_boot() {
            return super::super::park_io::close_fd(fd, caller, frame, || unsafe { original(fd) });
        }
        let resource = super::super::fixed_tls::Resource::Socket(fd);
        let Ok(fixed) = super::super::fixed_tls::begin_close(resource) else {
            return super::super::fail(11);
        };
        let native_frame = frame;
        let frame = if caller == retail.base + 0x36ac { frame } else { 0 };
        let ticket = WITNESS.observe(|entry| {
            if entry.old.fd != fd { return None; }
            let frame = context(frame);
            entry.closing(fd, frame).then_some((entry.old.key, frame))
        }).flatten();

        let result = super::super::park_io::close_fd(fd, caller, native_frame, || unsafe { original(fd) });
        super::super::fixed_tls::finish_close(fixed, result == 0);
        if let Some((key, frame)) = ticket {
            WITNESS.observe(|entry| {
                if entry.old.key == key { entry.close_returned(frame, result); }
            });
        }
        result
    }

    pub(in crate::runtime) fn install() {
        skyline::install_hooks!(fd_published, close_call, cleanup_end);
    }
}

#[cfg(target_os = "switch")]
pub(in crate::runtime) use native::{close_entry, closed, connect_returned, forget, install, remember};

#[cfg(test)]
mod tests {
    use super::*;

    const FD: i32 = 17;
    const FIRST: Descriptor = Descriptor { key: 9, client: 11, connection: 13, fd: FD };
    const FRAME: NativeClose = NativeClose { thread: 21, frame: 22 };

    fn connected(witness: &Witness, descriptor: Descriptor) {
        witness.remember(descriptor, || true);
        witness.observe(|entry| entry.connect_returned(descriptor.key, true));
    }

    fn close(witness: &Witness, fd: i32, connection: usize, frame: NativeClose, result: i32) {
        witness.observe(|entry| entry.close_call(fd, connection, FRAME));
        if witness.observe(|entry| entry.closing(fd, frame)) == Some(true) {
            witness.observe(|entry| entry.close_returned(frame, result));
        }
    }

    fn end(witness: &Witness, client: usize, easy: usize, fd: i32) {
        witness.observe(|entry| entry.invalidated(client, easy, fd));
    }

    #[test]
    fn needs_successful_old_fd_close_and_the_original_invalidation() {
        for (descriptor, closed_fd, connection, thread, frame, result, client, easy, invalidated_fd, wanted) in [
            (None, FD, 13, 21, 22, 0, 11, 0, -1, false),
            (Some(FIRST), FD + 1, 13, 21, 22, 0, 11, 0, -1, false),
            (Some(FIRST), FD, 14, 21, 22, 0, 11, 0, -1, false),
            (Some(FIRST), FD, 13, 23, 22, 0, 11, 0, -1, false),
            (Some(FIRST), FD, 13, 21, 55, 0, 11, 0, -1, false),
            (Some(FIRST), FD, 13, 21, 22, -1, 11, 0, -1, false),
            (Some(FIRST), FD, 13, 21, 22, 0, 12, 0, -1, false),
            (Some(FIRST), FD, 13, 21, 22, 0, 11, 12, -1, false),
            (Some(FIRST), FD, 13, 21, 22, 0, 11, 0, FD, false),
            (Some(FIRST), FD, 13, 21, 22, 0, 11, 0, -1, true),
        ] {
            let witness = Witness::new();
            if let Some(descriptor) = descriptor { connected(&witness, descriptor); }
            close(&witness, closed_fd, connection, NativeClose { thread, frame }, result);
            assert!(!witness.closed(FIRST.key));
            end(&witness, client, easy, invalidated_fd);
            assert_eq!(witness.closed(FIRST.key), wanted);
        }
    }

    #[test]
    fn republication_and_same_visit_reuse_are_ambiguous() {
        for republish in [true, false] {
            let witness = Witness::new();
            connected(&witness, FIRST);
            close(&witness, FD, FIRST.connection, FRAME, 0);
            if republish {
                witness.observe(|entry| entry.published(99, FD));
            } else {
                witness.remember(FIRST, || true);
            }
            end(&witness, FIRST.client, 0, -1);
            assert!(!witness.closed(FIRST.key));
        }
    }

    #[test]
    fn old_result_and_forget_do_not_affect_a_reused_fd_in_the_next_visit() {
        let witness = Witness::new();
        connected(&witness, FIRST);
        witness.observe(|entry| entry.close_call(FD, FIRST.connection, FRAME));
        assert_eq!(witness.observe(|entry| entry.closing(FD, FRAME)), Some(true));

        let next = Descriptor { key: 1, ..FIRST };
        connected(&witness, next);
        witness.forget(FIRST.key);
        witness.remember(FIRST, || false);
        witness.observe(|entry| {
            if entry.old.key == FIRST.key { entry.close_returned(FRAME, 0); }
        });
        assert!(!witness.closed(FIRST.key));
        assert!(!witness.closed(next.key));

        close(&witness, FD, next.connection, FRAME, 0);
        end(&witness, next.client, 0, -1);
        assert!(witness.closed(next.key));
        witness.forget(next.key);
        assert!(!witness.closed(next.key));
    }

    #[test]
    fn a_closed_client_cannot_republish_its_fd_before_retirement() {
        let witness = Witness::new();
        connected(&witness, FIRST);
        close(&witness, FD, FIRST.connection, FRAME, 0);
        end(&witness, FIRST.client, 0, -1);
        witness.observe(|entry| entry.published(99, FD));
        assert!(witness.closed(FIRST.key));
        witness.observe(|entry| entry.published(FIRST.client, FD + 1));
        assert!(!witness.closed(FIRST.key));
    }

    #[test]
    fn an_unaccepted_connect_cannot_prove_a_close() {
        let witness = Witness::new();
        witness.remember(FIRST, || true);
        witness.observe(|entry| entry.connect_returned(FIRST.key, false));
        close(&witness, FD, FIRST.connection, FRAME, 0);
        end(&witness, FIRST.client, 0, -1);
        assert!(!witness.closed(FIRST.key));
    }

    #[test]
    fn a_contended_observation_cannot_prove_a_close() {
        let witness = Witness::new();
        connected(&witness, FIRST);
        {
            let _busy = witness.state.lock().unwrap();
            assert!(witness.observe(|entry| entry.published(99, FD)).is_none());
        }
        close(&witness, FD, FIRST.connection, FRAME, 0);
        end(&witness, FIRST.client, 0, -1);
        assert!(!witness.closed(FIRST.key));
    }
}
