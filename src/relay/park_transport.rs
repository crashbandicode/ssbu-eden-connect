//! Boot-local attribution for park. A ticket names the object incarnation, not just its SDK number.
use super::quickplay::service::{BoundService, ServiceScope, SERVICES};
use std::{
    num::NonZeroU32,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering::SeqCst},
        Mutex, MutexGuard, TryLockError,
    },
};

pub(crate) mod workers;

pub(crate) type ParkOwner = BoundService;
#[cfg(target_os = "switch")]
pub(crate) static REGISTRY: Registry = Registry::new();

// Capacity exhaustion refuses the operation. It never displaces another live object.
// The bit mask in a permit reserves exactly its transitive native dependencies.
// The existing fixed TLS adapter budgets 4×3 resources and socket_book four FDs.
// One u32 covers these alongside authenticated clients and alias descriptors.
const SLOTS: usize = u32::BITS as usize;
const FAULT: u64 = 1 << 63;
const SEALED: u64 = 1 << 62;
const OPEN: u8 = 0;
const CLOSING: u8 = 1;
const CLOSED: u8 = 2;
const ABORTING: u8 = 3;
const SHUT_DOWN: u8 = 4;
const AWAIT_NATIVE_CLOSE: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Handle {
    Fd(i32),
    Client(usize),
    TlsContext(usize),
    TlsConnection(usize),
}

impl Handle {
    fn valid(self) -> bool {
        match self {
            Self::Fd(fd) => fd >= 0,
            Self::Client(p) | Self::TlsContext(p) | Self::TlsConnection(p) => p != 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ticket {
    owner: ParkOwner,
    handle: Handle,
    serial: u32,
    parent: u32,
    index: u8,
}

impl Ticket {
    /// Look up a device without confusing a busy table with an absent owner.
    pub(crate) fn try_device<T>(
        devices: &Mutex<T>, lookup: impl FnOnce(&T) -> Option<Self>,
    ) -> Result<Self, Error> {
        let state = devices.try_lock().map_err(Error::from_lock)?;
        lookup(&state).ok_or(Error::WrongOwner)
    }

    pub(crate) fn serial(self) -> u32 {
        self.serial
    }
    pub(crate) fn matches_fd(self, fd: i32, serial: u32) -> bool {
        serial != 0 && self.serial == serial && self.handle == Handle::Fd(fd)
    }
    pub(crate) fn owner(self) -> ParkOwner {
        self.owner
    }
    pub(crate) fn handle(self) -> Handle {
        self.handle
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Busy,
    WrongOwner,
    Sealed,
    Stale,
    Conflict,
    Full,
    Uncertain,
}

impl Error {
    /// Preserve contention separately from an untrustworthy table.
    pub(crate) fn from_lock<T>(error: TryLockError<T>) -> Self {
        match error {
            TryLockError::WouldBlock => Self::Busy,
            TryLockError::Poisoned(_) => Self::Uncertain,
        }
    }

    /// Errno for a native socket call this registry refused. Only lock
    /// contention or a closing entry is transient: the SDK's would-block
    /// answer lets the title retry on its nonblocking socket. Every other
    /// refusal ends the call as not connected.
    pub(crate) fn native_errno(self) -> i32 {
        match self {
            Error::Busy => 11,
            _ => 107,
        }
    }

    /// Result for a native TLS handshake, read or write this registry
    /// refused. The transient case answers with the SDK's own would-block
    /// result, which its caller retries; every other refusal stays an error.
    pub(crate) fn native_tls_result(self) -> u32 {
        match self {
            Error::Busy => 0x1987b,
            _ => 0xbca7b,
        }
    }
}

enum Relation {
    Parent(Ticket),
    Socket(Ticket),
}

#[derive(Clone, Copy)]
struct Entry {
    handle: Handle,
    serial: u32,
    parent: u32,
    fd: u32,
    socket: u32,
}

struct State {
    last_generation: [u32; SERVICES.len()],
    serial: u32,
    entries: [Entry; SLOTS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Inventory {
    pub(crate) sockets: usize,
    pub(crate) tls: usize,
    pub(crate) clients: usize,
    pub(crate) sends_sealed: bool,
}

pub(crate) struct Registry {
    state: Mutex<State>,
    owner: AtomicU64,
    native_entered: AtomicBool,
    in_flight: AtomicU64,
    managed_sockets: AtomicUsize,
    refs: [AtomicU32; SLOTS],
    // Certificate retry state belongs to the same incarnation as its native TLS handle.
    certificates: [AtomicU8; SLOTS],
    finished: [AtomicU32; SLOTS],
    // The serial whose close or destroy the game requested: gone for new use at once.
    retired: [AtomicU32; SLOTS],
    // Lock-free copy of each entry's serial, for a close whose caller lacks its ticket.
    serials: [AtomicU32; SLOTS],
    pending: AtomicU32,
    status: [AtomicU8; SLOTS],
}

pub(crate) struct IoPermit<'a> {
    registry: &'a Registry,
    owner: ParkOwner,
    ticket: Option<Ticket>,
    mask: u32,
}

// Owned by one SSC socket wrapper, including while its last Arc is on the lease worker.
#[must_use]
pub(crate) struct ManagedSocket<'a> {
    registry: &'a Registry,
    owner: ParkOwner,
}

impl ManagedSocket<'_> {
    pub(crate) fn owner(&self) -> ParkOwner {
        self.owner
    }

    pub(crate) fn closed(self, success: bool) {
        if success {
            let received = std::mem::ManuallyDrop::new(self);
            received.registry.managed_sockets.fetch_sub(1, SeqCst);
        }
    }
}

impl Drop for ManagedSocket<'_> {
    fn drop(&mut self) {
        // No positive close receipt. Keep the count and fence its generation.
        self.registry.uncertain(self.owner);
    }
}

pub(crate) struct ClosePermit<'a> {
    registry: &'a Registry,
    ticket: Ticket,
    previous: u8,
    completed: bool,
}

/// A close or destroy the game asked for. The caller makes the native call
/// and reports its result.
#[must_use]
pub(crate) struct GameClose<'a> {
    registry: &'a Registry,
    owner: ParkOwner,
    permit: Option<ClosePermit<'a>>,
    index: usize,
    serial: u32,
}

impl GameClose<'_> {
    /// A failed native close leaves an object this registry cannot account for.
    pub(crate) fn finish(self, success: bool) {
        if !success { self.registry.uncertain(self.owner); }
        if let Some(permit) = self.permit {
            permit.finish(success);
        } else if success {
            // Only the native return, never the request, can let a park drain.
            self.registry.finished[self.index].fetch_max(self.serial, SeqCst);
            self.registry.pending.fetch_or(1 << self.index, SeqCst);
        }
    }
}

pub(crate) struct AbortPermit<'a> {
    registry: &'a Registry,
    ticket: Ticket,
    mask: u32,
}

fn indices(mask: u32) -> impl Iterator<Item = usize> {
    let mut remaining = mask;
    std::iter::from_fn(move || {
        if remaining == 0 {
            return None;
        }
        let i = remaining.trailing_zeros() as usize;
        remaining &= remaining - 1;
        Some(i)
    })
}

impl IoPermit<'_> {
    /// The visit this permit was issued to: the owner of the pinned object.
    pub(crate) fn owner(&self) -> ParkOwner {
        self.owner
    }

    /// This permit pins the exact registered connection through the native call.
    pub(crate) fn tls_certificate(&self, connection: usize) -> Option<&AtomicU8> {
        let ticket = self.ticket?;
        (ticket.handle == Handle::TlsConnection(connection))
            .then(|| &self.registry.certificates[usize::from(ticket.index)])
    }
}

impl Drop for IoPermit<'_> {
    fn drop(&mut self) {
        for i in indices(self.mask) {
            self.registry.refs[i].fetch_sub(1, SeqCst);
        }
        self.registry.in_flight.fetch_sub(1, SeqCst);
    }
}

impl ClosePermit<'_> {
    pub(crate) fn ticket(&self) -> Ticket {
        self.ticket
    }
    pub(crate) fn finish(mut self, success: bool) {
        if success {
            self.registry.certificates[usize::from(self.ticket.index)].store(0, SeqCst);
            self.registry.status[self.ticket.index as usize].store(CLOSED, SeqCst);
            self.completed = true;
        }
    }
}

impl Drop for ClosePermit<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.registry.serials[self.ticket.index as usize].store(self.ticket.serial, SeqCst);
            self.registry.status[self.ticket.index as usize].store(self.previous, SeqCst);
        }
    }
}

impl AbortPermit<'_> {
    pub(crate) fn ticket(&self) -> Ticket {
        self.ticket
    }
    pub(crate) fn finish(self, success: bool) {
        if success {
            self.set_status(SHUT_DOWN);
        } else {
            self.await_native_close();
        }
    }

    // An unconnected SendTo socket can reject shutdown. Its descriptor and all
    // aliases remain sealed until their own successful native Close.
    pub(crate) fn await_native_close(self) {
        self.set_status(AWAIT_NATIVE_CLOSE);
    }

    fn set_status(mut self, next: u8) {
        for i in indices(self.mask) {
            self.registry.status[i].store(next, SeqCst);
        }
        self.mask = 0;
    }
}

impl Drop for AbortPermit<'_> {
    fn drop(&mut self) {
        for i in indices(self.mask) {
            self.registry.status[i].store(OPEN, SeqCst);
        }
    }
}

impl Registry {
    pub(crate) const fn new() -> Self {
        const EMPTY: Entry = Entry {
            handle: Handle::Fd(-1),
            serial: 0,
            parent: 0,
            fd: 0,
            socket: 0,
        };
        Self {
            state: Mutex::new(State {
                last_generation: [0; SERVICES.len()],
                serial: 0,
                entries: [EMPTY; SLOTS],
            }),
            owner: AtomicU64::new(0),
            native_entered: AtomicBool::new(false),
            in_flight: AtomicU64::new(0),
            managed_sockets: AtomicUsize::new(0),
            refs: [const { AtomicU32::new(0) }; SLOTS],
            certificates: [const { AtomicU8::new(0) }; SLOTS],
            finished: [const { AtomicU32::new(0) }; SLOTS],
            retired: [const { AtomicU32::new(0) }; SLOTS],
            serials: [const { AtomicU32::new(0) }; SLOTS],
            pending: AtomicU32::new(0),
            status: [const { AtomicU8::new(CLOSED) }; SLOTS],
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, Error> {
        let state = self.state.try_lock().map_err(Error::from_lock)?;
        if self.pending.load(SeqCst) != 0 {
            // The native owner has already finished these objects. Keep a busy
            // incarnation counted until its last previously admitted use returns.
            let mut busy = 0;
            for i in indices(self.pending.swap(0, SeqCst)) {
                if state.entries[i].serial != self.finished[i].load(SeqCst) {
                    continue;
                }
                // An abort or reserved close still under way settles on a later pass.
                match self.status[i].load(SeqCst) {
                    CLOSED => (),
                    OPEN | SHUT_DOWN | AWAIT_NATIVE_CLOSE if self.refs[i].load(SeqCst) == 0 => {
                        self.status[i].store(CLOSED, SeqCst);
                    }
                    _ => busy |= 1 << i,
                }
            }
            if busy != 0 { self.pending.fetch_or(busy, SeqCst); }
        }
        Ok(state)
    }

    // For software clients and failed native constructors only. SDK close or
    // destroy of a live native object still requires its successful return.
    pub(crate) fn finished(&self, ticket: Ticket) {
        debug_assert!(!matches!(ticket.handle, Handle::Fd(_)));
        let i = usize::from(ticket.index);
        // A late completion must not clear a replacement's claim.
        let _ = self.claim_close(i, ticket.serial);
        self.finished[i].fetch_max(ticket.serial, SeqCst);
        self.pending.fetch_or(1 << i, SeqCst);
    }

    // The game has given this incarnation up: nothing new is admitted on it
    // from now on, and it stays counted until its admitted uses have returned.
    // Lock-free, so a busy table never keeps the game's close from being made.
    fn retire_incarnation(&self, i: usize, serial: u32) -> Result<(), Error> {
        self.claim_close(i, serial)?;
        self.retired[i].fetch_max(serial, SeqCst);
        Ok(())
    }

    // Shared by the ticket and mirror paths. A delayed reader cannot close a
    // replacement or compete with a close already inside the native layer.
    fn claim_close(&self, i: usize, serial: u32) -> Result<(), Error> {
        self.serials[i].compare_exchange(serial, 0, SeqCst, SeqCst)
            .map(|_| ()).map_err(|_| Error::Stale)
    }

    /// Whether the game has closed or destroyed this ticket's incarnation.
    pub(crate) fn retired_by_game(&self, ticket: Ticket) -> bool {
        self.retired[usize::from(ticket.index)].load(SeqCst) >= ticket.serial
    }

    // Retired or closed: the number or address may already name a new object.
    fn gone(&self, s: &State, i: usize) -> bool {
        self.status[i].load(SeqCst) == CLOSED || self.retired[i].load(SeqCst) == s.entries[i].serial
    }

    // Owner check for admission. A fault blocks only a switch: its owner is
    // the only place this owner's data can go until it is sealed and retired.
    fn admitted(&self, owner: ParkOwner) -> Result<(), Error> {
        if self.owner.load(SeqCst) & !(FAULT | SEALED) == owner.key() {
            Ok(())
        } else {
            Err(Error::WrongOwner)
        }
    }

    pub(crate) fn owner(&self) -> Option<ParkOwner> {
        let word = self.owner.load(SeqCst) & !(FAULT | SEALED);
        let service = SERVICES.get((word >> 32) as usize)?.id;
        Some(BoundService {
            service,
            generation: NonZeroU32::new(word as u32)?,
        })
    }

    fn current(&self, owner: ParkOwner) -> Result<(), Error> {
        let actual = self.owner.load(SeqCst);
        if actual & !(FAULT | SEALED) != owner.key() {
            Err(Error::WrongOwner)
        } else if actual & FAULT != 0 {
            Err(Error::Uncertain)
        } else {
            Ok(())
        }
    }

    pub(crate) fn uncertain(&self, owner: ParkOwner) {
        let key = owner.key();
        if self
            .owner
            .compare_exchange(key, key | FAULT, SeqCst, SeqCst)
            == Err(key | SEALED)
        {
            let _ = self
                .owner
                .compare_exchange(key | SEALED, key | SEALED | FAULT, SeqCst, SeqCst);
        }
    }

    pub(crate) fn activate(&self, owner: ParkOwner) -> Result<(), Error> {
        let mut s = self.lock()?;
        let held = self.owner.load(SeqCst);
        if held != 0 {
            self.admitted(owner)?;
            return if held & SEALED != 0 {
                Err(Error::Sealed)
            } else {
                Ok(())
            };
        }
        let last = &mut s.last_generation[owner.service as usize];
        if *last >= owner.generation.get() {
            return Err(Error::Stale);
        }
        *last = owner.generation.get();
        self.native_entered.store(false, SeqCst);
        self.owner.store(owner.key(), SeqCst);
        Ok(())
    }

    /// A successful seal waits for this admission permit. Withdrawal of the
    /// lease or native menu never clears the generation's entry history.
    pub(crate) fn enter_native(&self, owner: ParkOwner, enter: impl FnOnce() -> bool) -> bool {
        let Ok(_permit) = self.io_owner(owner) else { return false };
        if !enter() { return false; }
        self.native_entered.store(true, SeqCst);
        true
    }

    // A boot endpoint can disqualify the unopened exception without entry.
    // Only record the game's Online state against the owner from before the
    // setter call. The permit rejects a late result after seal or replacement.
    pub(crate) fn stock_activity(&self, before: Option<ParkOwner>, activity: u8) {
        use super::quickplay::service::ServiceId;
        if activity != 1 { return; }
        if let Some(owner) = before.filter(|b| b.service == ServiceId::Nintendo) {
            self.enter_native(owner, || true);
        }
    }

    // Neither a failed history check nor an unsealed or uncertain owner
    // proves that this generation entered Online.
    pub(crate) fn sealed_native_entry(&self, owner: ParkOwner) -> Option<bool> {
        (self.owner.load(SeqCst) == (owner.key() | SEALED) && self.in_flight.load(SeqCst) == 0)
            .then(|| self.native_entered.load(SeqCst))
    }

    pub(crate) fn sealed_without_native_entry(&self, owner: ParkOwner) -> bool {
        self.sealed_native_entry(owner) == Some(false)
    }

    pub(crate) fn seal(&self, owner: ParkOwner) -> Result<(), Error> {
        let key = owner.key();
        let sealed = key | SEALED;
        if let Err(actual) = self.owner.compare_exchange(key, sealed, SeqCst, SeqCst) {
            if actual != sealed {
                return Err(Self::denied(actual, key));
            }
        }
        // Ticket admission can have observed the open generation under the state lock.
        // Acquire that same lock after latching the seal, then account for every permit.
        let _s = self.lock()?;
        self.current(owner)?;
        // A successful seal proves the SDK calls admitted before the cut have all returned.
        if self.in_flight.load(SeqCst) != 0 {
            Err(Error::Busy)
        } else {
            Ok(())
        }
    }

    fn index(&self, s: &State, ticket: Ticket) -> Result<usize, Error> {
        if self.owner() != Some(ticket.owner) {
            return Err(Error::WrongOwner);
        }
        let i = usize::from(ticket.index);
        if s.entries[i].serial != ticket.serial
            || s.entries[i].handle != ticket.handle
            || self.gone(s, i)
        {
            return Err(Error::Stale);
        }
        Ok(i)
    }

    fn token(&self, s: &State, owner: ParkOwner, i: usize) -> Ticket {
        let e = s.entries[i];
        Ticket {
            owner,
            handle: e.handle,
            serial: e.serial,
            parent: e.parent,
            index: i as u8,
        }
    }

    pub(crate) fn lookup(&self, handle: Handle) -> Result<Option<Ticket>, Error> {
        let s = self.lock()?;
        let Some(owner) = self.owner() else {
            return Ok(None);
        };
        // None permits untracked SDK I/O, including Close. Prefer a replacement
        // if one exists, but never give that permission during the native call.
        let mut missing = Ok(None);
        for (i, entry) in s.entries.iter().enumerate() {
            if entry.handle != handle { continue; }
            if !self.gone(&s, i) { return Ok(Some(self.token(&s, owner, i))); }
            if self.closing_by_game(i, entry.serial) { missing = Err(Error::Busy); }
        }
        missing
    }

    fn closing_by_game(&self, i: usize, serial: u32) -> bool {
        self.retired[i].load(SeqCst) == serial && self.finished[i].load(SeqCst) != serial
    }

    // The SDK can bind an untracked connection only to an untracked fd.
    // Inspect both handles under one nonblocking registry reservation.
    pub(crate) fn unowned_tls_bind(&self, connection: usize, fd: i32) -> bool {
        let Ok(s) = self.lock() else { return false };
        !s.entries.iter().enumerate().any(|(i, entry)|
            (!self.gone(&s, i) || self.closing_by_game(i, entry.serial))
                && (entry.handle == Handle::TlsConnection(connection) || entry.handle == Handle::Fd(fd)))
    }

    fn insert(
        &self,
        s: &mut State,
        owner: ParkOwner,
        handle: Handle,
        parent: u32,
        socket: u32,
        target: Option<usize>,
    ) -> Result<Ticket, Error> {
        self.admitted(owner)?;
        if !handle.valid() {
            return Err(Error::Conflict);
        }
        let index = if let Some(i) = target {
            i
        } else {
            // A retired incarnation keeps its own slot until its uses return.
            if s.entries
                .iter()
                .enumerate()
                .any(|(i, e)| e.handle == handle && !self.gone(s, i))
            {
                return Err(Error::Conflict);
            }
            self.status
                .iter()
                .position(|v| v.load(SeqCst) == CLOSED)
                .ok_or(Error::Full)?
        };
        let serial = s.serial.checked_add(1).ok_or(Error::Full)?;
        s.serial = serial;
        self.certificates[index].store(0, SeqCst);
        s.entries[index] = Entry {
            handle,
            serial,
            parent,
            fd: 0,
            socket: if matches!(handle, Handle::Fd(_)) && socket == 0 {
                serial
            } else {
                socket
            },
        };
        self.serials[index].store(serial, SeqCst);
        self.status[index].store(OPEN, SeqCst);
        Ok(self.token(s, owner, index))
    }

    pub(crate) fn register(&self, owner: ParkOwner, handle: Handle) -> Result<Ticket, Error> {
        let mut s = self.lock()?;
        self.admitted(owner)?;
        if self.owner.load(SeqCst) & SEALED != 0 {
            return Err(Error::Sealed);
        }
        self.insert(&mut s, owner, handle, 0, 0, None)
    }

    // Open holds the native device table until it has stored this ticket and returned the fd.
    // Even during hook installation, the matching Close must already dispatch to that table.
    pub(crate) fn enroll_native_fd(
        &self, permit: &IoPermit<'_>, fd: i32, close_ready: &AtomicBool,
    ) -> Result<Ticket, Error> {
        let ticket = self.derive(permit, Handle::Fd(fd))?;
        close_ready.store(true, std::sync::atomic::Ordering::Release);
        Ok(ticket)
    }

    pub(crate) fn derive(&self, permit: &IoPermit<'_>, handle: Handle) -> Result<Ticket, Error> {
        if !std::ptr::eq(permit.registry, self) {
            return Err(Error::WrongOwner);
        }
        let mut s = self.lock()?;
        self.insert(
            &mut s,
            permit.owner,
            handle,
            permit.ticket.map_or(0, |t| t.serial),
            0,
            None,
        )
    }

    fn enter(
        &self,
        ticket: Ticket,
        relation: Option<Relation>,
        setup: bool,
    ) -> Result<IoPermit<'_>, Error> {
        let s = self.lock()?;
        self.admitted(ticket.owner)?;
        if self.owner.load(SeqCst) & SEALED != 0 {
            return Err(Error::Sealed);
        }
        let mut mask = 0u32;
        {
            let i = self.index(&s, ticket)?;
            if let Some(relation) = relation {
                let (other, id) = match relation {
                    Relation::Parent(parent) => (parent, s.entries[i].parent),
                    Relation::Socket(fd)
                        if matches!(ticket.handle, Handle::TlsConnection(_))
                            && matches!(fd.handle, Handle::Fd(_)) =>
                    {
                        (fd, s.entries[i].fd)
                    }
                    Relation::Socket(_) => return Err(Error::Conflict),
                };
                self.index(&s, other)?;
                if id != other.serial {
                    return Err(Error::Stale);
                }
            }
            if !setup && matches!(ticket.handle, Handle::TlsConnection(_)) && s.entries[i].fd == 0 {
                return Err(Error::Stale);
            }
            let mut todo = 1u32 << i;
            while todo != 0 {
                let at = todo.trailing_zeros() as usize;
                todo &= !(1 << at);
                if mask & (1 << at) != 0 {
                    continue;
                }
                if self.status[at].load(SeqCst) != OPEN {
                    return Err(Error::Busy);
                }
                let e = s.entries[at];
                mask |= 1 << at;
                for id in [e.parent, e.fd].into_iter().filter(|&id| id != 0) {
                    let pos = s
                        .entries
                        .iter()
                        .position(|x| x.serial == id)
                        .ok_or(Error::Stale)?;
                    if self.gone(&s, pos) {
                        return Err(Error::Stale);
                    }
                    todo |= (1 << pos) & !mask;
                }
            }
        }
        if indices(mask).any(|i| self.refs[i].load(SeqCst) == u32::MAX) {
            return Err(Error::Full);
        }
        self.in_flight.fetch_add(1, SeqCst);
        for i in indices(mask) {
            self.refs[i].fetch_add(1, SeqCst);
        }
        Ok(IoPermit {
            registry: self,
            owner: ticket.owner,
            ticket: Some(ticket),
            mask,
        })
    }

    pub(crate) fn allows(&self, owner: ParkOwner) -> bool {
        self.owner.load(SeqCst) & !FAULT == owner.key()
    }
    pub(crate) fn parking(&self, owner: ParkOwner) -> bool {
        self.owner.load(SeqCst) == (owner.key() | SEALED)
    }

    fn denied(word: u64, expected: u64) -> Error {
        if word & !(FAULT | SEALED) != expected {
            Error::WrongOwner
        } else if word & FAULT != 0 {
            Error::Uncertain
        } else {
            Error::Sealed
        }
    }

    /// Pin Nintendo before sampling the retail redirect verdict. A later private
    /// generation must never supply the permit for an earlier Stock decision.
    pub(crate) fn stock_resolver(&self, scope: impl FnOnce() -> ServiceScope) -> Option<IoPermit<'_>> {
        use super::quickplay::service::ServiceId;
        let owner = self.owner().filter(|b| b.service == ServiceId::Nintendo)?;
        let permit = self.io_owner(owner).ok()?;
        (scope() == ServiceScope::Stock).then_some(permit)
    }

    pub(crate) fn io_owner(&self, owner: ParkOwner) -> Result<IoPermit<'_>, Error> {
        let expected = owner.key();
        let before = self.owner.load(SeqCst);
        if before & !FAULT != expected {
            return Err(Self::denied(before, expected));
        }
        // The counter cannot wrap: each unit holds a distinct live guard on the
        // call stack, and the supported process address space is smaller than u64.
        self.in_flight.fetch_add(1, SeqCst);
        let after = self.owner.load(SeqCst);
        if after & !FAULT != expected {
            self.in_flight.fetch_sub(1, SeqCst);
            return Err(Self::denied(after, expected));
        }
        Ok(IoPermit {
            registry: self,
            owner,
            ticket: None,
            mask: 0,
        })
    }
    pub(crate) fn hold_managed_socket(
        &self,
        permit: &IoPermit<'_>,
    ) -> Result<ManagedSocket<'_>, Error> {
        if !std::ptr::eq(permit.registry, self) {
            return Err(Error::WrongOwner);
        }
        // An open admitted before seal can complete afterwards. Its permit pins this
        // generation through publication; each successful native open publishes once.
        let _state = self.lock()?;
        self.admitted(permit.owner)?;
        self.managed_sockets.fetch_add(1, SeqCst);
        Ok(ManagedSocket {
            registry: self,
            owner: permit.owner,
        })
    }

    pub(crate) fn io(&self, ticket: Ticket) -> Result<IoPermit<'_>, Error> {
        self.enter(ticket, None, false)
    }
    pub(crate) fn setup(&self, ticket: Ticket) -> Result<IoPermit<'_>, Error> {
        self.enter(ticket, None, true)
    }

    pub(crate) fn bind_tls(
        &self,
        connection: &IoPermit<'_>,
        fd: &IoPermit<'_>,
    ) -> Result<(), Error> {
        if !std::ptr::eq(self, connection.registry)
            || !std::ptr::eq(self, fd.registry)
            || connection.owner != fd.owner
        {
            return Err(Error::WrongOwner);
        }
        let c = connection.ticket.ok_or(Error::Conflict)?;
        let f = fd.ticket.ok_or(Error::Conflict)?;
        if !matches!(c.handle, Handle::TlsConnection(_)) || !matches!(f.handle, Handle::Fd(_)) {
            return Err(Error::Conflict);
        }
        // Both original native owners are reserved continuously across SetSocketDescriptor.
        // A seal may race its return. We must still remember a successful bind.
        let mut s = self.lock()?;
        self.current(c.owner)?;
        let i = self.index(&s, c)?;
        self.index(&s, f)?;
        if (s.entries[i].fd != 0 && s.entries[i].fd != f.serial) || fd.mask & (1 << i) != 0 {
            return Err(Error::Conflict);
        }
        s.entries[i].fd = f.serial;
        Ok(())
    }

    pub(crate) fn io_pair(&self, connection: Ticket, fd: Ticket) -> Result<IoPermit<'_>, Error> {
        self.enter(connection, Some(Relation::Socket(fd)), false)
    }
    pub(crate) fn io_child(&self, child: Ticket, parent: Ticket) -> Result<IoPermit<'_>, Error> {
        self.enter(child, Some(Relation::Parent(parent)), false)
    }

    pub(crate) fn alias(&self, source: &IoPermit<'_>, new_fd: i32) -> Result<Ticket, Error> {
        if !std::ptr::eq(self, source.registry) {
            return Err(Error::WrongOwner);
        }
        let t = source.ticket.ok_or(Error::Conflict)?;
        let mut s = self.lock()?;
        let e = s.entries[self.index(&s, t)?];
        if !matches!(e.handle, Handle::Fd(_)) {
            return Err(Error::Conflict);
        }
        // A dup has an independent descriptor lifetime, sharing the underlying socket.
        self.insert(
            &mut s,
            t.owner,
            Handle::Fd(new_fd),
            e.parent,
            e.socket,
            None,
        )
    }

    pub(crate) fn begin_close(&self, ticket: Ticket) -> Result<ClosePermit<'_>, Error> {
        self.reserve_close(ticket, None)
    }

    pub(crate) fn begin_close_child(
        &self,
        ticket: Ticket,
        parent: Ticket,
    ) -> Result<ClosePermit<'_>, Error> {
        self.reserve_close(ticket, Some(parent))
    }

    /// The game's own close or destroy of a tracked object. Another thread's
    /// I/O on it, an abort under way, or a momentarily held table
    /// never keeps the native call from being made: the incarnation is
    /// retired for new use first and settles once its admitted uses return.
    pub(crate) fn close_by_game(
        &self,
        ticket: Ticket,
        parent: Option<Ticket>,
    ) -> Result<GameClose<'_>, Error> {
        if parent.is_some_and(|p| p.owner != ticket.owner || p.serial != ticket.parent) {
            return Err(Error::Stale);
        }
        let index = usize::from(ticket.index);
        let permit = match self.reserve_close(ticket, parent) {
            Ok(permit) => Some(permit),
            Err(Error::Busy) => {
                self.retire_incarnation(index, ticket.serial)?;
                None
            }
            Err(refused) => return Err(refused),
        };
        Ok(GameClose { registry: self, owner: ticket.owner, permit, index, serial: ticket.serial })
    }

    /// `close_by_game` for a caller that has only the incarnation's serial,
    /// read from a lock-free mirror while its own table is held elsewhere.
    pub(crate) fn close_serial_by_game(&self, serial: u32) -> Option<GameClose<'_>> {
        let owner = self.owner()?;
        let i = self.serials.iter().position(|s| serial != 0 && s.load(SeqCst) == serial)?;
        self.retire_incarnation(i, serial).ok()?;
        Some(GameClose { registry: self, owner, permit: None, index: i, serial })
    }

    fn reserve_close(
        &self,
        ticket: Ticket,
        parent: Option<Ticket>,
    ) -> Result<ClosePermit<'_>, Error> {
        let s = self.lock()?;
        let i = self.index(&s, ticket)?;
        if let Some(parent) = parent {
            self.index(&s, parent)?;
            if s.entries[i].parent != parent.serial {
                return Err(Error::Stale);
            }
        }
        let previous = self.status[i].load(SeqCst);
        if self.refs[i].load(SeqCst) != 0
            || !matches!(previous, OPEN | SHUT_DOWN | AWAIT_NATIVE_CLOSE)
        {
            return Err(Error::Busy);
        }
        self.claim_close(i, ticket.serial)?;
        self.status[i].store(CLOSING, SeqCst);
        Ok(ClosePermit {
            registry: self,
            ticket,
            previous,
            completed: false,
        })
    }

    // Called only after a successful native dup2. The previous destination no longer exists,
    // even if publishing the replacement fails. Quarantine any unresolved new ownership.
    pub(crate) fn replace(
        &self,
        source: &IoPermit<'_>,
        mut dest: ClosePermit<'_>,
    ) -> Result<Ticket, Error> {
        let old = dest.ticket;
        let result = (|| {
            if !std::ptr::eq(self, source.registry)
                || !std::ptr::eq(self, dest.registry)
                || source.owner != old.owner
            {
                return Err(Error::WrongOwner);
            }
            let t = source.ticket.ok_or(Error::Conflict)?;
            if !matches!(t.handle, Handle::Fd(_))
                || !matches!(old.handle, Handle::Fd(_))
                || t == old
            {
                return Err(Error::Conflict);
            }
            let mut s = self.lock()?;
            let e = s.entries[self.index(&s, t)?];
            let i = self.index(&s, old)?;
            self.insert(&mut s, old.owner, old.handle, e.parent, e.socket, Some(i))
        })();
        if result.is_ok() {
            dest.completed = true;
        } else {
            dest.registry.uncertain(old.owner);
            dest.finish(true);
        }
        result
    }

    pub(crate) fn next_abort(&self, owner: ParkOwner) -> Result<Option<AbortPermit<'_>>, Error> {
        let s = self.lock()?;
        self.current(owner)?;
        if self.owner.load(SeqCst) & SEALED == 0 {
            return Err(Error::Conflict);
        }
        if self.in_flight.load(SeqCst) != 0 {
            return Err(Error::Busy);
        }
        // A retired number may already name another object: never shut it down.
        for (i, e) in s.entries.iter().enumerate() {
            if !matches!(e.handle, Handle::Fd(_))
                || self.status[i].load(SeqCst) != OPEN
                || self.gone(&s, i)
            {
                continue;
            }
            let mut mask = 0;
            for (j, a) in s
                .entries
                .iter()
                .enumerate()
                .filter(|(_, a)| a.socket == e.socket)
            {
                if !matches!(a.handle, Handle::Fd(_)) || self.gone(&s, j) {
                    continue;
                }
                match self.status[j].load(SeqCst) {
                    OPEN => mask |= 1 << j,
                    CLOSED => (),
                    _ => {
                        mask = 0;
                        break;
                    }
                }
            }
            if mask & (1 << i) != 0 {
                for j in indices(mask) {
                    self.status[j].store(ABORTING, SeqCst);
                }
                return Ok(Some(AbortPermit {
                    registry: self,
                    ticket: self.token(&s, owner, i),
                    mask,
                }));
            }
        }
        Ok(None)
    }

    pub(crate) fn inventory(&self, owner: BoundService) -> Result<Inventory, Error> {
        let state = self.lock()?;
        self.current(owner)?;
        let mut counts = Inventory {
            sockets: 0,
            tls: 0,
            clients: 0,
            sends_sealed: false,
        };
        // Only a successful native close removes an object from this inventory.
        for (entry, status) in state.entries.iter().zip(&self.status) {
            if status.load(SeqCst) != CLOSED {
                match entry.handle {
                    Handle::Fd(_) => counts.sockets += 1,
                    Handle::Client(_) => counts.clients += 1,
                    Handle::TlsContext(_) | Handle::TlsConnection(_) => counts.tls += 1,
                }
            }
        }
        // Publications require the same lock, while successful closes may decrement
        // the count. Check pending allocations after counting every published handle.
        let word = self.owner.load(SeqCst);
        let key = owner.key();
        if word != key && word != (key | SEALED) {
            return Err(Self::denied(word, key));
        }
        counts.sockets += self.managed_sockets.load(SeqCst);
        if self.in_flight.load(SeqCst) != 0 {
            return Err(Error::Busy);
        }
        self.current(owner)?;
        counts.sends_sealed = word & SEALED != 0;
        Ok(counts)
    }

    fn idle(&self) -> bool {
        self.in_flight.load(SeqCst) == 0
            && self.managed_sockets.load(SeqCst) == 0
            && self.status.iter().all(|v| v.load(SeqCst) == CLOSED)
    }
    pub(crate) fn drained(&self, owner: ParkOwner) -> Result<bool, Error> {
        let _s = self.lock()?;
        self.current(owner)?;
        Ok(self.owner.load(SeqCst) & SEALED != 0 && self.idle())
    }
    pub(crate) fn retire(&self, owner: ParkOwner) -> Result<(), Error> {
        let _s = self.lock()?;
        self.current(owner)?;
        if self.owner.load(SeqCst) & SEALED == 0 || !self.idle() {
            return Err(Error::Busy);
        }
        self.owner
            .compare_exchange(owner.key() | SEALED, 0, SeqCst, SeqCst)
            .map(|_| ())
            .map_err(|_| Error::Uncertain)
    }
}

#[cfg(test)]
mod tests {
    use super::super::quickplay::service::ServiceId;
    use super::*;

    fn visit(service: ServiceId, n: u32) -> ParkOwner {
        ParkOwner {
            service,
            generation: NonZeroU32::new(n).unwrap(),
        }
    }
    fn close(r: &Registry, t: Ticket) {
        r.begin_close(t).unwrap().finish(true);
    }

    #[test]
    fn certificate_state_belongs_to_one_live_tls_incarnation() {
        let registry = Registry::new();
        let owner = visit(ServiceId::EdenNso, 1);
        registry.activate(owner).unwrap();
        let tickets: Vec<_> = (1..=SLOTS).map(|address|
            registry.register(owner, Handle::TlsConnection(address)).unwrap()).collect();
        let last = tickets[SLOTS - 1];
        {
            let permit = registry.setup(last).unwrap();
            assert!(permit.tls_certificate(1).is_none());
            permit.tls_certificate(SLOTS).unwrap().store(2, SeqCst);
            assert!(matches!(registry.begin_close(last), Err(Error::Busy)));
        }
        for (index, &ticket) in tickets[..SLOTS - 1].iter().enumerate() {
            let permit = registry.setup(ticket).unwrap();
            assert_eq!(permit.tls_certificate(index + 1).unwrap().load(SeqCst), 0);
        }
        registry.begin_close(last).unwrap().finish(false);
        assert_eq!(registry.setup(last).unwrap().tls_certificate(SLOTS).unwrap().load(SeqCst), 2);
        close(&registry, last);
        let fresh = registry.register(owner, Handle::TlsConnection(SLOTS)).unwrap();
        assert_ne!(fresh.serial(), last.serial());
        assert!(matches!(registry.setup(last), Err(Error::Stale)));
        assert_eq!(registry.setup(fresh).unwrap().tls_certificate(SLOTS).unwrap().load(SeqCst), 0);
    }

    /// The Pando station rewrite decides by the owner of the TLS write's own permit
    /// (`park_io.rs` `ssl_write`), so the permit must name the visit that owns its connection.
    #[test]
    fn an_io_permit_names_the_visit_that_owns_its_connection() {
        let registry = Registry::new();
        let owner = visit(ServiceId::Pando, 3);
        registry.activate(owner).unwrap();
        let connection = registry.register(owner, Handle::TlsConnection(7)).unwrap();
        assert_eq!(registry.setup(connection).unwrap().owner(), owner);
        assert_eq!(registry.io_owner(owner).unwrap().owner(), owner);
    }

    #[test]
    fn delayed_pia_send_cannot_use_a_recycled_fd_or_a_sealed_owner() {
        let registry = Registry::new();
        let old_owner = visit(ServiceId::Nintendo, 1);
        let next_owner = visit(ServiceId::Internal, 2);
        registry.activate(old_owner).unwrap();
        let fd = 11;
        let old = registry.derive(&registry.io_owner(old_owner).unwrap(), Handle::Fd(fd)).unwrap();
        let captured = old.serial();
        assert!(old.matches_fd(fd, captured));
        assert!(!old.matches_fd(fd + 1, captured));
        registry.seal(old_owner).unwrap();
        assert!(matches!(registry.io(old), Err(Error::Sealed)));
        close(&registry, old);
        registry.retire(old_owner).unwrap();
        registry.activate(next_owner).unwrap();
        let new = registry.derive(&registry.io_owner(next_owner).unwrap(), Handle::Fd(fd)).unwrap();
        assert!(!new.matches_fd(fd, captured));
        assert!(!new.matches_fd(fd, 0));
        assert!(new.matches_fd(fd, new.serial()));
        assert!(registry.io(new).is_ok());
    }

    #[test]
    fn a_file_row_owner_goes_through_activate_seal_retire_and_a_stale_generation_is_refused() {
        use ServiceId::*;
        let r = Registry::new();
        for (index, id) in [File1, File2, File3, File4].into_iter().enumerate() {
            assert_eq!(id as usize, crate::relay::quickplay::service::BUILT_IN_ROWS + index);
            let first = visit(id, 3);
            r.activate(first).unwrap();
            assert_eq!(r.owner(), Some(first)); // the owner word decodes back to the file row
            assert!(r.allows(first));
            // Other rows with the same generation are not this owner.
            for other in [Nintendo, EdenNso, Internal, OpenSmash, File1, File2, File3, File4] {
                if other != id { assert!(!r.allows(visit(other, 3)), "{other:?}"); }
            }
            r.seal(first).unwrap();
            assert!(r.sealed_without_native_entry(first));
            assert!(!r.allows(first));
            r.retire(first).unwrap();
            assert_eq!(r.owner(), None);
            // The generation is per row: the same and an older one are stale, a newer one is not,
            // and every other row's counter is untouched.
            for stale in [3, 2, 1] { assert_eq!(r.activate(visit(id, stale)), Err(Error::Stale), "{id:?} {stale}"); }
            let next = visit(id, 4);
            r.activate(next).unwrap();
            assert_eq!(r.owner(), Some(next));
            r.seal(next).unwrap();
            r.retire(next).unwrap();
        }
        // File rows' counters are separate from the four older rows.
        r.activate(visit(Internal, 1)).unwrap();
        r.seal(visit(Internal, 1)).unwrap();
        r.retire(visit(Internal, 1)).unwrap();
        r.activate(visit(File4, 5)).unwrap();
        assert_eq!(r.owner(), Some(visit(File4, 5)));
    }

    #[test]
    fn seal_excludes_new_submissions_and_drains_before_shutdown_not_before_native_close() {
        let r = Registry::new();
        let v = visit(ServiceId::Nintendo, 1);
        r.activate(v).unwrap();
        let no_fd = r.io_owner(v).unwrap();
        let fd = r.derive(&no_fd, Handle::Fd(7)).unwrap();
        let io = r.io(fd).unwrap();
        assert_eq!(r.seal(v), Err(Error::Busy));
        assert!(!r.allows(v));
        assert!(r.parking(v));
        assert_eq!(r.owner(), Some(v));
        assert!(matches!(r.io(fd), Err(Error::Sealed)));
        assert!(matches!(r.io_owner(v), Err(Error::Sealed)));
        assert!(matches!(r.next_abort(v), Err(Error::Busy)));
        drop(io);
        let second = r.derive(&no_fd, Handle::Fd(8)).unwrap();
        drop(no_fd);
        r.seal(v).unwrap();
        let abort = r.next_abort(v).unwrap().unwrap();
        assert_eq!(abort.ticket(), fd);
        assert!(matches!(r.begin_close(fd), Err(Error::Busy)));
        drop(abort); // No native shutdown call was made.
        r.next_abort(v).unwrap().unwrap().finish(true);
        let next = r.next_abort(v).unwrap().unwrap();
        assert_eq!(next.ticket(), second);
        next.finish(true);
        assert!(r.next_abort(v).unwrap().is_none());
        assert!(!r.drained(v).unwrap());
        close(&r, fd);
        close(&r, second);
        assert!(r.drained(v).unwrap());
        r.retire(v).unwrap();
    }

    #[test]
    fn parked_generation_remembers_native_entry_until_a_different_owner_is_activated() {
        let r = Registry::new();
        let first = visit(ServiceId::Internal, 2);
        let next = visit(ServiceId::Internal, 5);
        assert!(!r.sealed_without_native_entry(first));
        r.activate(first).unwrap();
        assert!(!r.enter_native(first, || false));
        assert!(!r.sealed_without_native_entry(first));
        r.seal(first).unwrap();
        assert!(r.sealed_without_native_entry(first));
        assert!(!r.sealed_without_native_entry(next));
        assert!(!r.enter_native(first, || panic!("entry after seal")));
        r.retire(first).unwrap();
        r.activate(next).unwrap();
        assert!(r.enter_native(next, || {
            assert_eq!(r.seal(next), Err(Error::Busy));
            assert!(!r.sealed_without_native_entry(next));
            true
        }));
        r.seal(next).unwrap();
        assert!(!r.sealed_without_native_entry(next));
        assert!(!r.sealed_without_native_entry(first));
    }

    #[test]
    fn rejected_shutdown_waits_for_each_alias_close_and_other_socket_still_aborts() {
        let r = Registry::new();
        let v = visit(ServiceId::Nintendo, 1);
        r.activate(v).unwrap();
        let udp = r.register(v, Handle::Fd(8)).unwrap();
        let alias = r.alias(&r.io(udp).unwrap(), 9).unwrap();
        let other = r.register(v, Handle::Fd(10)).unwrap();
        r.seal(v).unwrap();

        let rejected = r.next_abort(v).unwrap().unwrap();
        assert_eq!(rejected.ticket(), udp);
        rejected.await_native_close();
        assert_eq!(
            r.status[usize::from(alias.index)].load(SeqCst),
            AWAIT_NATIVE_CLOSE
        );
        let independent = r.next_abort(v).unwrap().unwrap();
        assert_eq!(independent.ticket(), other);
        independent.finish(true);
        assert_eq!(r.status[usize::from(other.index)].load(SeqCst), SHUT_DOWN);
        assert!(r.next_abort(v).unwrap().is_none());

        close(&r, other);
        close(&r, udp);
        r.begin_close(alias).unwrap().finish(false);
        assert!(!r.drained(v).unwrap());
        assert!(r.next_abort(v).unwrap().is_none());
        close(&r, alias);
        assert!(r.drained(v).unwrap());
    }

    #[test]
    fn dup_replacement_retires_only_old_incarnation_and_shuts_socket_once() {
        let r = Registry::new();
        let v = visit(ServiceId::Internal, 9);
        r.activate(v).unwrap();
        let src = r.register(v, Handle::Fd(3)).unwrap();
        let dst = r.register(v, Handle::Fd(4)).unwrap();
        let source_io = r.io(src).unwrap();
        let closing = r.begin_close(dst).unwrap();
        assert_eq!(closing.ticket().owner(), v);
        assert_eq!(closing.ticket().handle(), Handle::Fd(4));
        closing.finish(false);
        assert!(r.io(dst).is_ok());
        let alias = r.replace(&source_io, r.begin_close(dst).unwrap()).unwrap();
        assert!(matches!(r.begin_close(dst), Err(Error::Stale)));
        let alias2 = r.alias(&source_io, 6).unwrap();
        assert_ne!(src, alias);
        drop(source_io);
        close(&r, src);
        r.io(alias).unwrap();
        r.seal(v).unwrap();
        let a = r.next_abort(v).unwrap().unwrap();
        assert!(matches!(r.begin_close(alias2), Err(Error::Busy)));
        a.finish(true);
        assert!(r.next_abort(v).unwrap().is_none());
        close(&r, alias);
        close(&r, alias2);
        r.retire(v).unwrap();
    }

    #[test]
    fn untracked_tls_cannot_bind_an_owned_or_parked_socket_alias() {
        let r = Registry::new();
        let owner = visit(ServiceId::Nintendo, 1);
        r.activate(owner).unwrap();
        let fd = r.register(owner, Handle::Fd(5)).unwrap();
        let alias = r.alias(&r.io(fd).unwrap(), 6).unwrap();
        let tls = r.register(owner, Handle::TlsConnection(100)).unwrap();
        assert!(r.unowned_tls_bind(200, 9));
        assert!(!r.unowned_tls_bind(100, 9));
        assert!(!r.unowned_tls_bind(200, 5));
        assert!(!r.unowned_tls_bind(200, 6));
        r.seal(owner).unwrap();
        assert!(!r.unowned_tls_bind(200, 6));
        close(&r, alias);
        close(&r, fd);
        close(&r, tls);
        assert!(r.unowned_tls_bind(100, 6));
    }

    #[test]
    fn tls_io_pins_exact_native_dependencies_and_old_fd_reuse_cannot_rebind_it() {
        let r = Registry::new();
        let v = visit(ServiceId::EdenNso, 3);
        r.activate(v).unwrap();
        let ctx = r.register(v, Handle::TlsContext(100)).unwrap();
        let client = r.register(v, Handle::Client(101)).unwrap();
        let fd = r.derive(&r.io(client).unwrap(), Handle::Fd(5)).unwrap();
        let conn = r
            .derive(&r.io(ctx).unwrap(), Handle::TlsConnection(102))
            .unwrap();
        // Original native SetSocketDescriptor failure leaves the dependent connection unbound.
        assert!(matches!(r.io(conn), Err(Error::Stale)));
        let binding = r.setup(conn).unwrap();
        let sock = r.io(fd).unwrap();
        r.bind_tls(&binding, &sock).unwrap();
        assert!(r.io_child(fd, client).is_ok());
        assert!(matches!(r.io_child(fd, ctx), Err(Error::Stale)));

        drop(sock);
        drop(binding);
        let outgoing = r.io_pair(conn, fd).unwrap();
        for t in [conn, fd, ctx, client] {
            assert!(matches!(r.begin_close(t), Err(Error::Busy)));
        }
        drop(outgoing);
        close(&r, fd);
        let new_fd = r.register(v, Handle::Fd(5)).unwrap();
        assert!(matches!(r.io(conn), Err(Error::Stale)));
        assert!(matches!(r.begin_close(fd), Err(Error::Stale)));
        assert_eq!(r.lookup(Handle::Fd(5)).unwrap(), Some(new_fd));
        r.seal(v).unwrap();
        close(&r, new_fd);
        assert!(!r.drained(v).unwrap());
        for t in [ctx, conn, client] {
            close(&r, t);
        }
        r.retire(v).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn native_close_during_install_cannot_leave_a_ticket_for_a_reused_peer_udp_fd() {
        use std::{net::{Ipv4Addr, UdpSocket}, os::fd::AsRawFd, sync::atomic::Ordering::Acquire};
        extern "C" { fn dup2(old: i32, new: i32) -> i32; }

        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        let close_ready = AtomicBool::new(false); // installer has not reached its final store
        let original = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = original.as_raw_fd();
        let old = r.enroll_native_fd(&r.io_owner(stock).unwrap(), fd, &close_ready).unwrap();

        // The native dispatcher falls through directly to SDK Close while the bit is clear.
        let close = close_ready.load(Acquire).then(|| r.begin_close(old).unwrap());
        // Both fds belong to this test. Atomically close the original socket and reuse its
        // number for the peer without leaving an fd-allocation race with parallel tests.
        assert_eq!(unsafe { dup2(peer.as_raw_fd(), fd) }, fd);
        if let Some(close) = close { close.finish(true); }
        assert_eq!(original.local_addr().unwrap(), peer.local_addr().unwrap());

        r.seal(stock).unwrap();
        assert!(r.next_abort(stock).unwrap().is_none(), "PARK targeted the replacement peer");
        r.retire(stock).unwrap();
        let internal = visit(ServiceId::Internal, 2);
        r.activate(internal).unwrap();
        let live = r.enroll_native_fd(&r.io_owner(internal).unwrap(), fd, &close_ready).unwrap();
        assert_ne!(live, old);
        assert!(r.io(old).is_err());
        assert!(r.io(live).is_ok());
    }

    #[test]
    fn stock_resolver_cannot_borrow_the_next_visits_permit() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        let private = visit(ServiceId::Pando, 1);
        r.activate(stock).unwrap();
        assert!(r.stock_resolver(|| ServiceScope::Closed).is_none());
        // The call must already own the generation when it observes Stock.
        let permit = r.stock_resolver(|| {
            assert_eq!(r.inventory(stock), Err(Error::Busy));
            ServiceScope::Stock
        }).unwrap();
        assert_eq!(r.seal(stock), Err(Error::Busy));
        assert!(r.stock_resolver(|| ServiceScope::Stock).is_none());
        drop(permit);
        r.seal(stock).unwrap();
        r.retire(stock).unwrap();
        r.activate(private).unwrap();
        // A stale Stock answer and a perfectly live private permit used to suffice.
        assert!(r.io_owner(private).is_ok());
        assert!(r.stock_resolver(|| ServiceScope::Stock).is_none());
        assert!(r.stock_resolver(|| ServiceScope::Private(private)).is_none());
        r.seal(private).unwrap();
    }

    #[test]
    fn empty_park_generation_reuse_unknown_and_late_callback() {
        let r = Registry::new();
        let a = visit(ServiceId::Nintendo, 1);
        let b = visit(ServiceId::Internal, 1);
        r.activate(a).unwrap();
        assert_eq!(r.lookup(Handle::Fd(3)).unwrap(), None);
        r.seal(a).unwrap();
        assert!(r.drained(a).unwrap());
        r.retire(a).unwrap();
        r.activate(b).unwrap();
        assert!(matches!(r.io_owner(a), Err(Error::WrongOwner)));
        r.uncertain(a);
        assert!(r.io_owner(b).is_ok());
        r.seal(b).unwrap();
        r.retire(b).unwrap();
        assert_eq!(r.activate(a), Err(Error::Stale));
        let next = visit(ServiceId::Nintendo, 2);
        r.activate(next).unwrap();
        r.seal(next).unwrap();
        assert!(r.parking(next));
        r.uncertain(next);
        assert!(!r.parking(next));
        assert_eq!(r.owner(), Some(next));
        assert!(matches!(r.io_owner(next), Err(Error::Uncertain)));
        assert_eq!(r.retire(next), Err(Error::Uncertain));
        assert!(matches!(r.activate(b), Err(Error::WrongOwner)));
    }

    #[test]
    fn sealed_child_close_requires_its_exact_original_parent() {
        let r = Registry::new();
        let v = visit(ServiceId::Nintendo, 1);
        r.activate(v).unwrap();
        let old = r.register(v, Handle::Client(42)).unwrap();
        let stale = r.derive(&r.io(old).unwrap(), Handle::Fd(4)).unwrap();
        close(&r, old);
        let current = r.register(v, Handle::Client(42)).unwrap();
        let fd = r.derive(&r.io(current).unwrap(), Handle::Fd(5)).unwrap();
        r.seal(v).unwrap();
        assert!(matches!(
            r.begin_close_child(stale, current),
            Err(Error::Stale)
        ));
        assert!(matches!(r.begin_close_child(fd, old), Err(Error::Stale)));
        let destroying = r.begin_close(current).unwrap();
        r.begin_close_child(fd, current).unwrap().finish(true);
        destroying.finish(true);
        assert!(!r.drained(v).unwrap());
        close(&r, stale);
        assert!(r.drained(v).unwrap());
    }

    #[test]
    fn a_contended_seal_fences_new_io_before_the_state_lock_becomes_available() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        let next = visit(ServiceId::Internal, 2);
        r.activate(stock).unwrap();
        let lock = r.lock().unwrap();
        assert_eq!(r.seal(stock), Err(Error::Busy));
        assert!(!r.allows(stock));
        assert!(matches!(r.io_owner(stock), Err(Error::Sealed)));
        drop(lock);
        r.seal(stock).unwrap();
        r.retire(stock).unwrap();
        r.activate(next).unwrap();
        assert_eq!(r.seal(stock), Err(Error::WrongOwner));
        assert!(r.allows(next));
    }

    #[test]
    fn managed_sockets_count_through_worker_join_and_only_after_native_close() {
        let r = Registry::new();
        let owner = visit(ServiceId::Internal, 2);
        r.activate(owner).unwrap();
        let permit = r.io_owner(owner).unwrap();
        let editor_socket = r.hold_managed_socket(&permit).unwrap();
        assert_eq!(r.seal(owner), Err(Error::Busy));
        let worker_socket = std::sync::Arc::new(r.hold_managed_socket(&permit).unwrap());
        let editor_view = std::sync::Arc::clone(&worker_socket);
        assert_eq!(editor_view.owner(), owner);
        drop(editor_view);
        drop(permit);
        assert!(r.next_abort(owner).unwrap().is_none());
        assert_eq!(r.inventory(owner).unwrap().sockets, 2);
        assert_eq!(r.retire(owner), Err(Error::Busy));
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    let socket = std::sync::Arc::into_inner(worker_socket).unwrap();
                    socket.closed(true);
                })
                .join()
                .unwrap();
        });
        assert_eq!(r.inventory(owner).unwrap().sockets, 1);
        assert!(!r.drained(owner).unwrap());
        editor_socket.closed(true);
        assert_eq!(r.inventory(owner).unwrap().sockets, 0);
        assert!(r.drained(owner).unwrap());
        r.retire(owner).unwrap();
    }

    #[test]
    fn managed_socket_missing_or_failed_close_prevents_a_zero_receipt() {
        for reported_failure in [false, true] {
            let r = Registry::new();
            let owner = visit(ServiceId::EdenNso, 1);
            r.activate(owner).unwrap();
            let permit = r.io_owner(owner).unwrap();
            let socket = r.hold_managed_socket(&permit).unwrap();
            let other = Registry::new();
            assert!(matches!(
                other.hold_managed_socket(&permit),
                Err(Error::WrongOwner)
            ));
            drop(permit);
            r.seal(owner).unwrap();
            if reported_failure {
                socket.closed(false);
            } else {
                drop(socket);
            }
            assert_eq!(r.inventory(owner), Err(Error::Uncertain));
            assert_eq!(r.retire(owner), Err(Error::Uncertain));
        }
    }

    #[test]
    fn stock_inventory_requires_proven_quiescent_owner_and_a_separate_send_seal() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        let private = visit(ServiceId::Internal, 1);
        let empty = Inventory {
            sockets: 0,
            tls: 0,
            clients: 0,
            sends_sealed: false,
        };
        assert_eq!(r.inventory(stock), Err(Error::WrongOwner));
        r.activate(stock).unwrap();
        assert_eq!(r.inventory(private), Err(Error::WrongOwner));
        assert_eq!(r.inventory(stock).unwrap(), empty);
        let pending = r.io_owner(stock).unwrap();
        assert_eq!(r.inventory(stock), Err(Error::Busy));
        assert_eq!(r.seal(stock), Err(Error::Busy));
        assert_eq!(r.inventory(stock), Err(Error::Busy));
        drop(pending);
        assert_eq!(
            r.inventory(stock).unwrap(),
            Inventory {
                sends_sealed: true,
                ..empty
            }
        );
        let lock = r.lock().unwrap();
        assert_eq!(r.inventory(stock), Err(Error::Busy));
        drop(lock);
        r.uncertain(stock);
        assert_eq!(r.inventory(stock), Err(Error::Uncertain));
    }

    #[test]
    fn inventory_counts_aliases_and_tls_until_their_exact_native_destruction() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        let client = r.register(stock, Handle::Client(10)).unwrap();
        let fd = r.derive(&r.io(client).unwrap(), Handle::Fd(3)).unwrap();
        let alias = r.alias(&r.io(fd).unwrap(), 4).unwrap();
        let context = r.register(stock, Handle::TlsContext(11)).unwrap();
        let conn = r
            .derive(&r.io(context).unwrap(), Handle::TlsConnection(12))
            .unwrap();
        r.bind_tls(&r.setup(conn).unwrap(), &r.io(fd).unwrap())
            .unwrap();
        let mut expected = Inventory {
            sockets: 2,
            tls: 2,
            clients: 1,
            sends_sealed: false,
        };
        assert_eq!(r.inventory(stock).unwrap(), expected);
        r.seal(stock).unwrap();
        expected.sends_sealed = true;
        let abort = r.next_abort(stock).unwrap().unwrap();
        assert_eq!(r.inventory(stock).unwrap(), expected);
        abort.await_native_close();
        let close_alias = r.begin_close(alias).unwrap();
        assert_eq!(r.inventory(stock).unwrap(), expected);
        close_alias.finish(true);
        expected.sockets -= 1;
        assert!(matches!(r.begin_close(alias), Err(Error::Stale)));
        assert_eq!(r.inventory(stock).unwrap(), expected);
        for ticket in [fd, conn, context, client] {
            close(&r, ticket);
        }
        assert_eq!(
            r.inventory(stock).unwrap(),
            Inventory {
                sockets: 0,
                tls: 0,
                clients: 0,
                sends_sealed: true
            }
        );
    }

    #[test]
    fn capacity_refuses_without_eviction_and_exhausted_serial_never_wraps() {
        let r = Registry::new();
        let v = visit(ServiceId::Nintendo, 1);
        r.activate(v).unwrap();
        let first = r.register(v, Handle::Fd(0)).unwrap();
        for fd in 1..SLOTS {
            r.register(v, Handle::Fd(fd as i32)).unwrap();
        }
        assert_eq!(r.register(v, Handle::Fd(32)), Err(Error::Full));
        assert_eq!(r.lookup(Handle::Fd(0)).unwrap(), Some(first));
        close(&r, first);
        r.lock().unwrap().serial = u32::MAX;
        assert_eq!(r.register(v, Handle::Fd(0)), Err(Error::Full));
        assert!(matches!(r.io(first), Err(Error::Stale)));
    }

    #[test]
    fn hook_contention_is_nonblocking_and_cannot_be_read_as_unknown() {
        let r = Registry::new();
        let v = visit(ServiceId::OpenSmash, 1);
        r.activate(v).unwrap();
        let guard = r.lock().unwrap();
        assert_eq!(r.lookup(Handle::Fd(3)), Err(Error::Busy));
        assert!(r.allows(v));
        assert!(r.io_owner(v).is_ok());
        drop(guard);
        assert!(r.io_owner(v).is_ok());
    }

    #[test]
    fn concurrent_native_socket_io_is_retried_not_disconnected() {
        let r = Registry::new();
        let v = visit(ServiceId::Internal, 1);
        r.activate(v).unwrap();
        let fd = r.derive(&r.io_owner(v).unwrap(), Handle::Fd(5)).unwrap();
        // Another thread's send, receive or forward holds the table.
        let guard = r.lock().unwrap();
        let busy = r.io(fd).err().unwrap();
        assert_eq!(busy, Error::Busy);
        assert_eq!(busy.native_errno(), 11);
        drop(guard);
        assert!(r.io(fd).is_ok());
        // The descriptor's own close in flight is also transient.
        let closing = r.begin_close(fd).unwrap();
        assert_eq!(r.io(fd).err().map(Error::native_errno), Some(11));
        drop(closing);
        assert!(r.io(fd).is_ok());
        // Ended, foreign or parked owners still refuse as not connected.
        r.seal(v).unwrap();
        assert_eq!(r.io(fd).err().map(Error::native_errno), Some(107));
        close(&r, fd);
        assert_eq!(r.io(fd).err().map(Error::native_errno), Some(107));
        for refused in [Error::WrongOwner, Error::Sealed, Error::Stale, Error::Conflict, Error::Full, Error::Uncertain] {
            assert_eq!(refused.native_errno(), 107);
        }
    }

    #[test]
    fn contended_device_lookup_is_retryable_but_poison_and_missing_devices_are_not() {
        let devices = Mutex::new(None::<Ticket>);
        let lookup = || Ticket::try_device(&devices, |row| *row);
        let held = devices.lock().unwrap();
        assert_eq!(lookup().unwrap_err().native_errno(), 11);
        drop(held);
        assert_eq!(lookup().unwrap_err().native_errno(), 107);
        let poisoned = TryLockError::Poisoned(std::sync::PoisonError::new(()));
        assert_eq!(Error::from_lock(poisoned).native_errno(), 107);
    }

    #[test]
    fn concurrent_native_tls_io_is_retried_not_failed() {
        let r = Registry::new();
        let v = visit(ServiceId::Internal, 1);
        r.activate(v).unwrap();
        let client = r.register(v, Handle::Client(9)).unwrap();
        let fd = r.derive(&r.io(client).unwrap(), Handle::Fd(5)).unwrap();
        let tls = r.derive(&r.io(client).unwrap(), Handle::TlsConnection(7)).unwrap();
        {
            let binding = r.setup(tls).unwrap();
            let sock = r.io(fd).unwrap();
            r.bind_tls(&binding, &sock).unwrap();
        }
        assert!(r.io_child(tls, client).is_ok());
        // Another thread holds the table while the title reads or writes.
        let guard = r.lock().unwrap();
        assert_eq!(r.lookup(Handle::TlsConnection(7)).err().map(Error::native_tls_result), Some(0x1987b));
        assert_eq!(r.io_child(tls, client).err().map(Error::native_tls_result), Some(0x1987b));
        drop(guard);
        assert!(r.io_child(tls, client).is_ok());
        // A parked owner and every other refusal still fail the call.
        r.seal(v).unwrap();
        assert_eq!(r.io_child(tls, client).err().map(Error::native_tls_result), Some(0xbca7b));
        for refused in [Error::WrongOwner, Error::Sealed, Error::Stale, Error::Conflict, Error::Full, Error::Uncertain] {
            assert_eq!(refused.native_tls_result(), 0xbca7b);
        }
    }

    // Switch events.log 60228788: `close.kept[registry=1]` after a quickplay match.
    #[test]
    fn sw1_close_in_progress_cannot_fall_through_to_untracked_native_io() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        for handle in [Handle::Fd(7), Handle::TlsConnection(8)] {
            let ticket = r.register(stock, handle).unwrap();
            let lock = r.lock().unwrap();
            let close = r.close_by_game(ticket, None).unwrap();
            drop(lock);
            // Ok(None) authorizes the SDK passthrough, including a second native close.
            assert_eq!(r.lookup(handle), Err(Error::Busy));
            assert!(!r.unowned_tls_bind(8, 7));
            close.finish(true);
            assert_eq!(r.lookup(handle), Ok(None));
        }
    }

    #[test]
    fn sw1_busy_registry_still_checks_the_parent_of_a_child() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        let parent = r.register(stock, Handle::Client(1)).unwrap();
        let other = r.register(stock, Handle::Client(2)).unwrap();
        let child = r.derive(&r.io(parent).unwrap(), Handle::TlsContext(3)).unwrap();
        let _held = r.lock().unwrap();
        assert!(r.close_by_game(child, Some(other)).is_err());
        r.close_by_game(child, Some(parent)).unwrap().finish(true);
    }

    #[test]
    fn sw1_park_waits_for_native_result_even_after_the_last_use_returns() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        let fd = r.register(stock, Handle::Fd(7)).unwrap();
        let io = r.io(fd).unwrap();
        let close = r.close_by_game(fd, None).unwrap();
        drop(io);
        r.seal(stock).unwrap();
        assert!(!r.drained(stock).unwrap());
        assert_eq!(r.retire(stock), Err(Error::Busy));
        close.finish(false);
        assert_eq!(r.retire(stock), Err(Error::Uncertain));
    }

    #[test]
    fn sw1_only_one_closer_can_claim_a_serial_even_during_abort_or_reuse() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        let fd = r.register(stock, Handle::Fd(7)).unwrap();
        let first = r.close_by_game(fd, None).unwrap();
        assert!(r.close_serial_by_game(fd.serial()).is_none());
        first.finish(true);
        assert!(r.close_serial_by_game(fd.serial()).is_none());
        let next = r.register(stock, Handle::Fd(7)).unwrap();
        let held = r.lock().unwrap();
        assert!(r.close_by_game(fd, None).is_err());
        drop(held);
        r.seal(stock).unwrap();
        let abort = r.next_abort(stock).unwrap().unwrap();
        let close = r.close_serial_by_game(next.serial()).unwrap();
        assert!(r.close_serial_by_game(next.serial()).is_none());
        abort.finish(true);
        assert!(!r.drained(stock).unwrap());
        close.finish(true);
        assert!(r.drained(stock).unwrap());
    }

    #[test]
    fn game_close_during_another_threads_io_keeps_the_owner_usable_and_closes_the_object() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        let fd = r.register(stock, Handle::Fd(7)).unwrap();
        let other = r.register(stock, Handle::Fd(8)).unwrap();
        let in_flight = r.io(fd).unwrap(); // Pia's receive thread is inside RecvFrom.
        r.close_by_game(fd, None).expect("the game's Close is made").finish(true);
        assert!(r.allows(stock));
        assert!(r.io_owner(stock).is_ok());
        assert!(r.io(other).is_ok());
        assert!(matches!(r.io(fd), Err(Error::Stale)), "closed for every new use");
        assert_eq!(r.lookup(Handle::Fd(7)).unwrap(), None);
        // Counted until its last admitted use returns, then gone.
        assert_eq!(r.inventory(stock), Err(Error::Busy));
        drop(in_flight);
        assert_eq!(r.inventory(stock).unwrap().sockets, 1);
    }

    #[test]
    fn game_close_under_momentary_lock_contention_keeps_the_owner_usable_and_closes_the_object() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        let fd = r.register(stock, Handle::Fd(7)).unwrap();
        let held = r.lock().unwrap(); // Another thread is inside the table for an instant.
        let close = r.close_by_game(fd, None).expect("the game's Close is made");
        close.finish(true);
        drop(held);
        assert!(r.allows(stock));
        assert!(r.io_owner(stock).is_ok());
        assert!(matches!(r.io(fd), Err(Error::Stale)));
        assert_eq!(r.inventory(stock).unwrap().sockets, 0);
    }

    #[test]
    fn a_park_after_contended_game_closes_drains_and_a_later_switch_works() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        let busy = r.register(stock, Handle::Fd(7)).unwrap();
        let locked = r.register(stock, Handle::Fd(8)).unwrap();
        let in_flight = r.io(busy).unwrap();
        r.close_by_game(busy, None).expect("close beside I/O").finish(true);
        let held = r.lock().unwrap();
        let close = r.close_by_game(locked, None).expect("close beside the table lock");
        close.finish(true);
        drop(held);
        // The admitted use still counts against the seal; nothing is lost.
        assert_eq!(r.seal(stock), Err(Error::Busy));
        assert!(!r.drained(stock).unwrap());
        drop(in_flight);
        r.seal(stock).unwrap();
        assert!(r.next_abort(stock).unwrap().is_none(), "no shutdown of a closed number");
        assert!(r.drained(stock).unwrap());
        r.retire(stock).unwrap();
        let next = visit(ServiceId::Internal, 2);
        r.activate(next).unwrap();
        assert!(r.io_owner(next).is_ok());
        assert!(r.register(next, Handle::Fd(7)).is_ok());
    }

    #[test]
    fn a_number_reused_at_once_after_a_contended_game_close_is_a_separate_object() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        let old = r.register(stock, Handle::Fd(7)).unwrap();
        let old_io = r.io(old).unwrap();
        r.close_by_game(old, None).expect("close beside I/O").finish(true);
        // The SDK hands the same number out again before the old use returns.
        let new = r.register(stock, Handle::Fd(7)).expect("the reused number is a new object");
        assert_ne!(new, old);
        assert_ne!(new.serial(), old.serial());
        assert_eq!(r.lookup(Handle::Fd(7)).unwrap(), Some(new));
        assert!(matches!(r.io(old), Err(Error::Stale)));
        assert!(r.retired_by_game(old) && !r.retired_by_game(new));
        // The old use is not the new object's: the new one closes without waiting for it.
        drop(r.begin_close(new).expect("no I/O on the new object"));
        assert!(r.io(new).is_ok());
        drop(old_io);
        assert_eq!(r.inventory(stock).unwrap().sockets, 1);
        // Same under lock contention.
        let held = r.lock().unwrap();
        let close = r.close_by_game(new, None).expect("close beside the table lock");
        close.finish(true);
        drop(held);
        let third = r.register(stock, Handle::Fd(7)).expect("reused again");
        assert_eq!(r.lookup(Handle::Fd(7)).unwrap(), Some(third));
        assert!(matches!(r.io(new), Err(Error::Stale)));
        assert_eq!(r.inventory(stock).unwrap().sockets, 1);
    }

    #[test]
    fn a_fault_while_no_switch_is_under_way_keeps_the_service_in_use_and_blocks_only_a_switch() {
        let r = Registry::new();
        let stock = visit(ServiceId::Nintendo, 1);
        r.activate(stock).unwrap();
        let fd = r.register(stock, Handle::Fd(7)).unwrap();
        r.uncertain(stock);
        // The owner is and stays Nintendo: there is no wrong place for its data.
        assert!(r.allows(stock));
        assert!(r.io_owner(stock).is_ok());
        assert!(r.io(fd).is_ok());
        assert!(r.register(stock, Handle::Fd(8)).is_ok());
        assert_eq!(r.activate(stock), Ok(()));
        // Switching to another service stays blocked.
        assert_eq!(r.seal(stock), Err(Error::Uncertain));
        assert_eq!(r.retire(stock), Err(Error::Uncertain));
        assert_eq!(r.activate(visit(ServiceId::Internal, 2)), Err(Error::WrongOwner));
        assert_eq!(r.inventory(stock), Err(Error::Uncertain));
    }
}
