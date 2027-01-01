//! Ending a sign-in at its service. Forgetting a session on the console leaves it open at the
//! service, one more on the account each time. So every session SSC stops keeping (Sign Out, one
//! that another takes the place of, one the service turned down, one that arrived after a
//! sign-out) is queued here and ended once, on the account's own helper, as each service's own
//! program does it:
//! - Pando: `POST /api/oauth/revoke` with the bearer.
//! - OpenSmash: `POST /auth/v1/logout?scope=local`. It takes an access token, which is never
//!   saved, so the saved credential is renewed first. `local` ends this sign-in only; without a
//!   scope the issuer ends every sign-in of the account.
//!
//! The local record is always erased first and whatever the service answers. The queue is RAM
//! only and wiped as it goes; nothing waits for an answer and nothing is tried again.
use super::{official, pando, store::{self, Kind, Store}, Response, Scratch};
use std::{ffi::CStr, io, path::Path, sync::{Arc, Mutex, MutexGuard, PoisonError}};

mod resolver;
pub(crate) use resolver::Resolver;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Service { Pando, OpenSmash }

/// One sign-in to end: the value its store held.
pub(crate) struct Ending { service: Service, value: Scratch }

/// How it went, as a class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The service confirmed.
    Yes,
    /// The service no longer knew it.
    Gone,
    /// No answer, or another one. Not tried again.
    Unconfirmed,
}

impl Ended {
    fn of(response: &io::Result<Response>) -> Self {
        match response {
            Ok(r) if (200..300).contains(&r.status) => Self::Yes,
            Ok(r) if r.status == 401 => Self::Gone,
            _ => Self::Unconfirmed,
        }
    }
}

impl Ending {
    /// The only host this session is ever sent to: its service's own account origin.
    pub(crate) fn host(&self) -> &'static CStr {
        match self.service { Service::Pando => c"pandoproject.net", Service::OpenSmash => official::SDK_ORIGIN }
    }

    /// Tells the service once. `send` carries one request to `host` and reads its answer.
    pub(crate) fn run(&self, mut send: impl FnMut(&Scratch) -> io::Result<Response>) -> Ended {
        let request = match self.service {
            Service::Pando => pando::Session::parse(self.value.bytes()).and_then(|s| pando::revoke_request(&s)),
            Service::OpenSmash => {
                let key = official::PUBLIC_CLIENT_KEY;
                official::Session::from_refresh(self.value.bytes()).and_then(|mut session| {
                    session.refresh(key, 0, &mut send)?;
                    session.logout_request(key, 0)
                })
            }
        };
        match request {
            Ok(request) => Ended::of(&send(&request)),
            Err(error) if service_said_no(&error) => Ended::Gone,
            Err(_) => Ended::Unconfirmed,
        }
    }

    /// The one events.log line: service and class.
    pub(crate) fn line(&self, ended: Ended) -> &'static str {
        match (self.service, ended) {
            (Service::Pando, Ended::Yes) => "pando sign-in end=confirmed",
            (Service::Pando, Ended::Gone) => "pando sign-in end=already_over",
            (Service::Pando, Ended::Unconfirmed) => "pando sign-in end=unconfirmed",
            (Service::OpenSmash, Ended::Yes) => "opensmash sign-in end=confirmed",
            (Service::OpenSmash, Ended::Gone) => "opensmash sign-in end=already_over",
            (Service::OpenSmash, Ended::Unconfirmed) => "opensmash sign-in end=unconfirmed",
        }
    }
}

/// The issuer's own 400 or 401 (`official::Session::checked`). A socket error can have the same
/// kind (EACCES, EPERM) and says nothing about the account; it carries its errno.
pub(crate) fn service_said_no(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied && error.raw_os_error().is_none()
}

/// A store whose sessions can be ended at their service.
pub(crate) trait Ends: Kind { fn ending(value: Scratch) -> Ending; }
impl Ends for store::Pando { fn ending(value: Scratch) -> Ending { Ending { service: Service::Pando, value } } }
impl Ends for store::OpenSmash { fn ending(value: Scratch) -> Ending { Ending { service: Service::OpenSmash, value } } }

/// The sign-ins of one account that are still to be ended. Plugin threads only.
#[derive(Clone, Default)]
pub(crate) struct Queue(Arc<Mutex<Vec<Ending>>>);

impl Queue {
    fn lock(&self) -> MutexGuard<'_, Vec<Ending>> { self.0.lock().unwrap_or_else(PoisonError::into_inner) }
    fn push(&self, ending: Ending) { self.lock().push(ending); }
}

fn erase<K: Ends>(store: &mut Store<K>, root: &Path, queue: &Queue,
    erase: impl FnOnce(&mut Store<K>) -> io::Result<()>) -> io::Result<()> {
    // A record that cannot be read cannot be ended either; it is erased all the same.
    let held = store.load(root);
    let erased = erase(store);
    if let Ok(Some(value)) = held { queue.push(K::ending(value)); }
    erased
}

/// The player signed out: the record is erased here, and its sign-in queued.
pub(crate) fn sign_out<K: Ends>(store: &mut Store<K>, root: &Path, queue: &Queue) -> io::Result<()> {
    erase(store, root, queue, |store| store.clear(root))
}

/// The service granted this sign-in and then turned it down. Nothing for a `generation` a
/// sign-out or another sign-in has already taken over.
pub(crate) fn turned_down<K: Ends>(store: &mut Store<K>, root: &Path, generation: u64, queue: &Queue) -> io::Result<()> {
    if store.generation() != generation { return Ok(()); }
    erase(store, root, queue, |store| store.refused(root, generation))
}

/// Saves the Pando sign-in just granted and gives the store's generation for it. `live` is
/// whether the player still wants it. The sign-in it takes the place of is queued, and so is this
/// one when it is not kept. A storage error keeps it in RAM (`Store::rotated`).
pub(crate) fn keep(store: &mut Store<store::Pando>, root: &Path, generation: u64, value: &[u8], live: io::Result<()>,
    queue: &Queue) -> io::Result<u64> {
    let before = store.load(root).ok().flatten();
    let same = before.as_ref().is_some_and(|held| held.bytes() == value);
    let previous = store.generation();
    let saved = live.and_then(|()| store.rotated(root, generation, value));
    // A Pando save advances the generation even if the card rejected the write. A page
    // timeout or Back before that point leaves the old session in place.
    let dropped = if same {
        None
    } else if store.generation() == previous {
        Some(Scratch::concat(&[value]))
    } else { before };
    if let Some(value) = dropped { queue.push(store::Pando::ending(value)); }
    saved.map(|()| store.generation())
}

/// An OpenSmash credential the store does not hold (yet): the one the browser just handed over,
/// or one whose sign-out came before it was saved.
#[derive(Default)]
pub(crate) struct Unsaved(Option<Scratch>);

impl Unsaved {
    pub(crate) fn new(token: &Scratch) -> Self { Self(Some(Scratch::concat(&[token.bytes()]))) }

    /// `Store::rotated`, remembering `value` when a sign-out came first.
    pub(crate) fn rotated(&mut self, store: &mut Store, root: &Path, generation: u64, value: &[u8],
        live: io::Result<()>) -> io::Result<()> {
        // Back cancels a new browser sign-in. A saved session, on the other hand, must
        // follow its rotation even after leaving the page.
        if self.0.is_some() {
            live.inspect_err(|_| self.0 = Some(Scratch::concat(&[value])))?;
        }
        let saved = store.rotated(root, generation, value);
        let late = saved.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::Interrupted);
        self.0 = late.then(|| Scratch::concat(&[value]));
        saved
    }

    /// The sign-in ended with `error`: what the store does not hold is queued. After the
    /// issuer's own 400 or 401 there is nothing left to end.
    pub(crate) fn ended(self, error: &io::Error, queue: &Queue) {
        if service_said_no(error) { return; }
        if let Some(value) = self.0 { queue.push(store::OpenSmash::ending(value)); }
    }
}

/// What the account's helper does next.
pub(crate) enum Next<W> { End(Ending), SignIn(W), Nothing }

/// Sign-ins and endings share the account's one helper, one job at a time: endings first, and a
/// sign-in asked for meanwhile (`W`) starts right after them.
pub(crate) struct Turns<W> { queue: Queue, running: bool, waiting: Option<W> }

impl<W> Default for Turns<W> {
    fn default() -> Self { Self { queue: Queue::default(), running: false, waiting: None } }
}

impl<W> Turns<W> {
    pub(crate) fn queue(&self) -> &Queue { &self.queue }

    /// Whether the job that is out is an ending, or another one without a result to show.
    pub(crate) fn ending(&self) -> bool { self.running }

    /// The free helper takes such another job: a sign-in asked for meanwhile waits for it too.
    pub(crate) fn occupy(&mut self) { self.running = true; }

    /// Whether a sign-in waits for an ending.
    pub(crate) fn waiting(&self) -> bool { self.waiting.is_some() }

    /// Takes `sign_in` if there is something to end first; gives it back if there is not.
    pub(crate) fn hold(&mut self, sign_in: W) -> Option<W> {
        if !self.running && self.queue.lock().is_empty() { return Some(sign_in); }
        self.waiting = Some(sign_in);
        None
    }

    /// The player signed out: a sign-in still waiting is not started.
    pub(crate) fn cancel(&mut self) { self.waiting = None; }

    /// The helper is free: its next job.
    pub(crate) fn next(&mut self) -> Next<W> {
        let mut queue = self.queue.lock();
        if !queue.is_empty() {
            self.running = true;
            return Next::End(queue.remove(0));
        }
        self.waiting.take().map_or(Next::Nothing, Next::SignIn)
    }

    /// The helper's job has ended: true if it was an ending, which has no result to show.
    pub(crate) fn finished(&mut self) -> bool { std::mem::take(&mut self.running) }
}

#[cfg(test)]
mod tests;
