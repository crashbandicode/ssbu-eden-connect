//! A room by code while its player passes the main menu: the rules are in `kept_room.rs`.
//! Everything here runs on the room worker, except `ask`, `held`, `handing` and `news` (atomics).
use super::*;
use crate::kept_room::{self, Phase};
use std::sync::atomic::{AtomicBool, Ordering::{Acquire, Release}};

/// The main menu has not told the player yet.
static NEWS: AtomicBool = AtomicBool::new(false);

/// A kept room's seat is there, and this console is its host.
static READY: AtomicBool = AtomicBool::new(false);
static HOSTS: AtomicBool = AtomicBool::new(false);
pub(super) fn ready() -> bool { READY.load(Acquire) }
pub(super) fn hosts() -> bool { HOSTS.load(Relaxed) }

/// The player chose something else at the main menu.
pub(super) fn ask() { local_scene::MODE.kept.ask(); }
pub(super) fn held() -> bool { local_scene::MODE.kept.held() }
/// This console's creator left and its hand-over still runs: Online waits for its end.
pub(super) fn handing() -> bool { local_scene::MODE.kept.phase() == Phase::Leaving }
/// Once per kept room, for the panel over the main menu.
pub(super) fn news() -> bool { local_scene::MODE.kept.phase() == Phase::Kept && NEWS.swap(false, Relaxed) }

/// Diagnostic builds: the scene and selector calls in the game's own order, one line each.
#[cfg(feature = "diag")]
mod trace {
    use super::*;
    static STEPS: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
    static NEXT: AtomicU64 = AtomicU64::new(0);
    pub(in crate::runtime) fn step(what: u8, value: u32) {
        let at = NEXT.fetch_add(1, Relaxed) as usize % 64;
        STEPS[at].store(u64::from(what) << 56 | (mode_provider::now_ms() & 0xff_ffff) << 32 | u64::from(value), Relaxed);
    }
    pub(super) fn drain(seen: &mut u64) {
        while *seen < NEXT.load(Relaxed) {
            let step = STEPS[*seen as usize % 64].load(Relaxed);
            event(&format!("scene {} value={:#x} at={} lease={:?}", char::from((step >> 56) as u8), step as u32, step >> 32 & 0xff_ffff, local_scene::MODE.kept.phase()));
            *seen += 1;
        }
    }
}
#[cfg(feature = "diag")]
pub(super) use trace::step;
#[cfg(not(feature = "diag"))]
pub(super) fn step(_: u8, _: u32) {}

/// The room, out of the worker's session: nothing of the game is read or written for it.
pub(super) struct Kept {
    session: Option<Session>,
    attempt: Option<Box<p2p::Attempt>>,
    since: u64,
    /// Its last pass.
    last: u64,
    /// Its creator left: it lives on for its hand-over alone and never comes back here.
    leaving: bool,
}

/// Every full pass: whether the room is kept if the visit ends now. A room by code whose lobby
/// was lost, or is lost with the visit. A creator whose leaving waits on its hand-over keeps the
/// room for that alone, and so does one that leaves a member behind without a lobby: its
/// hand-over begins on the first pass of `Kept::service`. One that began otherwise leaves by
/// `retire`.
#[inline(never)]
pub(super) fn arm(lobby: &mut kept_room::Lobby, session: &mut Option<Session>, attempt: &Option<Box<p2p::Attempt>>) {
    #[cfg(feature = "diag")]
    {
        static SEEN: std::sync::Mutex<u64> = std::sync::Mutex::new(0);
        if let Ok(mut seen) = SEEN.try_lock() { trace::drain(&mut seen); }
    }
    if session.is_none() { *lobby = Default::default(); }
    if let Some(room) = &session { HOSTS.store(matches!(room, Session::Host(..)), Relaxed); }
    if let Some((list, ms)) = local_scene::DIRECT.told() { event(&format!("p2p room direct={} ms={ms}", u8::from(list))); }
    lobby.observe(session.is_some() && in_network(), dashboard::tick(), dashboard::list_tick());
    let (running, waiting, heirs) = match (&*session, attempt.as_deref()) {
        (Some(Session::Host(server, _)), Some(search)) => (crate::p2p::handover::retires(search.handing().0), search.waiting(), search.hands_over(server.member_count() > 1)),
        _ => (false, false, false),
    };
    let leaving = kept_room::keeps(lobby.lost(), running, waiting, heirs).filter(|_| local_scene::active());
    local_scene::MODE.kept.arm(session.as_mut().zip(leaving).and_then(|(room, leaving)| (stays(room) && room.by_code()).then(|| (room.socket().1.get(), leaving))));
}

/// In the room, or on the way back into it at a new host.
fn stays(room: &Session) -> bool {
    matches!(room.state(), State::Joined(_)) || matches!(room, Session::Guest(client, _) if client.returning_address().is_some())
}

/// The visit of a room ended. True when the room is kept.
#[inline(never)]
pub(super) fn keep(kept: &mut Option<Box<Kept>>, last: u64, session: &mut Option<Session>, attempt: &mut Option<Box<p2p::Attempt>>) -> bool {
    let now = mode_provider::now_ms();
    let Some(room) = session.as_mut().and_then(|room| (stays(room) && room.by_code()).then_some(room)) else { free(); return false };
    // The hook kept it, and no other scene opened since.
    let lives = local_scene::MODE.permits(Some(room.socket().1));
    if !lives || !normal_io() || now.saturating_sub(last) > kept_room::GAP_MS {
        if lives || held() { free(); }
        return false;
    }
    if let Session::Host(server, _) = room { server.hold_game(true); }
    let leaving = handing();
    HOSTS.store(matches!(room, Session::Host(..)), Relaxed);
    READY.store(false, Release);
    let role = if leaving { "leaving" } else if matches!(room, Session::Host(..)) { "host" } else { "guest" };
    *kept = Some(Box::new(Kept { session: session.take(), attempt: attempt.take(), since: now, last: now, leaving }));
    game::actions::terminate();
    local_scene::clear();
    game::retire();
    NEWS.store(!leaving, Relaxed);
    event(&format!("p2p room kept=1 role={role}"));
    true
}

/// No kept room any more: a service may open, and a visit that waited for the room goes on.
fn free() { if local_scene::MODE.kept.free() { editor::release_native(); } }

/// One pass of the kept room, or its end. True when it is the session again, in the Local
/// Wireless visit that waits for it: the worker then admits it like a room just joined.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn turn(kept: &mut Option<Box<Kept>>, nick: &str, bootstrap: &mut p2p::Resolver, routing: &mut Routing, keys: &mut p2p::Keys, session: &mut Option<Session>, attempt: &mut Option<Box<p2p::Attempt>>) -> bool {
    let Some(room) = kept.as_deref_mut() else {
        // The room ended by itself in the pass in which its visit ended.
        if session.is_none() && attempt.is_none() && local_scene::MODE.kept.phase() != Phase::Free { free(); }
        return false;
    };
    let other_room = session.is_some() || attempt.is_some() || editor::command_pending();
    let now = mode_provider::now_ms();
    let phase = local_scene::MODE.kept.phase();
    let last = std::mem::replace(&mut room.last, now);
    let visit = local_scene::MODE.visit().filter(|_| phase == Phase::Bound);
    // The visit that took the room is over again before the worker saw it.
    let gone = (phase == Phase::Bound && visit.is_none()).then_some("menu");
    if let Some(why) = gone.or_else(|| kept_room::ended(phase, room.since, last, now, other_room, normal_io())) {
        close(kept, why, routing);
        if !other_room { room_status::publish(Status::Left); }
        return false;
    }
    if let Some(why) = room.service(nick, bootstrap, routing, keys) {
        let leaving = room.leaving;
        close(kept, why, routing);
        // The hand-over's end, whatever it came to: the creator had left anyway.
        if leaving { room_status::publish(Status::Left); } else { room_error(why); }
        return false;
    }
    HOSTS.store(matches!(room.session, Some(Session::Host(..))), Relaxed);
    READY.store(room.session.as_ref().is_some_and(|room| matches!(room.state(), State::Joined(_))), Release);
    let Some(visit) = visit else { return false };
    // A member on its way to the new host has its seat again first; the parent waits.
    if !room.session.as_ref().is_some_and(|room| matches!(room.state(), State::Joined(_))) { return false; }
    let Some(room) = kept.take() else { return false };
    READY.store(false, Release);
    let since = room.since;
    (*session, *attempt) = (room.session, room.attempt);
    if let Some(Session::Host(server, _)) = session { server.hold_game(false); }
    CONTROL_FAILED.store(false, Relaxed);
    local_scene::bind(visit);
    event(&format!("p2p room kept=0 cause=back ms={}", now.saturating_sub(since)));
    true
}

impl Kept {
    /// Room control for one pass, as the worker's own pass does it, without the game. Some: the
    /// room ended by itself.
    #[inline(never)]
    fn service(&mut self, nick: &str, bootstrap: &mut p2p::Resolver, routing: &mut Routing, keys: &mut p2p::Keys) -> Option<&'static str> {
        match &mut self.session {
            Some(Session::Guest(client, _)) => {
                client.socket_mut().5.refill();
                renew_lease(client);
                seat_path_turn(client);
            }
            Some(Session::Host(server, _)) => server.socket_mut().5.refill(),
            _ => return Some("room_closed"),
        }
        if let Some(why) = search_room(&mut self.attempt, &mut self.session, nick, bootstrap, routing, keys) { return Some(why); }
        let session = self.session.as_mut()?;
        match session {
            Session::Guest(client, _) => {
                client.tick_room(normal_io, |_, _| None);
                if matches!(client.state, State::Joined(_)) {
                    if let Some(tunnel) = client.socket_mut().6.as_deref_mut() { tunnel.joined(mode_provider::now_ms()); }
                }
                if let State::End(why) = client.state { return Some(why); }
            }
            // As in the worker's pass: not while the old connection's report owns the socket.
            Session::Host(server, _) => if !matches!(server.socket_mut().4, p2p::Gate::Rendezvous) {
                let mut none = ();
                let seats: &mut dyn crate::server::Seats<SocketAddrV4> = match self.attempt.as_deref_mut() { Some(search) => search, None => &mut none };
                let served = server.tick(normal_io, |_: &[u8], _: &mut [u8]| None, |_| (), seats);
                if let Some(search) = self.attempt.as_deref_mut() {
                    search.own_flush(server);
                    room_turn(search, server);
                }
                if served.is_err() { return Some("socket_error"); }
                // The wait that began at the Rooms List, with the time it has left, or one from now.
                if let Some(search) = self.attempt.as_deref_mut().filter(|_| self.leaving) {
                    let guests = server.member_count() > 1;
                    if let Some(why) = search.exit(true, guests, &mut |member, message| server.send_member(member, message)) { return Some(why); }
                }
            },
            _ => (),
        }
        handed_over(session, nick, &mut self.attempt);
        match session {
            Session::Guest(client, _) => client.recover(normal_io()),
            // Also a room this console took over just now.
            Session::Host(server, _) => server.hold_game(true),
            _ => (),
        }
        None
    }
}

/// The room ends as by Leave: its members are told, unless another scene already opened.
#[inline(never)]
fn close(kept: &mut Option<Box<Kept>>, why: &str, routing: &mut Routing) {
    let Some(room) = kept.take() else { return };
    let Kept { mut session, mut attempt, since, .. } = *room;
    if local_scene::MODE.kept.close(|| {
        end_attempt(&mut attempt, &mut session, routing);
        finish_creator_before_release(&mut session);
        leave_room(&mut session);
    }) { editor::release_native(); }
    event(&format!("p2p room kept=0 cause={why} ms={}", mode_provider::now_ms().saturating_sub(since)));
}
