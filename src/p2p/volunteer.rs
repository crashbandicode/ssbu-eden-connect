//! 0.3.2 volunteering (CONTRACT-volunteer.md as corrected by Ruling 1281; Rulings 1283, 1289,
//! 1294, 1295 C): a player may carry another room's connection. Game-independent policy and the
//! live worker's pass; the core's code-free worker does the protocol, behind `Engine`.
//!
//! - Its own setting, off by default (`SETTING_TEXT`).
//! - The code-free worker exists only while the setting is on and an eligible screen is up
//!   (one that already runs SSC's P2P). Opt-out, exit or navigation out stop it in the same
//!   pass: the core withdraws its targets and erases its keys, and it is dropped with its socket.
//! - Nothing new while the volunteer's own match runs; a route already carried may go on.
//! - Own gameplay first: while this player is a member of a room, an outside route's datagram
//!   goes on the member's own forwarder (its 7-frame queue and its 32 KiB per 17 x 63 ms
//!   window) and takes one of the pass's places only as Ruling 1295 C allows (`Share`).
//! - Every core call that says no is counted (`Counts`), never dropped without a trace; the
//!   `now` one worker is given never goes back.

use eden_mainline_adapter::{secure::relay::RelayForwarder, Ingress};
use std::{io, net::SocketAddrV4, sync::atomic::{AtomicU8, Ordering::Relaxed}};

/// The setting's text, word for word as the operator approved it on 12-29 (Rulings 1289 C5, 1294 C).
pub(crate) const SETTING_TEXT: &str = "Volunteering lets you carry another room's connection. Your device can see both network addresses and the timing and sizes of packets. It cannot read the room code or gameplay or access the keys that protect it.";

/// The player's choice: 0 not read yet (off), 1 off, 2 on. Written by the menu, read by the
/// room worker; no lock.
static SETTING: AtomicU8 = AtomicU8::new(0);

/// Whether the player volunteers. Off until the player turns it on.
pub(crate) fn enabled() -> bool { SETTING.load(Relaxed) == 2 }

/// The player turned it on or off.
pub(crate) fn set(on: bool) { SETTING.store(if on { 2 } else { 1 }, Relaxed); }

/// What the core is told on each pass (the core's `VolunteerActivity`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Activity {
    pub(crate) opted_in: bool,
    pub(crate) allow_new: bool,
    pub(crate) reclaim: bool,
    pub(crate) refresh: bool,
}

/// What the pass knows.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Inputs {
    /// The player's setting.
    pub(crate) setting: bool,
    /// A screen that already runs SSC's P2P is up, in the visit the worker was opened in.
    pub(crate) eligible: bool,
    /// The volunteer's own match runs.
    pub(crate) own_match: bool,
    /// The program or the visit ends.
    pub(crate) exiting: bool,
    /// Ruling 1292: a blocked pair of this player's room needs the forwarding place back.
    pub(crate) reclaim: bool,
    /// The existing 28 s publication refresh opportunity (none on the volunteer's side: the core
    /// spaces its own answers).
    pub(crate) refresh: bool,
}

/// The activity for this pass.
pub(crate) fn activity(inputs: Inputs) -> Activity {
    let opted_in = inputs.setting && inputs.eligible && !inputs.exiting;
    Activity { opted_in, allow_new: opted_in && !inputs.own_match, reclaim: opted_in && inputs.reclaim, refresh: opted_in && inputs.refresh }
}

/// Counts only: no address, no identity. One trace line per change (`Counts::line`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    /// Workers opened; opens that failed (tried again only after the next stop).
    pub(crate) opened: u32,
    pub(crate) open_failed: u32,
    /// Passes whose service the core failed (the worker is then stopped as on opt-out).
    pub(crate) service_error: u32,
    /// Passes that told the core to reclaim the forwarding place (Ruling 1292).
    pub(crate) reclaims: u32,
    /// Datagrams read on the worker's own socket; reads that failed.
    pub(crate) received: u32,
    pub(crate) read_error: u32,
    /// Outside route datagrams: sent on (and their bytes), consumed by the core with nothing to
    /// send (a lease renewal, typed control), not sent for want of a place in the pass (Ruling
    /// 1295 C), not written by the socket; how many went on a room member's forwarder.
    pub(crate) forwarded: u32,
    pub(crate) forwarded_bytes: u64,
    pub(crate) consumed: u32,
    pub(crate) share_closed: u32,
    pub(crate) send_failed: u32,
    pub(crate) shared: u32,
    /// The rest, offered to the core's ingress: queued, dropped there (full or malformed: the
    /// ingress counts which), not the core's at all (nothing else reads this socket).
    pub(crate) ingested: u32,
    pub(crate) ingest_dropped: u32,
    pub(crate) not_mine: u32,
    /// Ticks and seeds the core failed.
    pub(crate) tick_error: u32,
    pub(crate) seed_error: u32,
    /// The core's own: busy answers and tickets that never carried a visit.
    pub(crate) busy: u64,
    pub(crate) unused: u64,
}

impl Counts {
    /// One count-only line when a count other than the throughput changed, or at most every 256
    /// datagrams sent on; `was` is the last one logged.
    pub(crate) fn line(&self, was: &mut Self) -> Option<String> {
        let quiet = |c: &Self| Self { forwarded: 0, forwarded_bytes: 0, received: 0, ingested: 0, ..*c };
        if quiet(self) == quiet(was) && self.forwarded < was.forwarded.saturating_add(256) { return None; }
        *was = *self;
        Some(format!("p2p volunteer opened={} open_failed={} service_error={} reclaims={} received={} read_error={} forwarded={} bytes={} consumed={} share_closed={} send_failed={} shared={} ingested={} ingest_dropped={} not_mine={} tick_error={} seed_error={} busy={} unused_tickets={}",
            self.opened, self.open_failed, self.service_error, self.reclaims, self.received, self.read_error, self.forwarded, self.forwarded_bytes, self.consumed,
            self.share_closed, self.send_failed, self.shared, self.ingested, self.ingest_dropped, self.not_mine, self.tick_error, self.seed_error, self.busy, self.unused))
    }
}

/// A room member's forwarder, while this player is one (`Links::outside`).
pub(crate) trait Share {
    /// `forward` gets the member's forwarder and whether this pass still has a place for an
    /// outside datagram; it says whether one went out. None: no live member forwarder here.
    fn outside(&mut self, forward: &mut dyn FnMut(&mut RelayForwarder, bool) -> bool) -> Option<bool>;
}

/// No room, or a room without a member forwarder: the worker's own forwarder carries.
#[cfg(test)]
pub(crate) struct NoShare;

#[cfg(test)]
impl Share for NoShare {
    fn outside(&mut self, _: &mut dyn FnMut(&mut RelayForwarder, bool) -> bool) -> Option<bool> { None }
}

/// The core's code-free worker as the live worker uses it.
pub(crate) trait Engine {
    /// Apply this pass's activity; `opted_in == false` withdraws, erases and answers nothing.
    fn service(&mut self, now: u64, activity: Activity) -> io::Result<()>;
    /// An EDRA datagram that may be the outside route's (`volunteer_forward`), on `relay`. The
    /// core's send callback is `send`. Some: the route's (sent on, or consumed).
    fn forward(&mut self, relay: &mut RelayForwarder, now: u64, from: SocketAddrV4, wire: &[u8], send: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> Option<usize>;
    /// Anything else the worker's socket read, for the core's ingress.
    fn ingest(&mut self, from: SocketAddrV4, wire: &[u8]) -> Ingress;
    /// Bootstrap contacts.
    fn seed(&mut self, seeds: &[SocketAddrV4]) -> io::Result<()>;
    /// The core's tick, its marks drained.
    fn tick(&mut self, now: u64) -> io::Result<()>;
    /// Busy answers and unused tickets.
    fn counts(&self) -> (u64, u64);
}

/// The worker's own socket, bound for one visit.
pub(crate) trait Net {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>>;
    /// Whether the socket took the whole datagram.
    fn write(&mut self, to: SocketAddrV4, bytes: &[u8]) -> bool;
}

/// Datagrams the worker reads on one pass at most: the bound of a member's own pass
/// (`pairs::HELD`); the rest wait in the socket for the next pass.
pub(crate) const READS_PER_PASS: usize = crate::p2p::pairs::HELD;

/// The live code-free worker: the core, its own socket and, outside a room, its own forwarder.
pub(crate) struct Live<E: Engine, N: Net> {
    engine: E,
    net: N,
    own: Box<RelayForwarder>,
    /// The latest `now` this worker was given: what it hands on never goes back.
    last: u64,
    buffer: Box<[u8; 2_048]>,
}

impl<E: Engine, N: Net> Live<E, N> {
    pub(crate) fn new(engine: E, net: N, own: Box<RelayForwarder>) -> Self {
        Self { engine, net, own, last: 0, buffer: Box::new([0; 2_048]) }
    }

    fn clock(&mut self, now: u64) -> u64 {
        self.last = self.last.max(now);
        self.last
    }

    /// An EDRA datagram for the live outside route, on a member's forwarder in a room, else on
    /// the worker's own. Whether the route took it (sent on, consumed, or with no place in the
    /// pass): false hands it to the ingress.
    fn forward(&mut self, now: u64, from: SocketAddrV4, len: usize, share: &mut dyn Share, counts: &mut Counts) -> bool {
        let Self { engine, net, own, buffer, .. } = self;
        let wire = &buffer[..len];
        let (mut closed, mut wrote, mut taken) = (false, None, None);
        let mut call = |relay: &mut RelayForwarder, allow: bool| -> bool {
            taken = engine.forward(relay, now, from, wire, &mut |to, bytes| {
                if !allow { closed = true; return false; }
                let ok = net.write(to, bytes);
                wrote = Some((ok, bytes.len()));
                ok
            });
            matches!(wrote, Some((true, _)))
        };
        match share.outside(&mut call) {
            Some(_) => counts.shared += 1,
            None => { call(own, true); }
        }
        match (taken, wrote) {
            (_, Some((true, n))) => { counts.forwarded += 1; counts.forwarded_bytes += n as u64; true }
            (_, Some((false, _))) => { counts.send_failed += 1; true }
            _ if closed => { counts.share_closed += 1; true }
            (Some(_), None) => { counts.consumed += 1; true }
            (None, None) => false,
        }
    }
}

/// The worker as the runner drives it.
pub(crate) trait Core {
    /// Apply this pass's activity; `opted_in == false` withdraws, erases and answers nothing.
    fn service(&mut self, now: u64, activity: Activity) -> io::Result<()>;
    /// After the service: the seeds, what the worker's socket read, the tick, the core's counts.
    fn pass(&mut self, now: u64, seeds: Option<&[SocketAddrV4]>, share: &mut dyn Share, counts: &mut Counts);
}

impl<E: Engine, N: Net> Core for Live<E, N> {
    fn service(&mut self, now: u64, activity: Activity) -> io::Result<()> {
        let now = self.clock(now);
        self.engine.service(now, activity)
    }

    fn pass(&mut self, now: u64, seeds: Option<&[SocketAddrV4]>, share: &mut dyn Share, counts: &mut Counts) {
        let now = self.clock(now);
        if let Some(seeds) = seeds.filter(|seeds| !seeds.is_empty()) {
            if self.engine.seed(seeds).is_err() { counts.seed_error += 1; }
        }
        for _ in 0..READS_PER_PASS {
            let (from, len) = match self.net.read(&mut self.buffer[..]) {
                Ok(Some(read)) => read,
                Ok(None) => break,
                Err(_) => { counts.read_error += 1; break }
            };
            counts.received += 1;
            // An outside route's datagram first to the route; whatever it does not take, and
            // everything else, to the core's ingress.
            if self.buffer[..len].starts_with(b"EDRA") && self.forward(now, from, len, share, counts) { continue; }
            match self.engine.ingest(from, &self.buffer[..len]) {
                Ingress::Queued => counts.ingested += 1,
                Ingress::Consumed => counts.ingest_dropped += 1,
                Ingress::NotMine => counts.not_mine += 1,
            }
        }
        if self.engine.tick(now).is_err() { counts.tick_error += 1; }
        (counts.busy, counts.unused) = self.engine.counts();
    }
}

/// The volunteer's worker, while it may exist.
pub(crate) struct Volunteer<C: Core> {
    core: Option<C>,
    activity: Activity,
    /// An open failed since the worker last stopped: not tried again before the next stop.
    failed: bool,
    pub(crate) counts: Counts,
}

impl<C: Core> Default for Volunteer<C> {
    fn default() -> Self { Self { core: None, activity: Activity::default(), failed: false, counts: Counts::default() } }
}

impl<C: Core> Volunteer<C> {
    /// One pass: opens the worker with `open` when it may run, services it, and stops and
    /// drops it in the same pass when it may not. Whether a worker runs after the pass.
    pub(crate) fn turn(&mut self, inputs: Inputs, now: u64, open: impl FnOnce() -> Option<C>) -> bool {
        let activity = activity(inputs);
        if !activity.opted_in {
            // Opt-out, exit or navigation out: told once, then gone, in this pass.
            if let Some(mut core) = self.core.take() {
                if core.service(now, activity).is_err() { self.counts.service_error += 1; }
            }
            (self.activity, self.failed) = (activity, false);
            return false;
        }
        if self.core.is_none() && !self.failed {
            self.core = open();
            if self.core.is_some() { self.counts.opened += 1; } else { (self.failed, self.counts.open_failed) = (true, self.counts.open_failed + 1); }
        }
        let Some(core) = self.core.as_mut() else { return false };
        // A core that fails its pass is stopped as on opt-out, and, as a failed open, is not
        // opened again before the next stop (a0d9's review: not a reopen on every pass).
        if core.service(now, activity).is_err() {
            self.counts.service_error += 1;
            if let Some(mut core) = self.core.take() { let _ = core.service(now, Activity::default()); }
            (self.activity, self.failed) = (Activity::default(), true);
            return false;
        }
        if activity.reclaim { self.counts.reclaims += 1; }
        self.activity = activity;
        true
    }

    /// After the turn: the running worker's pass. Nothing while stopped.
    pub(crate) fn pass(&mut self, now: u64, seeds: Option<&[SocketAddrV4]>, share: &mut dyn Share) {
        if !self.activity.opted_in { return; }
        let Self { core, counts, .. } = self;
        if let Some(core) = core.as_mut() { core.pass(now, seeds, share, counts); }
    }

    /// Whether a worker runs.
    #[cfg(test)]
    pub(crate) fn running(&self) -> bool { self.core.is_some() && self.activity.opted_in }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const GUEST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 5_000);
    const CREATOR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 1);
    const ON: Inputs = Inputs { setting: true, eligible: true, own_match: false, exiting: false, reclaim: false, refresh: false };

    #[derive(Default)]
    struct Fake { told: Vec<Activity>, passes: u32 }

    impl Core for Fake {
        fn service(&mut self, _: u64, activity: Activity) -> io::Result<()> { self.told.push(activity); Ok(()) }
        fn pass(&mut self, _: u64, _: Option<&[SocketAddrV4]>, _: &mut dyn Share, _: &mut Counts) { self.passes += 1; }
    }

    /// Off by default; the setting's text is Ruling 1289 C5's, word for word.
    #[test]
    fn the_setting_is_off_until_the_player_turns_it_on() {
        assert!(!enabled());
        set(true);
        assert!(enabled());
        set(false);
        assert!(!enabled());
        assert_eq!(SETTING_TEXT, "Volunteering lets you carry another room's connection. Your device can see both network addresses and the timing and sizes of packets. It cannot read the room code or gameplay or access the keys that protect it.");
    }

    /// Setting off, no eligible screen or exit: no worker is opened and no pass runs.
    #[test]
    fn without_the_setting_or_an_eligible_screen_no_worker_runs() {
        for inputs in [Inputs { setting: false, ..ON }, Inputs { eligible: false, ..ON }, Inputs { exiting: true, ..ON }] {
            let mut volunteer = Volunteer::<Fake>::default();
            let mut opened = false;
            assert!(!volunteer.turn(inputs, 1, || { opened = true; Some(Fake::default()) }));
            assert!(!opened);
            volunteer.pass(1, None, &mut NoShare);
            assert!(!volunteer.running());
        }
        assert_eq!(activity(Inputs { setting: false, ..ON }), Activity::default());
    }

    /// On and eligible: the worker runs and may take new work; its pass runs after the turn.
    #[test]
    fn with_the_setting_on_an_eligible_screen_the_worker_runs() {
        let mut volunteer = Volunteer::<Fake>::default();
        assert!(volunteer.turn(Inputs { refresh: true, ..ON }, 1, || Some(Fake::default())));
        assert!(volunteer.running());
        assert_eq!(volunteer.core.as_ref().unwrap().told, [Activity { opted_in: true, allow_new: true, reclaim: false, refresh: true }]);
        volunteer.pass(2, None, &mut NoShare);
        assert_eq!(volunteer.core.as_ref().unwrap().passes, 1);
        assert_eq!(volunteer.counts.opened, 1);
    }

    /// The volunteer's own match: nothing new, the route it carries goes on; a reclaim is counted.
    #[test]
    fn the_own_match_takes_nothing_new() {
        let mut volunteer = Volunteer::<Fake>::default();
        assert!(volunteer.turn(ON, 1, || Some(Fake::default())));
        assert!(volunteer.turn(Inputs { own_match: true, reclaim: true, ..ON }, 2, || None));
        assert_eq!(volunteer.core.as_ref().unwrap().told[1], Activity { opted_in: true, allow_new: false, reclaim: true, refresh: false });
        assert_eq!(volunteer.counts.reclaims, 1);
    }

    /// Opt-out, exit or navigation out: the core is told in the same pass, the worker is
    /// dropped, and no later pass runs.
    #[test]
    fn opt_out_exit_or_navigation_out_stop_in_the_same_pass() {
        for stop in [Inputs { setting: false, ..ON }, Inputs { exiting: true, ..ON }, Inputs { eligible: false, ..ON }] {
            let mut volunteer = Volunteer::<Fake>::default();
            assert!(volunteer.turn(ON, 1, || Some(Fake::default())));
            assert!(!volunteer.turn(stop, 2, || panic!("never reopened in the stopping pass")));
            assert!(volunteer.core.is_none());
            volunteer.pass(3, None, &mut NoShare);
            assert_eq!(volunteer.activity, Activity::default());
        }
    }

    /// The core's stop answer is the opt-out activity, once.
    #[test]
    fn the_core_hears_the_opt_out_before_it_is_dropped() {
        struct Watch(std::rc::Rc<std::cell::RefCell<Vec<Activity>>>);
        impl Core for Watch {
            fn service(&mut self, _: u64, activity: Activity) -> io::Result<()> { self.0.borrow_mut().push(activity); Ok(()) }
            fn pass(&mut self, _: u64, _: Option<&[SocketAddrV4]>, _: &mut dyn Share, _: &mut Counts) {}
        }
        let told = std::rc::Rc::default();
        let mut volunteer = Volunteer::<Watch>::default();
        assert!(volunteer.turn(ON, 1, || Some(Watch(std::rc::Rc::clone(&told)))));
        assert!(!volunteer.turn(Inputs { setting: false, ..ON }, 2, || None));
        assert_eq!(told.borrow().last(), Some(&Activity::default()));
        assert_eq!(told.borrow().len(), 2);
    }

    /// A failed open is counted once and not tried on every pass; after a stop it is tried again.
    /// A core that fails its service is counted and stopped as on opt-out.
    #[test]
    fn a_failed_open_or_service_is_counted_and_never_retried_every_pass() {
        let mut volunteer = Volunteer::<Fake>::default();
        let mut tries = 0;
        for now in 1..5 { assert!(!volunteer.turn(ON, now, || { tries += 1; None })); }
        assert_eq!((tries, volunteer.counts.open_failed), (1, 1));
        assert!(!volunteer.turn(Inputs { eligible: false, ..ON }, 5, || None));
        assert!(volunteer.turn(ON, 6, || Some(Fake::default())));
        struct Failing;
        impl Core for Failing {
            fn service(&mut self, _: u64, activity: Activity) -> io::Result<()> { if activity.opted_in { Err(io::ErrorKind::Other.into()) } else { Ok(()) } }
            fn pass(&mut self, _: u64, _: Option<&[SocketAddrV4]>, _: &mut dyn Share, _: &mut Counts) { panic!("no pass after a failed service") }
        }
        let mut failing = Volunteer::<Failing>::default();
        assert!(!failing.turn(ON, 1, || Some(Failing)));
        failing.pass(1, None, &mut NoShare);
        assert_eq!(failing.counts.service_error, 1);
        assert!(!failing.running());
        let mut reopened = false;
        assert!(!failing.turn(ON, 2, || { reopened = true; Some(Failing) }));
        assert!(!reopened, "not reopened on the next pass, only after a stop");
    }

    /// What the engine was asked, and what it answers.
    #[derive(Default)]
    struct Script {
        nows: Vec<u64>,
        /// For an EDRA datagram: whether the route takes it and, if so, what it sends.
        route: Option<Option<(SocketAddrV4, Vec<u8>)>>,
        ingest: Option<Ingress>,
        ingested: Vec<Vec<u8>>,
        forwards: u32,
        fail_tick: bool,
        fail_seed: bool,
    }

    impl Engine for Script {
        fn service(&mut self, now: u64, _: Activity) -> io::Result<()> { self.nows.push(now); Ok(()) }
        fn forward(&mut self, _: &mut RelayForwarder, now: u64, _: SocketAddrV4, _: &[u8], send: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> Option<usize> {
            self.nows.push(now);
            self.forwards += 1;
            match self.route.clone()? {
                Some((to, bytes)) => send(to, &bytes).then_some(bytes.len()),
                None => Some(0),
            }
        }
        fn ingest(&mut self, _: SocketAddrV4, wire: &[u8]) -> Ingress { self.ingested.push(wire.to_vec()); self.ingest.unwrap_or(Ingress::Queued) }
        fn seed(&mut self, _: &[SocketAddrV4]) -> io::Result<()> { if self.fail_seed { Err(io::ErrorKind::Other.into()) } else { Ok(()) } }
        fn tick(&mut self, now: u64) -> io::Result<()> { self.nows.push(now); if self.fail_tick { Err(io::ErrorKind::Other.into()) } else { Ok(()) } }
        fn counts(&self) -> (u64, u64) { (3, 4) }
    }

    #[derive(Default)]
    struct Socket { inbound: std::collections::VecDeque<(SocketAddrV4, Vec<u8>)>, written: Vec<(SocketAddrV4, Vec<u8>)>, refuse: bool, fail_read: bool }

    impl Net for Socket {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
            if self.fail_read { return Err(io::ErrorKind::Other.into()); }
            let Some((from, bytes)) = self.inbound.pop_front() else { return Ok(None) };
            buffer[..bytes.len()].copy_from_slice(&bytes);
            Ok(Some((from, bytes.len())))
        }
        fn write(&mut self, to: SocketAddrV4, bytes: &[u8]) -> bool {
            if self.refuse { return false; }
            self.written.push((to, bytes.to_vec()));
            true
        }
    }

    fn live(script: Script, socket: Socket) -> Live<Script, Socket> { Live::new(script, socket, RelayForwarder::new([7; 16])) }

    struct Member { allow: bool, asked: u32, sent: u32 }

    impl Share for Member {
        fn outside(&mut self, forward: &mut dyn FnMut(&mut RelayForwarder, bool) -> bool) -> Option<bool> {
            self.asked += 1;
            let mut relay = RelayForwarder::new([9; 16]);
            let sent = forward(&mut relay, self.allow);
            self.sent += u32::from(sent);
            Some(sent)
        }
    }

    /// EDRA goes to the route first; what the route takes is sent on (outside a room on the
    /// worker's own forwarder, in a room on the member's); the rest and every other datagram go
    /// to the ingress. Each outcome is counted.
    #[test]
    fn route_datagrams_go_to_the_route_first_and_everything_else_to_the_ingress() {
        let mut socket = Socket::default();
        socket.inbound.push_back((GUEST, b"EDRA\x01 data".to_vec()));
        socket.inbound.push_back((GUEST, b"d1:ad2:id20:krpc".to_vec()));
        let script = Script { route: Some(Some((CREATOR, b"EDRA\x01 on".to_vec()))), ..Script::default() };
        let mut worker = live(script, socket);
        let mut counts = Counts::default();
        worker.pass(10, Some(&[CREATOR]), &mut NoShare, &mut counts);
        assert_eq!(worker.net.written, [(CREATOR, b"EDRA\x01 on".to_vec())]);
        assert_eq!(worker.engine.ingested, [b"d1:ad2:id20:krpc".to_vec()]);
        assert_eq!((counts.received, counts.forwarded, counts.forwarded_bytes, counts.shared, counts.ingested), (2, 1, 8, 0, 1));
        assert_eq!((counts.busy, counts.unused), (3, 4));
        // In a room: the member's forwarder carries it.
        worker.net.inbound.push_back((GUEST, b"EDRA\x01 data".to_vec()));
        let mut member = Member { allow: true, asked: 0, sent: 0 };
        worker.pass(11, None, &mut member, &mut counts);
        assert_eq!((member.asked, member.sent, counts.shared, counts.forwarded), (1, 1, 1, 2));
        // An EDRA datagram that is not the route's goes to the ingress.
        worker.engine.route = None;
        worker.net.inbound.push_back((GUEST, b"EDRA\x01 hello".to_vec()));
        worker.pass(12, None, &mut NoShare, &mut counts);
        assert_eq!(worker.engine.ingested.last().map(Vec::as_slice), Some(&b"EDRA\x01 hello"[..]));
        // A datagram the route consumes with nothing to send (a renewal).
        worker.engine.route = Some(None);
        worker.net.inbound.push_back((GUEST, b"EDRA\x01 renew".to_vec()));
        worker.pass(13, None, &mut NoShare, &mut counts);
        assert_eq!(counts.consumed, 1);
    }

    /// Ruling 1295 C: no place in the pass, nothing is sent and the datagram does not go on to
    /// the ingress; it is counted. A socket that does not write it is counted too, and so are a
    /// failed read, tick or seed and every ingress result.
    #[test]
    fn every_no_from_the_core_or_the_socket_is_counted() {
        let mut socket = Socket::default();
        socket.inbound.push_back((GUEST, b"EDRA\x01 data".to_vec()));
        let script = Script { route: Some(Some((CREATOR, b"EDRA\x01 on".to_vec()))), fail_tick: true, fail_seed: true, ..Script::default() };
        let mut worker = live(script, socket);
        let mut counts = Counts::default();
        let mut member = Member { allow: false, asked: 0, sent: 0 };
        worker.pass(10, Some(&[CREATOR]), &mut member, &mut counts);
        assert!(worker.net.written.is_empty() && worker.engine.ingested.is_empty());
        assert_eq!((counts.share_closed, counts.forwarded, counts.tick_error, counts.seed_error), (1, 0, 1, 1));
        worker.net.refuse = true;
        worker.net.inbound.push_back((GUEST, b"EDRA\x01 data".to_vec()));
        worker.pass(11, None, &mut NoShare, &mut counts);
        assert_eq!(counts.send_failed, 1);
        worker.engine.route = None;
        for (answer, wire) in [(Ingress::Consumed, b"EDVT\x01".to_vec()), (Ingress::NotMine, b"game".to_vec())] {
            worker.engine.ingest = Some(answer);
            worker.net.inbound.push_back((GUEST, wire));
            worker.pass(12, None, &mut NoShare, &mut counts);
        }
        assert_eq!((counts.ingest_dropped, counts.not_mine), (1, 1));
        worker.net.fail_read = true;
        worker.pass(13, None, &mut NoShare, &mut counts);
        assert_eq!(counts.read_error, 1);
        // One line for the change; none while nothing but the throughput moves; never a word
        // that reads as a refusal, no address.
        let mut was = Counts::default();
        let line = counts.line(&mut was).unwrap();
        assert!(line.starts_with("p2p volunteer ") && !line.contains("refus") && !line.contains("203.0") && !line.contains("198.51"));
        assert!(counts.line(&mut was).is_none());
    }

    /// The `now` one worker hands the core never goes back, also when the caller's does.
    #[test]
    fn the_core_never_sees_time_go_back() {
        let mut socket = Socket::default();
        socket.inbound.push_back((GUEST, b"EDRA\x01 data".to_vec()));
        let script = Script { route: Some(None), ..Script::default() };
        let mut worker = live(script, socket);
        let mut counts = Counts::default();
        worker.service(100, Activity { opted_in: true, ..Activity::default() }).unwrap();
        worker.pass(90, None, &mut NoShare, &mut counts);
        worker.service(95, Activity { opted_in: true, ..Activity::default() }).unwrap();
        assert!(worker.engine.nows.windows(2).all(|pair| pair[0] <= pair[1]), "{:?}", worker.engine.nows);
        assert_eq!(worker.engine.nows, [100, 100, 100, 100]);
    }

    /// One pass reads at most `READS_PER_PASS` datagrams; the rest stay for the next pass.
    #[test]
    fn one_pass_reads_a_bounded_number_of_datagrams() {
        let mut socket = Socket::default();
        for _ in 0..READS_PER_PASS + 5 { socket.inbound.push_back((GUEST, b"d1:a".to_vec())); }
        let mut worker = live(Script::default(), socket);
        let mut counts = Counts::default();
        worker.pass(1, None, &mut NoShare, &mut counts);
        assert_eq!(counts.received as usize, READS_PER_PASS);
        assert_eq!(worker.net.inbound.len(), 5);
    }
}
