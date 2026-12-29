//! 0.3.2 volunteering (CONTRACT-volunteer.md as corrected by Ruling 1281; Ruling 1283): a
//! player may carry another room's connection. Game-independent policy; the core's code-free
//! worker does the protocol, behind `Core`.
//!
//! - Its own setting, off by default (`SETTING_TEXT`).
//! - The code-free worker exists only while the setting is on and an eligible screen is up
//!   (one that already runs SSC's P2P). Opt-out, exit or navigation out stop it in the same
//!   pass: the core withdraws its targets and erases its keys, and it is dropped.
//! - Nothing new while the volunteer's own match runs; a route already carried may go on.
//! - Own gameplay first: `forward` runs after the member's own work on the pass, on the same
//!   forwarder (its 7-frame queue and its 32 KiB per 17 x 63 ms window).

use std::{io, net::SocketAddrV4, sync::atomic::{AtomicU8, Ordering::Relaxed}};

/// The setting's text, as the contract proposes it (line 48); the operator may reword it.
pub(crate) const SETTING_TEXT: &str = "Volunteering lets you carry another room\u{2019}s connection. Your device can see both network addresses and the timing and sizes of packets. It cannot read the room code or gameplay or access the keys that protect it.";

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
    /// A screen that already runs SSC's P2P is up.
    pub(crate) eligible: bool,
    /// The volunteer's own match runs.
    pub(crate) own_match: bool,
    /// The program or the visit ends.
    pub(crate) exiting: bool,
    /// A local blocked pair needs the forwarding place back.
    pub(crate) reclaim: bool,
    /// The existing 28 s publication refresh opportunity.
    pub(crate) refresh: bool,
}

/// The activity for this pass.
pub(crate) fn activity(inputs: Inputs) -> Activity {
    let opted_in = inputs.setting && inputs.eligible && !inputs.exiting;
    Activity { opted_in, allow_new: opted_in && !inputs.own_match, reclaim: opted_in && inputs.reclaim, refresh: opted_in && inputs.refresh }
}

/// The core's code-free worker, as SSC uses it.
pub(crate) trait Core {
    /// Apply this pass's activity; `opted_in == false` withdraws, erases and answers nothing.
    fn service(&mut self, now: u64, activity: Activity) -> io::Result<()>;
    /// A datagram from `from` for the outside route; whether the core took it.
    fn forward(&mut self, now: u64, from: SocketAddrV4, wire: &[u8], send: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> bool;
    /// Busy answers and tickets that never carried a visit, so far.
    fn counts(&self) -> (u64, u64);
}

/// The volunteer's worker, while it may exist.
pub(crate) struct Volunteer<C: Core> {
    core: Option<C>,
    activity: Activity,
}

impl<C: Core> Default for Volunteer<C> {
    fn default() -> Self { Self { core: None, activity: Activity::default() } }
}

impl<C: Core> Volunteer<C> {
    /// One pass: opens the worker with `open` when it may run, services it, and stops and
    /// drops it in the same pass when it may not. Whether a worker runs after the pass.
    pub(crate) fn turn(&mut self, inputs: Inputs, now: u64, open: impl FnOnce() -> Option<C>) -> bool {
        let activity = activity(inputs);
        if !activity.opted_in {
            // Opt-out, exit or navigation out: told once, then gone, in this pass.
            if let Some(mut core) = self.core.take() { let _ = core.service(now, activity); }
            self.activity = activity;
            return false;
        }
        if self.core.is_none() { self.core = open(); }
        let Some(core) = self.core.as_mut() else { return false };
        // A core that fails its pass is stopped as on opt-out.
        if core.service(now, activity).is_err() {
            if let Some(mut core) = self.core.take() { let _ = core.service(now, Activity::default()); }
            self.activity = Activity::default();
            return false;
        }
        self.activity = activity;
        true
    }

    /// After the pass's own gameplay: a datagram for the outside route. Never while stopped.
    pub(crate) fn forward(&mut self, now: u64, from: SocketAddrV4, wire: &[u8], send: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> bool {
        if !self.activity.opted_in { return false; }
        self.core.as_mut().is_some_and(|core| core.forward(now, from, wire, send))
    }

    /// Busy answers and unused tickets of the running worker.
    pub(crate) fn counts(&self) -> Option<(u64, u64)> { self.core.as_ref().map(Core::counts) }

    #[cfg(test)]
    fn running(&self) -> bool { self.core.is_some() && self.activity.opted_in }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[derive(Default)]
    struct Fake { told: Vec<Activity>, forwarded: u32 }

    impl Core for Fake {
        fn service(&mut self, _: u64, activity: Activity) -> io::Result<()> { self.told.push(activity); Ok(()) }
        fn forward(&mut self, _: u64, _: SocketAddrV4, _: &[u8], send: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> bool {
            self.forwarded += 1;
            send(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 1), b"EDRA")
        }
        fn counts(&self) -> (u64, u64) { (0, u64::from(self.forwarded)) }
    }

    const GUEST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 5_000);
    const ON: Inputs = Inputs { setting: true, eligible: true, own_match: false, exiting: false, reclaim: false, refresh: false };

    /// Off by default; the setting's text is the contract's.
    #[test]
    fn the_setting_is_off_until_the_player_turns_it_on() {
        assert!(!enabled());
        set(true);
        assert!(enabled());
        set(false);
        assert!(!enabled());
        assert!(SETTING_TEXT.starts_with("Volunteering lets you carry another room") && SETTING_TEXT.ends_with("keys that protect it."));
    }

    /// Setting off, or no eligible screen: no worker is opened, nothing is forwarded.
    #[test]
    fn without_the_setting_or_an_eligible_screen_no_worker_runs() {
        for inputs in [Inputs { setting: false, ..ON }, Inputs { eligible: false, ..ON }, Inputs { exiting: true, ..ON }] {
            let mut volunteer = Volunteer::<Fake>::default();
            let mut opened = false;
            assert!(!volunteer.turn(inputs, 1, || { opened = true; Some(Fake::default()) }));
            assert!(!opened);
            assert!(!volunteer.forward(1, GUEST, b"EDRA", &mut |_, _| true));
        }
        assert_eq!(activity(Inputs { setting: false, ..ON }), Activity::default());
    }

    /// On and eligible: the worker runs and may take new work; it forwards.
    #[test]
    fn with_the_setting_on_an_eligible_screen_the_worker_runs() {
        let mut volunteer = Volunteer::<Fake>::default();
        assert!(volunteer.turn(Inputs { refresh: true, ..ON }, 1, || Some(Fake::default())));
        assert!(volunteer.running());
        assert_eq!(volunteer.core.as_ref().unwrap().told, [Activity { opted_in: true, allow_new: true, reclaim: false, refresh: true }]);
        let mut sent = 0;
        assert!(volunteer.forward(2, GUEST, b"EDRA", &mut |_, _| { sent += 1; true }));
        assert_eq!(sent, 1);
        // The core's counts of busy answers and unused tickets are read through.
        assert_eq!(volunteer.counts(), Some((0, 1)));
    }

    /// The volunteer's own match: nothing new, the route it carries goes on.
    #[test]
    fn the_own_match_takes_nothing_new() {
        let mut volunteer = Volunteer::<Fake>::default();
        assert!(volunteer.turn(ON, 1, || Some(Fake::default())));
        assert!(volunteer.turn(Inputs { own_match: true, reclaim: true, ..ON }, 2, || None));
        assert_eq!(volunteer.core.as_ref().unwrap().told[1], Activity { opted_in: true, allow_new: false, reclaim: true, refresh: false });
        assert!(volunteer.forward(3, GUEST, b"EDRA", &mut |_, _| true));
    }

    /// Opt-out, exit or navigation out: the core is told in the same pass, the worker is
    /// dropped, and no later datagram is taken.
    #[test]
    fn opt_out_exit_or_navigation_out_stop_in_the_same_pass() {
        for stop in [Inputs { setting: false, ..ON }, Inputs { exiting: true, ..ON }, Inputs { eligible: false, ..ON }] {
            let mut volunteer = Volunteer::<Fake>::default();
            assert!(volunteer.turn(ON, 1, || Some(Fake::default())));
            let mut last = None;
            assert!(!volunteer.turn(stop, 2, || panic!("never reopened in the stopping pass")));
            assert!(volunteer.core.is_none());
            assert!(!volunteer.forward(3, GUEST, b"EDRA", &mut |_, _| { last = Some(()); true }));
            assert!(last.is_none());
            assert_eq!(volunteer.activity, Activity::default());
        }
    }

    /// The core's stop answer is the opt-out activity, once: a worker that was stopped is told
    /// `opted_in == false` before it goes.
    #[test]
    fn the_core_hears_the_opt_out_before_it_is_dropped() {
        struct Watch(std::rc::Rc<std::cell::RefCell<Vec<Activity>>>);
        impl Core for Watch {
            fn service(&mut self, _: u64, activity: Activity) -> io::Result<()> { self.0.borrow_mut().push(activity); Ok(()) }
            fn forward(&mut self, _: u64, _: SocketAddrV4, _: &[u8], _: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> bool { false }
            fn counts(&self) -> (u64, u64) { (0, 0) }
        }
        let told = std::rc::Rc::default();
        let mut volunteer = Volunteer::<Watch>::default();
        assert!(volunteer.turn(ON, 1, || Some(Watch(std::rc::Rc::clone(&told)))));
        assert!(!volunteer.turn(Inputs { setting: false, ..ON }, 2, || None));
        assert_eq!(told.borrow().last(), Some(&Activity::default()));
        assert_eq!(told.borrow().len(), 2);
    }
}
