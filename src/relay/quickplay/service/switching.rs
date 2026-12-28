//! One explicit Online switch, from the L3 edge through actual admission.
use crate::dashboard_layout::BannerMode;
use std::sync::atomic::{
    AtomicU64,
    Ordering::{AcqRel, Acquire, Release},
};

// Existing Online admission allowance on the monotonic 19.2 MHz Horizon clock.
const DEADLINE: u64 = 12 * 19_200_000;

// The render/input path can refuse a request even if the worker is paused
// holding its short state lock. A late admission must win this same CAS.
pub(crate) struct Deadline(AtomicU64);
const ACTIVE: u64 = 1 << 63;
const REFUSED: u64 = 1;
const STEP_SHIFT: u32 = 61;
const TICK_MASK: u64 = (1 << STEP_SHIFT) - 1;

#[derive(Clone, Copy)]
pub(crate) enum Step {
    Arm = 1,
    Park,
    Open,
}
impl Deadline {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }
    pub(crate) fn start(&self, now: u64) {
        self.0.store(ACTIVE | (now & TICK_MASK), Release);
    }
    pub(crate) fn refuse(&self) {
        self.0.store(REFUSED, Release);
    }
    fn current(&self, now: u64) -> u64 {
        let mut word = self.0.load(Acquire);
        loop {
            let elapsed = now.wrapping_sub(word) & TICK_MASK;
            // An older clock sample cannot expire a later request.
            if word & ACTIVE == 0 || !(DEADLINE..(1 << (STEP_SHIFT - 1))).contains(&elapsed) {
                return word;
            }
            match self.0.compare_exchange(word, REFUSED, AcqRel, Acquire) {
                Ok(_) => return REFUSED,
                // A racing operation on the same deadline can only advance three steps.
                Err(latest) => word = latest,
            }
        }
    }
    pub(crate) fn banner(&self, now: u64) -> Option<BannerMode> {
        match self.current(now) {
            0 => None,
            REFUSED => Some(BannerMode::Refused),
            _ => Some(BannerMode::Pending),
        }
    }
    /// Passive snapshot for address reads. A queued L3 already counts, even
    /// before the editor claims it or seals the old owner's transports.
    pub(crate) fn switching(&self) -> bool {
        self.0.load(Acquire) & ACTIVE != 0
    }

    pub(crate) fn allows_opening(&self, opening: u32, key: u32, now: impl FnOnce() -> u64) -> bool {
        opening == 0 || opening != key || !matches!(self.banner(now()), Some(BannerMode::Refused))
    }

    // An already-refused request cannot issue this operation, even if the editor
    // sampled the request before the deadline. Subsequent steps keep the original tick.
    fn commit(&self, now: u64, step: Step) -> bool {
        let old = self.current(now);
        let next = ACTIVE | ((step as u64) << STEP_SHIFT) | (old & TICK_MASK);
        old & ACTIVE != 0 && next > old && self.0.compare_exchange(old, next, AcqRel, Acquire).is_ok()
    }

    pub(crate) fn finish(&self, now: u64) -> bool {
        let word = self.current(now);
        word != REFUSED && self.0.compare_exchange(word, 0, AcqRel, Acquire).is_ok()
    }
}

/// How long a cause stays on the banner once Nintendo is back in charge: three
/// seconds on the 19.2 MHz clock, enough to read the longest 21-byte text.
pub(crate) const CAUSE_SHOWN: u64 = 3 * 19_200_000;

/// When the UI pass first painted the current cause with Nintendo back in
/// charge. 0 is not yet. The UI pass sets it once; a new cause clears it.
pub(crate) struct Restored(AtomicU64);

impl Restored {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// A cause was set or cleared: the next return to Nintendo shows it afresh.
    pub(crate) fn reset(&self) {
        self.0.store(0, Release);
    }

    /// UI pass, Nintendo in charge: the cause is still to be shown. One
    /// exchange that is never repeated; an older clock sample expires nothing.
    fn showing(&self, now: u64) -> bool {
        let now = now.max(1);
        let since = self.0.compare_exchange(0, now, AcqRel, Acquire).err().unwrap_or(now);
        now.saturating_sub(since) < CAUSE_SHOWN
    }
}

/// The owner a route needs when a switch fails after its old owner retired.
/// A retired owner cannot come back, so the service the route still names
/// gets a newer generation of its own: Nintendo generations follow the
/// request id, a private service uses the form generation.
pub(crate) fn successor(
    request: u32, form: u32, retired: super::BoundService,
) -> Option<super::BoundService> {
    let generation = if retired.service == super::ServiceId::Nintendo {
        request.checked_add(1)?
    } else {
        form
    };
    let generation = std::num::NonZeroU32::new(generation)?;
    (generation > retired.generation)
        .then_some(super::BoundService { service: retired.service, generation })
}

/// Why a switch, or the open after it, did not finish. The banner names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Cause {
    NoAccount = 1, LoginFailed, Unreachable, SignInBusy, AccountStorage, SignInUnavailable,
    NoTicket, NotSetUp, SaveMissing, SaveInvalid, OpenFailed, SaveRestoring, EdenNso, Records,
    ServiceClosed, OnlineClosing, Unavailable, Ownership, Busy, LeftMain, StillOpen,
    TimedOut, ParkTimedOut, OpenTimedOut, Resume, ModsDiffer, PandoNotSetUp, Redirected,
    PandoUnreachable, PandoOpenFailed, PandoNoAccount,
}

impl Cause {
    pub(crate) const ALL: [Cause; 31] = [
        Cause::NoAccount, Cause::LoginFailed, Cause::Unreachable, Cause::SignInBusy,
        Cause::AccountStorage, Cause::SignInUnavailable, Cause::NoTicket, Cause::NotSetUp,
        Cause::SaveMissing, Cause::SaveInvalid, Cause::OpenFailed, Cause::SaveRestoring,
        Cause::EdenNso, Cause::Records, Cause::ServiceClosed, Cause::OnlineClosing,
        Cause::Unavailable, Cause::Ownership, Cause::Busy, Cause::LeftMain, Cause::StillOpen,
        Cause::TimedOut, Cause::ParkTimedOut, Cause::OpenTimedOut, Cause::Resume,
        Cause::ModsDiffer, Cause::PandoNotSetUp, Cause::Redirected, Cause::PandoUnreachable,
        Cause::PandoOpenFailed, Cause::PandoNoAccount,
    ];
    /// Longest banner text of a cause, in bytes.
    #[cfg(test)]
    pub(crate) const MAX_LABEL: usize = 21;

    fn resume_prompt(enabled: bool) -> &'static str {
        if enabled { "Closing: L3 / GC X+Y" } else { "Closing: press L3" }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Cause::NoAccount => "No OpenSmash account",
            Cause::LoginFailed => "Login failed",
            Cause::Unreachable => "OpenSmash unreachable",
            Cause::SignInBusy => "Sign-in busy, retry",
            Cause::AccountStorage => "Account read failed",
            Cause::SignInUnavailable => "Sign-in unavailable", // restriction: REGIONAL-QUICKPLAY
            Cause::NoTicket => "No lobby ticket",
            Cause::NotSetUp => "OpenSmash not set up",
            Cause::SaveMissing => "Private save missing",
            Cause::SaveInvalid => "Private save invalid",
            Cause::OpenFailed => "OpenSmash open failed",
            Cause::SaveRestoring => "Save still restoring",
            Cause::EdenNso => "Eden NSO unavailable", // restriction: INTERNAL-ONLINE
            Cause::Records => "Records not verified",
            Cause::ServiceClosed => "OpenSmash closed",
            Cause::OnlineClosing => "Online still closing",
            Cause::Unavailable => "OpenSmash unavailable", // restriction: INTERNAL-ONLINE
            Cause::Ownership => "Online state unclear",
            Cause::Busy => "Switch busy, retry",
            Cause::LeftMain => "Left the main menu",
            Cause::StillOpen => "Online still open",
            Cause::TimedOut => "Switch timed out",
            Cause::ParkTimedOut => "Online did not close",
            Cause::OpenTimedOut => "OpenSmash timed out",
            Cause::Resume => Self::resume_prompt(super::gc_switch()),
            // The server's own reason for refusing the admission (reply reason 6).
            Cause::ModsDiffer => "Mods don't match",
            // Pando stage P1: the emulator's redirect is not seen (or this is a console).
            Cause::PandoNotSetUp => crate::relay::quickplay::pando::text::NOT_SET_UP,
            // Pando stage P1: the emulator sends the retail path to Pando; Nintendo stays closed.
            Cause::Redirected => crate::relay::quickplay::pando::text::REDIRECTED,
            // Pando visit: the routes were not found inside Pando, or its account jobs failed.
            Cause::PandoUnreachable => crate::relay::quickplay::pando::text::UNREACHABLE,
            // Pando visit: the private save or the visit's publication did not open.
            Cause::PandoOpenFailed => crate::relay::quickplay::pando::text::OPEN_FAILED,
            // The Pando row passed through: no saved (or this-boot) Pando session.
            Cause::PandoNoAccount => crate::relay::quickplay::pando::text::NO_ACCOUNT,
        }
    }

    /// A refused deadline stays latched until the next L3. While a returning
    /// save still needs that L3, show the recovery action over the old cause.
    pub(crate) fn refused_banner(cause: Option<Self>, name: Option<&'static str>, resume: bool) -> BannerMode {
        let reason = if resume { Some(Self::Resume) } else { cause };
        reason.map_or(BannerMode::Refused, |c| c.banner(name))
    }

    /// What Nintendo's row paints for the redirect check while no private visit owns it: a seen
    /// redirect names it. A check without a definite answer (Ruling 1061 B a) is no failed
    /// switch and no redirect: the row paints nothing, unless a switch failed, when the text
    /// stays. None leaves the row to the rest of `banner_mode`. `failed_switch` is the cause of
    /// the last failed switch; `turned_away` is a press of Online that this check turned away.
    pub(crate) fn nintendo_check_banner(redirect_active: bool, retail_open: bool, failed_switch: Option<Self>, turned_away: bool) -> Option<BannerMode> {
        if redirect_active { return Some(Cause::Redirected.banner(None)); }
        if retail_open { return None; }
        Some(if failed_switch.is_some() || turned_away { Cause::Ownership.banner(None) } else { BannerMode::Nintendo })
    }

    /// Nintendo is in charge again and no switch is pending or latched. The
    /// cause of the failed switch is shown for `CAUSE_SHOWN` from the first
    /// paint of that state; then, and with no cause, nothing is painted. The cause
    /// itself is kept: the next L3 and `ssc.net/1` still read it.
    pub(crate) fn restored_banner(
        cause: Option<Self>, name: Option<&'static str>, restored: &Restored, now: u64,
    ) -> BannerMode {
        match cause {
            Some(cause) if restored.showing(now) => cause.banner(name),
            _ => BannerMode::Nintendo,
        }
    }

    /// The text around "OpenSmash" in the labels that name the service.
    pub(crate) fn around_name(self) -> Option<(&'static str, &'static str)> {
        match self {
            Cause::NoAccount => Some(("No ", " account")),
            Cause::Unreachable => Some(("", " unreachable")),
            Cause::NotSetUp => Some(("", " not set up")),
            Cause::OpenFailed => Some(("", " open failed")),
            Cause::ServiceClosed => Some(("", " closed")),
            Cause::Unavailable => Some(("", " unavailable")), // restriction: INTERNAL-ONLINE
            Cause::OpenTimedOut => Some(("", " timed out")),
            _ => None,
        }
    }

    /// The banner for this cause. `name` is the token of the file-defined
    /// service it happened on; a built-in service keeps the fixed label.
    pub(crate) fn banner(self, name: Option<&'static str>) -> BannerMode {
        match (name, self.around_name()) {
            (Some(name), Some((before, after))) => BannerMode::Named { before, name, after },
            _ => BannerMode::Cause(self.label()),
        }
    }

    pub(crate) fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|cause| *cause as u8 == code)
    }

    /// One byte for the cause and the file row it happened on. The cause is
    /// the low five bits; the high three are the file row plus one, 0 for none.
    pub(crate) fn pack(self, file_row: Option<usize>) -> u8 {
        self as u8 | Self::row_bits(file_row)
    }
    pub(crate) fn row_bits(file_row: Option<usize>) -> u8 {
        file_row.filter(|row| *row < 7).map_or(0, |row| (row as u8 + 1) << 5)
    }
    pub(crate) fn unpack(byte: u8) -> (Option<Self>, Option<usize>) {
        (Self::from_code(byte & 0x1f), (byte >> 5).checked_sub(1).map(usize::from))
    }

    /// The cause behind a status text of the editor. A text that is not
    /// listed has no known cause and leaves the banner on "Switch failed".
    pub(crate) fn of(status: &str) -> Option<Self> {
        STATUS.iter().find(|(text, _)| *text == status).map(|(_, cause)| *cause)
    }

    /// The sign-in job ended without a grant. A dropped connection or no
    /// answer is the server; everything else is the login.
    pub(crate) fn of_sign_in(error: Option<std::io::ErrorKind>) -> Self {
        use std::io::ErrorKind::*;
        match error {
            Some(TimedOut | ConnectionRefused | ConnectionReset | ConnectionAborted | NotConnected
                | NetworkUnreachable | HostUnreachable | NetworkDown
                | AddrNotAvailable | BrokenPipe | UnexpectedEof | WouldBlock) => Cause::Unreachable,
            _ => Cause::LoginFailed,
        }
    }

    /// The switch limit ran out in this phase.
    pub(crate) fn of_expiry(phase: Phase) -> Option<Self> {
        match phase {
            Phase::Queued => Some(Cause::TimedOut),
            Phase::Working => Some(Cause::ParkTimedOut),
            Phase::Opening(_) => Some(Cause::OpenTimedOut),
            Phase::Idle | Phase::Refused => None,
        }
    }
}

/// Status texts whose cause is known, with the cause the banner shows. A
/// text that is a refusal under docs/RESTRICTIONS.md cites the same entry as
/// the place that reports it.
const _: () = assert!(Cause::ALL.len() < 32);
pub(crate) const STATUS: [(&str, Cause); 33] = [
    (crate::relay::quickplay::pando::text::NOT_ACTIVE, Cause::PandoNotSetUp),
    (crate::relay::quickplay::pando::text::SIGN_IN_FIRST, Cause::PandoNoAccount),
    (crate::relay::quickplay::pando::text::UNREACHABLE, Cause::PandoUnreachable),
    (crate::relay::quickplay::pando::text::OPEN_FAILED, Cause::PandoOpenFailed),
    ("Private save not set up for this service", Cause::NotSetUp),
    ("Sign in from Account first", Cause::NoAccount),
    ("Sign in first", Cause::LoginFailed),
    ("Sign-in ended", Cause::LoginFailed),
    ("Applet already active", Cause::SignInBusy),
    ("Another OpenSmash visit is active", Cause::SignInBusy),
    ("Official lobby already active", Cause::SignInBusy),
    ("Account storage error", Cause::AccountStorage),
    ("Random source unavailable", Cause::SignInUnavailable), // restriction: REGIONAL-QUICKPLAY
    ("Sign-in job failed", Cause::SignInUnavailable),
    ("Account unavailable", Cause::SignInUnavailable), // restriction: REGIONAL-QUICKPLAY
    ("Clock unavailable", Cause::SignInUnavailable), // restriction: REGIONAL-QUICKPLAY
    ("Valid lobby ticket required", Cause::NoTicket),
    ("OpenSmash installation unavailable", Cause::NotSetUp), // restriction: REGIONAL-QUICKPLAY
    ("Private save or OpenSmash configuration missing", Cause::SaveMissing),
    ("Private save or OpenSmash configuration failed validation", Cause::SaveInvalid),
    ("Unable to open private save and OpenSmash service", Cause::OpenFailed),
    ("Previous private save has not retired", Cause::SaveRestoring),
    ("Eden NSO companion or private save unavailable", Cause::EdenNso), // restriction: INTERNAL-ONLINE
    ("Private online records could not be verified", Cause::Records),
    ("OpenSmash Online closed", Cause::ServiceClosed),
    ("Previous Online visit has not retired", Cause::OnlineClosing),
    ("Private Online unavailable", Cause::Unavailable), // restriction: INTERNAL-ONLINE
    ("Online transport ownership unknown", Cause::Ownership),
    ("Online socket ownership unknown", Cause::Ownership),
    ("Native Online retirement unavailable", Cause::Busy), // restriction: INTERNAL-ONLINE
    ("Online menu changed", Cause::LeftMain),
    ("Previous Online visit is still open", Cause::StillOpen),
    (crate::relay::official::MOD_MISMATCH, Cause::ModsDiffer),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Idle,
    Queued,
    Working,
    Opening(u32),
    Refused,
}

pub(crate) struct Request {
    id: u32,
    form: u32,
    pub(crate) phase: Phase,
    // The open whose limit ran out last; cleared by the next request.
    expired_open: u32,
    // An automatic return puts Nintendo back in charge, but the next L3
    // continues past the failed row. Never use this for transport ownership.
    pub(crate) after_fallback: Option<super::ServiceId>,
    // A private row passed through for want of a session: its notice is shown for
    // `CAUSE_SHOWN`, then the cycle moves on by itself at this tick (no press).
    auto_at: Option<u64>,
    // `after_fallback` names a passed-through row: the next switch (automatic or a press)
    // continues after it from any row, and ends on Nintendo after the last one.
    passed: bool,
}

impl Request {
    pub(crate) const fn new() -> Self {
        Self { id: 0, form: 0, phase: Phase::Idle, expired_open: 0, after_fallback: None, auto_at: None, passed: false }
    }

    pub(crate) fn start(&mut self, form: u32, tick: u64, clock: &Deadline) -> Option<u32> {
        if !matches!(self.phase, Phase::Idle | Phase::Refused) {
            return None;
        }
        self.id = self.id.wrapping_add(1).max(1);
        self.form = form;
        self.expired_open = 0;
        // A press during a pass-through notice moves on at once.
        self.auto_at = None;
        clock.start(tick);
        self.phase = Phase::Queued;
        Some(self.id)
    }

    pub(crate) fn claim(&mut self, id: u32, form: u32) -> bool {
        if self.id != id || self.form != form || self.phase != Phase::Queued {
            return false;
        }
        self.phase = Phase::Working;
        true
    }

    /// Consume the previous attempt once. If that row disappeared or was
    /// last, start again from Nintendo, which is already selected.
    pub(crate) fn next_service(&mut self, from: super::ServiceId, enabled: super::EnabledServices) -> super::ServiceId {
        use super::ServiceId::Nintendo;
        let passed = std::mem::take(&mut self.passed);
        if let Some(failed) = self.after_fallback.take().filter(|_| from == Nintendo || passed) {
            let next = enabled.next(failed);
            // Moving on after the last passed-through private row ends the cycle on Nintendo.
            if next != Nintendo || passed { return next; }
        }
        enabled.next(from)
    }

    /// The row the switch reached cannot open (no usable session, or an inconclusive check):
    /// nothing is armed and Online does not open there. Its notice is shown (the caller
    /// refuses with that row's usual text) and, `CAUSE_SHOWN` later, the cycle moves on to
    /// the next row by itself. Ends on Nintendo, which is never passed through.
    pub(crate) fn pass_through(&mut self, row: super::ServiceId, tick: u64) {
        if row == super::ServiceId::Nintendo { return; }
        self.after_fallback = Some(row);
        self.passed = true;
        self.auto_at = Some(tick.saturating_add(CAUSE_SHOWN));
    }

    /// UI pass: true once, when a pass-through notice has been shown long enough and no
    /// other request has started since. The caller then starts the next switch with
    /// `start_auto`. Never waits.
    pub(crate) fn auto_due(&self, tick: u64) -> bool {
        self.phase == Phase::Refused && self.auto_at.is_some_and(|at| tick >= at)
    }

    /// The automatic move: the same request a press makes, only once it is due.
    pub(crate) fn start_auto(&mut self, form: u32, tick: u64, clock: &Deadline) -> Option<u32> {
        if !self.auto_due(tick) { return None; }
        self.start(form, tick, clock)
    }

    pub(crate) fn working(&self, id: u32) -> bool {
        self.id == id && self.phase == Phase::Working
    }

    pub(crate) fn commit(&self, id: u32, step: Step, now: u64, clock: &Deadline) -> bool {
        self.working(id) && clock.commit(now, step)
    }

    pub(crate) fn arm(&self, id: u32, tick: u64, clock: &Deadline,
        target: super::ServiceId, sticky: &std::sync::atomic::AtomicBool,
        retirement_ready: impl FnOnce() -> bool) -> Result<(), &'static str> {
        if !self.commit(id, Step::Arm, tick, clock) { return Err("Online switch closed"); }
        // restriction: INTERNAL-ONLINE
        if !retirement_ready() { return Err("Native Online retirement unavailable"); }
        if target != super::ServiceId::Nintendo { sticky.store(true, Release); }
        Ok(())
    }

    pub(crate) fn refuse(&mut self, id: u32, clock: &Deadline) -> bool {
        if self.id != id || self.phase == Phase::Idle {
            return false;
        }
        self.phase = Phase::Refused;
        clock.refuse();
        true
    }

    pub(crate) fn failed_open(&mut self, generation: u32, direct: bool, clock: &Deadline) -> bool {
        if self.phase != Phase::Opening(generation) && !(direct && self.phase == Phase::Idle) {
            return false;
        }
        self.phase = Phase::Refused;
        clock.refuse();
        true
    }

    /// The open of `generation` failed after the switch moved the route to a
    /// private service. Take the request again under a new id, already
    /// Working, for the return to Nintendo. The open whose limit just ran out
    /// is accepted too; a later request of the player wins over it.
    pub(crate) fn fall_back(&mut self, generation: u32, cause: Cause, tick: u64, clock: &Deadline) -> Option<u32> {
        let late = self.phase == Phase::Refused && generation != 0 && self.expired_open == generation;
        // Expiry itself revokes the selection. An Entry still waiting for
        // its save then reports a generic close. Keep the timeout and route.
        if late && cause == Cause::ServiceClosed { return None; }
        if self.phase != Phase::Opening(generation) && !late {
            return None;
        }
        self.expired_open = 0;
        self.id = self.id.wrapping_add(1).max(1);
        clock.start(tick);
        self.phase = Phase::Working;
        Some(self.id)
    }

    pub(crate) fn admit(&mut self, generation: u32, tick: u64, clock: &Deadline) -> bool {
        if self.phase != Phase::Opening(generation) && self.phase != Phase::Idle {
            return false;
        }
        if !clock.finish(tick) {
            return false;
        }
        self.phase = Phase::Idle;
        true
    }

    pub(crate) fn expire(&mut self, tick: u64, clock: &Deadline) -> Option<(u32, Phase)> {
        if matches!(self.phase, Phase::Idle | Phase::Refused)
            || !matches!(clock.banner(tick), Some(BannerMode::Refused))
        {
            return None;
        }
        let old = self.phase;
        if let Phase::Opening(generation) = old { self.expired_open = generation; }
        self.phase = Phase::Refused;
        Some((self.id, old))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ruling 1061 B (a): Nintendo's row shows no banner for a check that is only
    /// inconclusive when no switch failed; the text stays when one did, and a seen redirect is
    /// still named. A check that found the row open leaves it to the rest of `banner_mode`.
    #[test]
    fn an_inconclusive_check_paints_nothing_on_nintendos_row_unless_a_switch_failed() {
        let label = |mode: Option<BannerMode>| mode.map(|mode| mode.label());
        assert_eq!(label(Cause::nintendo_check_banner(false, false, None, false)), Some(BannerMode::Nintendo.label()), "inconclusive, no failed switch");
        assert_eq!(label(Cause::nintendo_check_banner(false, false, Some(Cause::Unavailable), false)), Some(Cause::Ownership.banner(None).label()), "a failed switch keeps the text");
        assert_eq!(label(Cause::nintendo_check_banner(true, false, None, false)), Some(Cause::Redirected.banner(None).label()), "a seen redirect");
        assert_eq!(label(Cause::nintendo_check_banner(true, false, Some(Cause::Busy), false)), Some(Cause::Redirected.banner(None).label()));
        assert_eq!(label(Cause::nintendo_check_banner(false, true, None, false)), None, "open: as before");
        assert_eq!(label(Cause::nintendo_check_banner(false, true, Some(Cause::Busy), false)), None);
        assert_eq!(Cause::Ownership.label(), "Online state unclear");
    }

    /// Ruling 1062 C4: an idle row paints nothing, but a press of Online that this check turned
    /// away still shows the existing text: no silent refusal, no new wording.
    #[test]
    fn a_press_of_online_turned_away_by_the_check_still_shows_the_text() {
        let label = |mode: Option<BannerMode>| mode.map(|mode| mode.label());
        let unclear = Some(Cause::Ownership.banner(None).label());
        assert_eq!(label(Cause::nintendo_check_banner(false, false, None, false)), Some(BannerMode::Nintendo.label()), "idle");
        assert_eq!(label(Cause::nintendo_check_banner(false, false, None, true)), unclear, "turned away");
        assert_eq!(label(Cause::nintendo_check_banner(false, false, Some(Cause::Busy), true)), unclear);
        // Once the check is definite the press is no longer this check's refusal.
        assert_eq!(label(Cause::nintendo_check_banner(false, true, None, true)), None);
        assert_eq!(label(Cause::nintendo_check_banner(true, false, None, true)), Some(Cause::Redirected.banner(None).label()));
    }
    use crate::relay::quickplay::{
        developer,
        service::{BoundService, ServiceId},
    };

    #[test]
    fn only_a_qualified_private_switch_activates_the_fence() {
        use std::sync::atomic::AtomicBool;
        for (target, retirement_ready) in [(ServiceId::Nintendo, true),
            (ServiceId::Internal, false), (ServiceId::Internal, true)] {
            let mut request = Request::new();
            let clock = Deadline::new();
            let sticky = AtomicBool::new(false);
            let id = request.start(7, 100, &clock).unwrap();
            assert!(request.arm(id, 101, &clock, target, &sticky, || panic!("unclaimed")).is_err());
            assert!(request.claim(id, 7));
            assert_eq!(request.arm(id, 102, &clock, target, &sticky, || retirement_ready).is_ok(), retirement_ready);
            assert_eq!(sticky.load(Acquire), retirement_ready && target != ServiceId::Nintendo);
        }
    }

    #[test]
    fn every_cause_has_a_short_banner_text_of_its_own() {
        let mut seen = std::collections::BTreeSet::new();
        for (index, cause) in Cause::ALL.into_iter().enumerate() {
            assert_eq!(cause as usize, index + 1);
            assert_eq!(Cause::from_code(cause as u8), Some(cause));
            let label = cause.label();
            assert!(!label.is_empty() && label.len() <= Cause::MAX_LABEL && label.is_ascii(), "{label}");
            assert!(label != BannerMode::Refused.label() && seen.insert(label), "{label}");
        }
        assert_eq!(Cause::from_code(0), None);
        assert_eq!(Cause::from_code(Cause::ALL.len() as u8 + 1), None);
        assert_eq!(Cause::NoAccount.label(), "No OpenSmash account");
        assert_eq!(Cause::LoginFailed.label(), "Login failed");
        assert_eq!(Cause::Unreachable.label(), "OpenSmash unreachable");
    }

    #[test]
    fn each_listed_status_text_is_one_the_runtime_still_uses() {
        // The runtime is Switch-only, so pin its texts by reading its sources.
        let sources = [
            include_str!("../../../runtime/editor.rs"),
            include_str!("../../../runtime/quickplay/switch.rs"),
            include_str!("../../../runtime/quickplay/park.rs"),
            include_str!("../../../runtime/https_probe/trial.rs"),
            include_str!("../../../runtime/https_probe/regional.rs"),
            // The server's refusal text is defined beside its reason byte.
            include_str!("../../official.rs"),
            // Pando's texts are kept in one place; the runtime names them by constant.
            include_str!("../pando.rs"),
        ];
        // The one text that comes from this file.
        let (clock, mut request, sticky) = (Deadline::new(), Request::new(), std::sync::atomic::AtomicBool::new(false));
        let id = request.start(7, 100, &clock).unwrap();
        assert!(request.claim(id, 7));
        let arm = request.arm(id, 101, &clock, ServiceId::Nintendo, &sticky, || false).unwrap_err();
        assert_eq!(Cause::of(arm), Some(Cause::Busy));
        for (index, (status, cause)) in STATUS.iter().enumerate() {
            let quoted = format!("\"{status}\"");
            assert!(*status == arm || sources.iter().any(|source| source.contains(&quoted)), "{status}");
            assert_eq!(Cause::of(status), Some(*cause));
            assert!(STATUS[..index].iter().all(|(earlier, _)| earlier != status), "{status}");
        }
        // Unknown, superseded and closed requests keep "Switch failed".
        for status in ["Online switch closed", "Quickplay selection closed", "Online selection closed", ""] {
            assert_eq!(Cause::of(status), None);
        }
    }

    #[test]
    fn a_sign_in_that_ends_names_the_login_or_the_server() {
        use std::io::ErrorKind;
        for kind in [ErrorKind::PermissionDenied, ErrorKind::InvalidData, ErrorKind::Interrupted, ErrorKind::Other] {
            assert_eq!(Cause::of_sign_in(Some(kind)), Cause::LoginFailed, "{kind:?}");
        }
        assert_eq!(Cause::of_sign_in(None), Cause::LoginFailed);
        for kind in [ErrorKind::TimedOut, ErrorKind::ConnectionRefused, ErrorKind::ConnectionReset,
                     ErrorKind::NetworkUnreachable, ErrorKind::HostUnreachable, ErrorKind::NetworkDown,
                     ErrorKind::NotConnected, ErrorKind::AddrNotAvailable, ErrorKind::UnexpectedEof] {
            assert_eq!(Cause::of_sign_in(Some(kind)), Cause::Unreachable, "{kind:?}");
        }
        assert_eq!(Cause::of_expiry(Phase::Queued), Some(Cause::TimedOut));
        assert_eq!(Cause::of_expiry(Phase::Working), Some(Cause::ParkTimedOut));
        assert_eq!(Cause::of_expiry(Phase::Opening(4)), Some(Cause::OpenTimedOut));
        assert_eq!(Cause::of_expiry(Phase::Refused), None);
    }

    #[test]
    fn a_park_timeout_shows_the_l3_prompt_only_while_resume_is_possible() {
        let (clock, mut request) = (Deadline::new(), Request::new());
        let id = request.start(7, 100, &clock).unwrap();
        assert!(request.claim(id, 7));
        assert!(request.commit(id, Step::Arm, 101, &clock));
        assert!(request.commit(id, Step::Park, 102, &clock));
        let (_, old) = request.expire(100 + DEADLINE, &clock).unwrap();
        assert!(matches!(clock.banner(101 + DEADLINE), Some(BannerMode::Refused)));
        let cause = Cause::of_expiry(old);
        assert_eq!(Cause::refused_banner(cause, None, true).label(), Cause::Resume.label());
        assert_eq!(Cause::refused_banner(cause, None, false).label(), Cause::ParkTimedOut.label());
        assert_eq!(Cause::refused_banner(None, None, false).label(), BannerMode::Refused.label());
        // The prompt names both ways to switch (L3; a GameCube controller's X + Y) and fits.
        assert_eq!(Cause::Resume.label(), "Closing: L3 / GC X+Y");
        for (enabled, expected) in [(true, "Closing: L3 / GC X+Y"), (false, "Closing: press L3")] {
            let label = Cause::resume_prompt(enabled);
            assert_eq!(label, expected);
            assert!(label.len() <= crate::dashboard_layout::BANNER_BYTES);
        }
        // The prompt and a cause that names no service are the same on a file row.
        let mut buffer = [0; crate::dashboard_layout::BANNER_BYTES];
        assert_eq!(Cause::refused_banner(cause, Some("lab"), true).text(&mut buffer), Cause::Resume.label());
        assert_eq!(Cause::refused_banner(cause, Some("lab"), false).text(&mut buffer), Cause::ParkTimedOut.label());
        assert_eq!(Cause::refused_banner(None, Some("lab"), false).text(&mut buffer), BannerMode::Refused.label());
    }

    #[test]
    fn a_cause_is_shown_for_three_seconds_once_nintendo_is_back_then_the_banner_is_nintendos() {
        let mut buffer = [0; crate::dashboard_layout::BANNER_BYTES];
        assert_eq!(CAUSE_SHOWN, 3 * 19_200_000);
        // The first paint with Nintendo restored may come long after the cause was set.
        let first = 5_000_000_000;
        for cause in Cause::ALL {
            for name in [None, Some("lab")] {
                let restored = Restored::new();
                let expected = cause.banner(name).text(&mut buffer).to_owned();
                for now in [first, first + 1, first + CAUSE_SHOWN - 1] {
                    let shown = Cause::restored_banner(Some(cause), name, &restored, now);
                    assert!(!matches!(shown, BannerMode::Nintendo), "{cause:?} {now}");
                    assert_eq!(shown.text(&mut buffer), expected, "{cause:?} {now}");
                }
                // From three seconds on, and for good: Nintendo's own banner, no cause text.
                for now in [first + CAUSE_SHOWN, first + CAUSE_SHOWN + 1, first + 400 * CAUSE_SHOWN] {
                    let shown = Cause::restored_banner(Some(cause), name, &restored, now);
                    assert!(matches!(shown, BannerMode::Nintendo), "{cause:?} {now}");
                }
            }
        }
        assert_eq!(Cause::restored_banner(Some(Cause::NoAccount), None, &Restored::new(), 9).text(&mut buffer),
            "No OpenSmash account");
    }

    #[test]
    fn the_display_time_starts_at_the_first_paint_and_again_for_the_next_cause() {
        let restored = Restored::new();
        let shows = |now| !matches!(
            Cause::restored_banner(Some(Cause::NoAccount), None, &restored, now), BannerMode::Nintendo);
        // No cause paints Nintendo and does not start the time.
        assert!(matches!(Cause::restored_banner(None, None, &restored, 100), BannerMode::Nintendo));
        assert!(shows(50 * CAUSE_SHOWN));
        // A second UI thread with an older clock sample expires nothing.
        assert!(shows(100));
        assert!(shows(51 * CAUSE_SHOWN - 1));
        assert!(!shows(51 * CAUSE_SHOWN));
        // Later paints do not restart it.
        assert!(!shows(80 * CAUSE_SHOWN));
        // The next L3, an admission or an Online entry clears the cause; a new
        // cause is then shown for its own three seconds.
        restored.reset();
        assert!(matches!(Cause::restored_banner(None, None, &restored, 81 * CAUSE_SHOWN), BannerMode::Nintendo));
        assert!(shows(90 * CAUSE_SHOWN));
        assert!(!shows(91 * CAUSE_SHOWN));
        // Tick zero is a valid first paint.
        let boot = Restored::new();
        assert!(!matches!(Cause::restored_banner(Some(Cause::Busy), None, &boot, 0), BannerMode::Nintendo));
        assert!(matches!(Cause::restored_banner(Some(Cause::Busy), None, &boot, CAUSE_SHOWN + 1), BannerMode::Nintendo));
    }

    #[test]
    fn the_display_time_changes_no_latched_refusal_and_no_cycle_order() {
        use ServiceId::{Internal, Nintendo, OpenSmash};
        let mut buffer = [0; crate::dashboard_layout::BANNER_BYTES];
        // The open on the mock row failed and the request came back for the return.
        let (clock, mut request) = (Deadline::new(), Request::new());
        let id = request.start(7, 100, &clock).unwrap();
        assert!(request.claim(id, 7));
        assert!(request.commit(id, Step::Arm, 101, &clock));
        assert!(request.commit(id, Step::Park, 102, &clock));
        assert!(request.commit(id, Step::Open, 103, &clock));
        request.phase = Phase::Opening(7);
        let back = request.fall_back(7, Cause::NoAccount, 200, &clock).unwrap();
        assert!(matches!(clock.banner(201), Some(BannerMode::Pending)));
        request.after_fallback = Some(Internal);
        assert!(request.working(back) && clock.finish(300));
        request.phase = Phase::Idle;
        assert!(clock.banner(301).is_none());
        // Nintendo restored: text, then Nintendo's banner.
        let restored = Restored::new();
        let cause = Some(Cause::NoAccount);
        assert_eq!(Cause::restored_banner(cause, None, &restored, 400).text(&mut buffer), "No OpenSmash account");
        assert!(matches!(Cause::restored_banner(cause, None, &restored, 400 + CAUSE_SHOWN), BannerMode::Nintendo));
        // The expiry took nothing from the request: the next L3 still goes past the failed row.
        assert_eq!(request.after_fallback, Some(Internal));
        let enabled = crate::relay::quickplay::service::EnabledServices::read(&b"opensmash-mock\n"[..]);
        assert_eq!(request.next_service(Nintendo, enabled), OpenSmash);
        // A latched refusal is not timed: it names its cause until the next L3.
        let (clock, mut request) = (Deadline::new(), Request::new());
        let id = request.start(7, 100, &clock).unwrap();
        assert!(request.refuse(id, &clock));
        for now in [101, 101 + CAUSE_SHOWN, 101 + 400 * CAUSE_SHOWN] {
            assert!(matches!(clock.banner(now), Some(BannerMode::Refused)));
            assert_eq!(Cause::refused_banner(Some(Cause::Busy), None, false).text(&mut buffer), Cause::Busy.label());
        }
    }

    #[test]
    fn a_cause_on_a_file_row_names_that_row_when_it_fits_and_the_word_service_when_not() {
        use crate::dashboard_layout::BANNER_BYTES;
        let mut buffer = [0; BANNER_BYTES];
        let mut named = 0;
        for cause in Cause::ALL {
            // A built-in row keeps the fixed label, through `text` as through `label`.
            assert_eq!(cause.banner(None).text(&mut buffer), cause.label());
            let Some((before, after)) = cause.around_name() else {
                assert!(!cause.label().contains("OpenSmash"), "{cause:?}");
                assert_eq!(cause.banner(Some("lab")).text(&mut buffer), cause.label());
                continue;
            };
            named += 1;
            // The parts are the fixed label with the service name taken out.
            assert_eq!(format!("{before}OpenSmash{after}"), cause.label());
            assert_eq!(cause.banner(Some("lab")).text(&mut buffer), format!("{before}lab{after}"));
            // The longest token (24 bytes) and an undefined row fall back to the word.
            let word = if before.is_empty() { "Service" } else { "service" };
            for name in ["abcdefghijklmnopqrstuvwx", ""] {
                let text = cause.banner(Some(name)).text(&mut buffer).to_owned();
                assert_eq!(text, format!("{before}{word}{after}"));
                assert!(text.len() <= BANNER_BYTES);
            }
            // Exactly at the limit the name is kept; one byte over it is not.
            let room = BANNER_BYTES - before.len() - after.len();
            let fits: &'static str = &"abcdefghijklmnopqrstuvwx"[..room];
            let over: &'static str = &"abcdefghijklmnopqrstuvwx"[..room + 1];
            assert_eq!(cause.banner(Some(fits)).text(&mut buffer).len(), BANNER_BYTES);
            assert_eq!(cause.banner(Some(over)).text(&mut buffer), format!("{before}{word}{after}"));
        }
        assert_eq!(named, 7);
        assert_eq!(Cause::of("Private save not set up for this service"), Some(Cause::NotSetUp));
        assert_eq!(Cause::NotSetUp.banner(Some("lab")).text(&mut buffer), "lab not set up");
    }

    #[test]
    fn the_cause_byte_keeps_the_cause_and_the_file_row_apart() {
        for cause in Cause::ALL {
            assert_eq!(cause.pack(None), cause as u8);
            assert_eq!(Cause::unpack(cause.pack(None)), (Some(cause), None));
            for row in 0..4 {
                assert_eq!(Cause::unpack(cause.pack(Some(row))), (Some(cause), Some(row)));
            }
            // A row that does not fit the three bits is stored as none.
            assert_eq!(Cause::unpack(cause.pack(Some(7))), (Some(cause), None));
        }
        assert_eq!(Cause::unpack(0), (None, None));
        assert_eq!(Cause::unpack(Cause::row_bits(Some(2))), (None, Some(2)));
    }

    #[test]
    fn an_entry_closed_by_open_expiry_preserves_the_timeout_and_route() {
        for expired in [false, true] {
            let (clock, mut request) = (Deadline::new(), Request::new());
            let id = request.start(7, 100, &clock).unwrap();
            assert!(request.claim(id, 7));
            request.phase = Phase::Opening(9);
            let now = if expired { 100 + DEADLINE } else { 200 };
            let cause = request.expire(now, &clock).and_then(|(_, phase)| Cause::of_expiry(phase));
            let back = request.fall_back(9, Cause::ServiceClosed, now, &clock);
            if expired {
                assert_eq!(cause, Some(Cause::OpenTimedOut));
                assert_eq!(back, None);
                assert_eq!(request.phase, Phase::Refused);
                assert!(matches!(clock.banner(now), Some(BannerMode::Refused)));
            } else {
                assert!(request.working(back.unwrap()));
            }
        }
    }

    #[test]
    fn a_failed_open_takes_the_request_back_for_the_return_to_nintendo() {
        let opening = |request: &mut Request, clock: &Deadline, generation| {
            let id = request.start(7, 100, clock).unwrap();
            assert!(request.claim(id, 7));
            assert!(request.commit(id, Step::Arm, 101, clock) && request.commit(id, Step::Park, 102, clock));
            assert!(request.commit(id, Step::Open, 103, clock));
            request.phase = Phase::Opening(generation);
            id
        };
        // The open fails while it is still the current request.
        let (clock, mut request) = (Deadline::new(), Request::new());
        let id = opening(&mut request, &clock, 9);
        assert_eq!(request.fall_back(8, Cause::Unreachable, 200, &clock), None);
        let back = request.fall_back(9, Cause::Unreachable, 200, &clock).unwrap();
        assert!(back != id && request.working(back) && !request.working(id));
        assert!(matches!(clock.banner(201), Some(BannerMode::Pending)));
        // The return is a park like any other and gets the full limit again.
        assert!(request.commit(back, Step::Arm, 202, &clock) && request.commit(back, Step::Park, 203, &clock));
        assert_eq!(request.fall_back(9, Cause::Unreachable, 204, &clock), None);
        assert!(matches!(clock.banner(200 + DEADLINE - 1), Some(BannerMode::Pending)));
        assert!(clock.finish(205));

        // The limit ran out during the open: the same open may still return.
        let (clock, mut request) = (Deadline::new(), Request::new());
        opening(&mut request, &clock, 9);
        assert_eq!(request.expire(100 + DEADLINE, &clock), Some((1, Phase::Opening(9))));
        assert_eq!(request.fall_back(8, Cause::Unreachable, 100 + DEADLINE, &clock), None);
        let back = request.fall_back(9, Cause::Unreachable, 100 + DEADLINE, &clock).unwrap();
        assert!(request.working(back));
        assert_eq!(request.fall_back(9, Cause::Unreachable, 101 + DEADLINE, &clock), None);

        // A new L3 after the expiry wins; the old open cannot take it over.
        let (clock, mut request) = (Deadline::new(), Request::new());
        opening(&mut request, &clock, 9);
        assert!(request.expire(100 + DEADLINE, &clock).is_some());
        let next = request.start(7, 200 + DEADLINE, &clock).unwrap();
        assert_eq!(request.fall_back(9, Cause::Unreachable, 201 + DEADLINE, &clock), None);
        assert!(request.claim(next, 7));

        // Nothing to return from: idle, queued, working, refused, generation 0.
        let (clock, mut request) = (Deadline::new(), Request::new());
        assert_eq!(request.fall_back(9, Cause::Unreachable, 1, &clock), None);
        assert_eq!(request.fall_back(0, Cause::Unreachable, 1, &clock), None);
        let id = request.start(7, 100, &clock).unwrap();
        assert_eq!(request.fall_back(9, Cause::Unreachable, 101, &clock), None);
        assert!(request.claim(id, 7));
        assert_eq!(request.fall_back(9, Cause::Unreachable, 102, &clock), None);
        assert!(request.refuse(id, &clock));
        assert_eq!(request.fall_back(9, Cause::Unreachable, 103, &clock), None);
        assert_eq!(request.fall_back(0, Cause::Unreachable, 103, &clock), None);
    }

    #[test]
    fn a_switch_that_fails_after_retirement_leaves_the_route_with_an_owner() {
        use crate::relay::park_transport::Registry;
        let bound = |service, n: u32| BoundService { service, generation: n.try_into().unwrap() };
        for (old, request, form) in [
            (bound(ServiceId::Nintendo, 1), 1, 9),   // first L3 away from the boot owner
            (bound(ServiceId::Nintendo, 4), 7, 9),   // a later L3 away from Nintendo
            (bound(ServiceId::Internal, 5), 7, 6),   // return L3 from a private service
        ] {
            let registry = Registry::new();
            registry.activate(old).unwrap();
            registry.seal(old).unwrap();
            registry.retire(old).unwrap();
            // The failed switch left the route on `old.service` and nobody owning it.
            assert_eq!(registry.owner(), None);
            let next = successor(request, form, old).unwrap();
            assert_eq!(next.service, old.service);
            registry.activate(next).unwrap();
            assert_eq!(registry.owner(), Some(next));
            // The next L3 can park it like any owner that never entered native Online.
            registry.seal(next).unwrap();
            assert!(registry.sealed_without_native_entry(next));
            registry.retire(next).unwrap();
        }
        // The retired generation itself, or an older one, is never offered again.
        assert_eq!(successor(7, 5, bound(ServiceId::Internal, 5)), None);
        assert_eq!(successor(7, 4, bound(ServiceId::Internal, 5)), None);
        assert_eq!(successor(u32::MAX, 9, bound(ServiceId::Nintendo, 4)), None);
        assert_eq!(successor(3, 9, bound(ServiceId::Nintendo, 4)), None);
    }

    #[test]
    fn unserviced_request_expires_and_late_work_cannot_own_the_retry() {
        let mut s = Request::new();
        let clock = Deadline::new();
        let start = u64::MAX - 100;
        let id = s.start(8, start, &clock).unwrap();
        assert!(s.expire(start.wrapping_add(DEADLINE - 1), &clock).is_none());
        assert!(matches!(clock.banner(start.wrapping_add(DEADLINE)), Some(BannerMode::Refused)));
        assert!(matches!(s.expire(start.wrapping_add(DEADLINE),&clock),Some((i,Phase::Queued)) if i==id));
        assert!(matches!(clock.banner(2000), Some(BannerMode::Refused)));
        let retry = s.start(8, 1000, &clock).unwrap();
        assert!(matches!(clock.banner(999), Some(BannerMode::Pending)));
        assert!(!s.claim(id, 8));
        assert!(!s.refuse(id, &clock));
        assert!(s.claim(retry, 8));
        assert!(s.expire(1000 + DEADLINE - 1, &clock).is_none());
        s.phase = Phase::Opening(9);
        assert!(matches!(s.expire(1000 + DEADLINE, &clock), Some((_, Phase::Opening(9)))));
        assert!(!s.admit(9, 2000, &clock));
        let third = s.start(9, 2000, &clock).unwrap();
        assert!(s.claim(third, 9));
        assert!(!s.working(retry));
        s.phase = Phase::Opening(10);
        assert!(!s.failed_open(9, false, &clock));
        assert!(!s.admit(9, 2000, &clock));
        assert!(s.admit(10, 2000, &clock));
        assert!(clock.banner(2000).is_none());
    }

    #[test]
    fn a_paused_worker_cannot_issue_a_step_after_the_independent_banner_refusal() {
        for step in [Step::Arm, Step::Park, Step::Open] {
            let mut s = Request::new();
            let clock = Deadline::new();
            let id = s.start(7, 100, &clock).unwrap();
            assert!(s.claim(id, 7));
            assert!(s.working(id));
            // The UI can expire the clock while the editor still owns the state mutex.
            assert!(matches!(clock.banner(100 + DEADLINE), Some(BannerMode::Refused)));
            assert!(!s.commit(id, step, 100, &clock)); // even a stale clock sample
            assert!(s.expire(100 + DEADLINE, &clock).is_some());
            let next = s.start(7, 200 + DEADLINE, &clock).unwrap();
            assert!(s.claim(next, 7));
            assert!(!s.commit(id, step, 200 + DEADLINE, &clock));
            assert!(s.commit(next, step, 200 + DEADLINE, &clock));
        }
        let mut s = Request::new();
        let clock = Deadline::new();
        let id = s.start(8, 100, &clock).unwrap();
        assert!(s.claim(id, 8));
        assert!(s.commit(id, Step::Arm, 101, &clock));
        assert!(!s.commit(id, Step::Arm, 102, &clock));
        assert!(s.commit(id, Step::Park, 103, &clock));
        assert!(s.commit(id, Step::Open, 104, &clock));
        s.phase = Phase::Opening(8);
        assert!(!clock.allows_opening(8, 8, || 100 + DEADLINE));
        assert!(clock.allows_opening(8, 7, || panic!("admitted predecessor")));
        assert!(clock.allows_opening(0, 8, || panic!("already admitted")));
        assert!(!s.admit(8, 100 + DEADLINE, &clock));
    }

    #[test]
    fn missing_selected_settings_refuses_before_relay_or_native_entry() {
        let mut s = Request::new();
        let clock = Deadline::new();
        let id = s.start(1, 100, &clock).unwrap();
        assert!(s.claim(id, 1));
        let bound = BoundService { service: ServiceId::Internal, generation: 2.try_into().unwrap() };
        s.phase = Phase::Opening(2);
        let relay = developer::select_fixture::<(), std::io::Empty>(
            bound,
            || Some(bound),
            |path| {
                assert_eq!(path, developer::SETTINGS);
                Err(std::io::ErrorKind::NotFound.into())
            },
            [0; 8],
            crate::relay::name("owned"),
            None,
        );
        assert_eq!(relay.err().unwrap().kind(), std::io::ErrorKind::NotFound);
        assert!(s.failed_open(2, true, &clock));
        assert!(matches!(clock.banner(2000), Some(BannerMode::Refused)));
        assert!(!s.admit(2, 100, &clock));
    }

    #[test]
    fn after_pando_was_not_admitted_the_next_press_continues_to_opensmash() {
        use crate::relay::quickplay::service::EnabledServices;
        let enabled = EnabledServices::default();
        let mut s = Request::new();
        assert_eq!(s.next_service(ServiceId::Nintendo, enabled), ServiceId::Pando);
        s.after_fallback = Some(ServiceId::Pando);
        assert_eq!(s.next_service(ServiceId::Nintendo, enabled), ServiceId::OpenSmash);
        // Consumed once: the press after that starts the cycle again.
        assert_eq!(s.next_service(ServiceId::Nintendo, enabled), ServiceId::Pando);
        assert_eq!(s.next_service(ServiceId::Pando, enabled), ServiceId::OpenSmash);
    }

    #[test]
    fn the_pando_texts_map_to_their_causes_and_fit_the_banner() {
        use crate::relay::quickplay::pando::text;
        assert_eq!(Cause::of(text::NOT_ACTIVE), Some(Cause::PandoNotSetUp));
        assert_eq!(Cause::PandoNotSetUp.label(), text::NOT_SET_UP);
        assert_eq!(Cause::Redirected.label(), text::REDIRECTED);
        assert!(matches!(Cause::PandoNotSetUp.banner(None), BannerMode::Cause(text::NOT_SET_UP)));
        for cause in Cause::ALL { assert!(cause.label().len() <= Cause::MAX_LABEL, "{cause:?}"); }
    }

    #[test]
    fn pando_causes_map_to_pando_texts() {
        use crate::relay::quickplay::pando::text;
        for (cause, label) in [(Cause::PandoUnreachable, text::UNREACHABLE), (Cause::PandoOpenFailed, text::OPEN_FAILED)] {
            assert_eq!(cause.label(), label);
            assert_eq!(Cause::of(label), Some(cause));
            assert!(matches!(cause.banner(None), BannerMode::Cause(l) if l == label));
            // A built-in service keeps its fixed label, even on a file row.
            assert!(matches!(cause.banner(Some("Row")), BannerMode::Cause(l) if l == label));
            assert!((cause as u8) < 32);
            assert_eq!(Cause::unpack(cause.pack(Some(2))), (Some(cause), Some(2)));
            assert!(!label.to_ascii_lowercase().contains("refus"));
        }
        // OpenSmash's own causes keep their texts.
        assert_eq!(Cause::Unreachable.label(), "OpenSmash unreachable");
        assert_eq!(Cause::OpenFailed.label(), "OpenSmash open failed");
    }

    /// The no-account notice names the row that was passed through: Pando's status text
    /// shows "No Pando account", OpenSmash's keeps "No OpenSmash account".
    #[test]
    fn no_account_notice_follows_the_selected_service() {
        use crate::relay::quickplay::pando::text;
        let mut buffer = [0; crate::dashboard_layout::BANNER_BYTES];
        let restored = Restored::new();
        for (status, cause, label) in [
            (text::SIGN_IN_FIRST, Cause::PandoNoAccount, "No Pando account"),
            ("Sign in from Account first", Cause::NoAccount, "No OpenSmash account"),
        ] {
            assert_eq!(Cause::of(status), Some(cause));
            assert_eq!(cause.label(), label);
            assert_eq!(Cause::restored_banner(Some(cause), None, &restored, 9).text(&mut buffer), label);
            assert_eq!(Cause::unpack(cause.pack(None)), (Some(cause), None));
        }
        assert_eq!(Cause::PandoNoAccount.label(), text::NO_ACCOUNT);
        // Pando is a built-in row: a file row's name never replaces its text.
        assert!(matches!(Cause::PandoNoAccount.banner(Some("Row")), BannerMode::Cause(l) if l == text::NO_ACCOUNT));
    }

    /// One L3 and every automatic move after it, on a seat where Pando's and OpenSmash's
    /// sessions are as given. Returns the rows reached ((row, opened)) and the row it ends on.
    fn l3(s: &mut Request, clock: &Deadline, row: &mut ServiceId, tick: &mut u64, pando: bool, opensmash: bool)
        -> Vec<(ServiceId, bool)> {
        use crate::relay::quickplay::service::EnabledServices;
        let enabled = EnabledServices::default();
        let mut seen = Vec::new();
        let mut id = s.start(1, *tick, clock).expect("a press starts a switch");
        loop {
            assert!(s.claim(id, 1));
            let target = s.next_service(*row, enabled);
            let usable = match target { ServiceId::Pando => pando, ServiceId::OpenSmash => opensmash, _ => true };
            seen.push((target, usable));
            if usable {
                assert!(clock.finish(*tick));
                s.phase = Phase::Idle;
                *row = target;
            } else {
                s.pass_through(target, *tick);
                assert!(s.refuse(id, clock));
            }
            // The notice stays for CAUSE_SHOWN; nothing moves before that, without a press.
            *tick += CAUSE_SHOWN - 1;
            assert!(!s.auto_due(*tick) && s.start_auto(1, *tick, clock).is_none());
            *tick += 1;
            match s.start_auto(1, *tick, clock) {
                Some(next) => { assert!(!usable, "only a passed-through row moves on by itself"); id = next; }
                None => { assert!(usable || target == ServiceId::Nintendo); return seen; }
            }
            assert!(seen.len() < 8, "the cycle ends");
        }
    }

    #[test]
    fn rows_without_a_session_show_their_notice_and_move_on_by_themselves_to_nintendo() {
        use ServiceId::{Nintendo, OpenSmash, Pando};
        let clock = Deadline::new();
        let mut tick = 1000;
        // None signed in: one press shows Pando's notice, then OpenSmash's, then lands on Nintendo.
        let (mut s, mut row) = (Request::new(), Nintendo);
        assert_eq!(l3(&mut s, &clock, &mut row, &mut tick, false, false), [(Pando, false), (OpenSmash, false), (Nintendo, true)]);
        assert_eq!(row, Nintendo);
        assert_eq!(l3(&mut s, &clock, &mut row, &mut tick, false, false), [(Pando, false), (OpenSmash, false), (Nintendo, true)]);
        // Only Pando: Pando opens; the next press passes OpenSmash and ends on Nintendo.
        let (mut s, mut row) = (Request::new(), Nintendo);
        assert_eq!(l3(&mut s, &clock, &mut row, &mut tick, true, false), [(Pando, true)]);
        assert_eq!(l3(&mut s, &clock, &mut row, &mut tick, true, false), [(OpenSmash, false), (Nintendo, true)]);
        assert_eq!(row, Nintendo);
        // Only OpenSmash: Pando's notice, then OpenSmash opens; the next press goes to Nintendo.
        let (mut s, mut row) = (Request::new(), Nintendo);
        assert_eq!(l3(&mut s, &clock, &mut row, &mut tick, false, true), [(Pando, false), (OpenSmash, true)]);
        assert_eq!(l3(&mut s, &clock, &mut row, &mut tick, false, true), [(Nintendo, true)]);
        // Both: one row per press, as before.
        let (mut s, mut row) = (Request::new(), Nintendo);
        for expected in [Pando, OpenSmash, Nintendo] {
            assert_eq!(l3(&mut s, &clock, &mut row, &mut tick, true, true), [(expected, true)]);
        }
    }

    #[test]
    fn a_press_during_a_pass_through_notice_moves_on_at_once() {
        use crate::relay::quickplay::service::EnabledServices;
        let (clock, enabled) = (Deadline::new(), EnabledServices::default());
        let mut s = Request::new();
        let id = s.start(1, 10, &clock).unwrap();
        assert!(s.claim(id, 1));
        assert_eq!(s.next_service(ServiceId::Nintendo, enabled), ServiceId::Pando);
        s.pass_through(ServiceId::Pando, 10);
        assert!(s.refuse(id, &clock));
        // The press comes before the notice ran out: the automatic move is dropped and the
        // press itself continues after Pando, not to Pando again.
        let id = s.start(1, 11, &clock).unwrap();
        assert!(!s.auto_due(10 + CAUSE_SHOWN));
        assert!(s.claim(id, 1));
        assert_eq!(s.next_service(ServiceId::Nintendo, enabled), ServiceId::OpenSmash);
        // Nintendo is never passed through.
        let mut n = Request::new();
        n.pass_through(ServiceId::Nintendo, 0);
        assert_eq!(n.after_fallback, None);
    }
}