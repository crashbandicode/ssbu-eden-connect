//! Pando, stage P1 (Eden only): the row's texts, the redirect verdict and the fence rules.
//!
//! On an emulator that sends the retail Online path to Pando, the Nintendo row and the Pando
//! row reach the same servers, and SSC cannot choose between them. So the redirect decides:
//! a verified redirect allows only Pando. Complete, disjoint answers allow only Nintendo.
//! A pending, mixed or inconclusive lookup allows neither. This guards row selection.
//! The emulator still owns the actual retail connection. SSC opens none here.
//!
//! Written from public facts only. No code, structure or comment of any
//! GPL or AGPL Pando client is used.
pub mod routes;
pub mod visit;

use std::ffi::CStr;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering::{AcqRel, Acquire}};

/// The retail Online auth name the emulator redirects (a public fact of Pando's setup): the
/// selection checks it, and a live visit's WebSocket maps it to the visit's auth route.
pub const AUTH_NAME: &CStr = c"g23380901-lp1.s.n.srv.nintendo.net";

/// Every on-screen text of the Pando row, in one place. All are proposals awaiting the
/// operator's approval (DESIGN.md, "On-screen texts"); P1 shows the first, fourth and eighth,
/// plus `REDIRECTED`. The rest belong to the hardware stage.
pub mod text {
    /// Online card banner.
    pub const BANNER: &str = "Pando Online";
    /// No Pando session (cause).
    pub const NO_ACCOUNT: &str = "No Pando account";
    /// Pando not reachable.
    pub const UNREACHABLE: &str = "Pando unreachable";
    /// Pando not set up, or the emulator's redirect is missing.
    pub const NOT_SET_UP: &str = "Pando not set up";
    /// Open failed.
    pub const OPEN_FAILED: &str = "Pando open failed";
    /// Open timed out.
    pub const TIMED_OUT: &str = "Pando timed out";
    /// Status text behind "No Pando account".
    pub const SIGN_IN_FIRST: &str = "Sign in to Pando first";
    /// Status text behind "Pando not set up" on Eden.
    pub const NOT_ACTIVE: &str = "Pando Online is not active in this emulator";
    /// Not in the DESIGN table (added in P1, also a proposal): the Nintendo row's banner while
    /// the emulator sends the retail path to Pando, so Nintendo Online stays closed.
    pub const REDIRECTED: &str = "Redirected to Pando";
    /// Account page (P2 part 1): the Pando account's status lines and the sign-in progress.
    pub const STATUS_SIGNED_IN: &str = "Pando: Signed in";
    pub const STATUS_THIS_BOOT: &str = "Pando: Signed in for this boot";
    pub const STATUS_SIGN_IN: &str = "Pando: Choose Sign in";
    pub const STATUS_STORAGE: &str = "Pando account storage error";
    pub const SIGNING_IN: &str = "Pando sign-in open: run the PC helper";
    pub const SIGNED_OUT: &str = "Signed out of Pando";
    pub const SIGN_IN_ENDED: &str = "Pando sign-in ended";
}

/// Most addresses one name's answer is compared on; a longer answer is not trusted.
pub const MAX_ADDRESSES: usize = 8;

/// The IPv4 addresses one lookup returned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Addresses {
    list: [Option<Ipv4Addr>; MAX_ADDRESSES],
    overflow: bool,
}

impl Addresses {
    /// Adds one answer; past `MAX_ADDRESSES` the set is marked as overflowing.
    pub fn push(&mut self, address: Ipv4Addr) {
        if self.contains(address) { return; }
        match self.list.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => *slot = Some(address),
            None => self.overflow = true,
        }
    }

    /// One invalid or unvisited node invalidates the entire answer, including
    /// when duplicate records left the distinct-address table below its cap.
    pub fn incomplete(&mut self) { self.overflow = true; }

    pub fn contains(&self, address: Ipv4Addr) -> bool { self.list.contains(&Some(address)) }

    /// The first address the lookup returned, the one the SDK connects to first.
    pub fn first(&self) -> Option<Ipv4Addr> { self.list[0] }

    fn iter(&self) -> impl Iterator<Item = Ipv4Addr> + '_ { self.list.iter().flatten().copied() }

    fn is_empty(&self) -> bool { self.list[0].is_none() }
}

/// A partial overlap is ambiguous: the SDK could select either destination.
/// While the emulator controls the retail route, its redirect can still be active
/// when the provider lookup fails. Only complete answers prove disjointness.
pub fn classify(retail: &Addresses, pando: &Addresses) -> Verdict {
    if !usable(retail) || !usable(pando) { return Verdict::Unknown; }
    if retail.iter().all(|address| pando.contains(address)) { return Verdict::Active; }
    if retail.iter().any(|address| pando.contains(address)) { return Verdict::Unknown; }
    Verdict::Inactive
}

/// The retail names a Pando visit routes, each as the SDK resolved it (emulator redirect applied).
pub struct VisitNames<'a> {
    pub auth: &'a Addresses,
    pub nat_primary: &'a Addresses,
    pub nat_secondary: &'a Addresses,
}

/// Stage P2e admission rule: the auth name and both NAT names resolve completely and only to
/// Pando's own addresses, or the visit does not open. A NAT name that reaches anywhere else
/// would carry the title's NAT check outside the visit.
pub fn names_inside(names: &VisitNames<'_>, pando: &Addresses) -> bool {
    usable(pando) && [names.auth, names.nat_primary, names.nat_secondary].into_iter()
        .all(|set| usable(set) && set.iter().all(|address| pando.contains(address)))
}

/// The addresses a Pando visit routes: the auth host and the two NAT hosts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteSet {
    pub auth: Ipv4Addr,
    /// Primary, then secondary NAT host. Unspecified means unknown, and the routes then admit nothing there.
    pub nat: [Ipv4Addr; 2],
}

/// The routes of a visit, taken from the same answers `names_inside` admitted: the first
/// address of each name. None unless every name stays inside Pando.
pub fn visit_routes(names: &VisitNames<'_>, pando: &Addresses) -> Option<RouteSet> {
    if !names_inside(names, pando) { return None; }
    Some(RouteSet {
        auth: names.auth.first()?,
        nat: [names.nat_primary.first()?, names.nat_secondary.first().unwrap_or(Ipv4Addr::UNSPECIFIED)],
    })
}

/// The class of the Secure station address the auth server hands the title. Only the class is
/// ever logged, never the address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StationClass { Public, Private, Loopback, Unusable }

impl StationClass {
    pub fn of(address: Ipv4Addr) -> Self {
        if address.is_loopback() { Self::Loopback }
        else if address.is_unspecified() || address.is_broadcast() || address.is_multicast() { Self::Unusable }
        else if address.is_private() || address.is_link_local() { Self::Private }
        else { Self::Public }
    }

    pub const fn name(self) -> &'static str {
        match self { Self::Public => "public", Self::Private => "private", Self::Loopback => "loopback", Self::Unusable => "unusable" }
    }
}

fn usable(set: &Addresses) -> bool {
    !set.is_empty() && !set.overflow
        && set.iter().all(|a| !a.is_unspecified() && !a.is_loopback() && !a.is_broadcast() && !a.is_multicast())
}

/// A complete, verified redirect.
pub fn redirected(retail: &Addresses, pando: &Addresses) -> bool {
    classify(retail, pando) == Verdict::Active
}

/// What a finished check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The retail name resolves only to Pando's addresses.
    Active,
    /// Both names resolved, and the retail name is not redirected to Pando.
    Inactive,
    /// The lookup failed, was incomplete or could reach both services.
    Unknown,
}

impl Verdict {
    const fn code(self) -> u64 {
        match self { Verdict::Unknown => 0, Verdict::Active => 1, Verdict::Inactive => 2 }
    }
    const fn from_code(code: u64) -> Self {
        match code { 1 => Verdict::Active, 2 => Verdict::Inactive, _ => Verdict::Unknown }
    }
}

const PENDING: u64 = 1 << 2;
const SERIAL_SHIFT: u32 = 32;

/// The newest check and the last verdict, in one word so that a game hook reads it without a
/// lock: serial of the newest check (high 32 bits), whether it is still out (bit 2), and the
/// verdict last published (bits 0..2). Only the newest check may publish, so the answer of an
/// older check, however late, changes nothing.
pub struct Redirect(AtomicU64);

impl Redirect {
    pub const fn new() -> Self { Self(AtomicU64::new(0)) }

    /// Starts a new check and returns its serial (never 0). The old verdict
    /// remains available for display only until the new one is published.
    pub fn begin(&self) -> u32 {
        let mut serial = 0;
        let _ = self.0.fetch_update(AcqRel, Acquire, |word| {
            serial = ((word >> SERIAL_SHIFT) as u32).wrapping_add(1).max(1);
            Some((u64::from(serial) << SERIAL_SHIFT) | PENDING | (word & 0b11))
        });
        serial
    }

    /// Publishes the verdict of check `serial`. False, and nothing changes, unless it is the
    /// newest check and still out.
    pub fn publish(&self, serial: u32, verdict: Verdict) -> bool {
        let out = (u64::from(serial) << SERIAL_SHIFT) | PENDING;
        self.0.fetch_update(AcqRel, Acquire, |word| {
            (word & !0b11 == out).then_some((u64::from(serial) << SERIAL_SHIFT) | verdict.code())
        }).is_ok()
    }

    /// The verdict of check `serial`, once that check has published and no later one began.
    pub fn answer(&self, serial: u32) -> Option<Verdict> {
        let word = self.0.load(Acquire);
        ((word >> SERIAL_SHIFT) as u32 == serial && word & PENDING == 0).then(|| Verdict::from_code(word & 0b11))
    }

    /// The last published verdict is Active. Lock-free; game hooks may read it.
    pub fn active(&self) -> bool { Verdict::from_code(self.0.load(Acquire) & 0b11) == Verdict::Active }

    /// Never infer Nintendo from a missing redirect. Read pending and the
    /// verdict together so a check in flight cannot use a previous result.
    pub fn retail_open(&self, pando_selected: bool) -> bool {
        let word = self.0.load(Acquire);
        let needed = if pando_selected { Verdict::Active } else { Verdict::Inactive };
        word & PENDING == 0 && Verdict::from_code(word & 0b11) == needed
    }

    /// A check is out.
    pub fn pending(&self) -> bool { self.0.load(Acquire) & PENDING != 0 }

    /// Nothing definite is known: no check published Active or Inactive.
    pub fn unknown(&self) -> bool { Verdict::from_code(self.0.load(Acquire) & 0b11) == Verdict::Unknown }
}

impl Default for Redirect {
    fn default() -> Self { Self::new() }
}

/// Pando's admission: only the verdict of the check made for this selection, and only Active.
/// It never reads any other service's state.
pub fn admits(answer: Option<Verdict>) -> bool { answer == Some(Verdict::Active) }

/// Stage P2e at selection: the Pando visit opens on its own check's Active verdict only when
/// that same check found the auth name and both NAT names inside Pando (`names_inside`).
pub fn visit_admits(answer: Option<Verdict>, names_inside: bool) -> bool { admits(answer) && names_inside }

#[cfg(test)]
mod tests {
    use super::*;

    fn set(addresses: &[[u8; 4]]) -> Addresses {
        let mut out = Addresses::default();
        for a in addresses { out.push(Ipv4Addr::from(*a)); }
        out
    }

    #[test]
    fn the_redirect_holds_only_when_every_retail_address_is_one_of_pandos() {
        let pando = set(&[[203, 0, 113, 1], [203, 0, 113, 2]]);
        assert!(redirected(&set(&[[203, 0, 113, 1]]), &pando));
        assert!(redirected(&set(&[[203, 0, 113, 2], [203, 0, 113, 1]]), &pando));
        // One retail address elsewhere (the retail servers): not redirected.
        assert!(!redirected(&set(&[[203, 0, 113, 1], [198, 51, 100, 7]]), &pando));
        assert!(!redirected(&set(&[[198, 51, 100, 7]]), &pando));
        // A failed lookup on either side.
        assert!(!redirected(&Addresses::default(), &pando));
        assert!(!redirected(&set(&[[203, 0, 113, 1]]), &Addresses::default()));
        // Sinkholed or unusable answers are never a redirect, even when both agree.
        for bad in [[0, 0, 0, 0], [127, 0, 0, 1], [255, 255, 255, 255]] {
            assert!(!redirected(&set(&[bad]), &set(&[bad])), "{bad:?}");
        }
    }

    #[test]
    fn an_answer_longer_than_the_table_is_not_trusted() {
        let many: Vec<[u8; 4]> = (1..=MAX_ADDRESSES as u8 + 1).map(|n| [203, 0, 113, n]).collect();
        let pando = set(&many);
        assert!(!redirected(&set(&[[203, 0, 113, 1]]), &pando));
        assert!(!redirected(&pando, &pando));
        let mut twice = Addresses::default();
        for _ in 0..20 { twice.push(Ipv4Addr::new(203, 0, 113, 1)); }
        assert!(redirected(&twice, &twice), "a repeated address is one address");
    }

    #[test]
    fn a_late_verdict_from_an_older_check_does_not_admit() {
        let r = Redirect::new();
        assert!(!r.active() && r.unknown() && !r.pending());
        let old = r.begin();
        let new = r.begin();
        assert_ne!(old, new);
        assert!(!r.publish(old, Verdict::Active), "older check");
        assert!(!r.active());
        assert_eq!(r.answer(old), None);
        assert!(!admits(r.answer(new)), "still out");
        assert!(r.publish(new, Verdict::Inactive));
        assert!(!admits(r.answer(new)));
        assert!(!r.publish(new, Verdict::Active), "published once");
        assert!(!r.publish(old, Verdict::Active));
        assert!(!r.active());
        let third = r.begin();
        assert!(r.publish(third, Verdict::Active));
        assert!(admits(r.answer(third)) && r.active());
        assert!(!admits(r.answer(new)), "an answer belongs to its own check");
    }

    #[test]
    fn the_last_verdict_holds_while_a_new_check_is_out() {
        let r = Redirect::new();
        let first = r.begin();
        assert!(r.publish(first, Verdict::Active));
        let second = r.begin();
        assert!(r.active() && r.pending(), "a check in flight does not reopen Nintendo");
        assert!(r.publish(second, Verdict::Unknown));
        assert!(!r.active() && r.unknown());
    }

    #[test]
    fn the_serial_skips_zero_when_it_wraps() {
        let r = Redirect(AtomicU64::new(u64::from(u32::MAX) << SERIAL_SHIFT));
        assert_eq!(r.begin(), 1);
    }

    #[test]
    fn only_a_complete_unambiguous_answer_opens_either_retail_row() {
        let own = set(&[[203, 0, 113, 1], [203, 0, 113, 2]]);
        let other = set(&[[198, 51, 100, 1]]);
        let both = set(&[[203, 0, 113, 2], [198, 51, 100, 1]]);
        let mut tail = set(&[[203, 0, 113, 1]]);
        // The SDK returned a longer list than we traversed. Duplicate
        // nodes cannot make a prefix decide the whole lookup.
        for _ in 0..MAX_ADDRESSES { tail.push(Ipv4Addr::new(203, 0, 113, 1)); }
        tail.incomplete();
        let bad = set(&[[0, 0, 0, 0]]);
        let full = set(&(1..=MAX_ADDRESSES as u8 + 1).map(|i| [203, 0, 113, i]).collect::<Vec<_>>());
        let empty = Addresses::default();
        for sample in [&both, &bad, &empty, &tail, &full] {
            assert_eq!(classify(sample, &own), Verdict::Unknown);
        }
        // A prefix alone cannot prove disjointness in either direction.
        for peers in [&bad, &empty, &tail, &full] {
            assert_eq!(classify(&other, peers), Verdict::Unknown);
        }
        // An incomplete Pando answer that does hold a retail address is still not trusted.
        assert_eq!(classify(&set(&[[203, 0, 113, 1]]), &tail), Verdict::Unknown);
        assert_eq!(classify(&own, &own), Verdict::Active);
        assert_eq!(classify(&other, &own), Verdict::Inactive);
        let r = Redirect::new();
        let open = || [r.retail_open(false), r.retail_open(true)];
        assert_eq!(open(), [false, false]);
        for (verdict, rows) in [
            (Verdict::Inactive, [true, false]),
            (Verdict::Active, [false, true]),
            (Verdict::Unknown, [false, false]),
        ] {
            let serial = r.begin();
            assert_eq!(open(), [false, false]);
            assert!(r.publish(serial, verdict));
            assert_eq!(open(), rows);
        }
    }

    #[test]
    fn a_missing_or_truncated_provider_lookup_cannot_reopen_redirected_retail_online() {
        let retail = set(&[[198, 51, 100, 1]]);
        let r = Redirect::new();
        let seen = r.begin();
        assert!(r.publish(seen, classify(&retail, &retail)));
        assert!(!r.retail_open(false) && r.retail_open(true));

        // The ninth entry is the redirected address. The retained prefix is disjoint.
        let mut truncated = set(&(1..=MAX_ADDRESSES as u8).map(|i| [203, 0, 113, i]).collect::<Vec<_>>());
        truncated.push(Ipv4Addr::new(198, 51, 100, 1));
        for provider in [truncated, Addresses::default()] {
            let serial = r.begin();
            assert!(r.publish(serial, classify(&retail, &provider)));
            assert!(r.unknown());
            assert!(!r.retail_open(false) && !r.retail_open(true));
            assert!(!visit_admits(r.answer(serial), true));
        }

        let complete = r.begin();
        assert!(r.publish(complete, classify(&retail, &set(&[[203, 0, 113, 1]]))));
        assert!(r.retail_open(false) && !r.retail_open(true));
    }

    #[test]
    fn a_visit_opens_only_when_auth_and_both_nat_names_stay_inside_pando() {
        let pando = set(&[[203, 0, 113, 1], [203, 0, 113, 2]]);
        let inside = set(&[[203, 0, 113, 2]]);
        let outside = set(&[[198, 51, 100, 9]]);
        let mixed = set(&[[203, 0, 113, 1], [198, 51, 100, 9]]);
        let empty = Addresses::default();
        let names = |auth, nat_primary, nat_secondary| VisitNames { auth, nat_primary, nat_secondary };
        assert!(names_inside(&names(&inside, &inside, &pando), &pando));
        for bad in [&outside, &mixed, &empty] {
            assert!(!names_inside(&names(bad, &inside, &inside), &pando), "auth");
            assert!(!names_inside(&names(&inside, bad, &inside), &pando), "primary NAT");
            assert!(!names_inside(&names(&inside, &inside, bad), &pando), "secondary NAT");
        }
        // Pando's own name unresolved: nothing is inside it.
        assert!(!names_inside(&names(&inside, &inside, &inside), &empty));
        let mut incomplete = set(&[[203, 0, 113, 1]]);
        incomplete.incomplete();
        assert!(!names_inside(&names(&inside, &inside, &inside), &incomplete));
    }

    #[test]
    fn visit_routes_none_when_any_name_outside() {
        let pando = set(&[[203, 0, 113, 1], [203, 0, 113, 2]]);
        let inside = set(&[[203, 0, 113, 2]]);
        let mut incomplete = set(&[[203, 0, 113, 1]]);
        incomplete.incomplete();
        fn names<'a>(auth: &'a Addresses, nat_primary: &'a Addresses, nat_secondary: &'a Addresses) -> VisitNames<'a> {
            VisitNames { auth, nat_primary, nat_secondary }
        }
        for bad in [set(&[[198, 51, 100, 9]]), set(&[[203, 0, 113, 1], [198, 51, 100, 9]]), Addresses::default(), incomplete] {
            assert_eq!(visit_routes(&names(&bad, &inside, &inside), &pando), None, "auth");
            assert_eq!(visit_routes(&names(&inside, &bad, &inside), &pando), None, "primary NAT");
            assert_eq!(visit_routes(&names(&inside, &inside, &bad), &pando), None, "secondary NAT");
        }
        assert_eq!(visit_routes(&names(&inside, &inside, &inside), &Addresses::default()), None, "Pando unresolved");
    }

    #[test]
    fn visit_routes_first_address_each() {
        let pando = set(&[[203, 0, 113, 1], [203, 0, 113, 2], [203, 0, 113, 3]]);
        let auth = set(&[[203, 0, 113, 3], [203, 0, 113, 1]]);
        let primary = set(&[[203, 0, 113, 1], [203, 0, 113, 2]]);
        let secondary = set(&[[203, 0, 113, 2]]);
        let routes = visit_routes(&VisitNames { auth: &auth, nat_primary: &primary, nat_secondary: &secondary }, &pando);
        assert_eq!(routes, Some(RouteSet {
            auth: Ipv4Addr::new(203, 0, 113, 3),
            nat: [Ipv4Addr::new(203, 0, 113, 1), Ipv4Addr::new(203, 0, 113, 2)],
        }));
        assert_eq!(Addresses::default().first(), None);
        assert_eq!(auth.first(), Some(Ipv4Addr::new(203, 0, 113, 3)));
    }

    #[test]
    fn the_secure_station_is_logged_by_class_only() {
        for (address, class) in [
            ([203, 0, 113, 7], "public"), ([10, 0, 0, 2], "private"), ([192, 168, 1, 2], "private"),
            ([127, 0, 0, 1], "loopback"), ([0, 0, 0, 0], "unusable"), ([224, 0, 0, 1], "unusable"),
        ] {
            let name = StationClass::of(Ipv4Addr::from(address)).name();
            assert_eq!(name, class);
            assert!(!name.bytes().any(|b| b.is_ascii_digit()), "no address digits");
        }
    }

    #[test]
    fn admission_takes_only_an_active_verdict_of_its_own_check() {
        assert!(admits(Some(Verdict::Active)));
        for answer in [None, Some(Verdict::Inactive), Some(Verdict::Unknown)] { assert!(!admits(answer)); }
    }

    #[test]
    fn a_pando_visit_needs_the_redirect_and_every_name_inside() {
        assert!(visit_admits(Some(Verdict::Active), true));
        assert!(!visit_admits(Some(Verdict::Active), false), "a NAT name outside Pando");
        for answer in [None, Some(Verdict::Inactive), Some(Verdict::Unknown)] {
            assert!(!visit_admits(answer, true), "{answer:?}");
        }
        // The NAT names never close or open Nintendo's row: its verdict is the redirect alone.
        let pando = set(&[[203, 0, 113, 1]]);
        let r = Redirect::new();
        let serial = r.begin();
        assert!(r.publish(serial, classify(&set(&[[203, 0, 113, 1]]), &pando)));
        assert!(!r.retail_open(false) && r.retail_open(true));
    }

    #[test]
    fn the_runtime_check_only_looks_names_up_and_logs_no_name_or_address() {
        let runtime = include_str!("../../runtime/quickplay/pando.rs");
        for call in ["socket(", "connect(", "sendto(", "send(", "event(", "format!"] {
            assert!(!runtime.contains(call), "{call}");
        }
        assert_eq!(runtime.matches("getaddrinfo(").count(), 1);
        assert!(runtime.contains(r#"getaddrinfo(name.as_ptr().cast(), c"443""#));
        // The selection admits a visit only through the names rule (`visit_routes` applies `names_inside`).
        assert!(runtime.contains("pando::visit_routes(") && runtime.contains("pando::visit_admits("));
        for name in ["nncs1-lp1.n.n.srv.nintendo.net", "nncs2-lp1.n.n.srv.nintendo.net"] {
            assert_eq!(runtime.matches(name).count(), 1, "{name}");
        }
        let switch = include_str!("../../runtime/quickplay/switch.rs");
        let logged: Vec<_> = switch.lines().filter(|l| l.contains("event(") && l.contains("Pando")).collect();
        assert_eq!(logged.len(), 1);
        for line in logged {
            assert!(!line.contains(".net") && !line.contains(".srv") && !line.to_ascii_lowercase().contains("refus"), "{line}");
        }
    }

    #[test]
    fn texts_fit_the_banner_and_say_nothing_of_refusal() {
        use text::*;
        for banner in [BANNER, NO_ACCOUNT, UNREACHABLE, NOT_SET_UP, OPEN_FAILED, TIMED_OUT, REDIRECTED] {
            assert!(banner.len() <= 21, "{banner}");
        }
        for any in [BANNER, NO_ACCOUNT, UNREACHABLE, NOT_SET_UP, OPEN_FAILED, TIMED_OUT, SIGN_IN_FIRST, NOT_ACTIVE, REDIRECTED,
                    STATUS_SIGNED_IN, STATUS_THIS_BOOT, STATUS_SIGN_IN, STATUS_STORAGE, SIGNING_IN, SIGNED_OUT, SIGN_IN_ENDED] {
            assert!(!any.to_ascii_lowercase().contains("refus"), "{any}");
            assert!(any.contains("Pando"), "{any}");
        }
    }
}
