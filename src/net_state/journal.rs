//! The networking decisions of `ssc.net/1` as lines for `events.log`, so a session played by
//! hand leaves a record on the card (coordinator Ruling 501). The room worker feeds it the
//! snapshot it already takes for the bridge; nothing here runs in a game hook, locks, allocates
//! or reads game memory. Lines hold classes, counts and times only: no address, port, code,
//! id, name or rating.
use super::{
    lease_end_name, CauseName, KindName, Route, Snapshot, Visit, CLASS_NAMES, DELIVERY_NAMES, DROP_NAMES, ERRNO_NAMES,
    WIDE, WIDE_NAMES,
};
use core::fmt::{self, Write};

/// A counters line is written this often while a peer link's counts move, and once when it ends.
pub const COUNTERS_MS: u64 = 5_000;
/// The longest line this module writes; `events.log` cuts a line at 512 bytes with its stamp.
pub const LINE_MAX: usize = 448;

/// A line of at most `LINE_MAX` bytes. Text that does not fit is cut at a character boundary.
pub(super) struct Line {
    bytes: [u8; LINE_MAX],
    len: usize,
}

impl Line {
    pub(super) fn new() -> Self {
        Self { bytes: [0; LINE_MAX], len: 0 }
    }

    pub(super) fn text(&self) -> &str {
        // Only whole `str` pieces are copied in.
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl Write for Line {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let room = LINE_MAX - self.len;
        let mut take = text.len().min(room);
        while !text.is_char_boundary(take) {
            take -= 1;
        }
        self.bytes[self.len..self.len + take].copy_from_slice(&text.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

/// ` name[a=1,b=2]` with only the counts that moved; nothing when none did.
pub(super) fn moved(line: &mut Line, name: &str, names: &[&str], now: &[u64], then: &[u64]) {
    let mut open = false;
    for ((key, now), then) in names.iter().zip(now).zip(then) {
        let delta = now.wrapping_sub(*then);
        if delta != 0 {
            let _ = if open { write!(line, ",{key}={delta}") } else { write!(line, " {name}[{key}={delta}") };
            open = true;
        }
    }
    if open {
        let _ = line.write_str("]");
    }
}

/// Whether any forwarder count differs between two snapshots.
fn traffic_moved(now: &Snapshot, then: &Snapshot) -> bool {
    (now.delivered, now.retried, now.send_error, now.dlv_delivered, now.dlv_retried)
        != (then.delivered, then.retried, then.send_error, then.dlv_delivered, then.dlv_retried)
        || (now.miss_frame, now.miss_scope) != (then.miss_frame, then.miss_scope)
        || now.drops != then.drops
        || now.dlv_drops != then.dlv_drops
        || now.queue_full != then.queue_full
        || now.hook_errno != then.hook_errno
}

/// One peer link of a relay visit: from its first peer or datagram to the visit's end.
#[derive(Clone, Copy)]
struct Link {
    since_ms: u64,
    base: Snapshot,
    /// The counts of the newest counters line.
    shown: Snapshot,
    next_ms: u64,
    first_out: bool,
    first_in: bool,
}

/// Change-only lines about the visit, and counters while a peer link exists.
#[derive(Default)]
pub struct Journal {
    last: Option<Snapshot>,
    link: Option<Link>,
    wide_shown: [u64; WIDE],
    wide_next_ms: u64,
    arrivals: super::arrivals::Shown,
    leaves: super::game_view::Shown,
}

impl Journal {
    /// Whether peer tags have their salt for this boot.
    pub fn salted(&self) -> bool {
        self.arrivals.salted()
    }

    /// Room worker, once a boot, with eight bytes from the system's random source.
    pub fn salt(&mut self, salt: u64) {
        self.arrivals.salt(salt);
    }

    /// Called from the room worker with the newest snapshot. `line` gets each new line.
    pub fn service(&mut self, now: &Snapshot, now_ms: u64, mut line: impl FnMut(&str)) {
        let Some(then) = self.last.replace(*now) else {
            self.wide_shown = now.wide;
            return;
        };
        let mut out = Line::new();
        if (now.visit, now.visit_gen, now.route) != (then.visit, then.visit_gen, then.route)
            || now.service != then.service
        {
            // The Bridge names configured rows. Never copy their user-supplied text to either log.
            let service = match now.service {
                "" | "none" => "none",
                name @ ("nintendo" | "eden-nso" | "opensmash-mock" | "opensmash-official") => name,
                _ => "file",
            };
            let _ = write!(out, "net visit={} service={service} route={}", now.visit.name(), now.route.name());
            line(out.text());
            out = Line::new();
        }
        if now.cause_gen != then.cause_gen {
            let _ = write!(out, "net cause={}", CauseName(now.cause));
            line(out.text());
            out = Line::new();
        }
        if now.close_kind != then.close_kind && now.close_kind != 0 {
            let _ = write!(out, "net closed kind={}", KindName(now.close_kind));
            line(out.text());
            out = Line::new();
        }
        if now.lease_end_gen != then.lease_end_gen {
            let _ = write!(out, "net lease end reason={}", lease_end_name(now.lease_end));
            line(out.text());
            out = Line::new();
        }
        if now.park != then.park {
            let _ = write!(out, "net park={}", now.park.name());
            line(out.text());
            out = Line::new();
        }
        if now.worker_removed != then.worker_removed {
            let _ = write!(out, "net worker={} removed={}", now.worker.name(), now.worker_removed);
            line(out.text());
            out = Line::new();
        }
        if now.peers != then.peers {
            let _ = write!(out, "net peers={}", now.peers);
            line(out.text());
            out = Line::new();
        }
        // The send hook can count one of these on every datagram: one line per period.
        if now.wide != self.wide_shown && now_ms >= self.wide_next_ms {
            let _ = out.write_str("net admitted");
            moved(&mut out, "outside", &WIDE_NAMES, &now.wide, &self.wide_shown);
            line(out.text());
            self.wide_shown = now.wide;
            self.wide_next_ms = now_ms + COUNTERS_MS;
        }
        self.peer_link(now, &then, now_ms, &mut line);
        // Who sends to this seat and where it lands (coordinator Ruling 531).
        super::ARRIVALS.report(&mut self.arrivals, now_ms, &mut line);
        // What the game's own error paths said (coordinator Order R562).
        super::OWN.report(&mut self.leaves, &mut line);
        super::LEAVES.report(&mut self.leaves, now_ms, super::ARRIVALS.phase(now_ms), &mut line);
    }

    fn peer_link(&mut self, now: &Snapshot, then: &Snapshot, now_ms: u64, line: &mut impl FnMut(&str)) {
        // The official relay announces no roster, so a peer count cannot be the only sign of
        // a link: the first datagram counted either way on a relay visit starts one too.
        let ended = now.route != Route::Relay || !matches!(now.visit, Visit::Admitted | Visit::Entered);
        if self.link.is_none() {
            if ended || (now.peers == 0 && !traffic_moved(now, then)) {
                return;
            }
            // Counts before the link are not its own. The turn that starts it may already
            // hold its first datagrams, so it is read below as well.
            self.link = Some(Link {
                since_ms: now_ms,
                base: *then,
                shown: *then,
                next_ms: now_ms + COUNTERS_MS,
                first_out: false,
                first_in: false,
            });
        }
        let Some(link) = &mut self.link else { return };
        let age_ms = now_ms.saturating_sub(link.since_ms);
        if !link.first_out && now.delivered != link.base.delivered {
            link.first_out = true;
            let mut out = Line::new();
            let _ = write!(out, "net first out after_ms={age_ms}");
            line(out.text());
        }
        if !link.first_in && now.dlv_delivered != link.base.dlv_delivered {
            link.first_in = true;
            let mut out = Line::new();
            let _ = write!(out, "net first in after_ms={age_ms}");
            line(out.text());
        }
        // A quiet link writes nothing between its start and its end.
        if ended || (now_ms >= link.next_ms && traffic_moved(now, &link.shown)) {
            link.next_ms = now_ms + COUNTERS_MS;
            link.shown = *now;
            line(counters(now, &link.base, age_ms, ended).text());
        }
        if ended {
            self.link = None;
        }
    }
}

/// Counts since the link began: game to relay (`out`), relay to game (`in`), and what was
/// refused, dropped, missed or held on each side.
fn counters(now: &Snapshot, base: &Snapshot, age_ms: u64, ended: bool) -> Line {
    let mut out = Line::new();
    let _ = write!(
        out,
        "net link {} s={} out={} out.retry={} in={} in.retry={}",
        if ended { "end" } else { "live" },
        age_ms / 1_000,
        now.delivered.wrapping_sub(base.delivered),
        now.retried.wrapping_sub(base.retried),
        now.dlv_delivered.wrapping_sub(base.dlv_delivered),
        now.dlv_retried.wrapping_sub(base.dlv_retried),
    );
    let send_errors = now.send_error.wrapping_sub(base.send_error);
    if send_errors != 0 {
        let _ = write!(out, " send_error={send_errors} kind={}", KindName(now.send_error_kind));
    }
    let misses = [now.miss_frame, now.miss_scope];
    moved(&mut out, "out.drop", &DROP_NAMES, &now.drops, &base.drops);
    moved(&mut out, "in.drop", &DELIVERY_NAMES, &now.dlv_drops, &base.dlv_drops);
    moved(&mut out, "in.miss", &["frame", "scope"], &misses, &[base.miss_frame, base.miss_scope]);
    moved(&mut out, "in.full", &CLASS_NAMES, &now.queue_full, &base.queue_full);
    moved(&mut out, "hook.errno", &ERRNO_NAMES, &now.hook_errno, &base.hook_errno);
    out
}
