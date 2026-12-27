//! P4 (Ruling 987 C): Pando's public player counts, shown the way OpenSmash's are.
//!
//! One anonymous `GET /api/online-counts` on the pinned account origin: no bearer, no cookie,
//! no account or device field. The answer is `{"counts":{"<title id>":n,…}}`; this title is
//! listed under both spellings of its id. The capital spelling is what eden-nx pushes
//! (`{:016X}`), so it is read as Eden; the small spelling as every other client (Switch).
//! A key that is missing or not an integer leaves the total of the others and no split.
//! Nothing is ever guessed: an answer this module cannot read shows nothing.
use super::{ORIGIN, USER_AGENT};
use crate::https::{Response, Scratch};
use std::io;

pub(crate) const PATH: &str = "/api/online-counts";
/// The longest answer read; anything longer shows nothing.
pub(crate) const ANSWER_LIMIT: usize = 4 * 1024;
/// The most bytes read from the stream: the head's limit, the answer's and one byte, so a
/// longer answer is seen as longer and rejected without reading it whole.
pub(crate) const READ_LIMIT: usize = crate::https::HEAD_LIMIT + ANSWER_LIMIT + 1;
/// Asked once on arrival, then every 30 s while the game is at Main or in our menu.
pub(crate) const PERIOD_S: u64 = 30;
/// Without a newer answer, the numbers are withdrawn after 90 s.
pub(crate) const MAX_AGE_MS: u64 = 90_000;
/// The largest count kept (the packed words hold 15 bits per count).
pub(crate) const COUNT_MAX: u16 = 0x7fff;
/// The title id as eden-nx pushes it (Eden).
pub(crate) const EDEN_KEY: &str = "01006A800016E000";
/// The title id as every other client pushes it (Switch).
pub(crate) const SWITCH_KEY: &str = "01006a800016e000";
/// Whether the two spellings mean Eden and Switch: confirmed over 19 paired reads (Ruling 990 C).
/// Were it ever disproved, this becomes false and only the total is shown.
const SPLIT_MEANING: bool = true;

/// Players on Pando for this title: the total, and Eden then Switch when both are known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    pub total: u16,
    pub split: Option<(u16, u16)>,
}

/// The request: origin-form GET with only the fixed `Accept` and `User-Agent` headers.
pub(crate) fn request() -> io::Result<Scratch> {
    crate::https::request_with_auth(ORIGIN, PATH, None, None, Some(USER_AGENT))
}

/// The counts in one answer, or None when it cannot be read whole.
pub(crate) fn answer(response: &io::Result<Response>) -> Option<Counts> {
    let Ok(r) = response else { return None };
    if r.status != 200 || !r.json_content || r.body.bytes().len() > ANSWER_LIMIT { return None; }
    let counts = crate::https::json::field(r.body.bytes(), "counts").ok()??;
    let read = |key| crate::https::json::field(counts.as_bytes(), key).ok().flatten().and_then(count);
    let (eden, switch) = (read(EDEN_KEY), read(SWITCH_KEY));
    if eden.is_none() && switch.is_none() { return None; }
    let total = eden.unwrap_or(0).checked_add(switch.unwrap_or(0)).filter(|total| *total <= COUNT_MAX)?;
    let split = match (eden, switch) {
        (Some(eden), Some(switch)) if SPLIT_MEANING => Some((eden, switch)),
        _ => None,
    };
    Some(Counts { total, split })
}

/// A JSON integer from 0 to `COUNT_MAX`; a sign, fraction, string or anything longer is not one.
fn count(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) { return None; }
    raw.parse::<u16>().ok().filter(|n| *n <= COUNT_MAX)
}

/// When to ask: once on arrival at Main or our menu, then every `PERIOD_S` seconds, only
/// while the game is there and no other job of the worker is out.
#[derive(Debug, Default)]
pub(crate) struct Poll {
    next_at: Option<u64>,
}

impl Poll {
    pub(crate) const fn new() -> Self { Self { next_at: None } }

    /// True when a request starts now (seconds); the next one is then `PERIOD_S` later.
    pub(crate) fn due(&mut self, now: u64, at_main: bool, busy: bool) -> bool {
        if !at_main || busy || self.next_at.is_some_and(|at| now < at) { return false; }
        self.next_at = Some(now.saturating_add(PERIOD_S));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(status: u16, json: bool, body: &str) -> io::Result<Response> {
        Ok(Response { status, json_content: json, body: Scratch::concat(&[body.as_bytes()]) })
    }

    #[test]
    fn the_request_is_one_anonymous_get_on_the_pinned_origin() {
        let request = request().unwrap();
        let text = std::str::from_utf8(request.bytes()).unwrap();
        assert!(text.starts_with("GET /api/online-counts HTTP/1.1\r\n"), "{text}");
        assert!(text.contains("\r\nHost: pandoproject.net\r\n"), "{text}");
        let lower = text.to_ascii_lowercase();
        for header in ["authorization", "apikey", "cookie", "device", "account", "content-length"] {
            assert!(!lower.contains(header), "{header} in {text}");
        }
    }

    #[test]
    fn both_spellings_are_summed_and_split_eden_capital_switch_small() {
        let body = r#"{"counts":{"0100000000010000":4,"01006A800016E000":27,"01006a800016e000":6}}"#;
        assert_eq!(answer(&reply(200, true, body)), Some(Counts { total: 33, split: Some((27, 6)) }));
        let zero = r#"{"counts":{"01006A800016E000":0,"01006a800016e000":0}}"#;
        assert_eq!(answer(&reply(200, true, zero)), Some(Counts { total: 0, split: Some((0, 0)) }));
    }

    #[test]
    fn a_missing_or_malformed_key_leaves_the_total_only() {
        for (body, total) in [
            (r#"{"counts":{"01006A800016E000":27}}"#, 27),
            (r#"{"counts":{"01006a800016e000":6}}"#, 6),
            (r#"{"counts":{"01006A800016E000":"27","01006a800016e000":6}}"#, 6),
            (r#"{"counts":{"01006A800016E000":27,"01006a800016e000":-1}}"#, 27),
            (r#"{"counts":{"01006A800016E000":2.5,"01006a800016e000":6}}"#, 6),
            (r#"{"counts":{"01006A800016E000":27,"01006a800016e000":null}}"#, 27),
        ] {
            assert_eq!(answer(&reply(200, true, body)), Some(Counts { total, split: None }), "{body}");
        }
    }

    #[test]
    fn an_answer_that_cannot_be_read_whole_shows_nothing() {
        let good = r#"{"counts":{"01006A800016E000":27,"01006a800016e000":6}}"#;
        assert_eq!(answer(&reply(503, true, good)), None, "status");
        assert_eq!(answer(&reply(200, false, good)), None, "content type");
        assert_eq!(answer(&Err(io::ErrorKind::TimedOut.into())), None, "transport");
        for body in [
            "{}", r#"{"counts":{}}"#, r#"{"counts":{"0100000000010000":3}}"#, r#"{"counts":[1,2]}"#,
            r#"{"counts":{"01006A800016E000":"x","01006a800016e000":"y"}}"#, "not json",
            // Over the 15-bit count, and a sum over it: never truncated.
            r#"{"counts":{"01006A800016E000":32768}}"#,
            r#"{"counts":{"01006A800016E000":20000,"01006a800016e000":20000}}"#,
            r#"{"counts":{"01006A800016E000":99999999999999999999}}"#,
        ] {
            assert_eq!(answer(&reply(200, true, body)), None, "{body}");
        }
        let long = format!(r#"{{"counts":{{"01006A800016E000":27,"01006a800016e000":6}},"pad":"{}"}}"#, "x".repeat(ANSWER_LIMIT));
        assert_eq!(answer(&reply(200, true, &long)), None, "over 4 KiB");
        let edge = format!(r#"{{"counts":{{"01006A800016E000":27,"01006a800016e000":6}},"p":"{}"}}"#,
                           "x".repeat(ANSWER_LIMIT - good.len() - 7));
        assert_eq!(edge.len(), ANSWER_LIMIT);
        assert_eq!(answer(&reply(200, true, &edge)), Some(Counts { total: 33, split: Some((27, 6)) }), "exactly 4 KiB");
    }

    #[test]
    fn the_read_limit_takes_a_4_kib_answer_whole_and_never_a_longer_one() {
        // What the visit reads from the stream: at most READ_LIMIT bytes, then `answer`.
        let read = |wire: &[u8]| answer(&crate::https::response(io::Read::take(wire, READ_LIMIT as u64)));
        let good = r#"{"counts":{"01006A800016E000":27,"01006a800016e000":6}}"#;
        let edge = format!(r#"{{"counts":{{"01006A800016E000":27,"01006a800016e000":6}},"p":"{}"}}"#,
                           "x".repeat(ANSWER_LIMIT - good.len() - 7));
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";
        let sized = format!("{head}Content-Length: {}\r\n\r\n{edge}", edge.len());
        assert_eq!(read(sized.as_bytes()), Some(Counts { total: 33, split: Some((27, 6)) }), "4 KiB with a length");
        let closed = format!("{head}Connection: close\r\n\r\n{edge}");
        assert_eq!(read(closed.as_bytes()), Some(Counts { total: 33, split: Some((27, 6)) }), "4 KiB to the close");
        let chunked = format!("{head}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{edge}\r\n0\r\n\r\n", edge.len());
        assert_eq!(read(chunked.as_bytes()), Some(Counts { total: 33, split: Some((27, 6)) }), "4 KiB in a chunk");
        // A body that runs on to the close is cut at READ_LIMIT, which is over 4 KiB: nothing shown.
        let endless = format!("{head}\r\n{edge}{}", "x".repeat(READ_LIMIT));
        assert_eq!(read(endless.as_bytes()), None, "longer than the read limit");
    }

    #[test]
    fn the_poll_asks_on_arrival_then_every_30_s_and_only_at_main() {
        let mut poll = Poll::new();
        assert!(!poll.due(100, false, false), "not at Main: never");
        assert!(poll.due(101, true, false), "arrival at Main");
        assert!(!poll.due(102, true, false));
        assert!(!poll.due(130, true, false), "29 s later");
        assert!(!poll.due(131, true, true), "the worker is busy");
        assert!(!poll.due(131, false, false), "searching, arena, character select or match");
        assert!(poll.due(132, true, false), "30 s later, back at Main");
        assert!(!poll.due(161, true, false));
        assert!(poll.due(162, true, false));
        // A new visit starts a new poll: arrival again asks at once.
        let mut next = Poll::new();
        assert!(next.due(163, true, false));
    }

    /// Ruling 996 D, read from the Switch-only sources. A site that answers slowly or not at all
    /// never holds a park, a switch or a sign-in: the request asks no resolver (a blocked lookup
    /// holds the park's permit until it returns, and the lookup helper is shared with the
    /// account jobs) and goes to the address the visit pinned at its selection; none starts
    /// while a park is under way, and an answer that comes back during one is not shown. And
    /// none outlives Main: a request still out when the game leaves the menu ends there.
    #[test]
    fn the_request_holds_no_park_and_ends_when_the_game_leaves_main() {
        let account = include_str!("../../runtime/https_probe/pando_account.rs");
        let body = &account[account.find("pub(in crate::runtime) fn visit_counts(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(!body.contains("resolve"), "no lookup in the counts request");
        assert!(body.contains("SocketAddrV4::new(host, 443)"), "the visit's pinned address");
        assert!(body.contains("a.at_main = true;"), "ends when the game leaves Main");
        let probe = include_str!("../../runtime/https_probe.rs");
        let check = &probe[probe.find("fn check(&self) -> io::Result<()> {").unwrap()..];
        let check = &check[..check.find("\n    }\n").unwrap()];
        assert!(check.contains("if self.at_main && !super::local_scene::main_menu() {"));
        let visit = include_str!("../../runtime/quickplay/pando_visit.rs");
        let renew = &visit[visit.find("fn renew(").unwrap()..visit.find("pub(super) fn retired(").unwrap()];
        assert!(renew.contains("super::account::pando_auth(bound)"), "the pinned address comes from the visit's routes");
        assert!(renew.contains("let parking = super::teardown::park_phase_number() != 0;"));
        assert!(renew.contains("counts.filter(|_| !parking)"), "an answer during a park is not shown");
        assert!(renew.contains("visit.counts.due(now, crate::runtime::local_scene::main_menu(), parking)"),
                "no request while a park is under way");
    }
}
