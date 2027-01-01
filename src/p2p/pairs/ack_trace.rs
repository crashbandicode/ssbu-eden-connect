//! R828 ACK-path trace (diagnostic only): per pair link, cumulative counts of the direct data
//! frames and delivery ACKs this guest wrote and opened, and one line at each ACK-timer hedge
//! or fallback. Room worker only. Counts, sequence numbers and milliseconds: no address, port,
//! member id or name. Nothing here is read by any decision; the link only writes to it.

use crate::log_pace::Pace;
use std::fmt::Write as _;

/// The plain-header kind of a pair data frame (`secure::wire_view::PairKind::Data`).
const DATA: u8 = eden_mainline_adapter::secure::wire_view::PairKind::Data as u8;

/// What one link counted since it was made. Printed in this field order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct AckCounts {
    /// Data frames written straight to the member (the socket took them).
    pub(crate) data_out: u32,
    /// Direct data frames from the member that opened in order.
    pub(crate) open_new: u32,
    /// Direct data frames at or below what this end already had (a repeat).
    pub(crate) open_dup: u32,
    /// Direct data frames past a missing one (not handed on).
    pub(crate) open_gap: u32,
    /// Direct data-kind frames of this pair that did not open, next in order.
    pub(crate) open_other: u32,
    /// Delivery ACKs written straight.
    pub(crate) ack_out_direct: u32,
    /// Delivery ACKs given to the host's queue.
    pub(crate) ack_out_hub: u32,
    /// Delivery ACKs held for the pair's relay route.
    pub(crate) ack_out_relay: u32,
    /// Delivery ACKs opened that moved this end's delivered watermark.
    pub(crate) ack_in_adv: u32,
    /// Delivery ACKs opened that did not.
    pub(crate) ack_in_same: u32,
    /// Pair datagrams the socket's gate dropped because the queue lock was taken. Whole
    /// guest (the inbox is shared by its links), the same value on each link's line.
    pub(crate) inbox_busy: u32,
    /// Pair datagrams the gate dropped because the pass already held HELD. Whole guest.
    pub(crate) inbox_full: u32,
    /// ACK-timer hedges (copies through the host, route kept).
    pub(crate) hedges: u32,
    /// ACK-timer fallbacks (route given up).
    pub(crate) fallbacks: u32,
    /// Ruling 1004 B: packets sent on the stream lane while eight waited for an
    /// acknowledgement on the direct path.
    pub(crate) window_streamed: u32,
    /// Ruling 1004 B: such packets the stream lane did not take, dropped.
    pub(crate) window_dropped: u32,
}

impl AckCounts {
    /// Whether a gap, a drop or an ACK wait was counted since `then`.
    fn worse(&self, then: &Self) -> bool {
        self.open_gap > then.open_gap || self.open_other > then.open_other
            || self.inbox_busy > then.inbox_busy || self.inbox_full > then.inbox_full
            || self.hedges > then.hedges || self.fallbacks > then.fallbacks
            || self.window_dropped > then.window_dropped
    }
}

/// Ruling 1002 C6: the game broadcast stream on one link (or, for `host`, the copies to the
/// creator and to members without a link). Counts only; they stay in release.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct StreamCounts {
    /// Copies sealed on the pair's stream lane and given to the socket once.
    pub(crate) sent: u32,
    /// Stream copies from the member handed to the room.
    pub(crate) received: u32,
    /// Highest accepted stream sequence minus the frames accepted, per term, summed (21:39Z
    /// review point 14). A lost bare acknowledgement counts too; a late frame lowers it.
    pub(crate) missing: u32,
    /// Copies handed to the room that opened below the highest sequence already accepted.
    pub(crate) late: u32,
    /// Addressed copies given to the host's queue.
    pub(crate) hub: u32,
    /// Game broadcasts sent as the one hub broadcast while this link existed.
    pub(crate) single: u32,
    /// Stream stalls that sent the pair back to the host path.
    pub(crate) stalls: u32,
    /// Frames without a copy this end sent on the stream lane: bare acknowledgements and
    /// the hold's probes.
    pub(crate) acks: u32,
    /// The core's hold count for this pair (`stream_holds`), read when the line is written.
    pub(crate) holds: u32,
    /// Ruling 1006 B8: copies sealed for this pair's volunteer route (DATA only; also in sent).
    pub(crate) via_sent: u32,
    /// Copies that came by the volunteer and were handed to the room (DATA only).
    pub(crate) via_received: u32,
    /// Copies this end did not seal for the volunteer because its own allowance was spent
    /// (the core's count, read on the worker's turn); they went by the hub.
    pub(crate) via_budget: u32,
}

impl StreamCounts {
    /// Whether a loss, a hold or a stall was counted since `then`.
    fn worse(&self, then: &Self) -> bool {
        self.missing > then.missing || self.stalls > then.stalls
            || self.holds > then.holds || self.via_budget > then.via_budget
    }
}

/// `p2p links stream link=<i|host> sent=.. received=.. missing=.. late=.. hub=.. single=..
/// stalls=.. acks=.. holds=.. via_sent=.. via_received=.. via_budget=..`, cumulative. No address,
/// identity or payload.
pub(crate) fn stream_line(link: Option<usize>, c: &StreamCounts) -> String {
    let link = link.map_or_else(|| "host".to_owned(), |index| index.to_string());
    format!(
        "p2p links stream link={link} sent={} received={} missing={} late={} hub={} single={} stalls={} acks={} holds={} via_sent={} via_received={} via_budget={}",
        c.sent, c.received, c.missing, c.late, c.hub, c.single, c.stalls, c.acks, c.holds, c.via_sent, c.via_received, c.via_budget,
    )
}

/// A stream counts line while the counts move, as `Pace` says.
#[derive(Debug, Default)]
pub(super) struct StreamTrace {
    pub(super) counts: StreamCounts,
    /// The highest stream sequence accepted from the member in `term`.
    top: u64,
    /// The newest term a stream frame from the member opened in.
    term: u64,
    shown: StreamCounts,
    pace: Pace,
}

impl StreamTrace {
    /// The highest stream sequence taken so far (tests).
    #[cfg(test)]
    pub(super) fn top(&self) -> u64 { self.top }

    /// An authenticated stream frame of `sequence` in `term` opened; `data` whether it
    /// carried a copy. Each term's sequence starts at 1: a newer term starts `top` over; a
    /// frame of an older term, or below `top`, is one counted missing that came after all.
    pub(super) fn opened(&mut self, sequence: u64, term: u64, data: bool) {
        if term > self.term { (self.term, self.top) = (term, 0); }
        if term == self.term && sequence > self.top {
            let gap = sequence.saturating_sub(self.top.saturating_add(1)).min(u64::from(u32::MAX)) as u32;
            self.counts.missing = self.counts.missing.saturating_add(gap);
            self.top = sequence;
            return;
        }
        self.counts.missing = self.counts.missing.saturating_sub(1);
        if data { bump(&mut self.counts.late); }
    }

    pub(super) fn line(&mut self, link: Option<usize>, now: u64, line: &mut dyn FnMut(&str)) {
        if self.counts != self.shown && self.pace.due(self.counts.worse(&self.shown), now) { self.last(link, line); }
    }

    /// The counts not written yet: the link or the room is over.
    pub(super) fn last(&mut self, link: Option<usize>, line: &mut dyn FnMut(&str)) {
        if self.counts != self.shown {
            self.shown = self.counts;
            line(&stream_line(link, &self.counts));
        }
    }
}

/// The moment an ACK wait ended on a link: a hedge or a fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AckWait {
    pub(crate) fallback: bool,
    /// The sequence of the last data frame written straight on this link (0: none yet).
    pub(crate) sent: u64,
    /// The last sequence the member acknowledged.
    pub(crate) acked: u64,
    /// Since the last data frame was written straight on this link; None: never.
    pub(crate) out_ms: Option<u64>,
    /// Since the last direct frame from the member opened; None: never.
    pub(crate) in_ms: Option<u64>,
    /// A data frame was written straight after the wait began.
    pub(crate) newer_out: bool,
    /// How long the wait had lasted.
    pub(crate) age_ms: u64,
}

/// A link's trace state. Plain integers owned by the worker.
#[derive(Debug, Default)]
pub(super) struct AckTrace {
    pub(super) counts: AckCounts,
    /// Last direct data frame written: its sequence and when.
    out: Option<(u64, u64)>,
    /// When the last direct frame from the member opened.
    in_at: Option<u64>,
    /// The highest data sequence this end saw open in order, on any path. Handover retains it.
    received: u64,
    /// The wait that ended on this pass, for the next line.
    pub(super) wait: Option<AckWait>,
    shown: AckCounts,
    pace: Pace,
}

pub(super) fn bump(count: &mut u32) { *count = count.wrapping_add(1); }

fn sequence(frame: &[u8]) -> Option<u64> { frame.get(24..32)?.try_into().ok().map(u64::from_be_bytes) }

impl AckTrace {
    /// A data frame the socket took for the direct route.
    pub(super) fn wrote(&mut self, frame: &[u8], now: u64) {
        bump(&mut self.counts.data_out);
        self.out = Some((sequence(frame).unwrap_or(0), now));
    }

    /// A data frame of this link opened in order, on any path.
    pub(super) fn received(&mut self, frame: &[u8]) {
        if let Some(sequence) = sequence(frame) {
            self.received = sequence;
        }
    }

    /// A direct datagram of this link was tried; `data` whether it opened as data, `any`
    /// whether it opened at all.
    pub(super) fn direct(&mut self, datagram: &[u8], data: bool, any: bool, now: u64) {
        if any { self.in_at = Some(now); }
        if datagram.get(5) != Some(&DATA) { return; }
        if data {
            bump(&mut self.counts.open_new);
            self.received(datagram);
            return;
        }
        let Some(sequence) = sequence(datagram) else { return };
        // PairSession switches keys but keeps the ordered delivery sequence.
        let through = self.received;
        if sequence <= through {
            bump(&mut self.counts.open_dup);
        } else if sequence > through.saturating_add(1) {
            bump(&mut self.counts.open_gap);
        } else {
            bump(&mut self.counts.open_other);
        }
    }

    /// An ACK-timer hedge or fallback at `now`, of a wait that began at `since`.
    pub(super) fn waited(&mut self, fallback: bool, acked: u64, since: u64, now: u64) {
        bump(if fallback { &mut self.counts.fallbacks } else { &mut self.counts.hedges });
        self.wait = Some(AckWait {
            fallback,
            sent: self.out.map_or(0, |(sequence, _)| sequence),
            acked,
            out_ms: self.out.map(|(_, at)| now.saturating_sub(at)),
            in_ms: self.in_at.map(|at| now.saturating_sub(at)),
            newer_out: self.out.is_some_and(|(_, at)| at > since),
            age_ms: now.saturating_sub(since),
        });
    }

    /// The lines due for this link (`index` in this guest's link list): its ACK-wait line,
    /// and its counts when they moved, as `Pace` says.
    pub(super) fn lines(&mut self, index: usize, inbox: (u32, u32), now: u64, line: &mut dyn FnMut(&str)) {
        let wait = self.wait.take();
        if let Some(wait) = &wait { line(&wait_line(index, wait)); }
        let counts = self.with(inbox);
        if counts != self.shown && self.pace.due(counts.worse(&self.shown), now) { self.last(index, inbox, line); }
    }

    fn with(&self, (inbox_busy, inbox_full): (u32, u32)) -> AckCounts { AckCounts { inbox_busy, inbox_full, ..self.counts } }

    /// The counts not written yet: the link or the room is over.
    pub(super) fn last(&mut self, index: usize, inbox: (u32, u32), line: &mut dyn FnMut(&str)) {
        let counts = self.with(inbox);
        if counts != self.shown {
            self.shown = counts;
            line(&counts_line(index, &counts));
        }
    }
}

/// `p2p links ack link=<i> data_out=.. open_new=.. open_dup=.. open_gap=.. open_other=..
/// ack_out_direct=.. ack_out_hub=.. ack_out_relay=.. ack_in_adv=.. ack_in_same=..
/// inbox_busy=.. inbox_full=.. hedges=.. fallbacks=.. window_streamed=.. window_dropped=..`, cumulative.
pub(crate) fn counts_line(index: usize, c: &AckCounts) -> String {
    let mut text = format!("p2p links ack link={index}");
    let fields: [(&str, u32); 16] = [
        ("data_out", c.data_out), ("open_new", c.open_new), ("open_dup", c.open_dup),
        ("open_gap", c.open_gap), ("open_other", c.open_other),
        ("ack_out_direct", c.ack_out_direct), ("ack_out_hub", c.ack_out_hub),
        ("ack_out_relay", c.ack_out_relay), ("ack_in_adv", c.ack_in_adv),
        ("ack_in_same", c.ack_in_same), ("inbox_busy", c.inbox_busy),
        ("inbox_full", c.inbox_full), ("hedges", c.hedges), ("fallbacks", c.fallbacks),
        ("window_streamed", c.window_streamed), ("window_dropped", c.window_dropped),
    ];
    for (name, value) in fields { let _ = write!(text, " {name}={value}"); }
    text
}

/// `p2p links ack_wait link=<i> at=hedge|fallback sent=<seq> acked=<seq> out_ms=<ms|none>
/// in_ms=<ms|none> newer_out=0|1 age_ms=<ms>`.
pub(crate) fn wait_line(index: usize, w: &AckWait) -> String {
    let ms = |value: Option<u64>| value.map_or_else(|| "none".to_owned(), |ms| ms.to_string());
    format!(
        "p2p links ack_wait link={index} at={} sent={} acked={} out_ms={} in_ms={} newer_out={} age_ms={}",
        if w.fallback { "fallback" } else { "hedge" }, w.sent, w.acked, ms(w.out_ms), ms(w.in_ms),
        u8::from(w.newer_out), w.age_ms,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, sequence: u64, term: u64) -> Vec<u8> {
        let mut frame = vec![0; 48];
        frame[..5].copy_from_slice(b"EDMT\x02");
        frame[5] = kind;
        frame[24..32].copy_from_slice(&sequence.to_be_bytes());
        frame[32..40].copy_from_slice(&term.to_be_bytes());
        frame
    }

    #[test]
    fn the_lines_have_the_documented_fields_in_order_and_no_identity() {
        let counts = AckCounts { data_out: 1, open_new: 2, open_dup: 3, open_gap: 4, open_other: 5, ack_out_direct: 6, ack_out_hub: 7, ack_out_relay: 8, ack_in_adv: 9, ack_in_same: 10, inbox_busy: 11, inbox_full: 12, hedges: 13, fallbacks: 14, window_streamed: 15, window_dropped: 16 };
        assert_eq!(counts_line(0, &counts), "p2p links ack link=0 data_out=1 open_new=2 open_dup=3 open_gap=4 open_other=5 ack_out_direct=6 ack_out_hub=7 ack_out_relay=8 ack_in_adv=9 ack_in_same=10 inbox_busy=11 inbox_full=12 hedges=13 fallbacks=14 window_streamed=15 window_dropped=16");
        let wait = AckWait { fallback: false, sent: 41, acked: 39, out_ms: Some(12), in_ms: None, newer_out: true, age_ms: 251 };
        assert_eq!(wait_line(1, &wait), "p2p links ack_wait link=1 at=hedge sent=41 acked=39 out_ms=12 in_ms=none newer_out=1 age_ms=251");
        let fallback = AckWait { fallback: true, newer_out: false, in_ms: Some(0), ..wait };
        assert_eq!(wait_line(0, &fallback), "p2p links ack_wait link=0 at=fallback sent=41 acked=39 out_ms=12 in_ms=0 newer_out=0 age_ms=251");
        for text in [counts_line(0, &counts), wait_line(1, &wait)] { assert!(!text.contains("refus")); }
    }

    #[test]
    fn the_stream_line_counts_gaps_and_late_frames_and_names_nobody() {
        let mut trace = StreamTrace::default();
        // Term 7: 1, 2, then 5 (3 and 4 missing), then 4 late (one missing less), then a
        // bare acknowledgement 6, then a bare acknowledgement 3 that came late (not a late
        // copy, still one missing less).
        for (sequence, data) in [(1, true), (2, true), (5, true), (4, true), (6, false), (3, false)] {
            trace.opened(sequence, 7, data);
        }
        assert_eq!((trace.counts.missing, trace.counts.late, trace.top), (0, 1, 6));
        // A hand-over: term 8 starts at 1 again; 1 and 3 (2 missing); a term-7 copy that
        // was missing comes after (late, one missing less); 2 then fills the gap.
        trace.counts.missing = 5;
        for (sequence, term) in [(1, 8), (3, 8), (9, 7), (2, 8)] { trace.opened(sequence, term, true); }
        assert_eq!((trace.counts.missing, trace.counts.late, trace.top, trace.term), (4, 3, 3, 8));
        let mut lines = Vec::new();
        trace.line(Some(0), 1_000, &mut |text| lines.push(text.to_owned()));
        (trace.counts.sent, trace.counts.acks, trace.counts.holds) = (3, 2, 1);
        trace.line(Some(0), 1_001, &mut |text| lines.push(text.to_owned()));
        trace.line(None, 6_000, &mut |text| lines.push(text.to_owned()));
        assert_eq!(lines, [
            "p2p links stream link=0 sent=0 received=0 missing=4 late=3 hub=0 single=0 stalls=0 acks=0 holds=0 via_sent=0 via_received=0 via_budget=0",
            "p2p links stream link=host sent=3 received=0 missing=4 late=3 hub=0 single=0 stalls=0 acks=2 holds=1 via_sent=0 via_received=0 via_budget=0",
        ]);
        assert!(lines.iter().all(|text| !text.contains("refus")));
    }

    #[test]
    fn direct_data_is_classified_against_the_highest_in_order_sequence_across_terms() {
        let mut trace = AckTrace::default();
        trace.direct(&frame(DATA, 1, 7), true, true, 10);
        trace.received(&frame(DATA, 2, 7));
        trace.direct(&frame(DATA, 2, 7), false, false, 11);
        trace.direct(&frame(DATA, 5, 7), false, false, 12);
        trace.direct(&frame(DATA, 3, 7), false, false, 13);
        // A new term retains the watermark; a non-data frame only marks the time.
        trace.direct(&frame(DATA, 2, 8), false, false, 14);
        trace.direct(&frame(5, 9, 7), false, true, 15);
        let c = trace.counts;
        assert_eq!((c.open_new, c.open_dup, c.open_gap, c.open_other), (1, 2, 1, 1));
        assert_eq!(trace.in_at, Some(15));
    }

    #[test]
    fn counts_lines_stay_rate_bounded_even_on_wait_lines() {
        let mut trace = AckTrace::default();
        let mut lines = Vec::new();
        trace.wrote(&frame(DATA, 1, 1), 1_000);
        trace.lines(0, (0, 0), 1_000, &mut |text| lines.push(text.to_owned()));
        trace.wrote(&frame(DATA, 2, 1), 1_100);
        trace.lines(0, (0, 0), 1_100, &mut |text| lines.push(text.to_owned()));
        assert_eq!(lines.len(), 1);
        trace.waited(false, 0, 1_000, 1_250);
        trace.lines(0, (0, 1), 1_250, &mut |text| lines.push(text.to_owned()));
        assert_eq!(lines.len(), 2);
        assert!(lines[1].starts_with("p2p links ack_wait link=0 at=hedge sent=2 acked=0 out_ms=150 in_ms=none newer_out=1 age_ms=250"), "{}", lines[1]);
        trace.lines(0, (0, 1), 5_999, &mut |text| lines.push(text.to_owned()));
        assert_eq!(lines.len(), 2);
        trace.lines(0, (0, 1), 6_000, &mut |text| lines.push(text.to_owned()));
        assert_eq!(lines.len(), 3);
        assert!(lines[2].ends_with("inbox_busy=0 inbox_full=1 hedges=1 fallbacks=0 window_streamed=0 window_dropped=0"), "{}", lines[2]);
        // Nothing moved: no line.
        trace.lines(0, (0, 1), 11_000, &mut |text| lines.push(text.to_owned()));
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn a_link_that_loses_nothing_has_one_line_of_each_kind_a_minute() {
        let (mut ack, mut stream, mut at) = (AckTrace::default(), StreamTrace::default(), Vec::new());
        for now in (0..200_000).step_by(100) {
            ack.counts.data_out += 1;
            stream.counts.sent += 6;
            ack.lines(0, (0, 0), now, &mut |_| at.push(("ack", now)));
            stream.line(Some(0), now, &mut |_| at.push(("stream", now)));
        }
        assert_eq!(at, [0, 60_000, 120_000, 180_000].map(|now| [("ack", now), ("stream", now)]).concat());
    }

    #[test]
    fn loss_stalls_and_gaps_are_written_at_once() {
        type Change = fn(&mut AckTrace, &mut StreamTrace);
        let worse: [(&str, Change); 10] = [
            ("ack", |ack, _| ack.counts.open_gap += 1), ("ack", |ack, _| ack.counts.open_other += 1),
            ("ack", |ack, _| ack.counts.hedges += 1), ("ack", |ack, _| ack.counts.fallbacks += 1),
            ("ack", |ack, _| ack.counts.window_dropped += 1), ("stream", |_, stream| stream.counts.missing += 1),
            ("stream", |_, stream| stream.counts.stalls += 1), ("stream", |_, stream| stream.counts.holds += 1),
            ("stream", |_, stream| stream.counts.via_budget += 1), ("", |ack, _| ack.counts.open_dup += 1),
        ];
        for (kind, change) in worse {
            let (mut ack, mut stream, mut at) = (AckTrace::default(), StreamTrace::default(), Vec::new());
            (ack.counts.data_out, stream.counts.sent) = (1, 1);
            for now in (0..60_000).step_by(100) {
                if now == 30_000 { change(&mut ack, &mut stream); }
                ack.lines(0, (0, 0), now, &mut |_| at.push(("ack", now)));
                stream.line(Some(0), now, &mut |_| at.push(("stream", now)));
            }
            let mut wanted = vec![("ack", 0), ("stream", 0)];
            if !kind.is_empty() { wanted.push((kind, 30_000)); }
            assert_eq!(at, wanted);
        }
        let mut inbox = AckTrace::default();
        let mut at = Vec::new();
        inbox.counts.data_out = 1;
        for now in (0..60_000).step_by(100) { inbox.lines(0, (0, u32::from(now >= 30_000)), now, &mut |_| at.push(now)); }
        assert_eq!(at, [0, 30_000]);
    }

    /// How long a line about a failed join stays on the card while a match goes on: `links`
    /// other players, 60 packets a second each way, and one lost packet on each link every
    /// `loss_ms`. The real lines, written through the real file code.
    fn covered_minutes(name: &str, links: usize, loss_ms: u64) -> u64 {
        use crate::event_log::{append_to, format_line, RoomCounts, RoomLog, CAP};
        let dir = std::env::temp_dir().join(format!("ssc-evening-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.log");
        let written = std::cell::Cell::new(0u64);
        let write = |now: u64, text: &str| {
            let mut line = [0; 512];
            let n = format_line(&mut line, 45_000_000 + now, text);
            append_to(&path, &line[..n]).unwrap();
            written.set(written.get() + n as u64);
        };
        write(0, "p2p joiner missed reason=no_packet seen_ms_ago=60000");
        let there = || ["events.log", "events.previous.log"].iter()
            .any(|name| std::fs::read_to_string(dir.join(name)).is_ok_and(|text| text.contains("joiner missed")));
        let mut room = RoomLog::default();
        let mut counts = RoomCounts { role: "guest", epoch: 1, members: links as u32 + 1, ..Default::default() };
        let mut traces: Vec<_> = (0..links).map(|_| (AckTrace::default(), StreamTrace::default())).collect();
        let mut sure = 0;
        for now in (0..48 * 3_600_000).step_by(100) {
            counts.kinds[0] += 6;
            counts.kinds[1] += 6 * links as u64;
            room.service(&counts, now, |line| write(now, line));
            for (index, (ack, stream)) in traces.iter_mut().enumerate() {
                if now % 500 == 0 { ack.counts.data_out += 1; ack.counts.open_new += 1; ack.counts.ack_in_adv += 1; ack.counts.ack_out_direct += 1; }
                stream.counts.sent += 6;
                stream.counts.received += 6;
                if now % loss_ms == loss_ms - 100 { stream.counts.missing += 1; }
                ack.lines(index, (0, 0), now, &mut |line| write(now, line));
                stream.line(Some(index), now, &mut |line| write(now, line));
            }
            // What is certain: the last CAP bytes. A player who sends the log can be anywhere
            // between one and two full files.
            if written.get() <= CAP { sure = now; }
            if now % 60_000 == 0 && !there() { break; }
        }
        assert!(!there(), "bounded");
        println!("{name}: a failed join stays for at least {} minutes", sure / 60_000);
        sure / 60_000
    }

    #[test]
    fn a_failed_join_outlasts_a_long_evening() {
        // Before 0.3.4 kept two files: 44 minutes for two players.
        let two = covered_minutes("two players", 1, 3_600_000);
        assert!(two >= 480, "{two}");
        let four = covered_minutes("four players", 3, 3_600_000);
        assert!(four >= 180, "{four}");
        // A bad connection: a loss every second all the time.
        let bad = covered_minutes("two players, bad connection", 1, 1_000);
        assert!(bad >= 420, "{bad}");
    }

    /// The false missing count: a bare chair feedback frame takes its place in the sequence, so
    /// data, feedback, data leaves no hole.
    #[test]
    fn a_bare_feedback_frame_leaves_no_hole() {
        let mut trace = StreamTrace::default();
        for (sequence, data) in [(1, true), (2, false), (3, true), (4, false), (5, false), (6, true)] { trace.opened(sequence, 7, data); }
        assert_eq!((trace.counts.missing, trace.counts.late), (0, 0));
    }
}
