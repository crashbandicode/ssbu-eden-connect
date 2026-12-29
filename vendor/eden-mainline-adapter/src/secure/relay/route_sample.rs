use super::{RelayLegSample, UNKNOWN_ACK_DELAY_MS, feedback::MIN_INTERVAL_MS};
use crate::secure::pair_delivery::DIRECT_WINDOW;
use crate::secure::timing::{ACK_STRIKES, ACK_WAIT_MS};

const EWMA_FRACTION: u32 = 8;
pub(super) const UNKNOWN_LOSS: u16 = u16::MAX;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::secure) enum StreamCarrier {
    Direct,
    Relay,
}

/// The report slots one loss figure looks back over: as many as a decision
/// needs qualifying reports.
const LOSS_SLOTS: usize = 3;
/// Sequences leave the replay window this far behind the newest. Fewer
/// retirements than one window are not a loss sample: on a lane with a
/// handful of frames one missing frame would be most of the figure.
const LOSS_MIN_FRAMES: u64 = 64;

/// Count only authenticated receives that have aged out of the existing
/// replay window, and only within runs on one physical carrier.
///
/// The figure is the smaller of the newest slot's loss and the loss over the
/// last `LOSS_SLOTS` slots. A few frames missing once are then below the
/// ceiling on a lane at game rate, a burst counts for the one slot it fell
/// in, and loss that goes on is reported in every slot.
#[derive(Default)]
pub(in crate::secure) struct ReceiveLoss {
    run: Option<(StreamCarrier, u64)>,
    window: Option<u64>,
    ambiguous: bool,
    expected: u64,
    received: u64,
    /// Expected and received of the last complete slots, newest first.
    slots: [(u64, u64); LOSS_SLOTS],
    previous: Option<(u64, u16)>,
}

fn per_mille((expected, received): (u64, u64)) -> u16 {
    ((u128::from(expected.saturating_sub(received)) * 1_000) / u128::from(expected.max(1))) as u16
}

impl ReceiveLoss {
    pub fn observe(
        &mut self, window: &crate::secure::replay::Replay, carrier: StreamCarrier,
        sequence: u64, now: u64,
    ) {
        let slot = now / MIN_INTERVAL_MS;
        if self.window.is_some_and(|previous| slot < previous) {
            return;
        }
        if self.window != Some(slot) {
            let complete = !self.ambiguous && self.window.is_some_and(|previous| slot - previous == 1);
            if complete {
                self.slots.rotate_right(1);
                self.slots[0] = (self.expected, self.received);
            } else {
                self.slots = Default::default();
            }
            let total = self.slots.iter().fold((0, 0), |sum, slot| (sum.0 + slot.0, sum.1 + slot.1));
            self.previous = (self.expected > 0 && total.0 >= LOSS_MIN_FRAMES)
                .then(|| (slot, per_mille(self.slots[0]).min(per_mille(total))));
            self.window = Some(slot);
            self.expected = 0;
            self.received = 0;
            self.ambiguous = false;
        }
        let Some((current, since)) = self.run else {
            self.run = Some((carrier, sequence));
            return;
        };
        if current != carrier {
            self.run = Some((carrier, sequence));
            self.previous = None;
            self.slots = Default::default();
            self.ambiguous = true;
            return;
        }
        if carrier == StreamCarrier::Direct && !self.ambiguous {
            let (expected, received) = window.retiring(sequence, since);
            self.expected = self.expected.saturating_add(expected);
            self.received = self.received.saturating_add(received);
        }
    }

    pub fn direct_per_mille(&self, now: u64) -> Option<u16> {
        let (slot, loss) = self.previous?;
        (now / MIN_INTERVAL_MS == slot && !self.ambiguous
            && self.run.is_some_and(|(carrier, _)| carrier == StreamCarrier::Direct)).then_some(loss)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct RelayStreamSample {
    pub leg: RelayLegSample,
    pub mean_ack_delay_ms: u16,
    pub sampled_at_ms: u64,
}


#[derive(Clone, Copy)]
struct Sealed {
    sequence: u64,
    ackable: bool,
    acknowledgement: u64,
    opened_at: Option<u64>,
}

#[derive(Clone, Copy, Default)]
struct Sent {
    sequence: u64,
    at: u64,
}

/// Track only the bounded set of exact sends that may still be sampled.
/// Neither retransmission nor an ACK for an unrecorded send supplies RTT.
///
/// The set holds the oldest timed sends that are not acknowledged yet. A
/// stream is not bounded by the delivery window: at game rate a round trip
/// longer than this many frames has more sends in flight than places here,
/// and the ACK always names one of the older ones. A send that finds no
/// free place is simply not timed; a place frees when an ACK reaches it.
#[derive(Default)]
pub(in crate::secure) struct RouteSamples {
    sent: [Option<Sent>; DIRECT_WINDOW],
    last_sent: u64,
    last_dispatched_at: Option<u64>,
    last_ack: u64,
    last_sent_acknowledgement: u64,
    sealed: Option<Sealed>,
    estimate: Option<Estimate>,
    pending_ack_at: Option<u64>,
    ack_mean_scaled: Option<u32>,
    ack_mean_at: Option<u64>,
}

#[derive(Clone, Copy)]
struct Estimate {
    rtt: u32,
    variance: u32,
    sampled_at: u64,
}

impl RouteSamples {
    pub fn receive_data(&mut self, at: Option<u64>) {
        self.pending_ack_at = at;
    }

    fn emit_feedback(&mut self, opened_at: Option<u64>, at: u64) {
        let Some(delay) = opened_at.and_then(|received| at.checked_sub(received))
            .and_then(|delay| u16::try_from(delay).ok())
        else { return; };
        let sample = u32::from(delay) * EWMA_FRACTION;
        self.ack_mean_scaled = Some(self.ack_mean_scaled.map_or(sample, |old| (7 * old + sample) / 8));
        self.ack_mean_at = Some(at);
    }

    pub fn live_report(&self, now: u64, loss_per_mille: Option<u16>) -> Option<RelayStreamSample> {
        let (leg, sampled_at_ms) = self.report(loss_per_mille.map_or(UNKNOWN_LOSS, |loss| loss * 10))?;
        // Reports are a full interval apart, so a sample that is not live for
        // the whole interval is never in two of them.
        if now.checked_sub(sampled_at_ms)? >= MIN_INTERVAL_MS {
            return None;
        }
        let mean_ack_delay_ms = self.ack_mean_at.filter(|&at| {
            now.checked_sub(at).is_some_and(|age| age <= MIN_INTERVAL_MS)
        }).and(self.ack_mean_scaled).map_or(UNKNOWN_ACK_DELAY_MS, |scaled| (scaled / EWMA_FRACTION) as u16);
        Some(RelayStreamSample { leg, mean_ack_delay_ms, sampled_at_ms })
    }

    /// The routing sample starts only when the socket accepts the datagram.
    /// A caller opening another send before dispatch loses the older sample.
    pub fn sealed(&mut self, sequence: u64, ackable: bool, acknowledgement: u64, now: u64) {
        if ackable {
            self.last_dispatched_at = Some(now);
        }
        self.sealed = Some(Sealed { sequence, ackable, acknowledgement, opened_at: self.pending_ack_at });
    }

    pub fn note_dispatch(&mut self, sequence: u64, now: u64) -> bool {
        let Some(sent) = self.sealed.filter(|sent| sent.sequence == sequence) else { return false; };
        self.sealed = None;
        if sent.acknowledgement > self.last_sent_acknowledgement {
            self.last_sent_acknowledgement = sent.acknowledgement;
            self.emit_feedback(sent.opened_at, now);
        }
        if sent.ackable {
            self.dispatched(sequence, now);
        }
        true
    }

    /// A sample is live for one report interval. Send a probe one ACK wait
    /// early to leave time for the next sample before the last one expires.
    pub fn probe_due(&self, now: u64) -> bool {
        self.last_dispatched_at.is_none_or(|last| {
            now.checked_sub(last).is_some_and(|elapsed| elapsed >= MIN_INTERVAL_MS - ACK_WAIT_MS)
        })
    }

    pub fn dispatched(&mut self, sequence: u64, at: u64) {
        if sequence <= self.last_sent {
            // A receipt cannot identify which dispatch it covered.
            if let Some(entry) = self.sent.iter_mut()
                .find(|entry| entry.is_some_and(|entry| entry.sequence == sequence))
            {
                *entry = None;
            }
            return;
        }
        self.last_sent = sequence;
        self.last_dispatched_at = Some(at);
        // Never replace a send that still waits for its ACK: with more frames
        // in flight than places, replacing the oldest drops exactly the send
        // the next ACK names, and such a leg would never give a sample.
        if let Some(free) = self.sent.iter_mut().find(|entry| entry.is_none()) {
            *free = Some(Sent { sequence, at });
        }
    }

    pub fn acknowledged(&mut self, sequence: u64, at: u64) {
        if sequence <= self.last_ack {
            return;
        }
        self.last_ack = sequence;
        let send = self.sent.iter().flatten().find(|sent| sent.sequence == sequence).copied();
        for entry in &mut self.sent {
            if entry.is_some_and(|sent| sent.sequence <= sequence) {
                *entry = None;
            }
        }
        let Some(elapsed) = send.and_then(|send| at.checked_sub(send.at)) else { return; };
        let Ok(elapsed) = u16::try_from(elapsed.max(1)) else { return; };
        let sample = u32::from(elapsed) * EWMA_FRACTION;
        // The averages are made for a sample per frame. A lane that gave no
        // sample for longer than the stream's stall limit is not flowing: a
        // detoured pair's direct path is probed once per report slot. Its
        // next sample starts the estimate afresh; averaged at 1/8 per probe,
        // a changed path would take a minute to show. The smoothing is then
        // the three qualifying reports.
        let flowing = |old: &Estimate| at.saturating_sub(old.sampled_at) < ACK_WAIT_MS * u64::from(ACK_STRIKES);
        self.estimate = Some(match self.estimate.filter(flowing) {
            None => Estimate { rtt: sample, variance: 0, sampled_at: at },
            Some(old) => Estimate {
                rtt: (7 * old.rtt + sample) / 8,
                variance: (3 * old.variance + old.rtt.abs_diff(sample)) / 4,
                sampled_at: at,
            },
        });
    }

    pub fn report(&self, loss_basis_points: u16) -> Option<(RelayLegSample, u64)> {
        let sample = self.estimate?;
        Some((RelayLegSample {
            srtt_ms: (sample.rtt / EWMA_FRACTION) as u16,
            rttvar_ms: (sample.variance / EWMA_FRACTION) as u16,
            loss_basis_points,
        }, sample.sampled_at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_transit_is_independent_of_ack_dispatch_delay() {
        let mut immediate = RouteSamples::default();
        let mut delayed = RouteSamples::default();
        for seq in 1..=8 {
            let at = seq * 100;
            immediate.dispatched(seq, at);
            delayed.dispatched(seq, at);
            immediate.acknowledged(seq, at + 20);
            delayed.acknowledged(seq, at + 67);
        }
        let immediate = immediate.report(0).unwrap().0;
        let delayed = delayed.report(0).unwrap().0;
        assert_eq!(immediate.srtt_ms, 20);
        assert_eq!(delayed.srtt_ms, 67);
        assert_eq!(immediate.cost(0), delayed.cost(47));
        assert_eq!(delayed.cost(101), None);
    }

    #[test]
    fn route_sample_starts_at_accepted_dispatch_and_feedback_wait_is_local() {
        let mut a = RouteSamples::default();
        let mut b = RouteSamples::default();
        for sequence in 1..=8 {
            let at = sequence * 100;
            a.sealed(sequence, true, 0, at);
            assert!(a.note_dispatch(sequence, at + 6));
            assert!(!a.note_dispatch(sequence, at + 6));
            b.receive_data(Some(at + 16));
            b.sealed(sequence, false, sequence, at + 19);
            assert!(b.note_dispatch(sequence, at + 59));
            a.acknowledged(sequence, at + 69);
        }
        let mean = b.ack_mean_scaled.unwrap() / EWMA_FRACTION;
        let sample = a.report(0).unwrap().0;
        assert_eq!(mean, 43);
        assert_eq!(sample.srtt_ms, 63);
        assert_eq!(sample.cost(mean as u16), Some(20));
    }

    #[test]
    fn incoming_loss_counts_only_completed_reorder_slots() {
        use crate::secure::replay::Replay;

        let run = |late: bool| {
            let mut replay = Replay::default();
            let mut sample = ReceiveLoss::default();
            let mut record = |sequence, now| {
                assert!(replay.might_accept(sequence));
                sample.observe(&replay, StreamCarrier::Direct, sequence, now);
                replay.commit(sequence);
            };
            record(1, 0);
            record(3, 0);
            if late { record(2, 1); }
            for sequence in 4..=130 { record(sequence, 500); }
            record(131, MIN_INTERVAL_MS);
            sample.direct_per_mille(MIN_INTERVAL_MS)
        };
        assert_eq!(run(true), Some(0));
        // One of the 66 frames that left the window.
        assert_eq!(run(false), Some(15));
    }

    /// `rate` frames per slot for `slots` slots; `lost(slot, frame)` never arrives.
    /// The figure reported in each slot after the first.
    fn loss_figures(rate: u64, slots: u64, lost: impl Fn(u64, u64) -> bool) -> Vec<Option<u16>> {
        use crate::secure::replay::Replay;

        let mut replay = Replay::default();
        let mut sample = ReceiveLoss::default();
        let mut figures = Vec::new();
        for slot in 0..slots {
            for frame in 0..rate {
                let now = slot * MIN_INTERVAL_MS + frame * MIN_INTERVAL_MS / rate;
                let sequence = slot * rate + frame + 1;
                if lost(slot, frame) { continue; }
                sample.observe(&replay, StreamCarrier::Direct, sequence, now);
                replay.commit(sequence);
                if frame == 0 && slot != 0 { figures.push(sample.direct_per_mille(now)); }
            }
        }
        figures
    }

    #[test]
    fn a_few_missing_frames_are_not_high_loss_and_loss_that_goes_on_is() {
        let high = |figure: &Option<u16>| figure.is_some_and(|loss| {
            RelayLegSample { srtt_ms: 1, rttvar_ms: 0, loss_basis_points: loss * 10 }.high_loss()
        });
        // Two of about 120 ACK datagrams missing once, at game rate.
        let once = loss_figures(120, 8, |slot, frame| slot == 3 && (frame == 40 || frame == 41));
        assert!(once[2..].iter().all(Option::is_some) && !once.iter().any(high), "{once:?}");
        // A lane with a handful of frames has no figure, with or without a missing one.
        for missing in [false, true] {
            let quiet = loss_figures(3, 60, |slot, frame| missing && slot % 2 == 1 && frame == 1);
            assert!(quiet.iter().all(Option::is_none), "{quiet:?}");
        }
        // A burst is high in the one slot that reports it.
        let burst = loss_figures(120, 8, |slot, frame| slot == 3 && frame < 12);
        assert_eq!(burst.iter().filter(|figure| high(figure)).count(), 1, "{burst:?}");
        // Three in a hundred, slot after slot: high in every report.
        let steady = loss_figures(120, 8, |_, frame| frame % 33 == 7);
        assert!(steady[1..].iter().all(high), "{steady:?}");
    }

    #[test]
    fn mixed_carrier_interval_never_qualifies_as_loss() {
        use crate::secure::replay::Replay;

        let mut replay = Replay::default();
        let mut sample = ReceiveLoss::default();
        for sequence in 1..=100 {
            sample.observe(&replay, StreamCarrier::Direct, sequence, 500);
            replay.commit(sequence);
        }
        sample.observe(&replay, StreamCarrier::Relay, 101, MIN_INTERVAL_MS);
        replay.commit(101);
        sample.observe(&replay, StreamCarrier::Direct, 102, MIN_INTERVAL_MS);
        assert_eq!(sample.direct_per_mille(MIN_INTERVAL_MS), None);
    }

    const FRAME_MS: u64 = 16;

    /// A steady game stream from `from` until `until`: one frame per 16 ms, and
    /// the frame sent `round_trip` earlier acknowledged at the same moment when
    /// `acked` names it. `slot` sees the sampler at every report slot.
    fn steady(
        samples: &mut RouteSamples, (from, until): (u64, u64), round_trip: u64,
        acked: impl Fn(u64) -> bool, mut slot: impl FnMut(&RouteSamples, u64),
    ) {
        let behind = round_trip / FRAME_MS;
        for now in (from..until).step_by(FRAME_MS as usize) {
            let sequence = now / FRAME_MS + 1;
            if sequence > behind && acked(sequence - behind) {
                samples.acknowledged(sequence - behind, now);
            }
            samples.dispatched(sequence, now);
            if now != 0 && now.is_multiple_of(MIN_INTERVAL_MS) {
                slot(samples, now);
            }
        }
    }

    #[test]
    fn a_round_trip_of_more_frames_than_timed_places_is_sampled_in_every_report_slot() {
        // Ten frames are in flight at 160 ms. Every ACK arrives; one in seven
        // is lost; the peer acknowledges only every third frame.
        let patterns: [fn(u64) -> bool; 3] = [
            |_| true,
            |sequence| !sequence.is_multiple_of(7),
            |sequence| sequence.is_multiple_of(3),
        ];
        for acked in patterns {
            let mut samples = RouteSamples::default();
            let mut slots = 0;
            steady(&mut samples, (0, 20_000), 160, acked, |samples, now| {
                let report = samples.live_report(now, None).expect("a fresh sample in every report slot");
                assert_eq!(report.leg.srtt_ms, 160);
                assert!(now - report.sampled_at_ms < MIN_INTERVAL_MS);
                slots += 1;
            });
            assert_eq!(slots, 9);
        }
    }

    #[test]
    fn a_leg_that_stops_acknowledging_stops_giving_live_samples() {
        let mut samples = RouteSamples::default();
        steady(&mut samples, (0, 5_008), 160, |_| true, |_, _| {});
        assert!(samples.live_report(5_000, None).is_some());
        // The stream goes on, and nothing comes back.
        let mut live = Vec::new();
        steady(&mut samples, (5_008, 20_000), 160, |_| false, |samples, now| {
            if samples.live_report(now, None).is_some() { live.push(now); }
        });
        assert_eq!(live, [6_000], "the last sample is live for one report interval only");
    }

    #[test]
    fn a_probed_leg_gives_each_report_its_own_sample() {
        let mut samples = RouteSamples::default();
        samples.dispatched(1, 3_990);
        samples.acknowledged(1, 4_000);
        // The next probe is on its way before this sample ends.
        assert!(!samples.probe_due(3_990 + MIN_INTERVAL_MS - ACK_WAIT_MS - 1));
        assert!(samples.probe_due(3_990 + MIN_INTERVAL_MS - ACK_WAIT_MS));
        // Without it, the sample is in the report at 4 s and in no later one.
        assert!(samples.live_report(4_000, None).is_some());
        assert!(samples.live_report(4_000 + MIN_INTERVAL_MS - 1, None).is_some());
        assert!(samples.live_report(4_000 + MIN_INTERVAL_MS, None).is_none());
    }

    #[test]
    fn a_sample_after_a_gap_starts_the_estimate_afresh() {
        let mut samples = RouteSamples::default();
        // A flowing lane is averaged.
        samples.dispatched(1, 0);
        samples.acknowledged(1, 160);
        samples.dispatched(2, 200);
        samples.acknowledged(2, 216);
        assert_eq!(samples.report(0).unwrap().0.srtt_ms, 142);
        // One probe per report slot is not: the path's new round trip shows at once.
        samples.dispatched(3, 2_000);
        samples.acknowledged(3, 2_010);
        let (leg, at) = samples.report(0).unwrap();
        assert_eq!((leg.srtt_ms, leg.rttvar_ms, at), (10, 0, 2_010));
    }

    #[test]
    fn no_sample_for_unknown_or_ambiguous_feedback() {
        let mut samples = RouteSamples::default();
        samples.acknowledged(1, 20);
        samples.dispatched(2, 25);
        samples.dispatched(2, 30);
        samples.acknowledged(2, 40);
        assert!(samples.report(0).is_none());
    }
}
