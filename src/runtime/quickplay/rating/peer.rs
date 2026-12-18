//! Attribute the native Solo peer rating input to its actual receive and writers.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pair {
    manager: usize,
    local_key: usize,
    peer_key: usize,
    local_station: u8,
    peer_station: u8,
}

impl Pair {
    fn stations(self) -> u32 {
        (1 << self.local_station) | (1 << self.peer_station)
    }

    fn station(self, member: u8) -> usize {
        self.manager
            + 0xa798
            + usize::from(self.peer_station) * 0x1350
            + usize::from(member) * 0x1e0
    }

    fn current(self, member: u8) -> usize {
        self.manager + 0x23738 + usize::from(member) * 0x1e0
    }
}

#[derive(Clone, Copy)]
struct Member {
    pair: Pair,
    lane: u8,
    words: [u32; 3],
}

#[derive(Clone, Copy)]
struct Start {
    pair: Pair,
    lanes: u32,
    origin: u8,
    selected: bool,
}

/// Whose record a receive is, as `(peer, local)`, from the native receive class
/// and the connection index the game's dispatcher resolved.
///
/// The peer is heard only by direct receive on its own index; B6 needs that.
/// C2/C3 control may also be local: the local index by the loopback caller, or
/// by direct receive, which is how a gathering host gets its own control pair.
fn origins(pair: Pair, direct: bool, loopback: bool, source: usize) -> (bool, bool) {
    (
        direct && source == usize::from(pair.peer_station),
        (loopback || direct) && source == usize::from(pair.local_station),
    )
}

/// Why the peer witness did not qualify a result: the step that closed it, or the
/// check that failed when the result was offered. Category only, never a value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum PeerDetail {
    None = 0,
    Visit,
    Unarmed,
    NoStart,
    ClosedArm,
    ClosedBegin,
    ClosedSelect,
    ClosedStationWrite,
    ClosedCurrentWrite,
    ClosedDispatch,
    ClosedReceive,
    ClosedOwner,
    ClosedConsumed,
    Manager,
    Pair,
    Fresh,
    Masks,
    Rows,
    Lane,
    Current,
    Station,
    StageNew,
    StageStation,
    StageCurrent,
    Lanes,
    Words,
}

pub(super) const PEER_DETAILS: [&str; 26] = [
    "none", "visit", "unarmed", "no-start", "closed-arm", "closed-begin", "closed-select",
    "closed-station-write", "closed-current-write", "closed-dispatch", "closed-receive",
    "closed-owner", "closed-consumed", "manager", "pair", "fresh", "masks", "rows", "lane",
    "current", "station", "stage-new", "stage-station", "stage-current", "lanes", "words",
];

#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
    New,
    Station,
    Current,
    Result,
    Closed,
}

pub(super) struct PeerWitness {
    member: Option<Member>,
    start: Option<Start>,
    // The descriptor body is used for equality only, within the dispatch call.
    body: usize,
    stage: Stage,
    // The first step that closed the witness, kept until the next clear.
    closed: PeerDetail,
}

impl PeerWitness {
    pub(super) const fn new() -> Self {
        Self {
            member: None,
            start: None,
            body: 0,
            stage: Stage::New,
            closed: PeerDetail::None,
        }
    }

    pub(super) fn clear(&mut self) {
        *self = Self::new();
    }

    fn close(&mut self, cause: PeerDetail) {
        let first = if self.stage == Stage::Closed { self.closed } else { cause };
        self.clear();
        self.stage = Stage::Closed;
        self.closed = first;
    }

    /// Why a result offered now would not qualify, before any native check.
    fn unqualified(&self) -> Option<PeerDetail> {
        match (self.stage, self.member, self.start) {
            (Stage::Closed, _, _) => Some(self.closed),
            (_, None, _) => Some(PeerDetail::Unarmed),
            (_, _, None) => Some(PeerDetail::NoStart),
            _ => None,
        }
    }

    fn arm(&mut self, member: Member, body: usize) {
        if self.stage == Stage::Closed {
            return;
        }
        let copied = matches!(self.stage, Stage::Current | Stage::Result);
        if copied
            && self.body == 0
            && self
                .member
                .is_some_and(|old| old.pair == member.pair && old.lane == member.lane)
        {
            // A late B6 of the armed station and lane, after the selected copy:
            // ignored. The first armed words and the stage stand.
            return;
        }
        if self.body != 0
            || copied
            || self
                .member
                .is_some_and(|old| old.pair != member.pair || old.lane != member.lane)
        {
            self.close(PeerDetail::ClosedArm);
            return;
        }
        self.member = Some(member);
        self.body = body;
        self.stage = Stage::New;
    }

    fn begin(&mut self, pair: Pair, origin: u8, stations: u32, lanes: u32) {
        if self.stage == Stage::Closed {
            return;
        }
        if stations != pair.stations()
            || lanes.count_ones() != 2
            || lanes & !0xff != 0
            || self.start.is_some()
            || self.member.is_some_and(|member| member.pair != pair)
        {
            self.close(PeerDetail::ClosedBegin);
            return;
        }
        self.start = Some(Start {
            pair,
            lanes,
            origin,
            selected: false,
        });
    }

    fn select(&mut self, pair: Pair, origin: u8, stations: u32, lanes: u32) {
        match &mut self.start {
            Some(start)
                if start.pair == pair
                    && start.origin == origin
                    && !start.selected
                    && stations == pair.stations()
                    && lanes == start.lanes =>
            {
                start.selected = true;
            }
            _ => self.close(PeerDetail::ClosedSelect),
        }
    }

    fn writer(&mut self, dest: usize, source: usize, b6: bool, selected: bool) {
        let Some(member) = self.member else { return };
        let station = member.pair.station(member.lane);
        if dest == station {
            if self.body != 0 && source == self.body && b6 && self.stage == Stage::New {
                self.body = 0;
                self.stage = Stage::Station;
            } else if !matches!(self.stage, Stage::Current | Stage::Result) {
                // Until the selected copy this station still supplies the result.
                // After it the current row does, and a late B6 rewrites only this one.
                self.close(PeerDetail::ClosedStationWrite);
            }
        } else if dest == member.pair.current(member.lane) {
            if self.stage == Stage::Station
                && selected
                && source == station
                && self.start.is_some_and(|start| {
                    start.selected
                        && start.pair == member.pair
                        && start.lanes & (1 << member.lane) != 0
                })
            {
                self.stage = Stage::Current;
            } else if matches!(self.stage, Stage::Current | Stage::Result) {
                self.close(PeerDetail::ClosedCurrentWrite);
            }
        }
    }

    fn finish_dispatch(&mut self) {
        if self.body != 0 {
            self.close(PeerDetail::ClosedDispatch);
        }
    }

    fn rebuild(&mut self) {
        if self.stage == Stage::Result {
            self.stage = Stage::Current;
        }
    }

    fn publish(&mut self, pair: Pair, lane: u8, source: usize, input: [u32; 3]) {
        if self.stage == Stage::Current
            && self.member.is_some_and(|member| {
                member.pair == pair
                    && member.lane == lane
                    && pair.current(lane) == source
                    && member.words == input
            })
        {
            self.stage = Stage::Result;
        }
    }

    #[cfg(test)]
    fn consume(&mut self, pair: Pair, own: u8, peer: u8, words: [u32; 3]) -> bool {
        self.verdict(pair, own, peer, words).is_ok()
    }

    /// Consume the witness for one offered result, naming why it does not qualify.
    fn verdict(&mut self, pair: Pair, own: u8, peer: u8, words: [u32; 3]) -> Result<(), PeerDetail> {
        let verdict = match self.stage {
            Stage::Result => Ok(()),
            Stage::New => Err(PeerDetail::StageNew),
            Stage::Station => Err(PeerDetail::StageStation),
            Stage::Current => Err(PeerDetail::StageCurrent),
            Stage::Closed => Err(self.closed),
        }
        .and_then(|()| {
            (own < 8
                && peer < 8
                && own != peer
                && self.start.is_some_and(|start| {
                    start.pair == pair && start.lanes == ((1 << own) | (1 << peer))
                }))
            .then_some(())
            .ok_or(PeerDetail::Lanes)
        })
        .and_then(|()| {
            self.member
                .is_some_and(|member| member.pair == pair && member.lane == peer && member.words == words)
                .then_some(())
                .ok_or(PeerDetail::Words)
        });
        self.close(PeerDetail::ClosedConsumed);
        verdict
    }
}

impl Default for PeerWitness {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(target_os = "switch", test))]
// FNV-1a of the guarded 64-byte Main 13.0.5 windows.
pub(super) const WINDOWS: &[(usize, u32)] = &[
    (0x16b33b0, 0xfdfc86d5), // receive dispatcher frame
    (0x16b3554, 0x1c601577), // independent connection table
    (0x16b3708, 0xe20d444b), // receive callback and return
    (0x16f0780, 0xf0026c91), // B6 indexed member write and BL
    (0x16980a0, 0x845d890f), // register the native receive callable
    (0x1698160, 0x7b296af3), // forward the resolved source to the parser
    (0x169bb00, 0x9112a86b), // only the ordinary typed thunk
    (0x1698350, 0x48623d31), // C2 station and active member masks
    (0x16ae888, 0x5616db8b), // registered station key
    (0x169bf18, 0x6c63d51a), // first C3
    (0x169ebec, 0xef2611b7), // selected station to current copy
    (0x16e3ec0, 0xe021d8b2), // per-member selected copy return PCs
    (0x16e3f00, 0x014a9705),
    (0x16a3a70, 0x5a0bc0a7), // normal and alternate in-place writes
    (0x16e3bb0, 0x5a0bc0a7), // move writes, including native reset
    (0x169db14, 0x83095ce6), // rebuild publishes active result mask
    (0x169e684, 0xbf823447), // actual peer result writer
    (0x16a0200, 0x0f9b5dc9), // native match reset
    (0x22de3a4, 0x68d77ee4), // first direct receive caller
    (0x22de0d0, 0x3c2f8631), // second direct receive caller
    (0x22dd6f8, 0x7a6336ed), // local loopback receive caller
    (0x169807c, 0xd9dfb020), // initialize the receive callable owner and callback
];

#[cfg(target_os = "switch")]
mod retail {
    use super::super::{load, native::with_peer};
    use super::*;
    use skyline::hooks::{InlineCtx, Region, getRegionAddress};

    fn base() -> usize {
        unsafe { getRegionAddress(Region::Text) as usize }
    }

    fn x(ctx: &InlineCtx, reg: usize) -> usize {
        ctx.registers[reg].x() as usize
    }

    unsafe fn read<T: Copy>(at: usize, offset: usize) -> T {
        unsafe { ((at + offset) as *const T).read_unaligned() }
    }

    unsafe fn words(at: usize, offsets: [usize; 3]) -> [u32; 3] {
        offsets.map(|offset| unsafe { read(at, offset) })
    }

    unsafe fn manager(base: usize) -> usize {
        unsafe { load(load(load(base, 0x52c4c58), 8), 0x88) }
    }

    // The stock transport lookup and independently installed live station
    // rows must name exactly the same local and remote connection keys.
    unsafe fn pair(base: usize, manager: usize) -> Option<Pair> {
        let transport = unsafe { load(load(load(load(base, 0x533a0a0), 0x30), 0), 0x40) };
        if manager == 0 || transport == 0 {
            return None;
        }
        let local_key = unsafe { load(manager, 0x9ff8) };
        if local_key == 0 || local_key != unsafe { load(transport, 0x220) } {
            return None;
        }
        let mut local_station = None;
        let mut remote = None;
        for index in 0..16_u8 {
            let i = usize::from(index);
            if unsafe { read::<u8>(manager, 0xa070 + i * 0x78) } != 2 {
                continue;
            }
            let key = unsafe { load(manager, 0xa018 + i * 0x78) };
            if key == 0 || key != unsafe { load(transport, 0x18 + i * 0x20) } {
                return None;
            }
            if key == local_key {
                if local_station.replace(index).is_some() {
                    return None;
                }
            } else if remote.replace((index, key)).is_some() {
                return None;
            }
        }
        let (peer_station, peer_key) = remote?;
        Some(Pair {
            manager,
            local_key,
            peer_key,
            local_station: local_station?,
            peer_station,
        })
    }

    unsafe fn masks(manager: usize) -> (u32, u32) {
        unsafe { (read(manager, 0x26078), read(manager, 0x26080)) }
    }

    unsafe fn fresh(manager: usize) -> bool {
        unsafe { read::<u8>(manager, 0x26a62) == 0 }
    }

    unsafe fn source_manager(ctx: &InlineCtx, base: usize) -> Option<usize> {
        if x(ctx, 8) != base + 0x169bb00 {
            return None;
        }
        // Match the concrete direct descriptor published by +1698094/+16980ac.
        let callable = x(ctx, 0);
        let owner = unsafe { load(callable, 0x10) };
        (owner != 0
            && owner == unsafe { manager(base) }
            && x(ctx, 19) == owner + 0x26980
            && unsafe { load(callable, 0) } == base + 0x5083280
            && unsafe { load(callable, 0x18) } == base + 0x1698160
            && unsafe { load(callable, 0x20) } == 0)
            .then_some(owner)
    }

    #[skyline::hook(offset = 0x16b3718, inline)]
    unsafe fn ssc_rating_peer_receive(ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        let op = x(ctx, 2);
        if !matches!(op, 0xb6 | 0xc2 | 0xc3) {
            return;
        }
        with_peer(|witness| unsafe {
            let base = base();
            let Some(manager) = source_manager(ctx, base) else {
                return;
            };
            let caller = load(x(ctx, 29), 8);
            let direct = caller == base + 0x22de3c8 || caller == base + 0x22de0f4;
            let loopback = caller == base + 0x22dd71c;
            let descriptor = x(ctx, 3);
            let fresh = fresh(manager);
            if op == 0xc3 && !fresh {
                // The guarded native C3 latch skips the selected-record copy.
                return;
            }
            let Some(pair) = pair(base, manager).filter(|_| descriptor != 0 && fresh) else {
                if op != 0xb6 {
                    witness.close(PeerDetail::ClosedReceive);
                }
                return;
            };
            let source = x(ctx, 1);
            let (peer, local) = origins(pair, direct, loopback, source);
            let len = read::<u32>(descriptor, 0);
            let body = load(descriptor, 8);
            match op {
                0xb6 if peer && len == 0x1e8 && body != 0 => {
                    let station = read::<u8>(body, 0x1e0);
                    let lane = read::<u8>(body, 0x1e1);
                    if station == pair.peer_station
                        && lane < 8
                        && read::<u8>(body, 0) == pair.peer_station
                        && read::<u8>(body, 1) == 0
                    {
                        witness.arm(
                            Member {
                                pair,
                                lane,
                                words: words(body, [0xc, 0x10, 0x14]),
                            },
                            body,
                        );
                    }
                }
                0xc2 if (peer || local) && len == 0x14 && body != 0 => {
                    witness.begin(pair, source as u8, read(body, 4), read(body, 0xc));
                }
                0xc3 if (peer || local) && len == 0 => {
                    let (stations, lanes) = masks(manager);
                    witness.select(pair, source as u8, stations, lanes);
                }
                0xc2 | 0xc3 => witness.close(PeerDetail::ClosedReceive),
                _ => {}
            }
        });
    }

    #[skyline::hook(offset = 0x16b371c, inline)]
    unsafe fn ssc_rating_peer_receive_done(ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        if x(ctx, 20) == 0xb6 {
            with_peer(PeerWitness::finish_dispatch);
        }
    }

    #[skyline::hook(offset = 0x16a3a70, inline)]
    unsafe fn ssc_rating_peer_copy(ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        with_peer(|witness| unsafe {
            let Some(member) = witness.member else { return };
            let dest = x(ctx, 0);
            if dest != member.pair.station(member.lane) && dest != member.pair.current(member.lane)
            {
                return;
            }
            let base = base();
            let caller = x(ctx, 30);
            let owner = manager(base);
            if owner != member.pair.manager {
                witness.close(PeerDetail::ClosedOwner);
                return;
            }
            let source = x(ctx, 1);
            let b6 = caller == base + 0x16f07a8
                && source != 0
                && source == witness.body
                && words(source, [0xc, 0x10, 0x14]) == member.words;
            let selected = caller == base + 0x16e3ed8 + usize::from(member.lane) * 0xc
                && load(x(ctx, 29), 8) == base + 0x169ec10
                && fresh(owner)
                && source == member.pair.station(member.lane)
                && words(source, [0xc, 0x10, 0x14]) == member.words;
            witness.writer(dest, source, b6, selected);
        });
    }

    #[skyline::hook(offset = 0x16e3bb0, inline)]
    unsafe fn ssc_rating_peer_move(ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        with_peer(|witness| witness.writer(x(ctx, 0), x(ctx, 1), false, false));
    }

    #[skyline::hook(offset = 0x169db48, inline)]
    unsafe fn ssc_rating_peer_rebuild(_ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        // The result rows are process-wide. A rebuild by another owner also
        // revokes this row, even if its next write has the same three words.
        with_peer(PeerWitness::rebuild);
    }

    #[skyline::hook(offset = 0x169e694, inline)]
    unsafe fn ssc_rating_peer_result(ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        with_peer(|witness| unsafe {
            let Some(member) = witness.member else { return };
            let base = base();
            let lane = x(ctx, 21);
            let source = x(ctx, 20);
            if x(ctx, 24) != base + 0x52c5180
                || x(ctx, 15) != 0xb0
                || lane != usize::from(member.lane)
                || source != member.pair.current(member.lane)
                || member.pair.manager != load(x(ctx, 26), 0x88)
                || pair(base, manager(base)) != Some(member.pair)
            {
                return;
            }
            witness.publish(
                member.pair,
                member.lane,
                source,
                words(source, [0xc, 0x10, 0x14]),
            );
        });
    }

    #[skyline::hook(offset = 0x16a0214, inline)]
    unsafe fn ssc_rating_peer_reset(ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        with_peer(|witness| unsafe {
            if x(ctx, 24) == manager(base()) {
                witness.clear();
            }
        });
    }

    pub(in super::super) fn qualified_result(
        witness: &mut PeerWitness,
        current_manager: usize,
        own: u8,
        peer: u8,
    ) -> Result<(), PeerDetail> {
        unsafe {
            let base = base();
            if let Some(detail) = witness.unqualified() {
                return Err(detail);
            }
            let (Some(member), Some(start)) = (witness.member, witness.start) else {
                return Err(PeerDetail::Unarmed);
            };
            let pair = member.pair;
            // The same checks in the same order; the first that fails is named.
            let failed = if current_manager == 0
                || current_manager != manager(base)
                || current_manager != pair.manager
            {
                Some(PeerDetail::Manager)
            } else if self::pair(base, current_manager) != Some(pair) {
                Some(PeerDetail::Pair)
            } else if fresh(current_manager) {
                Some(PeerDetail::Fresh)
            } else if masks(current_manager) != (pair.stations(), start.lanes) {
                Some(PeerDetail::Masks)
            } else if read::<u32>(base, 0x531448c) != pair.stations()
                || read::<u32>(base, 0x5314494) != start.lanes
            {
                Some(PeerDetail::Rows)
            } else if peer != member.lane {
                Some(PeerDetail::Lane)
            } else if words(pair.current(member.lane), [0xc, 0x10, 0x14]) != member.words {
                Some(PeerDetail::Current)
            } else if read::<u8>(base, 0x5313f08 + usize::from(peer) * 0xb0) != pair.peer_station {
                Some(PeerDetail::Station)
            } else {
                None
            };
            if let Some(detail) = failed {
                witness.close(detail);
                return Err(detail);
            }
            let row = base + 0x5313f68 + usize::from(peer) * 0xb0;
            witness.verdict(pair, own, peer, words(row, [0, 8, 0x10]))
        }
    }

    pub(in super::super) fn install() {
        skyline::install_hooks!(
            ssc_rating_peer_receive,
            ssc_rating_peer_receive_done,
            ssc_rating_peer_copy,
            ssc_rating_peer_move,
            ssc_rating_peer_rebuild,
            ssc_rating_peer_result,
            ssc_rating_peer_reset
        );
    }
}

#[cfg(target_os = "switch")]
pub(super) use retail::{install, qualified_result};

#[cfg(test)]
mod tests {
    use super::super::{CalculatedRating, Jobs, RECORD_SIZE, from_private_record, scored_lanes};
    use super::*;

    const PAIR: Pair = Pair {
        manager: 0x1000,
        local_key: 1,
        peer_key: 2,
        local_station: 0,
        peer_station: 1,
    };
    const MEMBER: Member = Member {
        pair: PAIR,
        lane: 3,
        words: [8, 16, 24],
    };
    const LANES: u32 = (1 << 2) | (1 << 3);
    const BODY: usize = 0xb000;
    const VISIT: u64 = (3 << 32) | 7;
    const FIGHTER: u64 = 23;

    fn station() -> PeerWitness {
        let mut witness = PeerWitness::new();
        witness.arm(MEMBER, BODY);
        witness.writer(PAIR.station(MEMBER.lane), BODY, true, false);
        witness.finish_dispatch();
        witness.begin(PAIR, PAIR.peer_station, PAIR.stations(), LANES);
        witness.select(PAIR, PAIR.peer_station, PAIR.stations(), LANES);
        witness
    }

    fn copy(witness: &mut PeerWitness) {
        witness.writer(
            PAIR.current(MEMBER.lane),
            PAIR.station(MEMBER.lane),
            false,
            true,
        );
    }

    fn publish(witness: &mut PeerWitness) {
        witness.publish(PAIR, MEMBER.lane, PAIR.current(MEMBER.lane), MEMBER.words);
    }

    fn reuse_station(witness: &mut PeerWitness) {
        witness.writer(PAIR.station(MEMBER.lane), BODY + 8, false, false);
    }

    fn published_and_reused() -> PeerWitness {
        let mut witness = station();
        copy(&mut witness);
        publish(&mut witness);
        reuse_station(&mut witness);
        witness
    }

    fn record(words: [u8; 12]) -> [u8; RECORD_SIZE] {
        let mut record = [0; RECORD_SIZE];
        record[..8].copy_from_slice(&FIGHTER.to_le_bytes());
        record[8..20].copy_from_slice(&words);
        record
    }

    #[test]
    fn peer_source_guards_report_the_first_changed_window() {
        use crate::site_guard::first_window_mismatch;

        // Zero-filled synthetic windows with suffixes chosen to match the
        // four production fingerprints. These contain no retail instructions.
        let fixtures = [
            (0x22de3a4, [0xd3, 0x30, 0x82, 0xc6, 0x00]),
            (0x22de0d0, [0xfb, 0x48, 0x1f, 0xa8, 0x00]),
            (0x22dd6f8, [0x4d, 0xaa, 0x75, 0xb1, 0x01]),
            (0x169807c, [0xa0, 0xd8, 0x28, 0xb6, 0x01]),
        ];
        let windows: Vec<_> = WINDOWS
            .iter()
            .copied()
            .filter(|&(offset, _)| fixtures.iter().any(|&(site, _)| site == offset))
            .collect();
        assert_eq!(windows.len(), fixtures.len());
        let mut text = vec![0; fixtures.iter().map(|&(offset, _)| offset).max().unwrap() + 64];
        for (offset, suffix) in fixtures {
            text[offset + 59..offset + 64].copy_from_slice(&suffix);
        }
        assert_eq!(first_window_mismatch(&text, &windows), None);

        for &(offset, _) in &windows {
            text[offset + 63] ^= 1;
            assert_eq!(first_window_mismatch(&text, &windows), Some(offset));
            text[offset + 63] ^= 1;
        }
        let first = windows[0].0;
        let second = windows[1].0;
        text[first] ^= 1;
        text[second] ^= 1;
        assert_eq!(first_window_mismatch(&text, &windows), Some(first));
    }

    #[test]
    fn every_peer_detail_has_its_own_word() {
        use PeerDetail::*;
        let all = [None, Visit, Unarmed, NoStart, ClosedArm, ClosedBegin, ClosedSelect, ClosedStationWrite,
                   ClosedCurrentWrite, ClosedDispatch, ClosedReceive, ClosedOwner, ClosedConsumed, Manager,
                   Pair, Fresh, Masks, Rows, Lane, Current, Station, StageNew, StageStation, StageCurrent,
                   Lanes, Words];
        assert_eq!(all.len(), PEER_DETAILS.len());
        for (index, detail) in all.into_iter().enumerate() {
            assert_eq!(detail as usize, index);
            let mut witness = super::PeerWitness::new();
            witness.close(detail);
            assert_eq!(witness.unqualified(), Some(detail));
        }
        let unique: std::collections::HashSet<_> = PEER_DETAILS.iter().collect();
        assert_eq!(unique.len(), PEER_DETAILS.len());
    }

    #[test]
    fn verdict_names_the_first_closing_step_or_the_unfinished_stage() {
        assert_eq!(PEER_DETAILS.len(), PeerDetail::Words as usize + 1);
        assert_eq!(PeerWitness::new().unqualified(), Some(PeerDetail::Unarmed));
        assert_eq!(PeerWitness::new().verdict(PAIR, 2, 3, MEMBER.words), Err(PeerDetail::StageNew));
        assert_eq!(published_and_reused().verdict(PAIR, 2, 3, MEMBER.words), Ok(()));
        assert_eq!(published_and_reused().verdict(PAIR, 2, 3, [0; 3]), Err(PeerDetail::Words));
        assert_eq!(published_and_reused().verdict(PAIR, 1, 3, MEMBER.words), Err(PeerDetail::Lanes));

        let mut armed = PeerWitness::new();
        armed.arm(MEMBER, BODY);
        assert_eq!(armed.unqualified(), Some(PeerDetail::NoStart));

        let mut not_selected = station();
        assert_eq!(not_selected.unqualified(), None);
        assert_eq!(not_selected.verdict(PAIR, 2, 3, MEMBER.words), Err(PeerDetail::StageStation));

        let mut rebuilt = station();
        copy(&mut rebuilt);
        publish(&mut rebuilt);
        rebuilt.rebuild();
        assert_eq!(rebuilt.verdict(PAIR, 2, 3, MEMBER.words), Err(PeerDetail::StageCurrent));

        // The first closing step is kept; later closes do not replace it.
        let mut moved = station();
        copy(&mut moved);
        publish(&mut moved);
        moved.writer(PAIR.current(MEMBER.lane), BODY + 8, false, false);
        moved.select(PAIR, PAIR.peer_station, PAIR.stations(), LANES);
        assert_eq!(moved.unqualified(), Some(PeerDetail::ClosedCurrentWrite));
        assert_eq!(moved.verdict(PAIR, 2, 3, MEMBER.words), Err(PeerDetail::ClosedCurrentWrite));

        let mut consumed = published_and_reused();
        assert_eq!(consumed.verdict(PAIR, 2, 3, MEMBER.words), Ok(()));
        assert_eq!(consumed.unqualified(), Some(PeerDetail::ClosedConsumed));
        consumed.clear();
        assert_eq!(consumed.unqualified(), Some(PeerDetail::Unarmed));

        let mut undispatched = PeerWitness::new();
        undispatched.arm(MEMBER, BODY);
        undispatched.finish_dispatch();
        assert_eq!(undispatched.unqualified(), Some(PeerDetail::ClosedDispatch));
        for (detail, close) in [(PeerDetail::ClosedArm, 0), (PeerDetail::ClosedBegin, 1), (PeerDetail::ClosedSelect, 2),
                                (PeerDetail::ClosedStationWrite, 3)] {
            let mut witness = station();
            match close {
                0 => witness.arm(Member { lane: 4, ..MEMBER }, BODY),
                1 => witness.begin(PAIR, PAIR.peer_station, PAIR.stations(), LANES),
                2 => witness.select(PAIR, PAIR.peer_station, PAIR.stations(), LANES),
                _ => witness.writer(PAIR.station(MEMBER.lane), BODY, false, false),
            }
            assert_eq!(witness.unqualified(), Some(detail));
        }
    }

    #[test]
    fn same_station_and_unique_remote_lane_are_one_use_per_match() {
        let mut witness = station();
        // An earlier initialization of current is replaced by the qualified copy.
        witness.writer(PAIR.current(MEMBER.lane), BODY, false, false);
        copy(&mut witness);
        publish(&mut witness);
        assert!(witness.consume(PAIR, 2, 3, MEMBER.words));
        assert!(!witness.consume(PAIR, 2, 3, MEMBER.words));
        witness.clear();
        publish(&mut witness);
        assert!(!witness.consume(PAIR, 2, 3, MEMBER.words));
    }

    #[test]
    fn identical_untrusted_writes_and_later_result_rebuild_revoke_provenance() {
        let mut station_overwrite = station();
        station_overwrite.writer(PAIR.station(MEMBER.lane), BODY, false, false);
        copy(&mut station_overwrite);
        publish(&mut station_overwrite);
        assert!(!station_overwrite.consume(PAIR, 2, 3, MEMBER.words));

        let mut current_overwrite = station();
        copy(&mut current_overwrite);
        current_overwrite.writer(
            PAIR.current(MEMBER.lane),
            PAIR.station(MEMBER.lane),
            false,
            false,
        );
        publish(&mut current_overwrite);
        assert!(!current_overwrite.consume(PAIR, 2, 3, MEMBER.words));

        let mut alternate_result = station();
        copy(&mut alternate_result);
        publish(&mut alternate_result);
        alternate_result.rebuild();
        assert!(!alternate_result.consume(PAIR, 2, 3, MEMBER.words));
    }

    #[test]
    fn station_reuse_after_publication_preserves_only_the_published_result() {
        assert!(published_and_reused().consume(PAIR, 2, 3, MEMBER.words));
        assert!(!published_and_reused().consume(PAIR, 2, 3, [0; 3]));

        let mut overwritten = published_and_reused();
        overwritten.writer(PAIR.current(MEMBER.lane), BODY + 8, false, false);
        assert!(!overwritten.consume(PAIR, 2, 3, MEMBER.words));

        let mut rebuilt = published_and_reused();
        rebuilt.rebuild();
        assert!(!rebuilt.consume(PAIR, 2, 3, MEMBER.words));
    }

    #[test]
    fn station_reuse_rejects_unqualified_source_with_same_words() {
        for (source, verified) in [(BODY, false), (BODY + 8, true)] {
            let mut witness = PeerWitness::new();
            witness.arm(MEMBER, BODY);
            witness.begin(PAIR, PAIR.peer_station, PAIR.stations(), LANES);
            witness.select(PAIR, PAIR.peer_station, PAIR.stations(), LANES);
            witness.writer(PAIR.station(MEMBER.lane), source, verified, false);
            witness.finish_dispatch();
            copy(&mut witness);
            publish(&mut witness);
            reuse_station(&mut witness);
            assert!(!witness.consume(PAIR, 2, 3, MEMBER.words));
        }
    }

    #[test]
    fn station_reuse_rejects_other_owner_or_visit() {
        for other in [
            Pair {
                manager: 0x2000,
                ..PAIR
            },
            Pair {
                peer_key: 3,
                ..PAIR
            },
        ] {
            assert!(!published_and_reused().consume(other, 2, 3, MEMBER.words));
        }

        let jobs = Jobs::new();
        jobs.claim(VISIT, || Ok(())).unwrap();
        jobs.with_peer(VISIT, |witness| *witness = published_and_reused())
            .unwrap();
        for other in [VISIT + 1, VISIT + (1 << 32)] {
            assert!(jobs.with_peer(other, |_| panic!("foreign visit")).is_none());
        }
        assert_eq!(
            jobs.with_peer(VISIT, |witness| witness.consume(PAIR, 2, 3, MEMBER.words)),
            Some(true)
        );
    }

    #[test]
    fn station_reuse_rejects_each_mismatched_scored_word() {
        let slot = record([0; 12]);
        let computed = CalculatedRating {
            visit: VISIT,
            fighter: FIGHTER,
            words: *b"abcdefghijkl",
        };
        let request = record(computed.words);
        for offset in [8, 12, 16] {
            let proof = published_and_reused()
                .consume(PAIR, 2, 3, MEMBER.words)
                .then_some(computed);
            assert!(from_private_record(VISIT, &slot, &request, proof).is_some());
            let mut mismatched = request;
            mismatched[offset] ^= 1;
            assert!(from_private_record(VISIT, &slot, &mismatched, proof).is_none());
        }
    }

    #[test]
    fn station_reuse_loopback_controls_cannot_manufacture_peer_origin() {
        let mut witness = PeerWitness::new();
        witness.begin(PAIR, PAIR.local_station, PAIR.stations(), LANES);
        witness.select(PAIR, PAIR.local_station, PAIR.stations(), LANES);
        assert!(witness.start.is_some_and(|start| start.selected));
        // Exercise the same paths and words without a direct peer B6 ticket.
        witness.writer(PAIR.station(MEMBER.lane), BODY, false, false);
        copy(&mut witness);
        publish(&mut witness);
        reuse_station(&mut witness);
        assert!(!witness.consume(PAIR, 2, 3, MEMBER.words));
    }

    #[test]
    fn station_reuse_rejects_absent_result_peer() {
        let mut rows = [[u64::MAX; 0xb0 / 8]; 8];
        rows[2][0] = u64::from(PAIR.local_station);
        rows[2][1] = FIGHTER;
        rows[2][0x60 / 8..=0x70 / 8].fill(0);
        rows[3][0] = (1 << 32) | u64::from(PAIR.peer_station);
        let slot = record([0; 12]);
        let inspect = |table: &[[u64; 0xb0 / 8]; 8]| unsafe {
            scored_lanes(
                table.as_ptr() as usize,
                u32::from(PAIR.local_station),
                FIGHTER,
                &slot,
            )
        };
        assert_eq!(inspect(&rows), Some((2, 3)));
        let mut witness = published_and_reused();
        rows[3][0] = u64::MAX;
        assert_eq!(
            inspect(&rows).map(|(own, peer)| witness.consume(PAIR, own, peer, MEMBER.words)),
            None
        );
        assert!(witness.consume(PAIR, 2, 3, MEMBER.words));
    }

    #[test]
    fn fresh_control_and_exact_subject_are_required_even_for_identical_values() {
        let mut no_c2 = PeerWitness::new();
        no_c2.arm(MEMBER, BODY);
        no_c2.writer(PAIR.station(MEMBER.lane), BODY, true, false);
        copy(&mut no_c2);
        publish(&mut no_c2);
        assert!(!no_c2.consume(PAIR, 2, 3, MEMBER.words));

        let mut wrong_pair = station();
        copy(&mut wrong_pair);
        publish(&mut wrong_pair);
        assert!(!wrong_pair.consume(
            Pair {
                peer_key: 3,
                ..PAIR
            },
            2,
            3,
            MEMBER.words
        ));

        let mut wrong_lane = station();
        copy(&mut wrong_lane);
        publish(&mut wrong_lane);
        assert!(!wrong_lane.consume(PAIR, 1, 3, MEMBER.words));
    }

    #[test]
    fn local_loopback_can_start_only_its_own_matched_control_pair() {
        let from_local = |c3| {
            let mut witness = PeerWitness::new();
            witness.arm(MEMBER, BODY);
            witness.writer(PAIR.station(MEMBER.lane), BODY, true, false);
            witness.begin(PAIR, PAIR.local_station, PAIR.stations(), LANES);
            witness.select(PAIR, c3, PAIR.stations(), LANES);
            copy(&mut witness);
            publish(&mut witness);
            witness.consume(PAIR, 2, 3, MEMBER.words)
        };
        assert!(from_local(PAIR.local_station));
        assert!(!from_local(PAIR.peer_station));
    }

    // R159 match 2: the peer is index 0 and the local seat index 1.
    const SWAPPED: Pair = Pair {
        local_station: 1,
        peer_station: 0,
        ..PAIR
    };
    const DIRECT: (bool, bool) = (true, false);
    const LOOPBACK: (bool, bool) = (false, true);
    const OTHER: (bool, bool) = (false, false);

    // The receive hook's B6 arm: only a peer record arms, then its body is written.
    fn b6(witness: &mut PeerWitness, pair: Pair, (direct, loopback): (bool, bool), source: u8) {
        if origins(pair, direct, loopback, usize::from(source)).0 {
            let member = Member { pair, ..MEMBER };
            witness.arm(member, BODY);
            witness.writer(pair.station(member.lane), BODY, true, false);
            witness.finish_dispatch();
        }
    }

    // The receive hook's C2/C3 arms: an admitted origin speaks, any other closes.
    fn control(
        witness: &mut PeerWitness,
        pair: Pair,
        (direct, loopback): (bool, bool),
        c3: bool,
        source: u8,
    ) {
        let (peer, local) = origins(pair, direct, loopback, usize::from(source));
        match (peer || local, c3) {
            (true, false) => witness.begin(pair, source, pair.stations(), LANES),
            (true, true) => witness.select(pair, source, pair.stations(), LANES),
            (false, _) => witness.close(PeerDetail::ClosedReceive),
        }
    }

    fn result(witness: &mut PeerWitness, pair: Pair) -> Result<(), PeerDetail> {
        let lane = MEMBER.lane;
        witness.writer(pair.current(lane), pair.station(lane), false, true);
        witness.publish(pair, lane, pair.current(lane), MEMBER.words);
        witness.verdict(pair, 2, 3, MEMBER.words)
    }

    fn played(pair: Pair, c2: ((bool, bool), u8), c3: ((bool, bool), u8)) -> Result<(), PeerDetail> {
        let mut witness = PeerWitness::new();
        b6(&mut witness, pair, DIRECT, pair.peer_station);
        control(&mut witness, pair, c2.0, false, c2.1);
        control(&mut witness, pair, c3.0, true, c3.1);
        result(&mut witness, pair)
    }

    #[test]
    fn host_control_on_the_local_index_by_direct_receive_is_accepted_on_either_index() {
        // R158: B6 on index 1, C2/C3 on index 0. R159 match 2: B6 on 0, C2/C3 on 1.
        for pair in [PAIR, SWAPPED] {
            let local = (DIRECT, pair.local_station);
            assert_eq!(played(pair, local, local), Ok(()));
            // One use, as on every other route.
            let mut witness = PeerWitness::new();
            b6(&mut witness, pair, DIRECT, pair.peer_station);
            control(&mut witness, pair, DIRECT, false, pair.local_station);
            control(&mut witness, pair, DIRECT, true, pair.local_station);
            assert_eq!(result(&mut witness, pair), Ok(()));
            assert_eq!(result(&mut witness, pair), Err(PeerDetail::ClosedConsumed));
        }
    }

    #[test]
    fn guest_and_loopback_control_routes_are_unchanged() {
        for pair in [PAIR, SWAPPED] {
            let peer = (DIRECT, pair.peer_station);
            let loopback = (LOOPBACK, pair.local_station);
            assert_eq!(played(pair, peer, peer), Ok(()));
            assert_eq!(played(pair, loopback, loopback), Ok(()));
            // The peer is still heard only by direct receive on its own index.
            assert_eq!(origins(pair, true, false, usize::from(pair.peer_station)), (true, false));
            assert_eq!(origins(pair, false, true, usize::from(pair.peer_station)), (false, false));
            assert_eq!(origins(pair, true, false, usize::from(pair.local_station)), (false, true));
            // A B6 on the local index, or by loopback, never arms.
            for (caller, source) in [(DIRECT, pair.local_station), (LOOPBACK, pair.peer_station),
                                     (LOOPBACK, pair.local_station), (OTHER, pair.peer_station)] {
                let mut witness = PeerWitness::new();
                b6(&mut witness, pair, caller, source);
                assert_eq!(witness.unqualified(), Some(PeerDetail::Unarmed));
            }
        }
    }

    #[test]
    fn control_pair_from_two_origins_is_refused() {
        for pair in [PAIR, SWAPPED] {
            let local = (DIRECT, pair.local_station);
            let peer = (DIRECT, pair.peer_station);
            assert_eq!(played(pair, local, peer), Err(PeerDetail::ClosedSelect));
            assert_eq!(played(pair, peer, local), Err(PeerDetail::ClosedSelect));
        }
    }

    #[test]
    fn control_on_another_index_or_from_another_caller_is_refused() {
        for pair in [PAIR, SWAPPED] {
            let local = (DIRECT, pair.local_station);
            let refused = [
                (DIRECT, 2),
                (DIRECT, 15),
                (LOOPBACK, 2),
                (LOOPBACK, pair.peer_station),
                (OTHER, pair.local_station),
                (OTHER, pair.peer_station),
            ];
            for origin in refused {
                assert_eq!(played(pair, origin, local), Err(PeerDetail::ClosedReceive));
                assert_eq!(played(pair, local, origin), Err(PeerDetail::ClosedReceive));
            }
            // An index beyond a byte is no station either.
            assert_eq!(origins(pair, true, true, 0x100 + usize::from(pair.local_station)), (false, false));
        }
    }

    const LATE: usize = BODY + 8;
    const OTHER_WORDS: [u32; 3] = [9, 17, 25];

    // A B6 dispatch after the selected copy. `armed` is false when the receive
    // hook returns before `arm` (the C3 latch is no longer fresh, as in R160).
    fn late_b6(witness: &mut PeerWitness, member: Member, armed: bool) {
        if armed {
            witness.arm(member, LATE);
        }
        let ticket = witness.body == LATE;
        witness.writer(member.pair.station(member.lane), LATE, ticket, false);
        witness.finish_dispatch();
    }

    #[test]
    fn late_b6_of_the_armed_station_and_lane_after_the_selected_copy_is_ignored() {
        for armed in [false, true] {
            for published in [false, true] {
                let mut witness = station();
                copy(&mut witness);
                if published {
                    publish(&mut witness);
                }
                late_b6(&mut witness, MEMBER, armed);
                late_b6(&mut witness, MEMBER, armed);
                if !published {
                    publish(&mut witness);
                }
                assert_eq!(witness.verdict(PAIR, 2, 3, MEMBER.words), Ok(()));
                assert_eq!(witness.verdict(PAIR, 2, 3, MEMBER.words), Err(PeerDetail::ClosedConsumed));
            }
        }
    }

    #[test]
    fn late_b6_with_other_words_is_not_trusted() {
        let late = Member { words: OTHER_WORDS, ..MEMBER };
        for armed in [false, true] {
            // The first armed words stand, so a result built from the late ones is refused.
            let mut offered = station();
            copy(&mut offered);
            late_b6(&mut offered, late, armed);
            assert!(offered.member.is_some_and(|member| member.words == MEMBER.words));
            publish(&mut offered);
            assert_eq!(offered.verdict(PAIR, 2, 3, OTHER_WORDS), Err(PeerDetail::Words));

            // The late words reaching the result writer are not published.
            let mut written = station();
            copy(&mut written);
            late_b6(&mut written, late, armed);
            written.publish(PAIR, MEMBER.lane, PAIR.current(MEMBER.lane), OTHER_WORDS);
            assert_eq!(written.verdict(PAIR, 2, 3, OTHER_WORDS), Err(PeerDetail::StageCurrent));
        }
    }

    #[test]
    fn late_b6_from_another_station_or_lane_still_closes() {
        let other_station = Pair { peer_station: 2, ..PAIR };
        for late in [Member { lane: 4, ..MEMBER }, Member { pair: other_station, ..MEMBER }] {
            for published in [false, true] {
                let mut witness = station();
                copy(&mut witness);
                if published {
                    publish(&mut witness);
                }
                late_b6(&mut witness, late, true);
                publish(&mut witness);
                assert_eq!(witness.verdict(PAIR, 2, 3, MEMBER.words), Err(PeerDetail::ClosedArm));
            }
        }
    }

    #[test]
    fn current_row_rewrite_after_the_selected_copy_still_closes() {
        for armed in [false, true] {
            let mut witness = station();
            copy(&mut witness);
            late_b6(&mut witness, MEMBER, armed);
            witness.writer(PAIR.current(MEMBER.lane), LATE, false, false);
            publish(&mut witness);
            assert_eq!(witness.verdict(PAIR, 2, 3, MEMBER.words), Err(PeerDetail::ClosedCurrentWrite));
        }
        // A second selected copy is a rewrite too.
        let mut copied_twice = station();
        copy(&mut copied_twice);
        late_b6(&mut copied_twice, MEMBER, false);
        copy(&mut copied_twice);
        assert_eq!(copied_twice.unqualified(), Some(PeerDetail::ClosedCurrentWrite));
    }

    #[test]
    fn second_b6_before_the_selected_copy_re_arms_and_an_unticketed_write_closes() {
        let second = Member { words: OTHER_WORDS, ..MEMBER };
        let mut witness = station();
        late_b6(&mut witness, second, true);
        copy(&mut witness);
        witness.publish(PAIR, MEMBER.lane, PAIR.current(MEMBER.lane), OTHER_WORDS);
        assert_eq!(witness.verdict(PAIR, 2, 3, OTHER_WORDS), Ok(()));

        // Before the selected copy the station row still supplies the result.
        let mut unticketed = station();
        late_b6(&mut unticketed, MEMBER, false);
        assert_eq!(unticketed.unqualified(), Some(PeerDetail::ClosedStationWrite));
    }

    #[test]
    fn unconsumed_or_wrong_source_body_cannot_qualify_the_stock_copy() {
        let mut witness = PeerWitness::new();
        witness.arm(MEMBER, BODY);
        witness.finish_dispatch();
        witness.begin(PAIR, PAIR.peer_station, PAIR.stations(), LANES);
        witness.select(PAIR, PAIR.peer_station, PAIR.stations(), LANES);
        witness.writer(PAIR.station(MEMBER.lane), BODY, true, false);
        copy(&mut witness);
        publish(&mut witness);
        assert!(!witness.consume(PAIR, 2, 3, MEMBER.words));

        let mut witness = PeerWitness::new();
        witness.arm(MEMBER, BODY);
        witness.writer(PAIR.station(MEMBER.lane), BODY + 8, true, false);
        witness.begin(PAIR, PAIR.peer_station, PAIR.stations(), LANES);
        witness.select(PAIR, PAIR.peer_station, PAIR.stations(), LANES);
        copy(&mut witness);
        publish(&mut witness);
        assert!(!witness.consume(PAIR, 2, 3, MEMBER.words));
    }
}
