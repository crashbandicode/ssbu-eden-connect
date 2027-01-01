use super::{public, EpochSecret, LanConfig, Side, HINT_TTL_MS};
use std::net::{Ipv4Addr, SocketAddrV4};

/// A DHT node keeps an earlier address beside the present one and returns both, in an order of its own.
pub(super) const VALUES: usize = 3;

type Word = [Option<(u16, u64)>; VALUES];

struct Group {
    egress: Ipv4Addr,
    /// The newest first.
    words: [Word; 3],
}

impl Group {
    fn new(egress: Ipv4Addr) -> Self {
        Self { egress, words: [[None; VALUES]; 3] }
    }

    fn expired(&self, now: u64) -> bool {
        self.words.iter().flatten().flatten().all(|&(_, until)| now >= until)
    }

    /// Put `value` at `rank`, moved up when it is known; otherwise the oldest one goes.
    fn remember(&mut self, index: usize, rank: usize, value: u16, until: u64) {
        let word = &mut self.words[index];
        let held = word.iter().position(|held| held.is_some_and(|(known, _)| known == value)).unwrap_or(VALUES - 1);
        if held >= rank {
            word[rank..=held].rotate_right(1);
            word[rank] = Some((value, until));
        }
    }
}

// Two egress groups while observation is pending, one after it is verified.
// The owner is a single registered generation and allocates this only on use.
#[derive(Default)]
pub(super) struct LanWords {
    groups: [Option<Group>; 2],
}

impl LanWords {
    pub(super) fn remember(
        &mut self, index: usize, values: &[SocketAddrV4], observed: Option<Ipv4Addr>,
        qualified: bool, now: u64,
    ) {
        // How many of this reply each group took. The first ones of a reply count as the newest.
        let mut accepted = [(None, 0); 2];
        for &value in values {
            let ip = *value.ip();
            if value.port() == 0 || !public(value) || (qualified && observed != Some(ip)) {
                continue;
            }
            let slot = self.groups.iter().position(|group| group.as_ref().is_some_and(|g| g.egress == ip))
                .or_else(|| self.groups.iter().position(|group| group.as_ref().is_none_or(|g| g.expired(now))))
                .or_else(|| (observed == Some(ip)).then_some(1));
            let Some(slot) = slot else { continue; };
            let rank = if accepted[slot].0 == Some(ip) { accepted[slot].1 } else { 0 };
            if rank == VALUES {
                continue;
            }
            let group = self.groups[slot].get_or_insert_with(|| Group::new(ip));
            if group.egress != ip {
                *group = Group::new(ip);
            }
            group.remember(index, rank, value.port(), now.saturating_add(HINT_TTL_MS));
            accepted[slot] = (Some(ip), rank + 1);
        }
    }

    pub(super) fn keep_verified(&mut self, egress: Ipv4Addr) {
        for group in &mut self.groups {
            if group.as_ref().is_some_and(|g| g.egress != egress) {
                *group = None;
            }
        }
    }

    /// The other side's addresses on this LAN. A joiner tries as many as it has places for; a host says
    /// Ready to the newest only, its places belong to players from outside too.
    pub(super) fn endpoints(
        &self, egress: Ipv4Addr, lan: LanConfig, keys: &EpochSecret, other: Side, now: u64,
    ) -> [Option<SocketAddrV4>; VALUES] {
        let mut found = [None; VALUES];
        let Some(group) = self.groups.iter().flatten().find(|g| g.egress == egress) else { return found; };
        let masks = keys.lan_masks(other);
        let live = |index: usize| group.words[index].iter().flatten().filter(move |&&(_, until)| now < until)
            .map(move |&(encoded, _)| encoded ^ masks[index]);
        // An address on our network begins as ours does (a mask has 16 bits at least): without that word the other two do.
        let high = (live(0).next().is_none()).then(|| (u32::from(lan.own) >> 16) as u16);
        let limit = match other { Side::Host => VALUES, Side::Guest => 1 };
        let all = live(2).filter(|&port| port != 0)
            .flat_map(|port| live(0).chain(high).flat_map(move |high| live(1).map(move |low| (port, high, low))))
            .map(|(port, high, low)| SocketAddrV4::new(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)), port))
            .filter(|endpoint| lan.permits(*endpoint.ip()));
        for (place, endpoint) in found.iter_mut().zip(all.take(limit)) {
            *place = Some(endpoint);
        }
        found
    }
}
