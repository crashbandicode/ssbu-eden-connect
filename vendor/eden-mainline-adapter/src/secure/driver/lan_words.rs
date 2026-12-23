use super::{public, EpochSecret, LanConfig, Side, HINT_TTL_MS};
use std::net::{Ipv4Addr, SocketAddrV4};

struct Group {
    egress: Ipv4Addr,
    words: [Option<(u16, u64)>; 3],
}

impl Group {
    fn expired(&self, now: u64) -> bool {
        self.words.iter().flatten().all(|&(_, until)| now >= until)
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
        let mut accepted = [None; 2];
        for &value in values {
            let ip = *value.ip();
            if value.port() == 0 || !public(value) || (qualified && observed != Some(ip)) {
                continue;
            }
            let slot = self.groups.iter().position(|group| group.as_ref().is_some_and(|g| g.egress == ip))
                .or_else(|| self.groups.iter().position(|group| group.as_ref().is_none_or(|g| g.expired(now))))
                .or_else(|| (observed == Some(ip)).then_some(1));
            let Some(slot) = slot else { continue; };
            if accepted[slot] == Some(ip) {
                continue;
            }
            let group = self.groups[slot].get_or_insert(Group { egress: ip, words: [None; 3] });
            if group.egress != ip {
                *group = Group { egress: ip, words: [None; 3] };
            }
            group.words[index] = Some((value.port(), now.saturating_add(HINT_TTL_MS)));
            accepted[slot] = Some(ip);
        }
    }

    pub(super) fn keep_verified(&mut self, egress: Ipv4Addr) {
        for group in &mut self.groups {
            if group.as_ref().is_some_and(|g| g.egress != egress) {
                *group = None;
            }
        }
    }

    pub(super) fn endpoint(
        &self, egress: Ipv4Addr, lan: LanConfig, keys: &EpochSecret, other: Side, now: u64,
    ) -> Option<SocketAddrV4> {
        let group = self.groups.iter().flatten().find(|g| g.egress == egress)?;
        let [Some(high), Some(low), Some(port)] = group.words.map(|word| {
            word.filter(|&(_, until)| now < until).map(|(encoded, _)| encoded)
        }) else { return None; };
        let masks = keys.lan_masks(other);
        let address = Ipv4Addr::from((u32::from(high ^ masks[0]) << 16) | u32::from(low ^ masks[1]));
        let port = port ^ masks[2];
        (port != 0 && lan.permits(address)).then(|| SocketAddrV4::new(address, port))
    }
}
