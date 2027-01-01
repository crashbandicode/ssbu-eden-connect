//! The local address can change while a room is open or a search runs (Wi-Fi to cable, another lease). The records
//! that lead a player in the same home to this one must then name the new address.
use super::{LanConfig, SecureRendezvous};

/// After one renewed record the next one waits this long: a network that comes and goes does not fill the DHT.
const AGAIN_MS: u64 = 10_000;
/// A joiner that knows an address in its own home and got no answer there reads it again.
const READ_AGAIN_MS: u64 = 4_000;

#[derive(Default)]
pub(super) struct LanMove {
    due: bool,
    next: u64,
    read: u64,
}

impl SecureRendezvous {
    /// The address and mask this socket's network has now. Call it when they may have changed, every few
    /// seconds at most; the same address again costs a comparison. True: a change, and the next tick
    /// publishes it. Without an address, do not call: the last one stays. How the room looks for players
    /// at home (broadcast or not) stays as it was opened.
    pub fn lan_now(&mut self, lan: LanConfig) -> bool {
        let lan = self.lan.map_or(lan, |old| LanConfig { broadcast: old.broadcast, ..lan });
        if self.volunteer_only || self.lan == Some(lan) || (self.lan.is_none() && self.dht.0.allow_lan().is_err()) {
            return false;
        }
        self.lan = Some(lan);
        self.lan_move.due = true;
        true
    }

    /// Once a tick, after the host's rotation: that one names the present address in every new record.
    pub(super) fn follow_lan(&mut self, now: u64) {
        let Some(lan) = self.lan.filter(|_| self.advertised) else { return; };
        if !self.lan_move.due || now < self.lan_move.next {
            self.read_home_again(now);
            return;
        }
        self.lan_move.due = false;
        self.lan_move.next = now.saturating_add(AGAIN_MS);
        // A word that stays the same keeps its publication; the lookups run once more.
        let (publish, read) = self.rotation.as_ref().map_or((true, true), |r| (r.lan_publications, r.lan_words));
        if publish {
            Self::register_lan_publications(&mut self.dht, lan, &self.current, self.side, self.generation);
        }
        if let Some(edge) = self.rotation.as_ref().and_then(|r| r.edge.as_ref()).filter(|edge| edge.at_home) {
            Self::register_lan_publications(&mut self.dht, lan, &edge.keys, self.side, edge.generation);
        }
        if read {
            Self::register_lan_lookups(&mut self.dht, &self.routes, self.generation);
        }
        if let Some(observed) = self.observed.filter(|_| self.qualified_egress) {
            self.replay_lan_words(*observed.ip(), now);
        }
    }

    /// The other side can move while this side searches; its first answer is then the old address.
    fn read_home_again(&mut self, now: u64) {
        let at = self.lan_move.read.max(self.started.saturating_add(READ_AGAIN_MS));
        if self.host.is_some() || self.selected.is_some() || now < at
            || now >= self.join_deadline()
        {
            return;
        }
        self.lan_move.read = now.saturating_add(READ_AGAIN_MS);
        if self.home_endpoints(now).iter().any(Option::is_some) {
            Self::register_lan_lookups(&mut self.dht, &self.routes, self.generation);
        }
    }
}
