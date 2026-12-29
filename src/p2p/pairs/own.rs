//! Ruling 1250 Goal A (CONTRACT-creator-links.md): the creator's own pair links. The creator
//! is an ordinary pair member with every guest that agreed creator links (bit 3): it seals the
//! guest's introduction on that guest's control, keeps its own end of the pair here, and sends
//! and receives the pair's datagrams on the room socket. The room connection stays the hub path.

use super::*;

/// The creator's own links, on the heap beside the hub. None until the first introduction.
pub(crate) struct Own {
    pub(super) links: Vec<Link>,
}

impl Hub {
    /// Whether the creator's own end carries gameplay to `member` on a proved room detour.
    #[cfg(test)]
    pub(crate) fn own_carrying(&self, _member: &Id) -> bool { false }

    /// After `announce`: an introduction naming the creator for each seat that agreed the bit.
    pub(crate) fn own_introductions(&mut self, _now: u64, _entropy: &mut dyn FnMut(&mut [u8]) -> bool, _send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> u32 { 0 }

    /// The queue the room socket's gate fills with the creator links' datagrams.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn own_inbox(&self) -> Option<Inbox> { None }

    /// A room packet the creator's game sends. None: no link of the creator's takes it.
    pub(crate) fn own_route(&mut self, _wire: &[u8], _now: u64, _room: &dyn Fn(usize, usize) -> bool, _send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<bool> { None }

    /// A pair frame a member sent the creator on the hub path.
    pub(crate) fn own_relayed(&mut self, _from: &Id, _frame: &[u8], _now: u64, _send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<&[u8]> { None }

    /// The creator links' datagrams the room socket read on this pass.
    pub(crate) fn own_direct(&mut self, _now: u64, _entropy: &mut dyn FnMut(&mut [u8]) -> bool, _send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<&[u8]> { None }

    /// Once per worker pass, after the room's packets.
    pub(crate) fn own_tick(&mut self, _now: u64, _entropy: &mut dyn FnMut(&mut [u8]) -> bool, _send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {}

    /// Last in the pass: recovery probes of the creator's links on the hub path.
    pub(crate) fn own_recover(&mut self, _now: u64, _entropy: &mut dyn FnMut(&mut [u8]) -> bool, _send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {}

    /// Test seam: the creator's own pair samples, as its links would give them.
    #[cfg(test)]
    pub(crate) fn observe_creator_pairs(&mut self, _now: u64, _sample: &mut dyn FnMut(&Id) -> RelayLegSample) {}
}
