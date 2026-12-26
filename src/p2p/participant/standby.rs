//! Step S8a: a standby relay grant for a planned hand-over (DESIGN F, "keep current and
//! standby grants distinct"). After the creator's Prepare, the follower whose pair with the
//! candidate is carried by a participant relay gets a standby grant for that pair through
//! the same relay: the core's `allocate_reported` with the signed transfer's `Standby`, in
//! the slot of the active grant, which it leaves as it is. The grant is sealed to both
//! endpoints and the relay on their controls like any grant (EDMI 14). A cancelled attempt
//! releases the standby serial alone with the core's notice to its three members, told by
//! the existing notice pass, then clears the pool's standby; the active grant carries on.
//!
//! The core does every check: the standby is only for the host's signed, live freeze; the
//! relay must be the active one, consenting and a survivor; the endpoints must include the
//! candidate. Nothing here may log an identity, an address or a key.

use eden_mainline_adapter::secure::{
    member_control::{MemberControl, RELAY_GRANT_BYTES},
    relay::{RouteOption, Standby},
};

use super::{allocate::RELAY_BIT, consent, Id};

/// Every party of a grant told: both endpoints (bits 0, 1) and the relay.
const ALL: u8 = 0b11 | RELAY_BIT;

/// The creator's standby grant of one attempt: the core's standby slot and serial (read
/// before any grant went out), the issuing pool's scope (a release names exactly it), its
/// two endpoints and relay, and which of them were told (bits as for `Granted`).
pub(crate) struct Held {
    /// The signed transfer's permission; kept for the attempt (S8b/S8c use it).
    #[allow(dead_code)]
    standby: Standby,
    slot: u8,
    serial: u64,
    issued: ([u8; 16], u64, u64),
    members: [Id; 3],
    told: u8,
}

impl Held {
    /// The members still to be told, with their bits: each endpoint, then the relay.
    pub(crate) fn untold(&self) -> [Option<(Id, u8)>; 3] {
        let mut out = [None; 3];
        for (at, bit) in [1, 2, RELAY_BIT].into_iter().enumerate() {
            if self.told & bit == 0 { out[at] = Some((self.members[at], bit)); }
        }
        out
    }

    pub(crate) fn told(&mut self, bit: u8) { self.told |= bit; }
}

impl consent::Coordinator {
    /// The standby grant for the pair of `candidate` whose active grant every party holds,
    /// through that grant's relay while it is seated and consenting. None when there is no
    /// such pair, or the core declines (another freeze, scope, relay or slot).
    #[inline(never)]
    pub(crate) fn allocate_standby(&mut self, standby: Standby, candidate: &Id, seated: &[Id], entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<Box<Held>> {
        let granted = *self.routes.granted.iter().flatten().find(|granted| granted.endpoints.contains(candidate) && granted.told == ALL)?;
        let relay = granted.relay?;
        let consent = self.pool.consent();
        if self.pool.allocation_serial(granted.slot) != Some(granted.serial)
            || !granted.endpoints.iter().chain([&relay]).all(|id| seated.contains(id))
            || !consent.allows(&self.roster, relay)
        {
            return None;
        }
        // The active relay is the only option; ranking comes from its report in the pool.
        let routes = [RouteOption { relay, leg_rtt_ms: [0; 2], spare_bytes_per_second: 0 }];
        let now = self.routes.now();
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        let slot = self.pool.allocate_reported(granted.endpoints, &routes, Some(&standby), now, &mut fill)?;
        // The serial is read before any grant goes out.
        let serial = self.pool.standby_serial(slot)?;
        let [first, second] = granted.endpoints;
        Some(Box::new(Held { standby, slot, serial, issued: granted.issued, members: [first, second, relay], told: 0 }))
    }

    /// Seal `held`'s standby grant for `control` (exact length). None when the pool no
    /// longer holds that serial (a consent change cleared it) or the core seals nothing.
    pub(crate) fn seal_standby(&self, held: &Held, control: &mut MemberControl, out: &mut [u8]) -> Option<usize> {
        if self.pool.standby_serial(held.slot) != Some(held.serial) { return None; }
        self.pool.seal_standby(held.slot, control, out).filter(|n| *n == RELAY_GRANT_BYTES)
    }

    /// The attempt is cancelled: the standby serial is released alone, with the core's
    /// notice to its three members when any was told (sealed by the next notice pass), then
    /// the pool's standby is cleared. The active allocation is not touched. With every
    /// notice place taken the release is the pool's alone (`untold`): each member drops its
    /// standby on the attempt's Abort or expiry.
    #[inline(never)]
    pub(crate) fn cancel_standby(&mut self, held: &Held) -> bool {
        let place = self.routes.notices.iter().position(Option::is_none);
        let released = match place {
            Some(place) if held.told != 0 => {
                let (room, term, generation) = held.issued;
                let receipt = self.pool.release_with_notice(room, term, generation, held.serial);
                let released = receipt.is_some();
                if let Some(receipt) = receipt {
                    self.routes.notices[place] = Some((receipt, 3));
                    self.routes.released = self.routes.released.saturating_add(1);
                }
                released
            }
            _ => {
                if held.told != 0 { self.routes.untold = self.routes.untold.saturating_add(1); }
                self.pool.release(held.serial)
            }
        };
        self.pool.clear_standby();
        released
    }
}
