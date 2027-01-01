//! What a host asks of its adapter for a change of the host: the driver of `pairs::Hub`. The host
//! tests run it against the adapter itself.
use crate::p2p::pairs::{Chair, Departure, Installed, Prepared as SignedPrepare};
use eden_mainline_adapter::secure::{
    authority::{AuthorityRoster, Ballot, Voter},
    authority_control::{Message, PLANNED_PREPARE},
    member_control::{MemberControl, Roster},
    planned_handover::{Manifest, PlannedHandover, Preparation, PREPARE_MESSAGE_BYTES, RETIREMENT_BYTES},
    reachability::{Collection, Reachability},
    shadow_control::InstalledSurvivors,
    SeatId, SecureRendezvous,
};

/// The adapter's driver of a room whose creator hands it over.
pub(crate) struct Leaving<'a> {
    pub(crate) room: &'a mut SecureRendezvous,
    /// The wall clock, never ahead of the real one: the state's deadlines are measured by it.
    pub(crate) utc_ms: u64,
}

/// The signed Prepare (EDAE 11: the manifest, then the receipt) and the collector of its
/// Installed reports, boxed in this frame.
#[inline(never)]
fn prepared(manifest: &Manifest, plan: &PlannedHandover<'_>, receipt: &[u8; RETIREMENT_BYTES], installed: InstalledSurvivors) -> Option<Box<SignedPrepare>> {
    let mut body = vec![0; PREPARE_MESSAGE_BYTES];
    let preparation = Preparation::from_bytes(*receipt);
    manifest.encode(&preparation, &mut body)?;
    let reference = preparation.private_transfer_reference();
    let mut message = vec![0; crate::p2p::authority::MESSAGE_MAX];
    let n = Message::encode(PLANNED_PREPARE, &body, &mut message)?;
    message.truncate(n);
    let mut transfer = [0; 32];
    transfer.copy_from_slice(&receipt[32..64]);
    Some(Box::new(SignedPrepare { candidate: plan.candidate, transfer, message, installed: Box::new(installed), reference, preparation: *receipt }))
}

impl Chair for Leaving<'_> {
    fn freeze(&mut self, manifest: [u8; 32], now: u64) -> bool { self.room.freeze_planned(manifest, now) }

    fn cancel(&mut self, manifest: [u8; 32]) -> bool { self.room.cancel_planned(manifest) }

    fn roster(&mut self, control: &mut MemberControl, cohort: &AuthorityRoster, voter: &Voter, now: u64, out: &mut [u8]) -> Option<usize> {
        self.room.seal_planned_voter_roster(control, cohort, voter, now, out)
    }

    fn state(&mut self, control: &mut MemberControl, now: u64, out: &mut [u8]) -> Option<usize> {
        self.room.seal_live_migration(control, self.utc_ms, now, out)
    }

    fn hosts_eight(&self, roster: &Roster) -> u8 { self.room.hosts_eight_mask(roster) }

    fn reach_ask(&mut self, control: &mut MemberControl, collection: Collection, now: u64, out: &mut [u8]) -> Option<usize> {
        self.room.seal_handover_reachability(control, collection, now, out)
    }

    // Out of line: the manifest, the receipt and the collector are built here, never on
    // the room worker's frame; only the box comes back.
    #[inline(never)]
    fn prepare(&mut self, collection: Collection, cohorts: [&AuthorityRoster; 3], (roster, graph): (&Roster, Reachability), voter: &Voter, now: u64, cancel: &mut [u8; 32]) -> Option<Box<SignedPrepare>> {
        let manifest = self.room.seal_frozen_manifest(collection, cohorts, roster, graph, 0)?;
        let plan = manifest.plan(cohorts[1], cohorts[2])?;
        // The seal above already replaced the anchor, even if the deadline expires next.
        *cancel = plan.manifest;
        let receipt = *self.room.prepare_planned(&plan, voter, now)?.as_bytes();
        let installed = self.room.planned_survivors(&plan, voter, now)?;
        prepared(&manifest, &plan, &receipt, installed)
    }

    fn retire(&mut self, plan: &PlannedHandover<'_>, voter: &Voter, now: u64, installed: &dyn Installed) -> Option<[u8; RETIREMENT_BYTES]> {
        let installed = installed.as_any().downcast_ref::<InstalledSurvivors>()?;
        self.room.retire_planned_ready(plan, voter, now, installed).map(|retired| *retired.as_bytes())
    }

    fn relay_standby(&mut self, plan: &PlannedHandover<'_>, prepared: &SignedPrepare, now: u64) -> Option<eden_mainline_adapter::secure::relay::Standby> {
        self.room.plan_relay_standby(plan, &Preparation::from_bytes(prepared.preparation), now)
    }

    // Ruling 754's exception: the adapter freezes and retires a private transfer only in a
    // room by code with the private-voluntary policy and an unavailable certified majority.
    #[inline(never)]
    fn freeze_private(&mut self, voter: &Voter, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<[u8; 16]> {
        let mut fill = |bytes: &mut [u8]| if entropy(bytes) { Ok(()) } else { Err(std::io::Error::other("entropy")) };
        self.room.freeze_private_transfer(voter, now, &mut fill)
    }

    fn retire_private(&mut self, plan: &PlannedHandover<'_>, voter: &Voter, now: u64, installed: &dyn Installed, votes: &[Ballot]) -> Option<[u8; RETIREMENT_BYTES]> {
        let installed = installed.as_any().downcast_ref::<InstalledSurvivors>()?;
        self.room.retire_private_transfer(plan, voter, now, installed, None, votes).map(|retired| *retired.as_bytes())
    }

    fn genesis(&self) -> Option<[u8; 16]> { self.room.certification_genesis_room() }

    fn enable_certification(&mut self, voter: &mut Voter, certified: AuthorityRoster) -> bool {
        self.room.enable_certification(voter, certified)
    }

    fn poll_certification(&mut self, voter: &mut Voter, now: u64) -> bool { self.room.poll_certification(voter, now) }

    // Out of line: the frame buffers are on the heap, never on the room worker's frame.
    #[inline(never)]
    fn send_certification(&mut self, control: &mut MemberControl, now: u64, submit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let frame = crate::p2p::authority::MESSAGE_MAX + eden_mainline_adapter::secure::member_control::CONTROL_OVERHEAD;
        let (mut output, mut plain, mut scratch) = (vec![0; frame], vec![0; frame], vec![0; frame]);
        self.room.send_certification(control, None, now, &mut output, &mut plain, &mut scratch, |sealed| submit(sealed))
    }

    #[inline(never)]
    fn receive_certification(&mut self, control: &mut MemberControl, now: u64, frame: &[u8]) -> bool {
        let mut scratch = vec![0; crate::p2p::authority::MESSAGE_MAX + eden_mainline_adapter::secure::member_control::CONTROL_OVERHEAD];
        self.room.receive_certification(control, None, now, frame, &mut scratch)
    }

    fn current_certification(&self) -> Option<AuthorityRoster> { self.room.current_certification().and_then(crate::p2p::pairs::copy_of) }

    fn certified_predecessor(&self) -> Option<AuthorityRoster> { self.room.certified_predecessor().and_then(crate::p2p::pairs::copy_of) }

    fn release_for_certification(&mut self, seat: u64, control: &MemberControl, now: u64) -> Option<Departure> {
        let seat = SeatId::from_raw(seat)?;
        self.room.release_for_certification(seat, control, now).map(Departure::of)
    }

    #[inline(never)]
    fn send_departure(&mut self, control: &mut MemberControl, departure: &mut Departure, now: u64, submit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let Some(vote) = departure.vote() else { return false };
        let frame = crate::p2p::authority::MESSAGE_MAX + eden_mainline_adapter::secure::member_control::CONTROL_OVERHEAD;
        let (mut output, mut plain, mut scratch) = (vec![0; frame], vec![0; frame], vec![0; frame]);
        self.room.send_certification(control, Some(vote), now, &mut output, &mut plain, &mut scratch, |sealed| submit(sealed))
    }

    #[inline(never)]
    fn receive_departure(&mut self, control: &mut MemberControl, departure: &Departure, now: u64, frame: &[u8]) -> bool {
        let Some(vote) = departure.get() else { return false };
        let mut scratch = vec![0; crate::p2p::authority::MESSAGE_MAX + eden_mainline_adapter::secure::member_control::CONTROL_OVERHEAD];
        self.room.receive_certification(control, Some(vote), now, frame, &mut scratch)
    }
}
