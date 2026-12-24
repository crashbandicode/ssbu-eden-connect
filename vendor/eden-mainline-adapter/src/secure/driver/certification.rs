use super::{PlannedAdmission, SecureRendezvous};
use crate::secure::{
    SeatId,
    authority::{AuthorityRoster, Voter},
    authority_control::{TRANSITION_INSTALLED, TRANSITION_VOTE},
    certification::{Certification, DepartureVote},
    member_control::MemberControl,
};

impl SecureRendezvous {
    /// Scope for the initial chair voter, before any reservation or admission.
    pub fn certification_genesis_room(&self) -> Option<[u8; 16]> {
        if self.certification.is_some() || !self.certification_allowed() {
            return None;
        }
        self.host.as_ref()?.certification_genesis_room()
    }

    /// Start background certification on an unarmed incumbent. The initial
    /// electorate is either the pinned takeover cohort or a newly created
    /// host's current registered electorate. No lease is acquired.
    pub fn enable_certification(&mut self, voter: &mut Voter, certified: AuthorityRoster) -> bool {
        let Some(host) = self.host.as_ref().filter(|_| self.certification_allowed()) else {
            return false;
        };
        let genesis = host.certification_genesis_room()
            .is_some_and(|room| certified.scope() == (room, 1) && certified.voters().eq([voter.identity()]));
        let successor = host.certified_successor().is_some_and(|(digest, key)| {
            digest == certified.fingerprint() && key == voter.identity().verification_key
        });
        if self.certification.is_some() || !(genesis || successor) {
            return false;
        }
        let Some(certification) = Certification::new(certified, voter) else { return false; };
        if genesis {
            self.host.as_mut().expect("validated host").start_certification_generation();
        }
        self.certification = Some(Box::new(certification));
        self.certification_changed();
        true
    }

    pub(super) fn certification_changed(&mut self) {
        if self.certification.is_none() {
            return;
        }
        let live = self.host.as_ref().and_then(|host| host.certification_scope());
        if let Some((certification, (generation, live))) = self.certification.as_mut().zip(live) {
            certification.observe(generation, live);
        }
    }

    pub(super) fn certification_allowed(&self) -> bool {
        !self.authority_retired && matches!(self.planned_admission, PlannedAdmission::Serving)
            && self.host.as_ref().is_some_and(|host| !host.requires_lease())
    }

    /// Called when the room worker has time left after its normal dispatch.
    /// Join/leave only mark the changed generation. Collecting ballots and
    /// certificate verification happen in this separate pass.
    #[inline(never)]
    pub fn poll_certification(&mut self, voter: &mut Voter, now: u64) -> bool {
        let now = self.sample().max(now);
        if !self.certification_allowed() {
            return false;
        }
        self.certification_changed();
        let Some(certification) = self.certification.as_mut() else { return false; };
        if certification.install_local(voter, now) {
            return true;
        }
        if !certification.can_start() {
            return false;
        }
        self.host.as_ref().and_then(|host| host.certification_roster(voter))
            .is_some_and(|snapshot| certification.start(snapshot, voter))
    }

    /// A planned transfer must use the exact live certified electorate, or
    /// decline before freezing/retiring the incumbent.
    pub fn current_certification(&self) -> Option<&AuthorityRoster> {
        let roster = self.certification.as_ref()?.certified()?;
        (self.host.as_ref()?.roster_generation()? == roster.generation()).then_some(roster)
    }

    /// Latest proved electorate even while the live application roster is
    /// ahead. Inspecting this roster conveys no ability to retire the chair.
    pub fn certified_predecessor(&self) -> Option<&AuthorityRoster> {
        Some(self.certification.as_ref()?.committed())
    }

    /// Release the active seat immediately and provide a token for one
    /// bounded authority exchange on the old authenticated control.
    pub fn release_for_certification(
        &mut self, seat: SeatId, control: &MemberControl, now: u64,
    ) -> Option<DepartureVote> {
        let now = self.sample().max(now);
        let token = self.host.as_ref().filter(|host| {
            self.certification_allowed() && host.owns_control(control)
        }).and_then(|_| {
            let state = self.certification.as_ref()?;
            let member = control.certification_departure_member(seat)?;
            state.departure(member, seat, now)
        });
        if !self.release(seat) {
            return None;
        }
        if let Some((state, token)) = self.certification.as_mut().zip(token.as_ref()) {
            state.retain_old_carrier(token, now);
        }
        token
    }

    /// Encode and seal one certification frame. The transport owns the
    /// reliable queue and commits the cursor only after accepting the frame.
    #[allow(clippy::too_many_arguments)]
    pub fn send_certification(
        &mut self, control: &mut MemberControl, departure: Option<&mut DepartureVote>,
        now: u64, output: &mut [u8], plaintext: &mut [u8], scratch: &mut [u8],
        submit: impl FnOnce(&[u8]) -> bool,
    ) -> bool {
        let now = self.sample().max(now);
        if !self.certification_allowed()
            || !self.host.as_ref().is_some_and(|host| host.owns_control(control))
        {
            return false;
        }
        let Some(state) = self.certification.as_mut() else { return false; };
        let Some(member) = state.control_member(control, departure.as_deref(), now) else { return false; };
        let Some((len, slot, stage)) = state.next_message(member, plaintext, scratch) else { return false; };
        let Some(len) = control.seal_certification_host(&plaintext[..len], departure.as_deref(), output) else {
            return false;
        };
        if !submit(&output[..len]) {
            return false;
        }
        state.dispatched(slot, stage);
        if let Some(departure) = departure {
            state.bind_departure(departure);
        }
        true
    }

    pub fn receive_certification(
        &mut self, control: &mut MemberControl, departure: Option<&DepartureVote>,
        now: u64, frame: &[u8], scratch: &mut [u8],
    ) -> bool {
        let now = self.sample().max(now);
        if !self.certification_allowed()
            || !self.host.as_ref().is_some_and(|host| host.owns_control(control))
        {
            return false;
        }
        let Some(state) = self.certification.as_mut() else { return false; };
        let Some(member) = state.control_member(control, departure, now) else { return false; };
        control.accept_certification_host(frame, departure, scratch, |message| match message.kind() {
            TRANSITION_VOTE => match departure {
                Some(token) => state.record_departure_vote(token, message.body()),
                None => state.record_vote(member, message.body()),
            },
            TRANSITION_INSTALLED if departure.is_none() => state.record_install(member, message.body()),
            _ => false,
        }).is_some()
    }
}
