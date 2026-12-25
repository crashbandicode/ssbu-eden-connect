//! The planned-transfer policy a room is created with (Ruling 754). This file is the one
//! place that chooses it, so that a later ranked or public mode can keep the strict policy
//! by changing nothing but its own constructor call.
//!
//! A room by code is a private room: it is created with the private voluntary-transfer
//! policy. The adapter authenticates that choice in every admission grant and carries it,
//! unchanged, into each successor; a room can never widen it. The policy alone grants
//! nothing: the exception is used only by the adapter's private freeze, only for a
//! voluntary transfer by the live, unarmed coordinator, and only when the established live
//! evidence rules out the certified majority. Crash takeover keeps the strict quorum and
//! lease and stays off. TRUST-MODEL in the room docs says what this costs.
use eden_mainline_adapter::secure::TransferPolicy;

/// Rooms by code: private rooms between people who shared the code.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
pub(crate) const BY_CODE: TransferPolicy = TransferPolicy::PrivateVoluntary;

/// The adapter already revoked waiting and publication when it froze. For an
/// ordinary transfer SSC also releases the workspace now. On a private freeze
/// either a second revocation or a pause would invalidate the attempt itself.
/// Hold that workspace until retirement, cancellation or a real scene loss.
pub(crate) fn after_freeze(room: &mut eden_mainline_adapter::secure::SecureRendezvous, private: bool, now: u64, paused: &mut Option<u64>) {
    if !private && paused.is_none() { *paused = room.pause_admission(now); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rooms_by_code_are_private_and_the_library_default_stays_strict() {
        assert_eq!(BY_CODE, TransferPolicy::PrivateVoluntary);
        assert_eq!(TransferPolicy::default(), TransferPolicy::Strict);
    }
}
