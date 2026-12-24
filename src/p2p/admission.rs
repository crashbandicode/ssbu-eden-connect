//! When the host of a room by code takes new players.
//!
//! Taking a player costs memory and worker time: the key derivation needs a workspace of
//! 4 MiB, and discovery sends and receives on the room socket. None of that may run beside a
//! match. The host therefore admits only while one of the screens that show the room's code
//! is on screen: the plugin's own menu, the Local Wireless room list and the waiting room.
//! Fighter and stage selection, the match and its results show no code and admit nobody.
//! Members keep their seats through such a pause; only new players wait for the host to
//! come back.
//!
//! The frame that draws the code stamps the system tick. The room worker compares that stamp
//! with the current tick, so a screen that stopped drawing reads as gone without anybody
//! having to notice the screen that replaced it.

/// One second in system ticks.
pub const SECOND: u64 = 19_200_000;

/// How long after its last frame a code screen still counts as on screen. A scene change
/// can drop frames for longer than one frame time; a match cannot start within this span.
pub const LINGER: u64 = 2 * SECOND;

/// Whether a code screen is on screen at `now`, from the tick `drawn` of its last frame.
/// Zero means no such frame was ever drawn.
pub fn on_screen(drawn: u64, now: u64) -> bool {
    drawn != 0 && now >= drawn && now - drawn <= LINGER
}

/// Every exit invalidates pending work, even if a previous pause is still in force.
/// Observe returns while the helper is busy, before deciding whether to start a job.
pub fn must_pause(visible: bool, paused: bool, returned: &mut Option<u64>, now: u64) -> bool {
    if visible {
        if paused { returned.get_or_insert(now); }
        false
    } else {
        returned.take().is_some() || !paused
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_is_allowed_only_while_a_code_screen_was_drawn_in_the_last_two_seconds() {
        let drawn = 1_000 * SECOND;
        assert!(on_screen(drawn, drawn));
        assert!(on_screen(drawn, drawn + SECOND / 60));
        assert!(on_screen(drawn, drawn + LINGER));
        assert!(!on_screen(drawn, drawn + LINGER + 1));
        assert!(!on_screen(0, drawn), "no code screen was ever drawn");
        assert!(!on_screen(0, 0));
        assert!(!on_screen(drawn, drawn - 1), "a stamp from after the sample decides nothing");
        assert_eq!(LINGER, 38_400_000);
    }

    #[test]
    fn a_busy_helper_cannot_hide_another_departure() {
        let mut returned = None;
        assert!(must_pause(false, false, &mut returned, 1));
        assert!(!must_pause(false, true, &mut returned, 2));
        assert!(!must_pause(true, true, &mut returned, 3));
        assert!(!must_pause(true, true, &mut returned, 4));
        assert_eq!(returned, Some(3));
        assert!(must_pause(false, true, &mut returned, 5));
        assert_eq!(returned, None);
        assert!(!must_pause(false, true, &mut returned, 6));
    }

    #[test]
    fn a_match_never_reads_as_waiting_from_a_stale_stamp() {
        // The waiting room's last frame, then fighter selection, a match of seven minutes
        // and its results: no frame stamps, and every sample in between reads as gone.
        let last = 500 * SECOND;
        for seconds in [3, 10, 60, 7 * 60, 3600] {
            assert!(!on_screen(last, last + seconds * SECOND), "{seconds} s after the last frame");
        }
        // Back in the waiting room the next frame stamps again.
        let back = last + 8 * 60 * SECOND;
        assert!(on_screen(back, back + SECOND / 30));
    }
}
