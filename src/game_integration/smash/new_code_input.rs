//! The host's button for a new room code on the Rooms List and in the native waiting room.
//! The waiting room is a stage to fight on, so every other button has a use there. The left
//! stick's click has none on either screen. A GameCube controller has no click: holding X and
//! Y does the same, as on the Online tile (`form_input::main_online`).
use crate::form_input::main_online::ServiceButton;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

const L3: u64 = 1 << 4;
const X_Y: u64 = 1 << 2 | 1 << 3;
/// Samples further apart than this are two visits to the screen: a button held between them
/// is not a new press.
const GAP_MS: u64 = 250;
/// A press the room worker has not taken by then is dropped, never kept for a later code.
const TAKE_MS: u64 = 500;

/// The game's frame samples the pad while it draws one of the two screens, and the room
/// worker takes the press: atomics only, no lock, so neither waits for the other.
pub struct NewCode {
    button: ServiceButton,
    gamecube: AtomicBool,
    last: AtomicU64,
    /// When a press asked and the worker has not taken it; 0 for none.
    asked: AtomicU64,
}

pub static NEW_CODE: NewCode = NewCode::new();

impl NewCode {
    pub const fn new() -> Self {
        Self { button: ServiceButton::new(), gamecube: AtomicBool::new(false), last: AtomicU64::new(0), asked: AtomicU64::new(0) }
    }

    /// One frame of either screen at `now`: the buttons held and whether the pad is a GameCube
    /// controller, and whether the line drawn names the button.
    pub fn sample(&self, held: u64, gamecube: bool, offered: bool, now: u64) {
        self.gamecube.store(gamecube, Relaxed);
        let returned = now.saturating_sub(self.last.swap(now, Relaxed)) > GAP_MS;
        if returned || !offered { return self.button.consume(held); }
        // Alone: a click with the stick pushed is the fighter's, and other plugins have chords.
        // X and Y only on the pad whose line names them: on any other they are two jump buttons.
        if self.button.pressed(held, gamecube, || held == L3 || held == X_Y) { self.asked.store(now.max(1), Relaxed); }
    }

    /// The button as the line names it for the pad in use.
    pub fn name(&self) -> &'static str { if self.gamecube.load(Relaxed) { "Hold X+Y" } else { "L3" } }

    /// The room worker, once per pass at `now`: whether the host pressed the button just now.
    pub fn take(&self, now: u64) -> bool {
        let asked = self.asked.swap(0, Relaxed);
        asked != 0 && now.saturating_sub(asked) <= TAKE_MS
    }
}

impl Default for NewCode {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::form_input::main_online::HOLD_SAMPLES;

    const B: u64 = 1 << 1;
    const STICK_LEFT: u64 = 1 << 16;

    /// `frames` frames of `held` from `*now` on; how many presses the worker took meanwhile.
    fn frames(code: &NewCode, now: &mut u64, held: u64, offered: bool, frames: u32) -> u32 {
        frames_on(false, code, now, held, offered, frames)
    }

    fn frames_on(gamecube: bool, code: &NewCode, now: &mut u64, held: u64, offered: bool, frames: u32) -> u32 {
        (0..frames).map(|_| {
            *now += 16;
            code.sample(held, gamecube, offered, *now);
            u32::from(code.take(*now))
        }).sum()
    }

    #[test]
    fn a_click_of_the_left_stick_asks_once_however_long_it_is_held() {
        let (code, mut now) = (NewCode::new(), 1_000);
        assert_eq!(frames(&code, &mut now, 0, true, 2), 0);
        assert_eq!(frames(&code, &mut now, L3, true, 600), 1);
        assert_eq!(frames(&code, &mut now, 0, true, 1), 0);
        assert_eq!(frames(&code, &mut now, L3, true, 1), 1, "let go and pressed again");
    }

    #[test]
    fn a_click_while_the_fighter_moves_or_another_button_is_down_asks_nothing() {
        let (code, mut now) = (NewCode::new(), 1_000);
        for other in [STICK_LEFT, B, 1, X_Y, 1 << 9] {
            assert_eq!(frames(&code, &mut now, 0, true, 2), 0);
            assert_eq!(frames(&code, &mut now, L3 | other, true, 60), 0, "{other:#x}");
            assert_eq!(frames(&code, &mut now, L3, true, 60), 0, "still the same press, {other:#x}");
        }
    }

    #[test]
    fn a_gamecube_controller_asks_with_x_and_y_held_for_half_a_second() {
        let (code, mut now) = (NewCode::new(), 1_000);
        frames_on(true, &code, &mut now, 0, true, 2);
        // The two jump buttons together are a short hop there.
        assert_eq!(frames_on(true, &code, &mut now, X_Y, true, 12), 0);
        assert_eq!(frames_on(true, &code, &mut now, 0, true, 2), 0);
        assert_eq!(frames_on(true, &code, &mut now, X_Y, true, HOLD_SAMPLES), 1);
        assert_eq!(frames_on(true, &code, &mut now, X_Y, true, 600), 0, "once per hold");
    }

    /// X and Y are the two jump buttons. A pad with a stick click is told L3, so there they stay the fighter’s.
    #[test]
    fn x_and_y_held_on_a_pad_whose_line_names_l3_ask_nothing() {
        let (code, mut now) = (NewCode::new(), 1_000);
        frames(&code, &mut now, 0, true, 2);
        assert_eq!(frames(&code, &mut now, X_Y, true, 10 * HOLD_SAMPLES), 0);
        assert_eq!(code.name(), "L3");
        assert_eq!(frames(&code, &mut now, 0, true, 2), 0);
        assert_eq!(frames(&code, &mut now, L3, true, 1), 1);
    }

    #[test]
    fn a_press_counts_only_while_the_line_names_the_button() {
        let (code, mut now) = (NewCode::new(), 1_000);
        // A guest's line, a full room or a code being refreshed.
        assert_eq!(frames(&code, &mut now, 0, false, 2), 0);
        for held in [L3, X_Y] {
            let gamecube = held == X_Y;
            assert_eq!(frames_on(gamecube, &code, &mut now, held, false, 60), 0);
            assert_eq!(frames_on(gamecube, &code, &mut now, held, true, 60), 0, "held since before the code came: {held:#x}");
            assert_eq!(frames(&code, &mut now, 0, true, 2), 0);
        }
        assert_eq!(frames(&code, &mut now, L3, true, 1), 1);
    }

    #[test]
    fn a_button_held_from_another_screen_and_a_press_nobody_took_are_dropped() {
        let (code, mut now) = (NewCode::new(), 1_000);
        frames(&code, &mut now, 0, true, 2);
        now += 60_000;
        assert_eq!(frames(&code, &mut now, L3, true, 60), 0);
        frames(&code, &mut now, 0, true, 2);
        now += 16;
        code.sample(L3, false, true, now);
        assert!(!code.take(now + TAKE_MS + 1));
        assert!(!code.take(now + 1));
    }

    #[test]
    fn the_line_names_the_button_of_the_pad_in_use() {
        let code = NewCode::new();
        assert_eq!(code.name(), "L3");
        code.sample(0, true, true, 1_000);
        assert_eq!(code.name(), "Hold X+Y");
        code.sample(0, false, true, 1_016);
        assert_eq!(code.name(), "L3");
        // The one the frame and the worker share starts with nothing asked.
        assert!(!NEW_CODE.take(1));
    }

    /// The frame samples the pad only where the line is drawn, and the worker asks the adapter's
    /// own renewal, for a host whose code is on screen.
    #[test]
    fn the_frame_and_the_worker_use_the_button_on_the_two_screens_only() {
        let part = |source: &'static str, from: &str, to: &str| {
            let start = source.find(from).expect("the function is there");
            &source[start..start + source[start..].find(to).unwrap()]
        };
        let frame = include_str!("../../runtime/dashboard.rs");
        let draw = part(frame, "unsafe fn eden_connect_status_frame(", "\n}\n");
        assert_eq!(frame.matches("NEW_CODE.sample(").count(), draw.matches("NEW_CODE.sample(").count());
        assert!(draw.contains("room_status::screen_line"));
        assert!(!part(frame, "unsafe fn paint_status(", "\n}\n").contains("screen_line"), "the plugin's menu has no such button");
        let worker = include_str!("../../runtime/p2p.rs");
        let new_code = part(worker, "fn new_code(", "\n    }\n");
        assert!(new_code.contains("NEW_CODE.take(") && new_code.contains("self.on_screen()") && new_code.contains(".request_new_code()"));
        assert!(part(worker, "pub(super) fn service(&mut self, resolver", "\n    }\n").contains("self.new_code(now)"));
    }
}
