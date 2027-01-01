//! The host's button for a new room code on the Rooms List and in the native waiting room, and
//! the player's choice of it ("Refresh code button" in the menu).
//! The waiting room is a stage to fight on, so every other button has a use there. The stick
//! clicks have none on either screen. A GameCube controller has no click: holding X and Y does
//! the same, as on the Online tile (`form_input::main_online`). The choice is read on these two
//! screens only; the tile's L3 and hold never see it.
use crate::form_input::main_online::ServiceButton;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering::Relaxed};

const L3: u64 = 1 << 4;
const R3: u64 = 1 << 5;
const X_Y: u64 = 1 << 2 | 1 << 3;
/// Samples further apart than this are two visits to the screen: a button held between them
/// is not a new press.
const GAP_MS: u64 = 250;
/// A press the room worker has not taken by then is dropped, never kept for a later code.
const TAKE_MS: u64 = 500;

/// What the menu says under the row.
pub const SETTING_TEXT: &str = "As the host, press this button in the Rooms List or the waiting room to refresh the room code. The old code works for 60 more seconds, or until you refresh again. With Off, the code still refreshes every 5 minutes.";

/// The player's choice. A GameCube controller has the one hold, for every choice but Off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RefreshButton { #[default] L3, R3, Both, Off }

impl RefreshButton {
    pub const ALL: [Self; 4] = [Self::L3, Self::R3, Self::Both, Self::Off];

    pub const fn step(self, forward: bool, gamecube: bool) -> Self {
        match (self, forward) {
            (Self::Off, _) if gamecube => Self::L3,
            _ if gamecube => Self::Off,
            (Self::L3, true) | (Self::Both, false) => Self::R3,
            (Self::R3, true) | (Self::Off, false) => Self::Both,
            (Self::Both, true) | (Self::L3, false) => Self::Off,
            (Self::Off, true) | (Self::R3, false) => Self::L3,
        }
    }
    /// The settings file's word.
    pub const fn key(self) -> &'static str {
        match self { Self::L3 => "l3", Self::R3 => "r3", Self::Both => "l3+r3", Self::Off => "off" }
    }
    pub fn from_key(word: &str) -> Option<Self> { Self::ALL.into_iter().find(|b| b.key() == word) }
    /// The row's value for the pad in use.
    pub const fn label(self, gamecube: bool) -> &'static str {
        match self {
            Self::Off => "Off",
            _ if gamecube => "Hold X+Y",
            Self::L3 => "L3",
            Self::R3 => "R3",
            Self::Both => "L3+R3",
        }
    }
    /// What the line under the code tells the player to do; None for Off.
    pub const fn press(self, gamecube: bool) -> Option<&'static str> {
        match self {
            Self::Off => None,
            _ if gamecube => Some("Hold X+Y"),
            Self::L3 => Some("Press L3"),
            Self::R3 => Some("Press R3"),
            Self::Both => Some("Press L3+R3"),
        }
    }
    const fn clicks(self) -> u64 {
        match self { Self::L3 => L3, Self::R3 => R3, Self::Both => L3 | R3, Self::Off => 0 }
    }
}

/// The chosen clicks since they were last all up: none down, some of them, all of them, or spoiled by
/// another button, the stick or an earlier screen until they come up.
const UP: u8 = 0;
const PART: u8 = 1;
const DOWN: u8 = 2;
const SPENT: u8 = 3;

/// The game's frame samples the pad while it draws one of the two screens, and the room
/// worker takes the press: atomics only, no lock, so neither waits for the other.
pub struct NewCode {
    /// The choice as its place in `RefreshButton::ALL`: written by the menu's editor.
    choice: AtomicU8,
    /// The GameCube controller's hold.
    hold: ServiceButton,
    /// Where the chosen clicks are: `UP` to `SPENT`.
    clicks: AtomicU8,
    gamecube: AtomicBool,
    last: AtomicU64,
    /// When a press asked and the worker has not taken it; 0 for none.
    asked: AtomicU64,
}

pub static NEW_CODE: NewCode = NewCode::new();

impl NewCode {
    pub const fn new() -> Self {
        Self { choice: AtomicU8::new(0), hold: ServiceButton::new(), clicks: AtomicU8::new(SPENT), gamecube: AtomicBool::new(false),
            last: AtomicU64::new(0), asked: AtomicU64::new(0) }
    }

    pub fn choice(&self) -> RefreshButton { RefreshButton::ALL.get(usize::from(self.choice.load(Relaxed))).copied().unwrap_or_default() }
    pub fn choose(&self, button: RefreshButton) { self.choice.store(button as u8, Relaxed); }

    /// Whether the pad in use is a GameCube controller, from every reading of the pad.
    pub fn pad(&self, gamecube: bool) { self.gamecube.store(gamecube, Relaxed); }
    pub fn gamecube(&self) -> bool { self.gamecube.load(Relaxed) }

    /// One frame of either screen at `now`: the buttons held and whether the pad is a GameCube
    /// controller, and whether the line drawn names the button.
    pub fn sample(&self, held: u64, gamecube: bool, offered: bool, now: u64) {
        self.pad(gamecube);
        let returned = now.saturating_sub(self.last.swap(now, Relaxed)) > GAP_MS;
        let clicks = self.choice().clicks();
        if returned || !offered || clicks == 0 {
            self.clicks.store(if held & (L3 | R3) != 0 { SPENT } else { UP }, Relaxed);
            return self.hold.consume(held);
        }
        // Alone: a click with the stick pushed is the fighter's, and other plugins have chords.
        // X and Y only on the pad whose line names them: on any other they are two jump buttons.
        let asked = if gamecube {
            self.clicks.store(SPENT, Relaxed);
            self.hold.pressed(held, true, || held == X_Y)
        } else {
            self.hold.consume(held);
            self.clicked(held, clicks)
        };
        if asked { self.asked.store(now.max(1), Relaxed); }
    }

    /// `clicks` came up again after they were down alone. Not when they go down: a click is also how
    /// another plugin's chord begins (hold R3, press the D-pad) and the start of a fighter's move.
    fn clicked(&self, held: u64, clicks: u64) -> bool {
        if held & clicks == 0 { return self.clicks.swap(UP, Relaxed) == DOWN && held == 0; }
        // Two thumbs never land on one sample: the first of the two waits for the other.
        let next = match self.clicks.load(Relaxed) {
            SPENT => SPENT,
            _ if held & !clicks != 0 => SPENT,
            DOWN => DOWN,
            _ if held == clicks => DOWN,
            _ => PART,
        };
        self.clicks.store(next, Relaxed);
        false
    }

    /// What the line tells the player to do, with the choice and the pad in use.
    pub fn press(&self) -> Option<&'static str> { self.choice().press(self.gamecube()) }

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

    /// Down for 300 frames, up for 10.
    fn click(code: &NewCode, now: &mut u64, held: u64) -> u32 {
        frames(code, now, held, true, 300) + frames(code, now, 0, true, 10)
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
        assert_eq!(frames(&code, &mut now, L3, true, 600), 0);
        assert_eq!(frames(&code, &mut now, 0, true, 60), 1, "as it comes up");
        assert_eq!(click(&code, &mut now, L3), 1, "pressed again");
    }

    #[test]
    fn a_click_while_the_fighter_moves_or_another_button_is_down_asks_nothing() {
        let (code, mut now) = (NewCode::new(), 1_000);
        for other in [STICK_LEFT, B, 1, X_Y, 1 << 9] {
            assert_eq!(frames(&code, &mut now, 0, true, 2), 0);
            assert_eq!(frames(&code, &mut now, L3 | other, true, 60), 0, "{other:#x}");
            assert_eq!(click(&code, &mut now, L3), 0, "still the same press, {other:#x}");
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
        assert_eq!(code.press(), Some("Press L3"));
        assert_eq!(frames(&code, &mut now, 0, true, 2), 0);
        assert_eq!(click(&code, &mut now, L3), 1);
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
        assert_eq!(click(&code, &mut now, L3), 1);
        // The code goes while the button is down.
        assert_eq!(frames(&code, &mut now, L3, true, 3) + frames(&code, &mut now, L3, false, 3) + frames(&code, &mut now, 0, true, 3), 0);
    }

    #[test]
    fn a_button_held_from_another_screen_and_a_press_nobody_took_are_dropped() {
        let (code, mut now) = (NewCode::new(), 1_000);
        frames(&code, &mut now, 0, true, 2);
        now += 60_000;
        assert_eq!(frames(&code, &mut now, L3, true, 60), 0);
        frames(&code, &mut now, 0, true, 2);
        frames(&code, &mut now, L3, true, 3);
        now += 16;
        code.sample(0, false, true, now);
        assert!(!code.take(now + TAKE_MS + 1));
        assert!(!code.take(now + 1));
    }

    #[test]
    fn the_line_names_the_button_of_the_pad_in_use() {
        let code = NewCode::new();
        assert_eq!(code.press(), Some("Press L3"));
        code.sample(0, true, true, 1_000);
        assert_eq!(code.press(), Some("Hold X+Y"));
        code.sample(0, false, true, 1_016);
        assert_eq!(code.press(), Some("Press L3"));
        // The one the frame and the worker share starts with nothing asked.
        assert!(!NEW_CODE.take(1));
    }

    fn chosen(button: RefreshButton) -> (NewCode, u64) {
        let code = NewCode::new();
        code.choose(button);
        (code, 1_000)
    }

    #[test]
    fn only_the_chosen_click_asks_and_once_per_press() {
        for button in RefreshButton::ALL {
            let (code, mut now) = chosen(button);
            for held in [L3, R3, L3 | R3] {
                assert_eq!(frames(&code, &mut now, 0, true, 2), 0);
                let asks = u32::from(held == button.clicks());
                assert_eq!(click(&code, &mut now, held), asks, "{button:?} {held:#x}");
            }
            // Alone here too: the stick pushed, a face button, the other click.
            for other in [STICK_LEFT, 1 << 20, B, 1 << 9] {
                assert_eq!(frames(&code, &mut now, 0, true, 2), 0);
                assert_eq!(frames(&code, &mut now, button.clicks() | other, true, 60), 0, "{button:?} {other:#x}");
                assert_eq!(click(&code, &mut now, button.clicks()), 0, "still the same press");
            }
        }
    }

    /// The stick click is the first button of other plugins' chords (TrainingRooms: hold R3, press the
    /// D-pad; its practice runs in the waiting room too), and a fighter's click is followed by the
    /// stick or an attack. Such a click is not alone, so only one that comes up again alone asks.
    #[test]
    fn a_click_that_begins_a_chord_or_a_move_asks_nothing() {
        for button in [RefreshButton::L3, RefreshButton::R3, RefreshButton::Both] {
            let (code, mut now) = chosen(button);
            for other in [1 << 12, 1 << 13, B, 1 << 9, STICK_LEFT, 1 << 20] {
                let mut asks = frames(&code, &mut now, 0, true, 2);
                for held in [button.clicks(), button.clicks() | other, button.clicks(), 0] {
                    asks += frames(&code, &mut now, held, true, 20);
                }
                // The other button comes as the click goes.
                asks += frames(&code, &mut now, button.clicks(), true, 5) + frames(&code, &mut now, other, true, 5);
                assert_eq!(asks, 0, "{button:?} {other:#x}");
            }
            assert_eq!(frames(&code, &mut now, 0, true, 2), 0);
            assert_eq!(frames(&code, &mut now, button.clicks(), true, 5) + frames(&code, &mut now, 0, true, 2), 1, "{button:?} alone");
        }
    }

    #[test]
    fn two_clicks_need_not_land_on_one_frame_and_ask_once() {
        for first in [L3, R3] {
            let (code, mut now) = chosen(RefreshButton::Both);
            assert_eq!(frames(&code, &mut now, 0, true, 2), 0);
            assert_eq!(frames(&code, &mut now, first, true, 40), 0);
            assert_eq!(frames(&code, &mut now, L3 | R3, true, 40), 0);
            // One of them let go and clicked again is still that press.
            assert_eq!(frames(&code, &mut now, first, true, 5), 0);
            assert_eq!(frames(&code, &mut now, L3 | R3, true, 40), 0);
            assert_eq!(frames(&code, &mut now, 0, true, 40), 1);
            // Only one of the two.
            assert_eq!(click(&code, &mut now, first), 0);
            assert_eq!(click(&code, &mut now, L3 | R3), 1);
        }
    }

    #[test]
    fn off_asks_nothing_on_any_pad_and_names_nothing() {
        for gamecube in [false, true] {
            let (code, mut now) = chosen(RefreshButton::Off);
            for held in [L3, R3, L3 | R3, X_Y] {
                assert_eq!(frames_on(gamecube, &code, &mut now, 0, true, 2), 0);
                assert_eq!(frames_on(gamecube, &code, &mut now, held, true, 4 * HOLD_SAMPLES), 0);
            }
            assert_eq!(code.press(), None);
        }
        // Every other choice is the hold on a GameCube controller.
        for button in [RefreshButton::L3, RefreshButton::R3, RefreshButton::Both] {
            let (code, mut now) = chosen(button);
            assert_eq!(frames_on(true, &code, &mut now, 0, true, 2), 0);
            assert_eq!(frames_on(true, &code, &mut now, X_Y, true, 2 * HOLD_SAMPLES), 1);
            assert_eq!(code.press(), Some("Hold X+Y"));
        }
    }

    #[test]
    fn the_choice_steps_both_ways_and_reads_back_from_its_word() {
        use RefreshButton as R;
        for button in R::ALL {
            assert_eq!(button.step(true, false).step(false, false), button);
            assert_eq!(R::from_key(button.key()), Some(button));
        }
        let mut seen = vec![R::L3];
        for _ in 0..3 { seen.push(seen.last().unwrap().step(true, false)); }
        assert_eq!(seen, R::ALL);
        for forward in [true, false] {
            assert_eq!((R::R3.step(forward, true), R::Off.step(forward, true)), (R::Off, R::L3));
        }
        assert_eq!(R::from_key("zr"), None);
    }

    /// The tile's L3 and its X and Y hold are the same whatever is chosen: nothing of the main
    /// menu reads the choice or samples this button, and a click held from there is no press here.
    #[test]
    fn the_online_tile_keeps_its_l3_and_its_hold_whatever_is_chosen() {
        let frame = include_str!("../../runtime/dashboard.rs");
        let start = frame.find("unsafe fn main_service_button(").unwrap();
        let tile = &frame[start..start + frame[start..].find("\n}\n").unwrap()];
        assert!(tile.contains("SERVICE_BUTTON.pressed(") && !tile.contains("NEW_CODE"));
        assert!(!include_str!("../../form_input/main_online.rs").contains("new_code_input"));
        for button in RefreshButton::ALL {
            let (code, mut now) = chosen(button);
            let held = if button == RefreshButton::Off { L3 } else { button.clicks() };
            frames(&code, &mut now, 0, true, 2);
            now += 20_000;
            assert_eq!(click(&code, &mut now, held), 0, "{button:?}");
        }
    }

    /// Green is faint on the waiting room's picture. The host's code is black there whether or not a
    /// button is named under it, and stays so while it is renewed or the room cannot be found.
    #[test]
    fn the_hosts_line_is_black_with_the_button_off_too() {
        let status = include_str!("../../runtime/room_status.rs");
        let line = status.split_once("fn screen_line(").unwrap().1.split_once("\n}\n").unwrap().0;
        assert!(line.contains("matches!(guard.0, Status::ByCode(Some(_), _, true))"));
        assert!(include_str!("../../runtime/dashboard.rs").contains("paint_text(pane,text,list || black)"));
    }

    /// A second refresh ends the code before the last one at once: the core keeps one old code.
    #[test]
    fn the_text_says_when_the_old_code_ends() {
        assert!(SETTING_TEXT.contains("The old code works for 60 more seconds, or until you refresh again."));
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
