//! The lobby browser's keys on the Rooms List. Three of them (L3, R3 and ZL) do not exist on a
//! GameCube controller, so one right-stick direction (its C-stick) stands for each of the
//! four single-press keys (coordinator Order R589). Measured on the console: its L is L, its
//! R is R and its Z is ZR, so Z selects and it has no key for Page.
pub(crate) const REFRESH: u64 = 1 << 4; // L3
pub(crate) const FIND: u64 = 1 << 5; // R3
pub(crate) const UP: u64 = 1 << 6; // L
pub(crate) const DOWN: u64 = 1 << 7; // R
pub(crate) const PAGE: u64 = 1 << 8; // ZL
pub(crate) const SELECT: u64 = 1 << 9; // ZR
const DIRECTIONS: u64 = 0xf << 20;
const STICK: [(u64, u64); 4] = [(1 << 20, REFRESH), (1 << 21, UP), (1 << 22, FIND), (1 << 23, DOWN)];

/// The browser's keys in one pad sample. A right-stick direction counts as its key only while
/// it is the one direction down: a diagonal names two keys and is taken as neither.
pub(crate) fn keys(held: u64) -> u64 {
    let own = held & (REFRESH | FIND | UP | DOWN | PAGE | SELECT);
    let mut directions = STICK.iter().filter(|(direction, _)| held & direction != 0);
    match (directions.next(), directions.next()) {
        (Some((_, key)), None) => own | key,
        _ => own,
    }
}

/// Use the SDK's digital directions. A deflection is one press until neutral.
/// Passing through a diagonal must not cancel the search it just started.
pub(crate) fn edges(previous: &mut Option<u64>, held: u64) -> u64 {
    let Some(old) = previous.replace(held) else { return 0 };
    let native = held & (REFRESH | FIND | UP | DOWN | PAGE | SELECT) & !old;
    if old & DIRECTIONS != 0 { return native; }
    keys(held) & !old
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_right_stick_direction_is_one_browser_key_and_a_diagonal_is_none() {
        let (left, up, right, down) = (1 << 20, 1 << 21, 1 << 22, 1 << 23);
        assert_eq!([keys(left), keys(up), keys(right), keys(down)], [REFRESH, UP, FIND, DOWN]);
        for pair in [left | up, up | right, right | down, down | left, left | right, up | down, left | up | right] {
            assert_eq!(keys(pair), 0, "{pair:#x}");
            assert_eq!(keys(pair | PAGE | UP), PAGE | UP, "{pair:#x}");
        }
        // A direction beside the triggers keeps both: page step and select are GameCube L and R.
        assert_eq!(keys(up | PAGE), UP | PAGE);
        assert_eq!(keys(down | SELECT), DOWN | SELECT);
    }

    #[test]
    fn one_right_stick_deflection_cannot_start_and_then_cancel_find() {
        let (up, right) = (1 << 21, 1 << 22);
        let mut previous = None;
        let mut press = |held| edges(&mut previous, held);
        assert_eq!(press(0), 0);
        assert_eq!(press(right), FIND);
        assert_eq!(press(right), 0);
        assert_eq!(press(right | up), 0);
        assert_eq!(press(right), 0);
        assert_eq!(press(0), 0);
        assert_eq!(press(right), FIND);
        assert_eq!(press(right | SELECT), SELECT);
        assert_eq!(press(0), 0);
        assert_eq!(press(up | right), 0);
        assert_eq!(press(up), 0);
        assert_eq!(press(0), 0);
        assert_eq!(press(up | PAGE), UP | PAGE);
        // The first sample on a new list only records what was already held.
        let mut fresh = None;
        assert_eq!(edges(&mut fresh, right), 0);
        assert_eq!(edges(&mut fresh, right), 0);
    }

    #[test]
    fn the_keys_of_other_controllers_are_as_before_and_nothing_else_is_a_key() {
        for key in [REFRESH, FIND, UP, DOWN, PAGE, SELECT] { assert_eq!(keys(key), key); }
        assert_eq!(keys(REFRESH | FIND | UP | DOWN | PAGE | SELECT), 0x3f0);
        // Face buttons, Plus, the D-pad and the left stick stay the game's own list keys.
        for other in [1, 2, 4, 8, 1 << 10, 1 << 11, 0xf << 12, 0xf << 16, 0xff << 24] {
            assert_eq!(keys(other), 0, "{other:#x}");
            assert_eq!(keys(other | FIND), FIND, "{other:#x}");
        }
    }
}