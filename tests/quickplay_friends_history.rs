#![cfg(not(target_os = "switch"))]

#[path = "../src/runtime/quickplay/friends_history.rs"]
mod friends_history;
use friends_history::{prepare_station, source_operand, PLAYER_SLOTS};
#[test]
fn unowned_sources_pass_and_owned_sources_take_the_native_absence_arm() {
    for input in [0, 1, u64::MAX] {
        for (private_owner, expected) in [(false, input), (true, 0), (false, input)] {
            assert_eq!(source_operand(input, private_owner), expected);
        }
    }
}

#[test]
fn publication_empties_all_four_keys_and_only_their_optional_platform_names() {
    let original = [0x5au8; 0x430];
    let mut station = original;
    unsafe {
        prepare_station(station.as_mut_ptr(), false, |_| panic!("ordinary station changed"));
    }
    assert_eq!(station, original);

    let mut expected = original;
    expected[0x20..0x120].fill(0);
    for slot in 0..PLAYER_SLOTS {
        let base = 0x2e0 + slot * 0x48;
        expected[base + 0x14..=base + 0x44].fill(0);
    }
    let mut clear_count = 0;
    unsafe {
        prepare_station(station.as_mut_ptr(), true, |slot| {
            // The exact retail clear preserves vtable, backing pointer, and capacity.
            slot.add(0x14).write_bytes(0, 0x31);
            clear_count += 1;
        });
    }
    assert_eq!(clear_count, PLAYER_SLOTS);
    assert_eq!(station, expected);
    unsafe {
        prepare_station(station.as_mut_ptr(), false, |_| panic!("post-visit station changed"));
    }
    assert_eq!(station, expected);
}
