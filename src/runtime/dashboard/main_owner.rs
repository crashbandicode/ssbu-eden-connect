//! Live 13.0.5 Main selectors and the native takeover state.
use super::ptr;

const SELECTOR_VTABLE: usize = 0x523d7f8;
const DASHBOARD: usize = 0x532f7f0;
const POPUPS: [usize; 2] = [0x532f820, 0x532f828];
const MAIN_LAYOUT: &[u8] = b"main_menu.bflyt\0";

pub(super) struct MainOwner {
    pub(super) focus: i32,
    pub(super) decision: i32,
    pub(super) enabled: bool,
    pub(super) focused: bool,
    pub(super) dashboard_clear: bool,
    pub(super) popup_idle: bool,
}

// Owners come from the selector callback or a live, rooted title graph. Every field is
// scoped to that call on the game thread. A raw pointer or sample never survives the read.
unsafe fn read_field<T: Copy>(owner: usize, offset: usize) -> T {
    unsafe { ((owner + offset) as *const T).read() }
}

unsafe fn dashboard_clear(base: usize, top: usize) -> Option<bool> {
    let dash = unsafe {
        ptr(ptr(ptr(ptr(base, DASHBOARD)?, 8)?, 8)?, 0x80)?
    };
    let depth = unsafe { read_field::<i32>(dash, 0xe4) };
    if !(0..=18).contains(&depth)
        || unsafe { read_field::<u32>(dash, 0xe8) } != 2
        || unsafe { read_field::<u32>(dash, 0x98 + 4 * depth as usize) } != 2
        || unsafe { read_field::<u8>(dash, 0x1f3) } != 0
    {
        return Some(false);
    }
    let side = unsafe { ptr(dash, 0x138)? };
    Some(
        side != top
            && unsafe { ptr(side, 0) } == Some(base + SELECTOR_VTABLE)
            && unsafe { read_field::<u8>(side, 0x16) } == 0
            && unsafe { read_field::<i32>(side, 0x25c) } == -1,
    )
}

unsafe fn popup_idle(base: usize, root: usize) -> Option<bool> {
    // The Dashboard's own eligibility check consults both popup managers. The
    // animator's settled phase is the positive idle witness at either root.
    let state = unsafe { ptr(ptr(base, root)?, 8)? };
    let animator = unsafe { ptr(ptr(state, 0x110)?, 0x80)? };
    unsafe { ptr(ptr(animator, 0xd0)?, 0)? };
    Some(
        unsafe { read_field::<u32>(state, 0xf8) } == 0
            && unsafe { read_field::<u8>(state, 0x142) } == 0
            && unsafe { read_field::<u32>(animator, 0xc0) } == 0,
    )
}

/// Check the callback receiver against the native Main menu layout.
pub(super) unsafe fn top_selector(base: usize, selector: usize) -> bool {
    let Some(expected) = base.checked_add(SELECTOR_VTABLE) else {
        return false;
    };
    if unsafe { ptr(selector, 0) } != Some(expected) {
        return false;
    }
    let Some(layout) = (unsafe { ptr(selector, 8) }) else {
        return false;
    };
    let name = unsafe { std::slice::from_raw_parts((layout + 0x10) as *const u8, MAIN_LAYOUT.len()) };
    name == MAIN_LAYOUT
}

/// Some popups keep the selector update alive while suspending the Main Lua
/// getter. Consume button state there so it cannot be replayed on dismissal.
pub(super) unsafe fn takeover(base: usize) -> bool {
    // An unavailable owner also vetoes the getter. Consume its edge until
    // the selector can positively identify idle dashboard and popup owners.
    (unsafe { dashboard_clear(base, 0) } != Some(true))
        || POPUPS.into_iter().any(|root| unsafe { popup_idle(base, root) } != Some(true))
}

/// Read the live top selector supplied to the guarded native selector update.
/// The caller must supply the Main text base and this update's native receiver.
pub(super) unsafe fn read(base: usize, selector: usize) -> Option<MainOwner> {
    if !unsafe { top_selector(base, selector) } {
        return None;
    }

    Some(MainOwner {
        focus: unsafe { read_field(selector, 0x250) },
        decision: unsafe { read_field(selector, 0x25c) },
        enabled: unsafe { read_field::<u8>(selector, 0x15) } != 0,
        focused: unsafe { read_field::<u8>(selector, 0x16) } != 0,
        dashboard_clear: unsafe { dashboard_clear(base, selector) } == Some(true),
        popup_idle: POPUPS
            .into_iter()
            .all(|root| unsafe { popup_idle(base, root) } == Some(true)),
    })
}

// The original getter takes its selector from the last Lua argument. Match the
// registered binding's light-userdata and userdata handle paths before it pops
// that argument. A missing or unresolved handle cannot identify a selector.
unsafe fn selector_handle(value: usize) -> Option<usize> {
    let tag = unsafe { read_field::<u32>(value, 8) };
    let handle = match tag & 0xf {
        2 => unsafe { ptr(value, 0)? },
        7 => unsafe { ptr(value, 0)? }.checked_add(0x28)?,
        _ => return None,
    };
    unsafe { ptr(handle, 0) }
}

/// Resolve the same receiver as the stock leaf at entry, before it changes Lua's stack top.
pub(super) unsafe fn receiver(lua: usize) -> Option<usize> {
    let argument = unsafe { ptr(lua, 0x10)? }.checked_sub(0x10)?;
    unsafe { selector_handle(argument) }
}

// The release resolve_main.py receipt establishes the live Main CallInfo, _ENV
// and current/pending table. A named nil cell is distinct from an absent key.
const LUA_TABLE: u32 = 0x45;
const LUA_CLOSURE: u32 = 0x46;
const LUA_INTEGER: u32 = 0x13;

unsafe fn tag(value: usize) -> u32 {
    unsafe { read_field(value, 8) }
}

unsafe fn object_tag(object: usize) -> u8 {
    unsafe { read_field(object, 8) }
}

unsafe fn table_nodes(table: usize) -> Option<(usize, usize)> {
    let log_nodes = unsafe { read_field::<u8>(table, 0xb) };
    if unsafe { object_tag(table) } != 5 || log_nodes > 9 {
        return None;
    }
    Some((unsafe { ptr(table, 0x18)? }, 1usize << log_nodes))
}

unsafe fn table_cell(table: usize, key: &[u8]) -> Option<usize> {
    let (nodes, count) = unsafe { table_nodes(table)? };
    for index in 0..count {
        let node = nodes + index * 32;
        if unsafe { tag(node + 0x10) } != 0x44 {
            continue;
        }
        let string = unsafe { ptr(node, 0x10)? };
        if unsafe { object_tag(string) } == 4
            && usize::from(unsafe { read_field::<u8>(string, 0xb) }) == key.len()
            && unsafe { std::slice::from_raw_parts((string + 0x18) as *const u8, key.len()) }
                == key
        {
            return Some(node);
        }
    }
    None
}

unsafe fn integer(value: usize, expected: i64) -> bool {
    unsafe { tag(value) == LUA_INTEGER && read_field::<i64>(value, 0) == expected }
}

unsafe fn table(value: usize) -> Option<usize> {
    if unsafe { tag(value) } != LUA_TABLE {
        return None;
    }
    unsafe { ptr(value, 0) }
}

unsafe fn closure_upvalue_table(function: usize, index: usize) -> Option<usize> {
    if unsafe { tag(function) } != LUA_CLOSURE { return None; }
    let closure = unsafe { ptr(function, 0)? };
    if unsafe { object_tag(closure) } != 6 || usize::from(unsafe { read_field::<u8>(closure, 0xa) }) <= index {
        return None;
    }
    let upvalue = unsafe { ptr(closure, 0x20 + 8 * index)? };
    unsafe { table(ptr(upvalue, 0)?) }
}

unsafe fn main_environment(lua: usize) -> Option<usize> {
    // The current frame is the native getter; the second previous frame is the
    // measured stock Main Lua closure. Resolve its live _ENV upvalue each time.
    let frame = unsafe { ptr(ptr(ptr(lua, 0x20)?, 0x10)?, 0x10)? };
    if unsafe { read_field::<u8>(frame, 0x42) } & 2 == 0 {
        return None;
    }
    let function = unsafe { ptr(frame, 0)? };
    let env = unsafe { closure_upvalue_table(function, 0)? };
    if !unsafe { integer(table_cell(env, b"STATE_TOP")?, 2) }
        || !unsafe { integer(table_cell(env, b"STATE_ONLINE_IN")?, 16) }
    {
        return None;
    }
    Some(env)
}

unsafe fn current_and_pending(env: usize) -> Option<bool> {
    let state = unsafe { table(table_cell(env, b"state")?)? };
    Some(
        unsafe { integer(table_cell(state, b"state_")?, 2) }
            && unsafe { tag(table_cell(state, b"next_")?) } == 0,
    )
}

// Native raw integer lookup at Main+38f5ad0 uses one-based 16-byte array slots;
// when outside the array it follows the integer hash chain in 32-byte nodes.
unsafe fn phase_two_cell(layers: usize) -> Option<usize> {
    if unsafe { object_tag(layers) } != 5 {
        return None;
    }
    if unsafe { read_field::<u32>(layers, 0xc) } >= 2 {
        return Some(unsafe { ptr(layers, 0x10)? } + 0x10);
    }
    let (nodes, count) = unsafe { table_nodes(layers)? };
    let mut index = 2 & (count - 1);
    for _ in 0..count {
        let node = nodes + index * 32;
        if unsafe { integer(node + 0x10, 2) } {
            return Some(node);
        }
        let next = unsafe { read_field::<i32>(node, 0x1c) };
        if next == 0 {
            return None;
        }
        index = index.checked_add_signed(next as isize)?;
        if index >= count {
            return None;
        }
    }
    None
}

// The measured Main owner binds the native receiver through
// Main.upvalue(1).input_layer[2].selector.
unsafe fn main_layer_selector(env: usize) -> Option<usize> {
    let main = unsafe { table_cell(env, b"main")? };
    if unsafe { closure_upvalue_table(main, 0)? } != env { return None; }
    let menu = unsafe { closure_upvalue_table(main, 1)? };
    let layers = unsafe { table(table_cell(menu, b"input_layer")?)? };
    let top = unsafe { table(phase_two_cell(layers)?)? };
    unsafe { selector_handle(table_cell(top, b"selector")?) }
}

unsafe fn qualified_lua(lua: usize, selector: usize) -> Option<bool> {
    if unsafe { receiver(lua)? } != selector {
        return Some(false);
    }
    let env = unsafe { main_environment(lua)? };
    Some(unsafe { current_and_pending(env)? } && unsafe { main_layer_selector(env)? } == selector)
}

/// Verify Main's current and pending Lua state against the same native getter
/// argument, before the original pops that argument.
pub(super) unsafe fn settled_lua(lua: usize, selector: usize) -> bool {
    unsafe { qualified_lua(lua, selector) == Some(true) }
}
