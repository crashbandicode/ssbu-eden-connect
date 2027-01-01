//! The room worker publishes a coherent, already formatted status line.
//! The UI copies a fixed-size value and can keep its last frame on contention.
use crate::{model::Occupancy, p2p::state::Shown, proxy::Profile};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Status {
    Idle,
    Pending,
    Connecting(SocketAddrV4),
    Connected(SocketAddrV4, Occupancy, Profile),
    Hosting(super::public_address::Address, u16, Occupancy, Profile),
    Regional(&'static str, u32),
    Account(&'static str),
    Left,
    Failed(&'static str),
    /// A guest looks for the room of its code.
    Finding,
    /// Ruling 1407 (operator): the room was found, neither the creator nor a member could be
    /// reached, and the core's own volunteer search runs (its own 30 s after the 12 s).
    Volunteer,
    /// A room by code. A host's code is on screen while its room can still take a player,
    /// and only in this line: never in a log, a Bridge key or a file.
    /// With the code goes whether a DHT node has acknowledged the room's record yet: until
    /// then a guest on another network cannot find it. The flag is true on the host.
    ByCode(Option<Shown>, Occupancy, bool),
    /// A room by code during or after a hand-over: what the hand-over says, or the line of
    /// a host that took the room over, which shows no code. The flag is true on a host.
    Handover(Option<crate::p2p::handover::Notice>, Occupancy, bool),
    /// The creator's leaving waited on its hand-over and the room is left: what the
    /// hand-over came to stays in the line.
    Handed(crate::p2p::handover::Notice),
    /// A passing status for a member carrying traffic for other players in the room.
    Relaying(u8, Occupancy),
}

/// The state, its line, the visit it belongs to, and the line with the host's button for the
/// game's own screens: empty while there is no code to replace and with the button off.
static LINE: Mutex<(Status, [u8; 96], u64, [u8; 96])> = Mutex::new((Status::Idle, [0; 96], 0, [0; 96]));

pub(super) fn prepare_line() { drop(LINE.lock().unwrap()); }
pub(super) fn publish(value: Status) {
    if let Some(fixed) = store(value) {
        super::log_status(&fixed);
        relaying_event(value);
    }
}

/// A stored `Relaying` line's count-only events.log line (`p2p via relaying=N`).
pub(super) fn relaying_event(value: Status) {
    if let Status::Relaying(players, _) = value { super::event(&format!("p2p via relaying={players}")); }
}

/// Return the fixed text of a changed line separately so its caller can stamp the
/// publication before either the Skyline log or the SD append can hold up the worker.
pub(super) fn store(value: Status) -> Option<String> {
    form_status(value);
    take_slot(value);
    let mut guard = LINE.lock().unwrap_or_else(|poison| poison.into_inner());
    let visit=super::local_scene::MODE.visit().map_or(0, std::num::NonZeroU64::get);
    if guard.0 == value && guard.2==visit { return None; }
    let text = text(value);
    let fixed = fixed_part(value, &text);
    let button = match value {
        Status::ByCode(Some(shown), n, true) => crate::game_integration::smash::new_code_input::NEW_CODE.press().and_then(|press| shown.button_line(n, press)),
        _ => None,
    };
    let bytes = |text: &str| {
        let mut line = [0; 96];
        if text.len() < line.len() { line[..text.len()].copy_from_slice(text.as_bytes()); }
        line
    };
    *guard = (value, bytes(&text), visit, bytes(button.as_deref().unwrap_or("")));
    // The card write must not hold the lock the frame reads with try_lock.
    drop(guard);
    Some(fixed)
}

fn text(value: Status) -> String {
    match value {
        Status::Pending => "Connection pending".into(),
        Status::Idle => String::new(),
        Status::Connecting(to) => format!("Connecting to {to}…"),
        Status::Connected(to, n, p) => format!("{} · Connected to {to} · {n}", p.name()),
        Status::Hosting(super::public_address::Address::Found(ip), port, n, p) => format!("Tell guests: {ip}:{port} · {} {n}", p.name()),
        Status::Hosting(super::public_address::Address::Pending, port, n, p) => format!("Hosting on port {port} · {} {n}", p.name()),
        Status::Hosting(super::public_address::Address::Unavailable, port, n, p) => format!("Public IP: unavailable · {port} · {} {n}", p.name()),
        Status::Regional(server, members) => format!("{server} · Local Wireless · {members} online"),
        Status::Account(message) => message.into(),
        Status::Left => "Left the room".into(),
        Status::Finding => "Finding the room…".into(),
        // Word for word the operator's text; Eden shows the same.
        Status::Volunteer => crate::p2p::state::LOOKING_FOR_VOLUNTEER.into(),
        Status::ByCode(Some(shown), n, _) => shown.line(n),
        Status::ByCode(None, n, _) => format!("Room by code · connected · {n}"),
        Status::Handover(Some(notice), ..) => notice.text().into(),
        Status::Handover(None, n, _) => crate::p2p::handover::host_line(n),
        Status::Handed(notice) => notice.text().into(),
        Status::Relaying(1, _) => "Routing for 1 player in this room".into(),
        Status::Relaying(players, _) => format!("Routing for {players} players in this room"),
        Status::Failed(reason) => failure_text(reason).into(),
    }
}

/// Why the last room or attempt ended; empty when it did not fail.
pub(super) fn failure() -> &'static str {
    match LINE.lock().unwrap_or_else(|poison| poison.into_inner()).0 { Status::Failed(reason) => failure_text(reason), _ => "" }
}

fn failure_text(reason: &'static str) -> &'static str {
    match reason {
        // restriction: LW-SCOPE
        "unavailable: not in local wireless" => "Unavailable outside Local Wireless",
        crate::relay::official::MOD_MISMATCH | crate::relay::official::UPDATE_NEEDED => reason,
        "wrong_password" => "Wrong password",
        "unreachable" => "Host unreachable",
        "admission_timeout" => "Host did not answer the join request",
        // restriction: NATIVE-GUARD
        "unavailable: guard" => "Unavailable: guard",
        "room_closed" => "Room closed",
        "disconnected" => "Connection lost",
        "room_full" => "Room full",
        "name_collision" => "Name already in use",
        "ip_collision" => "Room address already in use",
        "version_mismatch" => "Room version mismatch",
        "kicked" => "Removed from the room",
        // restriction: ROOM-ADMISSION
        "banned" => "Join refused by the host",
        "socket_open" => "Could not open the room socket",
        // Also what an outdated build on either side ends with: the two never meet.
        "p2p_no_room" => "Room not found. Check code and version.",
        "p2p_code_expired" => "Room expired",
        "p2p_stopped" => "Room by code stopped",
        // The host answered and the exchange still did not finish.
        "p2p_no_direct_path" => "No direct path to a player",
        // A record under the code and no answer from a host: a wrong code, or a right one between networks that pass nothing.
        "p2p_unverified" => "Could not connect. Check code, version and network.",
        "p2p_dht_unreachable" => "Could not reach the DHT",
        // Rulings 761/772: only on the exact signature in p2p::lan_online.
        "p2p_lan_online" => "LAN Online is on. Turn it off in Eden's settings and restart Eden to use a room code.",
        // restriction: ROOM-ADMISSION
        "p2p_room_full" => "Room full",
        // restriction: CODE-ROOM-VERSION
        "p2p_update_needed" => "Update required",
        "p2p_cancelled" => "Cancelled",
        "p2p_memory" => "Not enough memory for a room by code",
        _ => "Room connection failed",
    }
}

/// The take export's copy of the creator's code (take.rs): only a published code with seconds left on a host's
/// line; any other line withdraws it. Atomics only, before the lock; nothing is logged.
fn take_slot(value: Status) {
    match value {
        Status::ByCode(Some(Shown::Code(code, true, Some(seconds))), _, true) => crate::take::SLOT.publish(
            code, seconds, super::local_scene::MODE.visit().map_or(0, std::num::NonZeroU64::get), super::mode_provider::now_ms(),
        ),
        _ => crate::take::SLOT.clear(),
    }
}

/// The `ssc.form/1` state of a status line: relaxed stores only, before the lock.
fn form_status(value: Status) {
    use crate::form_state::{Class, State, FORM};
    let room = |n: Occupancy| Some((n.members, n.capacity));
    let (state, class, members) = match value {
        Status::Idle => (State::Idle, Class::None, None),
        Status::Pending => (State::Pending, Class::None, None),
        Status::Connecting(_) => (State::Connecting, Class::None, None),
        Status::Connected(_, n, _) => (State::Joined, Class::None, room(n)),
        Status::Hosting(_, _, n, _) => (State::Hosting, Class::None, room(n)),
        Status::Regional(..) => (State::Online, Class::None, None),
        Status::Account(_) => (State::Account, Class::None, None),
        Status::Left | Status::Handed(_) => (State::Left, Class::None, None),
        Status::Finding | Status::Volunteer => (State::Connecting, Class::None, None),
        Status::ByCode(_, n, host) | Status::Handover(_, n, host) => (if host { State::Hosting } else { State::Joined }, Class::None, room(n)),
        // The coordinator never relays: a relaying console is a joined member.
        Status::Relaying(_, n) => (State::Joined, Class::None, room(n)),
        Status::Failed(reason) => { let class = Class::of(reason); (class.state(), class, None) }
    };
    FORM.status(state, class, members);
}
// The part of a status text that is a fixed program string. The rest of a text can carry an
// address, port or member count, and none of it reaches events.log.
fn fixed_part(value: Status, text: &str) -> String {
    match value {
        Status::Connecting(_) => "Connecting to".into(),
        Status::Connected(..) => "Connected to".into(),
        Status::Hosting(super::public_address::Address::Found(_), ..) => "Tell guests".into(),
        Status::Hosting(super::public_address::Address::Pending, ..) => "Hosting on port".into(),
        Status::Hosting(..) => "Public IP".into(),
        Status::Regional(server, _) => format!("{server} · Local Wireless"),
        Status::ByCode(Some(shown), ..) => shown.fixed().into(),
        Status::ByCode(None, ..) => "Room by code".into(),
        Status::Handover(Some(notice), ..) => notice.fixed().into(),
        Status::Handover(None, ..) => "Room".into(),
        Status::Handed(notice) => notice.fixed().into(),
        // The count goes to events.log on its own line (`p2p via relaying=N`).
        Status::Relaying(..) => "Routing for".into(),
        Status::Idle | Status::Pending | Status::Account(_) | Status::Left | Status::Failed(_) | Status::Finding | Status::Volunteer => text.to_owned(),
    }
}

// The worker republishes the same status marker while the trial owns the visit.
pub(super) fn lan_signin_line(visit: crate::https::Visit, serial: u64, marker: &'static str, text: &str) {
    // A main-menu sign-in's line goes to its own page (Ruling 1307 B2), never to a room's line.
    if crate::signin_page::is_menu(visit) {
        if super::https_probe::trial_live(visit, serial) { super::https_probe::MENU.set_line(visit, text); }
        return;
    }
    let mut guard = LINE.lock().unwrap_or_else(|poison| poison.into_inner());
    if !super::https_probe::trial_live(visit, serial) || text.len() >= guard.1.len() { return; }
    // Keep exactly the marker the worker passes to store(). The address
    // is for the UI only and must never be used as an event string.
    guard.0 = Status::Account(marker);
    guard.1.fill(0);
    guard.1[..text.len()].copy_from_slice(text.as_bytes());
    guard.2 = visit.scene.get();
    guard.3.fill(0);
}

pub(super) fn line() -> Option<[u8; 96]> {
    let visit=super::local_scene::MODE.visit()?;
    LINE.try_lock().ok().filter(|guard|guard.2==visit.get()).map(|guard| guard.1)
}

/// The line on the Rooms List and in the waiting room, whether it names the host's button, and
/// whether it is the host's line of a room by code.
pub(super) fn screen_line() -> Option<([u8; 96], bool, bool)> {
    let visit=super::local_scene::MODE.visit()?;
    LINE.try_lock().ok().filter(|guard|guard.2==visit.get()).map(|guard| {
        let code = matches!(guard.0, Status::ByCode(Some(_), _, true));
        if guard.3[0] != 0 { (guard.3, true, code) } else { (guard.1, false, code) }
    })
}

unsafe extern "C" {
    #[link_name="_ZN2nn4nifm10InitializeEv"]
    fn initialize_nifm() -> u32;
    #[link_name="_ZN2nn4nifm26GetCurrentPrimaryIpAddressEP7in_addr"]
    fn current_ip(ip: *mut u32) -> u32;
}

// The 13.0.5 SDK accepts a repeat normal Initialize, and rejects calls to
// GetCurrentPrimaryIpAddress on an uninitialized service. Worker thread only.
pub(super) fn lan_address() -> Option<Ipv4Addr> {
    let mut ip = 0;
    if unsafe { initialize_nifm() } != 0 || unsafe { current_ip(&mut ip) } != 0 {
        return None;
    }
    let ip = Ipv4Addr::from(ip.to_ne_bytes());
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}
