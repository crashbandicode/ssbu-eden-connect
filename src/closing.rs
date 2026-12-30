//! During ordinary scene retirement, send only ENet disconnect or Eden's
//! one-byte IdCloseRoom. The separate hand-over window allows migration
//! control and transport ACKs. ENet can batch either with older work.
use std::net::SocketAddrV4;

// Horizon system counter runs at 19.2 MHz. Allow 50 ms of the one-second
// limit for scheduler wakeup and the actual BSD close.
pub const FINISH_TICKS: u64 = 18_240_000;
pub fn window_open(owner: u64, visit: u64, release_tick: u64, now: u64) -> bool {
    owner == visit && visit != 0 && now.wrapping_sub(release_tick) < FINISH_TICKS
}

/// The visit whose room may still send its terminal (`Closing::terminal`) once Local Wireless is
/// left: a guest's disconnect, a creator's room close. `window_open` bounds it in time. Set and
/// ended by the game's scene hooks, read by the room worker: atomics only.
/// It outlives the native release: the worker sees the ended visit on its own pass, 2.4 and
/// 3.0 ms after that release was over when it was measured (2026-12-15), so a terminal tied
/// to the release was never sent and the others kept the seat until the transport timed out.
#[derive(Default)]
pub struct RoomDeparture(std::sync::atomic::AtomicU64);

impl RoomDeparture {
    pub const fn new() -> Self { Self(std::sync::atomic::AtomicU64::new(0)) }
    /// The native parent's release begins for `visit` (0: none).
    pub fn begin(&self, visit: u64) { self.0.store(visit, std::sync::atomic::Ordering::Release); }
    pub fn pending(&self) -> bool { self.0.load(std::sync::atomic::Ordering::Acquire) != 0 }
    /// Main is left, a new visit begins, or another scene than Main comes next.
    pub fn revoke(&self) { self.0.store(0, std::sync::atomic::Ordering::Release); }
    /// The next native parent is entered.
    pub fn next_parent(&self, main: bool) { if !main { self.revoke(); } }
    pub fn open(&self, visit: u64, release_tick: u64, now: u64) -> bool {
        window_open(self.0.load(std::sync::atomic::Ordering::Acquire), visit, release_tick, now)
    }
}

/// One official admission can transfer its single terminal send to its worker.
#[derive(Default)]
pub struct OfficialDeparture(std::sync::atomic::AtomicU64);

impl OfficialDeparture {
    pub const fn new() -> Self { Self(std::sync::atomic::AtomicU64::new(0)) }
    const CONNECTING: u64 = 1;
    const ADMITTED: u64 = 2;
    const DEPARTING: u64 = 3;
    pub fn departing(&self) -> bool { self.0.load(std::sync::atomic::Ordering::Acquire) & 3 == Self::DEPARTING }
    pub fn revoke(&self) { self.0.store(0, std::sync::atomic::Ordering::Release); }
    pub fn begin(&self, epoch: u64) {
        self.0.store((epoch << 2) | Self::CONNECTING, std::sync::atomic::Ordering::Release);
    }
    fn advance(&self, epoch: u64, from: u64, to: u64) -> bool {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        let key = epoch << 2;
        epoch != 0 && self.0.compare_exchange(key | from, to, AcqRel, Acquire).is_ok()
    }
    pub fn admitted(&self, epoch: u64) { self.advance(epoch, Self::CONNECTING, (epoch << 2) | Self::ADMITTED); }
    pub fn parent_exit(&self, epoch: u64) { self.advance(epoch, Self::ADMITTED, (epoch << 2) | Self::DEPARTING); }
    pub fn take(&self, epoch: u64, release_tick: u64, now: u64) -> bool {
        self.advance(epoch, Self::DEPARTING, 0) && now.wrapping_sub(release_tick) < FINISH_TICKS
    }
    pub fn forget(&self, epoch: u64) {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        let current = self.0.load(Acquire);
        if current >> 2 == epoch {
            let _ = self.0.compare_exchange(current, 0, AcqRel, Acquire);
        }
    }
}

#[cfg(test)]
mod official_departure_tests {
    use super::{OfficialDeparture, FINISH_TICKS};

    #[test]
    fn only_one_admitted_parent_exit_can_spend_its_terminal_send() {
        let permit = OfficialDeparture::new();
        permit.begin(7);
        permit.parent_exit(7);
        assert!(!permit.take(7, 100, 101));
        permit.admitted(7);
        assert!(!permit.departing()); // Native room children share this live parent.
        assert!(!permit.take(7, 100, 101));
        permit.parent_exit(7);
        assert!(permit.departing());
        assert!(!permit.take(8, 100, 101));
        assert!(permit.take(7, 100, 100 + FINISH_TICKS - 1));
        assert!(!permit.take(7, 100, 101));
    }

    #[test]
    fn destination_change_expiry_and_successor_revoke_the_departure() {
        let permit = OfficialDeparture::new();
        for epoch in [4, 5, 6] {
            permit.begin(epoch);
            permit.admitted(epoch);
            permit.parent_exit(epoch);
            match epoch {
                4 => permit.revoke(),
                5 => { assert!(!permit.take(epoch, 100, 100 + FINISH_TICKS)); }
                _ => { permit.begin(7); permit.forget(epoch); }
            }
            assert!(!permit.take(epoch, 100, 101));
        }
        permit.admitted(7);
        permit.parent_exit(7);
        assert!(permit.departing());
        permit.revoke();
        permit.admitted(7);
        assert!(!permit.departing());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role { Guest, Host }

#[derive(Default, Clone, Copy)]
struct Peer {
    address: Option<SocketAddrV4>,
    sent: Option<(u8, u16)>,
    acknowledged: bool,
}

pub struct Closing {
    role: Role,
    peers: [Peer; 7],
}

fn header_len(packet: &[u8]) -> Option<usize> {
    let header = u16::from_be_bytes(packet.get(..2)?.try_into().ok()?);
    // No compression, checksum or extended protocol is configured on our Host.
    if header & 0x4000 != 0 { return None; }
    Some(if header & 0x8000 != 0 { 4 } else { 2 })
}

fn command_len(bytes: &[u8]) -> Option<usize> {
    let (fixed, length) = match bytes.first()? & 15 {
        1|4 => (8,None),
        2 => (48,None), 3 => (44,None), 5 => (4,None),
        6 => (6,Some(4)), 7|9 => (8,Some(6)), 8|12 => (24,Some(6)),
        10 => (12,None), 11 => (16,None), _ => return None,
    };
    let payload = match length {
        Some(i) => usize::from(u16::from_be_bytes(bytes.get(i..i+2)?.try_into().ok()?)),
        None => 0,
    };
    let n = fixed + payload;
    (n <= bytes.len()).then_some(n)
}

/// Retirement does not empty ENet's reliable queues. A retry or a single batch can
/// contain old room data alongside a migration message. Keep only real ACKs and
/// coordinator EDMI snapshot, voter-roster and authority frames on the member control
/// channel (`model::CONTROL_CHANNEL`). Both ordinary (6) and attempt-bound (10)
/// voter rosters count. All fit unfragmented even at the minimum
/// negotiated MTU. Never invent an ACK or renumber a command to bypass a gap in the
/// remote receive queue. The room data channel 0 is left out whole: ENet sequences each
/// channel on its own, so its gap does not hold up the control channel.
/// One ENet command the retiring window sends: an ACK, or a reliable control-channel
/// coordinator EDMI snapshot, voter-roster or authority frame. A retired room schedules
/// no new PING (`Server::retire`); one queued before is left out and counted.
fn kept(one: &[u8]) -> bool {
    one[0] == 1
        || (one[0] == 0x86 && one[1] == crate::model::CONTROL_CHANNEL
            && one.len() >= 6 + 1 + 32 && one[6] == crate::model::CONTROL_MESSAGE
            && &one[7..12] == b"EDMI\x01" && matches!(one[12], 3 | 6 | 7 | 10) && one[13..15] == [0, 0])
}

/// The reliable commands of `packet` that `migration` leaves out. Each is never
/// acknowledged and leaves the member a sequence gap on its own channel: one on channel 0
/// does not hold up the control channel.
pub fn dropped(packet: &[u8]) -> u32 {
    let Some(mut commands) = header_len(packet).and_then(|used| packet.get(used..)) else { return 0 };
    let mut count = 0;
    while let Some((one, rest)) = command_len(commands).and_then(|n| commands.split_at_checked(n)) {
        if one.is_empty() { break; }
        commands = rest;
        count += u32::from(one[0] & 0x80 != 0 && !kept(one));
    }
    count
}
pub fn migration(packet: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut used = header_len(packet)?;
    out.get_mut(..used)?.copy_from_slice(packet.get(..used)?);
    let mut commands = &packet[used..];
    let header = used;
    while !commands.is_empty() {
        let (one, rest) = commands.split_at_checked(command_len(commands)?)?;
        commands = rest;
        if kept(one) {
            out.get_mut(used..used + one.len())?.copy_from_slice(one);
            used += one.len();
        }
    }
    (used > header).then_some(used)
}

impl Closing {
    pub fn new(role: Role, addresses: impl IntoIterator<Item=SocketAddrV4>) -> Self {
        let mut peers = [Peer::default(); 7];
        for (peer, address) in peers.iter_mut().zip(addresses) { peer.address = Some(address); }
        Self { role, peers }
    }

    // Output has either zero or exactly one command. An ENet retry of the
    // same reliable sequence is allowed until its acknowledgement arrives.
    pub fn terminal(&mut self, to: SocketAddrV4, packet: &[u8], output: &mut [u8;12]) -> Option<usize> {
        let peer = self.peers.iter_mut().find(|p| p.address == Some(to) && !p.acknowledged)?;
        let header = header_len(packet)?;
        let mut commands = packet.get(header..)?;
        while !commands.is_empty() {
            let (one, rest) = commands.split_at_checked(command_len(commands)?)?;
            let terminal = match self.role {
                Role::Guest => one[0] == 0x84 && one[1] == 0xff && one[4..] == [0;4],
                Role::Host => one[0] == 0x86 && one[1] == 0 && one.len() == 7 && one[6] == 12,
            };
            if terminal {
                let key = (one[1],u16::from_be_bytes([one[2],one[3]]));
                if peer.sent.is_some_and(|previous| previous != key) { return None; }
                output[..header].copy_from_slice(&packet[..header]);
                output[header..header+one.len()].copy_from_slice(one);
                peer.sent = Some(key);
                return Some(header + one.len());
            }
            commands = rest;
        }
        None
    }

    /// No incoming payload is given to ENet during retirement. Only its
    /// transport acknowledgement for the exact terminal sequence counts.
    pub fn observe_ack(&mut self, from: SocketAddrV4, packet: &[u8]) {
        let Some(peer) = self.peers.iter_mut().find(|p| p.address == Some(from) && p.sent.is_some()) else { return; };
        let Some(mut commands) = header_len(packet).and_then(|n|packet.get(n..)) else { return; };
        while !commands.is_empty() {
            let Some((one,rest)) = command_len(commands).and_then(|n|commands.split_at_checked(n)) else { return; };
            if one[0] == 1 && peer.sent == Some((one[1],u16::from_be_bytes([one[4],one[5]]))) {
                peer.acknowledged = true;
                return;
            }
            commands = rest;
        }
    }
    pub fn counts(&self) -> (usize,usize) {
        (self.peers.iter().filter(|p|p.acknowledged).count(),self.peers.iter().filter(|p|p.address.is_some() && !p.acknowledged).count())
    }
}

/// The worker owns the socket throughout. Completion takes ownership so that
/// the close always precedes telemetry, queue destruction and another command.
pub fn drain<T,R>(mut socket: T, mut should_service: impl FnMut(&mut T)->bool,
    mut service_once: impl FnMut(&mut T), close: impl FnOnce(T)->R) -> R {
    while should_service(&mut socket) { service_once(&mut socket); }
    close(socket)
}

/// What a visit's last step did with the room socket (`close_exclusive`).
#[derive(Debug, PartialEq, Eq)]
pub enum SocketClose<T> {
    /// The session held it alone: `close` ran on it.
    Closed(T),
    /// Another holder was left (all holders counted): nothing was closed here, and the last
    /// holder's drop closes it.
    Shared(usize),
}

/// A visit's last step (`end_visit`): the room socket is closed by `close` while this session
/// holds it alone. Closing never aborts the game: with another holder left it is not closed here.
pub fn close_exclusive<S, T>(socket: &mut std::sync::Arc<S>, close: impl FnOnce(&mut S) -> T) -> SocketClose<T> {
    let holders = std::sync::Arc::strong_count(socket);
    match std::sync::Arc::get_mut(socket) {
        Some(alone) => SocketClose::Closed(close(alone)),
        None => SocketClose::Shared(holders),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retiring_rechecks_mixed_batches_and_old_retransmissions_at_the_socket() {
        use crate::model::{CONTROL_CHANNEL, CONTROL_MESSAGE, PAIR_MESSAGE};
        fn on(channel: u8, data: &[u8]) -> Vec<u8> {
            let mut command = vec![0x86, channel, 0, 7];
            command.extend_from_slice(&(data.len() as u16).to_be_bytes());
            command.extend_from_slice(data);
            command
        }
        fn reliable(data: &[u8]) -> Vec<u8> { on(0, data) }
        fn frame(kind: u8) -> Vec<u8> {
            let mut data = vec![CONTROL_MESSAGE];
            data.extend_from_slice(b"EDMI\x01");
            data.push(kind);
            data.resize(34, 0);
            data
        }
        fn sealed(kind: u8) -> Vec<u8> { on(CONTROL_CHANNEL, &frame(kind)) }
        let head = [0x80, 2, 0, 1];
        let ack = [1, 0, 0, 7, 0, 7, 0, 1];
        let mut out = [0; 512];
        let mut batch = head.to_vec();
        for old in [reliable(&[5]), reliable(&[6]), reliable(&[PAIR_MESSAGE]), reliable(&[2]), sealed(1), sealed(2), sealed(4), sealed(5), vec![0x85, 255, 0, 1], reliable(&frame(3)), reliable(&frame(7)), reliable(&frame(10))] {
            batch.extend_from_slice(&old);
            assert!(migration(&batch, &mut out).is_none());
        }
        let mut expected = head.to_vec();
        batch.extend_from_slice(&ack);
        expected.extend_from_slice(&ack);
        // A planned voter roster now precedes the snapshot and signed Prepare.
        for kind in [10, 3, 6, 7] {
            batch.extend_from_slice(&sealed(kind));
            expected.extend_from_slice(&sealed(kind));
            batch.extend_from_slice(&reliable(&[6]));
        }
        let n = migration(&batch, &mut out).unwrap();
        assert_eq!(&out[..n], &expected);
        assert!(migration(&batch, &mut out[..8]).is_none());
        batch.pop();
        assert!(migration(&batch, &mut out).is_none());
        assert_eq!(migration(&[&[0, 2][..], &ack].concat(), &mut out), Some(10));
        // The largest reliable authority message even fits ENet's minimum MTU unfragmented.
        const { assert!(1 + crate::p2p::authority::MESSAGE_MAX + eden_mainline_adapter::secure::member_control::CONTROL_OVERHEAD <= 576 - 28); }
    }

    #[test]
    fn a_ping_queued_before_retirement_is_left_out_and_counted() {
        let packet = [0x80, 2, 0, 1, 0x85, 0xFF, 0, 9];
        let mut out = [0; 64];
        assert!(migration(&packet, &mut out).is_none());
        assert_eq!(dropped(&packet), 1);
    }
    #[test]
    fn the_reliable_commands_left_out_are_counted_and_acknowledgements_are_not() {
        use crate::model::{CONTROL_CHANNEL, CONTROL_MESSAGE};
        fn on(channel: u8, data: &[u8]) -> Vec<u8> {
            let mut command = vec![0x86, channel, 0, 7];
            command.extend_from_slice(&(data.len() as u16).to_be_bytes());
            command.extend_from_slice(data);
            command
        }
        let mut control = vec![CONTROL_MESSAGE];
        control.extend_from_slice(b"EDMI\x01");
        control.push(7);
        control.resize(34, 0);
        let mut batch = vec![0x80, 2, 0, 1];
        // An ACK, two old room packets, a kept authority frame, an unreliable send, a queued
        // ping, and the same authority frame on the room data channel, where it is not kept.
        batch.extend_from_slice(&[1, 0, 0, 7, 0, 7, 0, 1]);
        batch.extend_from_slice(&on(0, &[5]));
        batch.extend_from_slice(&on(0, &[6, 1, 2]));
        batch.extend_from_slice(&on(CONTROL_CHANNEL, &control));
        batch.extend_from_slice(&[0x07, 0, 0, 3, 0, 1, 0, 1, 9]);
        batch.extend_from_slice(&[0x85, 0xFF, 0, 9]);
        assert_eq!(dropped(&batch), 3);
        batch.extend_from_slice(&on(0, &control));
        assert_eq!(dropped(&batch), 4);
        assert_eq!(dropped(&batch[..4]), 0);
        assert_eq!(dropped(&[]), 0);
    }
    #[test]
    fn the_retiring_filter_passes_channel_one_control_and_drops_all_of_channel_zero() {
        use crate::model::{CONTROL_CHANNEL, CONTROL_MESSAGE};
        let mut control = vec![CONTROL_MESSAGE];
        control.extend_from_slice(b"EDMI\x01");
        control.push(6);
        control.resize(34, 0);
        let command = |channel: u8, data: &[u8]| {
            let mut command = vec![0x86, channel, 0, 9];
            command.extend_from_slice(&(data.len() as u16).to_be_bytes());
            command.extend_from_slice(data);
            command
        };
        let head = [0x80, 2, 0, 1];
        // Room data, a game packet and the same control frame, all on channel 0, around one
        // control frame on channel 1 and an ACK of a channel-0 command.
        let ack = [1, 0, 0, 7, 0, 7, 0, 1];
        let mut batch = head.to_vec();
        for one in [command(0, &[3, 1]), command(0, &[6, 1, 2]), command(0, &control), command(CONTROL_CHANNEL, &control), ack.to_vec(), command(0, &[5])] {
            batch.extend_from_slice(&one);
        }
        let mut out = [0; 256];
        let n = migration(&batch, &mut out).unwrap();
        assert_eq!(&out[..n], &[&head[..], &command(CONTROL_CHANNEL, &control), &ack].concat()[..]);
        assert_eq!(dropped(&batch), 4);
        // Channel 0 alone leaves nothing to send.
        let only_zero = [&head[..], &command(0, &control), &command(0, &[5])].concat();
        assert!(migration(&only_zero, &mut out).is_none());
    }
    /// The room's terminal ends with its deadline, a new visit, the exit of Main or any other
    /// scene than Main, and never passes to another visit.
    #[test]
    fn a_rooms_departure_ends_at_the_deadline_or_when_another_scene_than_main_comes_next() {
        let release = 9_000;
        let departed = || { let room = RoomDeparture::new(); room.begin(7); room };
        let room = RoomDeparture::new();
        assert!(!room.pending() && !room.open(7, release, release) && !room.open(0, release, release));
        room.begin(7);
        assert!(room.pending() && room.open(7, release, release + 1), "while the release runs");
        assert!(!room.open(9, release, release + 1), "another visit's room");
        assert!(!departed().open(7, release, release + FINISH_TICKS), "the deadline");
        let room = departed();
        room.next_parent(false);
        assert!(!room.open(7, release, release + 1), "another scene than Main");
        let room = departed();
        room.next_parent(true);
        room.revoke();
        assert!(!room.open(7, release, release + 1), "Main is left, or a new visit begins");
    }

    #[test]
    fn release_window_ends_at_the_deadline_or_before_the_next_scene() {
        let release=9_000;
        assert!(window_open(7,7,release,release));
        assert!(!window_open(0,7,release,release+1));
        assert!(!window_open(9,7,release,release+1));
        assert!(!window_open(7,7,release,release+FINISH_TICKS));
        assert!(!window_open(7,7,release,release+19_200_000));
    }

    #[test]
    fn worker_closes_the_bound_port_on_deadline_ack_or_scene_change() {
        use std::{cell::Cell,net::UdpSocket};
        for stop in [1,2,3] {
            let socket=UdpSocket::bind("127.0.0.1:0").unwrap();
            let address=socket.local_addr().unwrap();
            let now=Cell::new(0u64);
            let online=Cell::new(false);
            let ack=Cell::new(false);
            drain(socket, |_| !ack.get() && window_open(if online.get(){0}else{7},7,0,now.get()),
                |_| {
                    now.set(now.get()+19_200); // a 1 ms worker wake
                    if stop==2 {online.set(true);}
                    if stop==3 {ack.set(true);}
                }, drop);
            let _reopened=UdpSocket::bind(address).unwrap();
            assert_eq!(now.get(), if stop==1 {FINISH_TICKS} else {19_200});
        }
    }
    #[test]
    fn shutdown_emits_only_the_terminal_command_to_an_existing_peer() {
        let peer = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST,40000);
        let foreign = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST,40001);
        // Two queued reliable sends, a proxy packet and an IdCloseRoom.
        let datagram = [0x80,1,0,9,0x86,0,0,7,0,2,5,42,0x86,0,0,8,0,1,12];
        let mut closing = Closing::new(Role::Host,[peer]);
        let mut output = [0;12];
        assert_eq!(closing.terminal(foreign,&datagram,&mut output),None);
        assert_eq!(closing.terminal(peer,&datagram,&mut output),Some(11));
        assert_eq!(&output[..11], &[0x80,1,0,9,0x86,0,0,8,0,1,12]);
        closing.observe_ack(foreign,&[0,1,1,0,0,8,0,8,0,9]);
        assert_eq!(closing.counts(),(0,1));
        closing.observe_ack(peer,&[0,1,1,0,0,8,0,8,0,9]);
        assert_eq!(closing.counts(),(1,0));
        assert_eq!(closing.terminal(peer,&datagram,&mut output),None);
        let mut guest = Closing::new(Role::Guest,[peer]);
        assert_eq!(guest.terminal(peer,&datagram,&mut output),None);
        assert_eq!(guest.terminal(peer,&[128,1,0,9,0x84,255,0,2,0,0,0,0],&mut output),Some(12));
    }
}

/// The normal room tick and subsequent gameplay sends must each recheck
/// control status, since a receive callback can discover publication failure.
pub fn normal_service(failure: Option<&str>, publication_failed:bool)->bool {
    failure.is_none() && !publication_failed
}

/// The Local Wireless parent can exit inside host.service, after the worker's
/// scene check. Only our local I/O refusal belongs to the normal exit path.
/// Preserve SDK failures (which carry errno) and failed control publication.
pub fn host_visit_ended(error: &std::io::Error, permitted: bool, publication_failed: bool) -> bool {
    !permitted && !publication_failed && error.raw_os_error().is_none()
        && error.kind() == std::io::ErrorKind::NotConnected
}

/// The same exit inside a guest's tick. Its transport reports every service error as
/// `socket_error` and keeps no errno; an SDK failure still writes its own
/// `socket_error call=` line and count.
pub fn guest_visit_ended(ending: Option<&str>, permitted: bool, publication_failed: bool) -> bool {
    !permitted && !publication_failed && ending == Some("socket_error")
}

/// Check before every ENet service call, including queued events on the host.
pub fn service_batch(running: impl Fn() -> bool) -> impl Iterator<Item = usize> {
    (0..32).take_while(move |_| running())
}

#[cfg(test)]
mod service_tests {
    #[test]
    fn host_service_loses_its_visit_inside_the_tick_without_a_socket_failure() {
        use std::io::{Error, ErrorKind};
        let mode = crate::local_mode::LocalMode::new();
        mode.enter();
        let host = mode.visit();
        let refused = Error::from(ErrorKind::NotConnected);
        let exited = |error: &Error, failed| super::host_visit_ended(error, mode.permits(host), failed);
        assert!(!exited(&refused, false));
        mode.exit();
        assert!(exited(&refused, false));
        assert!(!exited(&refused, true));
        assert!(!exited(&Error::from_raw_os_error(107), false));
        assert!(!exited(&Error::from(ErrorKind::ConnectionReset), false));
        mode.enter();
        assert!(exited(&refused, false), "a successor cannot revive the old visit");
    }

    #[test]
    fn guest_service_loses_its_visit_inside_the_tick_without_a_socket_failure() {
        let mode = crate::local_mode::LocalMode::new();
        mode.enter();
        let guest = mode.visit();
        let exited = |ending, failed| super::guest_visit_ended(ending, mode.permits(guest), failed);
        assert!(!exited(Some("socket_error"), false));
        mode.exit();
        assert!(exited(Some("socket_error"), false));
        assert!(!exited(Some("socket_error"), true));
        // The host closing the room, a lost host and a live room keep their own paths.
        for ending in [Some("disconnected"), Some("unreachable"), Some("send_failed"), None] {
            assert!(!exited(ending, false));
        }
    }

    #[test]
    fn callback_failure_ends_current_batch() {
        let terminal = std::cell::Cell::new(false);
        let running = || super::normal_service(None, terminal.get());
        let mut services = 0;
        for _ in super::service_batch(running) {
            services += 1;
            terminal.set(true); // publication failed inside the receive callback
        }
        assert_eq!(services, 1);
        assert!(!running()); // the ordinary UDP receive gate
    }
    #[test]
    fn terminal_control_result_skips_normal_service() {
        assert!(super::normal_service(None,false));
        for failure in [Some("send_failed"),Some("control_error")] {
            assert!(!super::normal_service(failure,false));
        }
        assert!(!super::normal_service(None,true));
    }
}
