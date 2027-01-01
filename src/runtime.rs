//! Switch transport, station worker and guarded main-import adapter.
mod game;
mod event_log;
mod dashboard_asset;
pub(crate) use dashboard_asset::symbol as loader_symbol;
mod dashboard;
mod title_version;
mod keyboard;
mod editor;
mod menu_view;
mod local_scene;
mod parked;
mod room_status;
/// The Bridge's take exports (take.rs, Ruling 1328).
mod take_exports;
pub(crate) mod https_probe;
mod public_address;
mod p2p;
mod private;
mod outer_lease;
mod regional_lease;
mod v3_lobby;
mod quickplay;
mod mode_provider;
pub(crate) use mode_provider::now_ms as relay_clock_ms;
mod main_image;
use room_status::Status;
use crate::proxy::Profile;
mod heap;
use crate::verbs::{Marks, Verb};
static MARKS: Marks = Marks::new();
use crate::{
    client::{Client, State},
    model::{self, Command},
    socket_loss,
    p2p::{pairs::standby::StandbyHost, routing_cache::Routing},
};
use rusty_enet::{PacketReceived, Socket, MTU_MAX};
use crate::p2p::gate::Read as SocketRead;
use skyline::{libc, nn};
use std::{
    cell::UnsafeCell,
    fs,
    io,
    mem::{size_of, MaybeUninit},
    net::{Ipv4Addr, SocketAddrV4},
    path::Path,
    time::{Duration, Instant},
};

const DIR: &str = "sd:/ultimate/smash-switch-connect";
const LAST: &str = "sd:/ultimate/smash-switch-connect/last-host.txt";
/// SSC's folder on the card, where `events.log` is: the room networking's routing cache and
/// relay consent live in it (`p2p::routing_cache` takes it from here as its `root`).
const P2P_ROOT: &str = "sd:/ultimate/smash-switch-connect";
pub(crate) static ADMISSION: crate::session_record::Store = crate::session_record::Store::new();
static BOOK:crate::socket_book::Book=crate::socket_book::Book::new();
static OUTBOX:std::sync::OnceLock<crate::outbox::Writer>=std::sync::OnceLock::new();
static INCOMING:std::sync::OnceLock<crate::incoming::Incoming>=std::sync::OnceLock::new();
use std::num::NonZeroU32;
static STATE_EVENT: crate::state_event::NoticeEvent = crate::state_event::NoticeEvent::empty();
struct Notice {
    epoch:NonZeroU32,
    last:Option<crate::ldn::Network>,
    last_state:crate::ldn::State,
}
impl Notice {
    fn new(epoch:NonZeroU32)->Self{
        Self{epoch,last:None,last_state:crate::ldn::State::None}
    }
    fn observe(&mut self,c:&crate::ldn::Control){
        let network=c.network().ok();
        let changed=network!=self.last.as_ref();
        if !changed && c.state()==self.last_state{return;}
        self.last=network.copied();self.last_state=c.state();
        let through=game::actions::applied();
        if ADMISSION.change(self.epoch.get().into(),|v|{
            if v.state_at<=through {v.state=c.state();}
            if let Some(n)=network {
                if v.advert_at<=through {v.network=*n;}
                else {
                    v.network[..0x26a].copy_from_slice(&n[..0x26a]);
                    v.network[0x3ec..].copy_from_slice(&n[0x3ec..]);
                }
            }
            Ok(())
        }).is_err(){ CONTROL_FAILED.store(true,Relaxed);game::actions::terminate();return; }
        STATE_EVENT.signal();
    }
}
// Admission retirement posts the disconnect wake. Dropping the worker's
// snapshot later must not create a new wake for a released game event.
const NONBLOCK: i32 = 0x80; // Horizon MSG_DONTWAIT
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
// Only the single room worker opens and services a transport. A terminal
// control error can also be discovered inside an ENet receive callback.
static CONTROL_FAILED: std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
fn normal_io() -> bool {
    crate::closing::normal_service(None, CONTROL_FAILED.load(Relaxed))
}
static UDP_SENT:AtomicU64=AtomicU64::new(0);
// Local Wireless messages (room kind 6) queued to the room, for the room's events.log counters.
static LDN_SENT:AtomicU64=AtomicU64::new(0);
// Called by the worker for both ordinary sends and immediate ENet replies.
pub(crate) fn room_queued(wire: &[u8]) {
    if wire.first() == Some(&6) { LDN_SENT.fetch_add(1,Relaxed); }
}
static UDP_RECEIVED:AtomicU64=AtomicU64::new(0);
/// `.0` the descriptor, -1 once it is given up; `.2` the port it is bound to; `.3` its hop limit.
struct BoundUdp(std::sync::atomic::AtomicI32, Option<crate::relay::park_transport::ManagedSocket<'static>>, std::sync::atomic::AtomicU16, crate::p2p::ports::HopLimit);
/// `.6`: 0.3.2 admission, a guest's room connection through a carrying member (its tunnel); §12,
/// for a direct guest its room path (`GuestTunnel::plain`), which holds the seat's session.
struct Udp(std::sync::Arc<BoundUdp>, std::num::NonZeroU64, Option<crate::closing::Closing>, Option<public_address::Probe>, p2p::Gate, crate::p2p::gate::Budget, Option<Box<crate::p2p::tunnel::GuestTunnel>>);
unsafe extern "C" {
    #[link_name="nnsocketClose"]
    fn close_udp(fd:i32)->i32;
}
// Horizon's sockets are FreeBSD's.
const LEVEL_IP: i32 = 0;
const IP_TTL: i32 = 4;
fn native(a: SocketAddrV4) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_len: size_of::<libc::sockaddr_in>() as u8,
        sin_family: libc::AF_INET as _,
        sin_port: a.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(a.ip().octets()),
        },
        sin_zero: [0; 8],
    }
}
fn errno() -> io::Error {
    unsafe { io::Error::from_raw_os_error(*libc::errno_loc() as i32) }
}
fn socket_failure(call: &str, e: io::Error) -> io::Error {
    // Every occurrence stays in the Skyline log. This can run per packet and on any thread, so
    // it only counts here; the worker writes events.log (see `flush_socket_errors`).
    log_only(&format!("socket_error call={call} errno={:?}", e.raw_os_error()));
    SOCKET_ERRORS.record(call, e.raw_os_error());
    e
}
static SOCKET_ERRORS: event_log::SocketErrors = event_log::SocketErrors::new();
// Worker only: one line for the first error of each (call, code) pair of this visit.
fn flush_socket_errors() {
    SOCKET_ERRORS.first_lines(event);
}
// Worker only, when a visit ends: the count of every pair, then the table starts over.
fn socket_error_summary() {
    flush_socket_errors();
    if let Some(line) = SOCKET_ERRORS.summary() { event(&line); }
}
impl Drop for BoundUdp {
    fn drop(&mut self) {
        let fd = self.fd();
        if fd >= 0 {
            crate::wake::horizon::before_close(fd);
            let success = unsafe { close_udp(fd) } == 0;
            if let Some(owner) = self.1.take() { owner.closed(success); }
            if !success { socket_failure("close", errno()); }
        }
    }
}
impl BoundUdp {
    fn fd(&self) -> i32 { self.0.load(Relaxed) }
    fn bound_address(&self) -> io::Result<SocketAddrV4> {
        let mut addr = native(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        let mut size = size_of_val(&addr) as _;
        if unsafe { libc::getsockname(self.fd(), (&mut addr as *mut libc::sockaddr_in).cast(), &mut size) } < 0 {
            return Err(errno());
        }
        Ok(SocketAddrV4::new(Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()), u16::from_be(addr.sin_port)))
    }
    fn local_endpoint(&self) -> SocketAddrV4 {
        let port = self.bound_address().map_or(0, |a| a.port());
        SocketAddrV4::new(room_status::lan_address().unwrap_or(Ipv4Addr::UNSPECIFIED), port)
    }
    fn bind_socket(port: u16) -> io::Result<Self> {
        Self::bind_address(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
    }
    fn bind_address(address: SocketAddrV4) -> io::Result<Self> {
        Self::bind_scoped(address, None)
    }
    fn bind_private(port: u16, bound: quickplay::BoundService) -> io::Result<Self> {
        Self::bind_scoped(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port), Some(bound))
    }
    fn bind_scoped(address: SocketAddrV4, bound: Option<quickplay::BoundService>) -> io::Result<Self> {
        let (fd, owner) = quickplay::park::open_socket(bound, || unsafe {
            libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0)
        }).map_err(|e| socket_failure("socket", e))?;
        let sock = Self(fd.into(), owner, 0.into(), Default::default());
        let a = native(address);
        if unsafe {
            libc::bind(
                fd,
                (&a as *const libc::sockaddr_in).cast(),
                size_of::<libc::sockaddr_in>() as _,
            )
        } < 0
        {
            return Err(socket_failure("bind", errno()));
        }
        sock.2.store(sock.bound_address().map_or(address.port(), |bound| bound.port()), Relaxed);
        Ok(sock)
    }
}
impl BoundUdp {
    fn write(&self, to: SocketAddrV4, bytes: &[u8]) -> io::Result<usize> {
        self.write_unlogged(to, bytes).map_err(|error| socket_failure("sendto", error))
    }
    fn write_packet(&self, to: SocketAddrV4, bytes: &[u8]) -> io::Result<()> {
        match self.write_unlogged(to, bytes)? {
            0 => Ok(()), // Nonblocking UDP. A later control tick retries.
            n if n == bytes.len() => Ok(()),
            _ => Err(io::ErrorKind::WriteZero.into()),
        }
    }
    fn write_unlogged(&self, to: SocketAddrV4, bytes: &[u8]) -> io::Result<usize> {
        self.write_if(to, || Some(bytes))
    }

    // A concurrent seal must account for the sender before it claims a one-shot packet.
    fn write_if<B: AsRef<[u8]>>(&self, to: SocketAddrV4, packet: impl FnOnce() -> Option<B>) -> io::Result<usize> {
        let _permit = self.1.as_ref().map(|m| quickplay::park::permit(m.owner())).transpose()?;
        let fd = self.fd();
        if fd < 0 { return Ok(0); }
        let Some(packet) = packet() else { return Ok(0) };
        self.restore_hops();
        let bytes = packet.as_ref();
        let a = native(to);
        let n = unsafe {
            libc::sendto(
                fd,
                bytes.as_ptr().cast(),
                bytes.len(),
                NONBLOCK,
                (&a as *const libc::sockaddr_in).cast(),
                size_of::<libc::sockaddr_in>() as _,
            )
        };
        if n < 0 {
            let e = errno();
            if model::would_block(e.raw_os_error()) {
                Ok(0)
            } else {
                Err(e)
            }
        } else {
            UDP_SENT.fetch_add(1,Relaxed);
            Ok(n as usize)
        }
    }
    /// `HopLimit::short` on this socket. Only for a socket that this thread alone writes to.
    fn short(&self, hops: u32, send: impl FnOnce()) -> Result<(), crate::p2p::ports::Refused> {
        let get = || {
            let (mut value, mut size) = (0i32, size_of::<i32>() as _);
            let ok = unsafe { libc::getsockopt(self.fd(), LEVEL_IP, IP_TTL, (&mut value as *mut i32).cast(), &mut size) } == 0;
            if ok { Ok(value) } else { Err(errno().raw_os_error().unwrap_or(-1)) }
        };
        self.3.short(hops as i32, get, |value| self.set_hops(value), send)
    }
    /// One load, unless the hop limit could not be set back after a short datagram.
    fn restore_hops(&self) { let _ = self.3.restore(|value| self.set_hops(value)); }
    /// From now on this socket speaks to `to` alone, and is told when nobody listens there.
    fn connect(&self, to: SocketAddrV4) -> io::Result<()> {
        let a = native(to);
        let ok = unsafe { libc::connect(self.fd(), (&a as *const libc::sockaddr_in).cast(), size_of::<libc::sockaddr_in>() as _) } == 0;
        if ok { Ok(()) } else { Err(errno()) }
    }
    /// One datagram to the address of `connect`, and one from it. `ConnectionRefused`: nobody listens there.
    fn send_connected(&self, bytes: &[u8]) -> io::Result<()> {
        let n = unsafe { libc::send(self.fd(), bytes.as_ptr().cast(), bytes.len(), NONBLOCK) };
        if n as usize == bytes.len() { Ok(()) } else if n < 0 { Err(Self::connected_error()) } else { Err(io::ErrorKind::WouldBlock.into()) }
    }
    fn recv_connected(&self, wire: &mut [u8]) -> io::Result<Option<usize>> {
        let n = unsafe { libc::recv(self.fd(), wire.as_mut_ptr().cast(), wire.len(), NONBLOCK) };
        if n >= 0 { return Ok(Some(n as usize)); }
        match Self::connected_error() {
            error if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            error => Err(error),
        }
    }
    fn connected_error() -> io::Error {
        let error = errno();
        if model::would_block(error.raw_os_error()) { io::ErrorKind::WouldBlock.into() }
        else if model::refused(error.raw_os_error()) { io::ErrorKind::ConnectionRefused.into() }
        else { error }
    }
    fn set_hops(&self, value: i32) -> Result<(), i32> {
        let ok = unsafe { libc::setsockopt(self.fd(), LEVEL_IP, IP_TTL, (&value as *const i32).cast(), size_of::<i32>() as _) } == 0;
        if ok { Ok(()) } else { Err(errno().raw_os_error().unwrap_or(-1)) }
    }
    fn read(&self, wire: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        self.read_unlogged(wire).map_err(|error| socket_failure("recvfrom", error))
    }
    /// One read of a room's socket by the rules of `socket_loss`: an error of the network costs a
    /// datagram, never the room. Room worker only.
    fn ride(&self, wire: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        if self.fd() < 0 { self.replace(); return Ok(None); }
        socket_loss::read(|| self.read_unlogged(wire).inspect_err(|error| SOCKET_ERRORS.record("recvfrom", error.raw_os_error())), || self.replace())
    }
    /// The descriptor is no socket any more: a new one takes its place under the same port where
    /// that is free. The room, its code and its members' connections know the port only. The old
    /// number is not closed: it is nobody's, or somebody else's by now.
    #[inline(never)]
    fn replace(&self) {
        static LAST: AtomicU64 = AtomicU64::new(0);
        if self.1.is_some() || !socket_loss::begin_replacement(&self.0, &LAST, mode_provider::now_ms(), crate::wake::horizon::before_close) { return; }
        let port = self.2.load(Relaxed);
        let new = Self::bind_socket(port).or_else(|_| Self::bind_socket(0));
        if let Ok(new) = &new {
            p2p::allow_broadcast(new);
            self.2.store(new.2.load(Relaxed), Relaxed);
            self.0.store(new.0.swap(-1, Relaxed), Relaxed);
        }
        event(&format!("room socket replaced ok={} same_port={}", u8::from(new.is_ok()), u8::from(self.2.load(Relaxed) == port)));
    }
    fn read_unlogged(&self, wire: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        let mut a = native(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        let mut len = size_of::<libc::sockaddr_in>() as _;
        let n = unsafe {
            libc::recvfrom(
                self.fd(),
                wire.as_mut_ptr().cast(),
                wire.len(),
                NONBLOCK,
                (&mut a as *mut libc::sockaddr_in).cast(),
                &mut len,
            )
        };
        if n < 0 {
            let e = errno();
            return if model::would_block(e.raw_os_error()) {
                Ok(None)
            } else {
                Err(e)
            };
        }
        UDP_RECEIVED.fetch_add(1,Relaxed);
        let n = n as usize;
        Ok(Some((SocketAddrV4::new(Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()), u16::from_be(a.sin_port)),n)))
    }
}
impl Udp {
    fn open(port:u16, visit:std::num::NonZeroU64) -> io::Result<Self> {
        if !local_scene::MODE.permits(Some(visit)) { return Err(io::ErrorKind::NotConnected.into()); }
        Ok(Self(std::sync::Arc::new(BoundUdp::bind_socket(port)?), visit, None, None, p2p::Gate::Open, Default::default(), None))
    }
    fn local_endpoint(&self) -> SocketAddrV4 { self.0.local_endpoint() }
    /// By `socket_loss`: what the network does not take is a lost datagram.
    fn write(&self, to: SocketAddrV4, bytes: &[u8]) -> io::Result<usize> { socket_loss::sent(self.0.write(to, bytes), bytes.len()) }
    fn read(&self, wire: &mut [u8]) -> io::Result<Option<(SocketAddrV4,usize)>> {
        if !(local_scene::MODE.permits(Some(self.1)) && (self.2.is_some() || normal_io()) || self.2.is_some() && local_scene::room_window(self.1) || self.retiring()) { return Err(io::ErrorKind::NotConnected.into()); }
        self.0.ride(wire)
    }
    /// The socket of a creator's room that left Local Wireless while its hand-over runs,
    /// within that hand-over's time: `handover::RETIRING_TRAFFIC`.
    fn retiring(&self) -> bool { normal_io() && self.4.retiring(mode_provider::now_ms()) }
    // ENet can retransmit a room packet queued before the scene ended.
    #[inline(never)]
    fn send_retiring(&mut self, to: SocketAddrV4, bytes: &[u8]) -> io::Result<usize> {
        if !self.retiring() { return Err(io::ErrorKind::NotConnected.into()); }
        if !self.4.passes(to) { return Ok(0); }
        self.4.dropped(crate::closing::dropped(bytes));
        let mut wire = [0; MTU_MAX];
        let Some(n) = crate::closing::migration(bytes, &mut wire) else { return Ok(0) };
        self.write(to, &wire[..n])
    }
    /// One datagram of the room socket: for the room transport, or already dealt with here.
    fn receive_one(&mut self, buf: &mut [u8; MTU_MAX]) -> io::Result<Option<SocketRead<(SocketAddrV4, PacketReceived)>>> {
        let mut wire = [0u8; MTU_MAX + 1];
        let Some((from,n))=self.read(&mut wire)? else{return Ok(None);};
        // The scene ended between the read and here: the datagram is dropped, and the next
        // read reports the closed room.
        if !local_scene::MODE.permits(Some(self.1)) && !self.retiring() { return Ok(Some(SocketRead::Skip)); }
        // A hosted room by code: discovery shares the socket, and its datagrams go to the
        // adapter, whoever sent them.
        if self.4.discovery(from, &wire[..n.min(wire.len())]) { return Ok(Some(SocketRead::Skip)); }
        // 0.3.2 admission: the carrier's tunnel datagrams are the room connection's.
        if let Some(tunnel) = self.6.as_deref_mut() {
            // R5: a proof step's answer goes back on the same socket.
            let socket = &self.0;
            let mut answer = |at: SocketAddrV4, bytes: &[u8]| socket.write(at, bytes).is_ok_and(|sent| sent == bytes.len());
            match tunnel.receive(mode_provider::now_ms(), from, &wire[..n.min(wire.len())], &mut buf[..], &mut answer) {
                // ENet knows the room by one address, whichever path carried the datagram (R5).
                crate::p2p::tunnel::TunnelRead::Deliver(len) => return Ok(Some(SocketRead::Deliver((tunnel.peer(), PacketReceived::Complete(len))))),
                crate::p2p::tunnel::TunnelRead::Skip => return Ok(Some(SocketRead::Skip)),
                crate::p2p::tunnel::TunnelRead::NotMine => {}
            }
        }
        // Pair and relay frames share one classification before standby and ENet.
        if self.4.pair_or_relay(from, &wire[..n.min(wire.len())]) { return Ok(Some(SocketRead::Skip)); }
        // Nothing else from a carrier reaches ENet: its room connection is the tunnel.
        if self.6.as_deref().is_some_and(|tunnel| tunnel.owns(from)) { return Ok(Some(SocketRead::Skip)); }
        // A hand-over with members that follow: the datagrams of this guest's replacement
        // legs are its standby host's, on the same pass and the same budget (stage 3b).
        if self.4.standby(from, &wire[..n.min(wire.len())]) { return Ok(Some(SocketRead::Skip)); }
        // A room by code: only a peer that proved the code reaches the transport, its first
        // CONNECT included. Anything else on the socket is passed over, not waited behind.
        if !self.4.passes(from) {
            p2p::PASSED_OVER.fetch_add(1, Relaxed);
            return Ok(Some(SocketRead::Skip));
        }
        if self.3.as_mut().is_some_and(|probe| probe.receive(from, &wire[..n.min(wire.len())])) {
            return Ok(Some(SocketRead::Skip));
        }
        let kind = if n > buf.len() {
            PacketReceived::Partial
        } else {
            buf[..n].copy_from_slice(&wire[..n]);
            PacketReceived::Complete(n)
        };
        Ok(Some(SocketRead::Deliver((from, kind))))
    }
}
/// One datagram the room transport's gate left for a standby host, in ENet's buffer.
#[inline(never)]
fn standby_read(next: Option<(SocketAddrV4, Box<[u8]>)>, buf: &mut [u8; MTU_MAX]) -> Option<(SocketAddrV4, PacketReceived)> {
    let (from, datagram) = next?;
    if datagram.len() > buf.len() { return Some((from, PacketReceived::Partial)); }
    buf[..datagram.len()].copy_from_slice(&datagram);
    Some((from, PacketReceived::Complete(datagram.len())))
}
impl Socket for Udp {
    type Address = SocketAddrV4;
    type Error = io::Error;
    fn send(&mut self, to: SocketAddrV4, bytes: &[u8]) -> io::Result<usize> {
        // 0.3.2 admission: a creator's carried seat is reached by its local address, through the
        // room worker's queue to its carrier; nothing is written to that address.
        // b4: a direct seat's datagrams too (sealed by the core where its path moved, plain
        // otherwise), except in the closing window, whose terminal goes plain below as before.
        if let Some(n) = crate::p2p::carried::Carried::route_enet(self.4.carried(), self.2.is_some(), to, bytes) { return Ok(n); }
        if matches!(self.4, p2p::Gate::Retiring { .. }) { return self.send_retiring(to, bytes); }
        // 0.3.2 admission: the room connection through a carrier is sealed for the tunnel; §12: so
        // is a seat whose path moved (a direct seat on its clear path sends as before).
        if let Some(tunnel) = self.6.as_deref_mut().filter(|tunnel| tunnel.carries()) {
            if !(normal_io() && local_scene::MODE.permits(Some(self.1))) { return Err(io::ErrorKind::NotConnected.into()); }
            let socket = &self.0;
            return Ok(tunnel.send(mode_provider::now_ms(), bytes, &mut |at, wire| socket.write(at, wire).is_ok_and(|n| n == wire.len())));
        }
        let mut terminal=[0;12];
        let bytes=if let Some(closing)=&mut self.2 {
            if !local_scene::MODE.permits(Some(self.1)) && !local_scene::room_window(self.1) {return Err(io::ErrorKind::NotConnected.into());}
            let Some(n)=closing.terminal(to,bytes,&mut terminal) else {return Ok(0);};
            &terminal[..n]
        } else if normal_io() && local_scene::MODE.permits(Some(self.1)) { bytes }
        else { return Err(io::ErrorKind::NotConnected.into()); };
        self.write(to,bytes)
    }
    fn receive(
        &mut self,
        buf: &mut [u8; MTU_MAX],
    ) -> io::Result<Option<(SocketAddrV4, PacketReceived)>> {
        // A standby host reads only what the room transport's gate left for it.
        if let Some(next) = self.4.standing() { return Ok(standby_read(next, buf)); }
        // A hosted room by code before its adapter is built: nothing is read yet.
        if self.2.is_none() && matches!(self.4, p2p::Gate::Rendezvous) { return Ok(None); }
        // A closing room reads one acknowledgement per call and delivers nothing.
        if self.2.is_some() {
            let mut wire = [0u8; MTU_MAX + 1];
            let Some((from, n)) = self.read(&mut wire)? else { return Ok(None) };
            if n <= buf.len() && local_scene::room_window(self.1) {
                if let Some(closing) = &mut self.2 { closing.observe_ack(from, &wire[..n]); }
            }
            return Ok(None);
        }
        // 0.3.2 admission: what the room worker opened for a carried seat, before the socket.
        if let Some((at, n)) = self.4.carried().and_then(|carried| carried.take_for_enet(&mut buf[..])) {
            return Ok(Some((at, PacketReceived::Complete(n))));
        }
        let mut budget = std::mem::take(&mut self.5);
        let read = crate::p2p::gate::drain(&mut budget, || self.receive_one(&mut *buf));
        self.5 = budget;
        read
    }
}


// `event` writes the Skyline log and appends the line to events.log on the card. Call it only
// from the install entry or SSC's own threads, never from a game hook or game thread, and only
// for fixed classes and counts. A transition can emit several lines in one worker turn.
// High-rate observations use counters. The same privacy rules apply to `log_only`.
// `https::store` reports its class-only reason lines here (editor and account helpers only).
pub(crate) fn event(msg: &str) {
    skyline::logging::log(msg);
    event_log::append(msg);
}
fn log_only(msg: &str) {
    skyline::logging::log(msg);
}
// One line for each change of status text: a longer text's first line. Room worker only. Pass the
// fixed part of the text.
fn log_status(text: &str) {
    let text = text.lines().next().unwrap_or("");
    if event_log::status_changed(text) {
        event(&format!("status \"{text}\""));
    }
}
enum Session {
    OfficialEntry { region: crate::relay::official::Choice, code: String, stage: u8 },
    AccountVisit { file: bool, pando: bool },
    Private(Box<private::Private>),
    Guest(Client<Udp>,SocketAddrV4),
    Host(crate::server::Server<Udp>,u16),
}
impl Session {
    fn state(&self)->State {
        match self { Self::OfficialEntry { .. }=>State::Connecting, Self::AccountVisit { .. }=>State::Joined(crate::server::HOST_IP.into()), Self::Private(p)=>p.room.state,Self::Guest(c,_)=>c.state,Self::Host(server,_)=>State::Joined(server.address().into()) }
    }
    /// A room by code: its addresses stay out of the status line and the last-session file.
    fn by_code(&mut self) -> bool {
        match self {
            Self::Guest(c,_)=>!matches!(c.socket_mut().4,p2p::Gate::Open),
            Self::Host(s,_)=>!matches!(s.socket_mut().4,p2p::Gate::Open),
            _=>false,
        }
    }
    /// This pass stopped reading the room socket with datagrams still queued.
    fn behind(&mut self) -> bool {
        match self {
            Self::Guest(c,_)=>c.socket_mut().5.spent(),
            Self::Host(s,_)=>s.socket_mut().5.spent(),
            Self::OfficialEntry { .. }|Self::AccountVisit { .. }|Self::Private(_)=>false,
        }
    }
    fn socket(&mut self) -> &mut Udp {
        match self {Self::OfficialEntry { .. }|Self::AccountVisit { .. }=>unreachable!("no room socket during account entry"),Self::Private(p)=>&mut p.socket,Self::Guest(c,_)=>c.socket_mut(),Self::Host(s,_)=>s.socket_mut()}
    }
    fn end_visit(mut self) {
        use crate::closing::{Closing,Role};
        match &mut self {
            Self::OfficialEntry { .. }|Self::AccountVisit { .. }=>return,
            Self::Private(p)=>{p.close();return;}
            Self::Guest(c,to) => {
                // The links hold the room socket for their own datagrams. They go first:
                // nothing of theirs is sent in the closing window, and the socket is this
                // session's alone when it is closed. Loss of the scene ends voting.
                c.links=None;
                if let Some(route) = c.socket_mut().6.as_deref_mut() { route.before_closing_window(); }
                c.socket_mut().2=Some(Closing::new(Role::Guest,[*to]));
                if local_scene::room_window(c.socket_mut().1) { c.start_disconnect(); }
            }
            Self::Host(s,_) => {
                let closing=Closing::new(Role::Host,s.member_addresses());
                s.socket_mut().2=Some(closing);
                if local_scene::room_window(s.socket_mut().1) {s.close();}
            }
        }
        crate::closing::drain(self,
            |session| {
                let socket=session.socket();
                socket.2.as_ref().is_some_and(|closing| closing.counts().1 != 0) && local_scene::room_window(socket.1)
            },
            |session| {
                match session {Self::OfficialEntry { .. }|Self::AccountVisit { .. }|Self::Private(_)=>unreachable!(),Self::Guest(c,_)=>c.service_disconnect(),Self::Host(s,_)=>s.service_disconnect()}
                std::thread::sleep(Duration::from_millis(1));
            },
            |mut session| {
                let socket=session.socket();
                // The descriptor is taken out (-1) before it is closed: `BoundUdp`'s drop closes
                // only one still held, so it is closed once, here or by the last holder.
                let closed=crate::closing::close_exclusive(&mut socket.0, |bound| {
                    let fd=bound.0.swap(-1,Relaxed);
                    if fd < 0 { return 0; }
                    crate::wake::horizon::before_close(fd);
                    unsafe {close_udp(fd)}
                });
                let (acknowledged,unacknowledged)=socket.2.as_ref().map_or((0,0),crate::closing::Closing::counts);
                drop(session);
                match closed {
                    crate::closing::SocketClose::Closed(rc)=>event(&format!("room_socket_closed ok={} acknowledged={acknowledged} unacknowledged={unacknowledged}",rc==0)),
                    // Never an abort: the last holder's drop closes the socket.
                    crate::closing::SocketClose::Shared(holders)=>event(&format!("room_socket_shared holders={holders} closed_by=last_holder acknowledged={acknowledged} unacknowledged={unacknowledged}")),
                }
            });
    }
    fn send_room(&mut self, wire:&[u8])->bool {
        // During a same-visit return the LDN worker still services native
        // deadlines and Finalize. As in an empty room, there is no recipient
        // for LDN announcements until the restored host admits our proof.
        if wire.first() == Some(&6) && matches!(self, Self::Guest(c, _) if c.returning_address().is_some()) {
            return true;
        }
        let queued=match self {Self::OfficialEntry { .. }|Self::AccountVisit { .. }=>true, /* empty virtual room: no recipients */ Self::Private(p)=>if wire.starts_with(b"SN"){p.data(wire)}else{p.control(wire)},Self::Guest(c,_)=>c.send_room(wire),Self::Host(s,_)=>s.send_room(wire)};
        if queued { room_queued(wire); }
        queued
    }
    fn backlog(&self)->(usize,usize){match self{Self::OfficialEntry { .. }|Self::AccountVisit { .. }|Self::Private(_)=>(0,0),Self::Guest(c,_)=>c.budget.stats(),Self::Host(s,_)=>s.budget.stats()}}
    fn flush(&mut self) {
        match self {Self::OfficialEntry { .. }|Self::AccountVisit { .. }|Self::Private(_)=>(),Self::Guest(c,_)=>c.flush_room(),Self::Host(s,_)=>s.flush()}
    }
    fn leave(&mut self) {
        use crate::closing::{Closing,Role};
        match self {
            Self::OfficialEntry { .. }|Self::AccountVisit { .. }=>(),
            Self::Private(p)=>p.close(),
            Self::Guest(c,to)=>{
                depart(c);
                c.socket_mut().2=Some(Closing::new(Role::Guest,[*to]));
                c.start_disconnect();
            }
            Self::Host(s,_)=>{
                s.socket_mut().2=Some(Closing::new(Role::Host,s.member_addresses()));
                s.close();
            }
        }
    }
}
/// A guest's graceful leave (Ruling 754 step 4): the host is told, and this worker, never
/// the game thread, waits at most five seconds for the host's exchange of this guest's
/// vote, ending when the reliable queue drains, the host is gone or the scene is lost.
#[inline(never)]
fn depart(c: &mut Client<Udp>) {
    let lingered = c.linger(Duration::from_millis(crate::p2p::pairs::LINGER_MS), &mut |socket: &mut Udp| {
        // A voluntary Leave still owns the scene. The later closing window
        // permits terminal disconnects only, never an exchange or a retry.
        socket.5.refill();
        normal_io() && local_scene::MODE.permits(Some(socket.1))
    });
    if lingered.end != "none" {
        event(&format!("departure_vote end={} ms={} frames={} bytes={}", lingered.end, lingered.ms, lingered.frames, lingered.bytes));
    }
}

/// Finish a live creator's reliable room channel before retiring game I/O. The scene
/// exit path retains its terminal-only socket filter and immediate revocation.
#[inline(never)]
fn close_creator(session: &mut Session) -> bool {
    let Session::Host(server, _) = session else { return false };
    let socket = server.socket_mut();
    if matches!(socket.4, p2p::Gate::Open) || !normal_io() || !local_scene::MODE.permits(Some(socket.1)) {
        return false;
    }
    keep_joined(server);
    // The search that carried the direct seats' datagrams is gone: the good-bye goes straight to
    // them. Without this they were never told and lost the connection seconds later.
    server.socket_mut().4.stop_discovery();
    game::finish_creator(server);
    let start = dashboard::tick();
    server.close_ordered(|socket| {
        socket.5.refill();
        normal_io() && local_scene::MODE.permits(Some(socket.1))
            && dashboard::tick().wrapping_sub(start) < crate::closing::FINISH_TICKS
    });
    true
}

fn finish_creator_before_release(session: &mut Option<Session>) {
    if session.as_mut().is_some_and(close_creator) {
        drop(session.take());
        socket_error_summary();
    }
}

// End a room before summarizing its errors, including any failure during close.
fn leave_room(session: &mut Option<Session>) {
    if let Some(mut old) = session.take() {
        old.leave();
        drop(old);
        socket_error_summary();
    }
}

// UI and command-file entry both dispatch only on the room worker.
fn room_error(reason: &'static str) {
    editor::refuse_native();
    room_status::publish(Status::Failed(reason));
    event(reason);
}

// Kept out of the worker's frame: the line carries the heap figure like the other end lines.
#[inline(never)]
fn cancelled_line() {
    event(&format!("p2p ended cause=p2p_cancelled {} rust_heap_peak_bytes={}", p2p::Tail(crate::p2p::state::P2P.tallied()), heap::reading().1));
}

// A member of a room by code is in the room: one line per member, in milliseconds since
// Create or Join was accepted on this console, with the room's member count. On a guest that
// is how long its join took. Worker only.
#[inline(never)]
fn admitted_line(at: u64, members: u32) {
    event(&format!("p2p admitted ms={} members={members}", crate::p2p::state::P2P.elapsed(at)));
}

// A hosted room by code, on every worker pass after its search turn: the room transport's
// gate follows the adapter's seats. A guest that proved the code holds a seat, and its
// address reaches the transport from then on. An address whose member left, or whose held
// seat lapsed, no longer does; that player has to prove the code again.
fn follow_seats(search: &mut p2p::Attempt, server: &mut crate::server::Server<Udp>) {
    if let Some(hub) = search.hub() {
        server.socket_mut().4 = hub;
        // Ruling 1333 C: a game packet for a carried seat goes to ENet only while that seat's
        // tunnel window has game room for it; no other member is asked. Set with the gate that
        // queues the carried seats' datagrams, so a room this console took over has it too.
        let carried = search.carried_queues();
        server.game_gate = Some(Box::new(move |to: &SocketAddrV4, len| carried.admit_game(*to, len, mode_provider::now_ms())));
    }
    let gate = &mut server.socket_mut().4;
    // Ruling 1250 Goal A: the creator's own links' queue, once they exist.
    if let p2p::Gate::Hub { own, .. } = gate { if own.is_none() { *own = search.own_inbox(); } }
    gate.pause(search.paused());
    // Releasing a seat removes its address from held immediately. Still let
    // its existing ENet peer deliver a vote, without consuming a new seat.
    // A retired room or a failed search never inherits these routes.
    if let p2p::Gate::Hub { voters, .. } = gate {
        let mut routes = std::mem::take(voters);
        routes.clear();
        routes.extend(server.vote_routes());
        if let p2p::Gate::Hub { voters, .. } = &mut server.socket_mut().4 { *voters = routes; }
    }
    let gate = &mut server.socket_mut().4;
    let Some(members) = gate.members() else { return };
    members.retain(|peer| search.holds(peer));
    for peer in search.held() {
        if !members.admit(peer) { event("p2p seat set full"); }
    }
}

fn joined_peers(server: &crate::server::Server<Udp>) -> [Option<SocketAddrV4>; crate::p2p::gate::MAX] {
    let mut joined = [None; crate::p2p::gate::MAX];
    for (slot, address) in joined.iter_mut().zip(server.member_addresses()) { *slot = Some(address); }
    joined
}

// Without the adapter only current members may keep their routes. Never add an address.
fn keep_joined(server: &mut crate::server::Server<Udp>) {
    let joined = joined_peers(server);
    if let Some(members) = server.socket_mut().4.members() {
        members.retain(|peer| joined.contains(&Some(peer)));
    }
}

// A hosted room by code: the join of each member is logged once.
fn seat_members(server: &mut crate::server::Server<Udp>, at: u64) {
    let joined = joined_peers(server);
    let count = server.member_count() as u32;
    for member in joined.into_iter().flatten() {
        if server.socket_mut().4.seat(member) { admitted_line(at, count); }
    }
}

// The search of a hosted room by code ended on an error while the room has members. The
// room goes on with them; only new players can no longer find it. Worker only.
#[inline(never)]
fn admission_closed(end: crate::p2p::state::End, members: usize) {
    crate::p2p::state::P2P.occupied();
    event(&format!("p2p admission closed cause={} members={members}", end.token()));
}

// A room by code ends: a search that still runs lets go of the socket before the room does,
// and takes its routing snapshot before that.
fn end_attempt(attempt: &mut Option<Box<p2p::Attempt>>, session: &mut Option<Session>, routing: &mut Routing) {
    use crate::p2p::state::{End, P2P};
    match attempt.take() {
        // A host with guests inside ends its room, not a search.
        Some(mut search) if search.occupied() => { search.release(routing); P2P.ended(End::None); }
        Some(mut search) => { search.release(routing); P2P.ended(End::Cancelled); cancelled_line(); }
        None => if session.as_mut().is_some_and(Session::by_code) { P2P.ended(End::None); },
    }
}

// When no search and no room runs any more, a waiting routing snapshot is written, at
// most once a minute for the process. Worker only; its own frame.
#[inline(never)]
fn routing_end(routing: &mut Routing, busy: bool) {
    if let Some(line) = routing.service(busy, Path::new(P2P_ROOT), mode_provider::now_ms()) { event(&line.to_string()); }
}

/// A guest took its room over: the room is installed on this console first, on the socket
/// the guest has and under the room address it has, while its links and its connection to
/// the creator still live. Only a successful install may start the old-channel report.
#[inline(never)]
fn took(client: &mut Client<Udp>, taking: Box<dyn std::any::Any>, own: Ipv4Addr, nick: &str) -> Result<(Box<p2p::Attempt>, Session), &'static str> {
    let taking = taking.downcast::<p2p::Taking>().map_err(|_| "restore")?;
    let (socket, visit) = (client.socket_mut().0.clone(), client.socket_mut().1);
    let search = p2p::Attempt::taken(socket.clone(), visit, taking, own)?;
    let port = socket.bound_address().map_or(0, |bound| bound.port());
    // Nothing reads the socket for the new room before the old connection is closed.
    // The standby server the followers are connected to becomes the room (Ruling 758);
    // without one, or one too small for the room, a new server takes the followers' new
    // connections.
    let standby = client.links.as_mut().and_then(|links| links.standby_host()).and_then(|host| host.downcast::<StandbyHost<Udp>>().ok());
    let promoted = match standby.map(|host| *host) {
        Some(StandbyHost::Candidate(mut server, ..)) => {
            server.socket_mut().4 = p2p::Gate::Rendezvous;
            (*server).promoted(port, nick, search.capacity(), own.octets())
        }
        _ => None,
    };
    let mut host = match promoted {
        Some(host) => { event("p2p standby host promoted role=candidate"); host }
        None => crate::server::Server::handed_over(Udp(socket, visit, None, None, p2p::Gate::Rendezvous, crate::p2p::gate::Budget::handed_off(), None), port, nick, search.capacity(), own.octets())?,
    };
    host.profile = Profile::Eden;
    for (seat, room) in search.kept() { host.reserve(seat, room.octets()); }
    Ok((search, Session::Host(host, port)))
}

/// A follower's standby transport at succession, taken from its links: it goes once the new
/// connection is open (`StandbyHost::follow`).
#[inline(never)]
fn standby_of(client: &mut Client<Udp>) -> Option<Box<StandbyHost<Udp>>> {
    client.links.as_mut()?.standby_host()?.downcast::<StandbyHost<Udp>>().ok()
}

/// A hand-over changes transports inside one admitted LDN visit. Both the
/// successor and returning members retain their address and admission epoch.
#[inline(never)]
fn moved(client: &mut Client<Udp>, to: &mut SocketAddrV4, nick: &str, attempt: &mut Option<Box<p2p::Attempt>>) -> Option<(Session, u64)> {
    let State::Joined(own) = client.state else { return None };
    let links = client.links.as_mut()?;
    let moved = links.moved()?;
    let ms = links.began().map_or(0, |began| mode_provider::now_ms().saturating_sub(began));
    match moved {
        crate::client::Moved::Follows(peer) => {
            let (socket, visit) = (client.socket_mut().0.clone(), client.socket_mut().1);
            let mut gate = std::mem::replace(&mut client.socket_mut().4, p2p::Gate::Rendezvous);
            gate.follow(peer);
            // This guest returns to the member that took the room over a new connection from
            // its proved address, whatever that member runs (C15): an Eden successor closed
            // its standby leg, and an SSC successor lets the silent standby connection go.
            let standby = standby_of(client);
            let next = standby.as_deref().map_or(Ok("no_standby"), StandbyHost::follow).and_then(|cause| {
                event(&format!("p2p succession return=new_connection cause={cause}"));
                Client::returning(Udp(socket, visit, None, None, gate, crate::p2p::gate::Budget::handed_off(), None), peer, nick, own)
            });
            // Only now: see `StandbyHost::follow`.
            drop(standby);
            match next {
                Ok(mut next) => {
                    (next.profile, next.roster, next.links) = (Profile::Eden, client.roster, client.links.take());
                    // Make before break (stage 3b): the pairs were drained on the standby
                    // carrier and committed before this. Returning has only begun to
                    // connect. Room and direct traffic wait for Joined again.
                    if let Some(links) = next.links.as_mut() { links.stand_by(None); }
                    *client = next;
                    *to = peer;
                    event(&format!("p2p succession role=guest ms={ms}"));
                }
                Err(reason) => client.state = State::End(reason),
            }
            None
        }
        crate::client::Moved::Took(taking) => match took(client, taking, own, nick) {
            Ok((search, room)) => {
                // Make before break (stage 3b): the room is installed here first; then the
                // standby host and its queue go. The old client stays only for its report.
                if let Some(links) = client.links.as_mut() { links.stand_by(None); }
                client.socket_mut().4.stand_by(None);
                crate::p2p::state::P2P.begin(true, mode_provider::now_ms());
                *attempt = Some(search);
                Some((room, ms))
            }
            // No installed server took over this socket. The old connection
            // still belongs to this guest. Never report successful activation.
            Err(reason) => {
                event(&format!("p2p succession role=none reason={reason} ms={ms}"));
                if client.links.as_mut().is_some_and(|links| links.keep_room()) {
                    event("p2p handover room_kept=1 role=member admission=0");
                } else {
                    client.state = State::End("room_closed");
                }
                None
            }
        },
        // A verified Retire and no installed replacement here. Keep the room
        // until the player leaves or the creator's actual connection ends.
        crate::client::Moved::Lost(reason) => {
            event(&format!("p2p succession role=none reason={reason} ms={ms}"));
            if links.kept() {
                event("p2p handover room_kept=1 role=member admission=0");
            } else {
                client.state = State::End("room_closed");
            }
            None
        }
    }
}

/// A hosted room by code after its server's turn, in its own frame: its members are told
/// about each other when they changed; the creator's hold of the control in the native
/// waiting room, with a guest in the room, starts a hand-over; a hand-over takes one step.
#[inline(never)]
fn room_turn(search: &mut p2p::Attempt, server: &mut crate::server::Server<Udp>) {
    search.round_trips(&mut |address, room_routing| server.round_trip(&address, room_routing));
    search.announce(&server.budget.clone(), &mut |member, message| server.send_member(member, message));
    // With a full reliable queue, wait before sealing any background work.
    // One producer, one maximum frame per active or leaving voter.
    let voters = server.member_count().saturating_sub(1) + server.lingering();
    if server.budget.fits(voters * crate::model::CONTROL_PACKET_MAX) {
        search.certify(&mut |member, message| server.send_member(member, message));
    }
    // Nothing for a creator that is alone in its room.
    if search.requested(server.member_count() > 1) {
        search.ask(&mut |member, message| server.send_member(member, message));
    }
    if search.transfer(server) == Some(crate::p2p::pairs::Handover::Done) { server.handed_on(); }
    // Ruling 1250 Goal A: the creator's own links, after the hand-over's step (a hand-over
    // takes them back to the room connection first).
    search.own_turn(server);
    // 0.3.2 admission: nominations, carried flights' service, carried seats.
    search.admission_turn(server);
}

/// A creator's room by code after the creator left Local Wireless while its hand-over runs.
/// It is no session: the game it belonged to is retired like any room's, nothing of that
/// game is read or written for it, and the worker gives it one turn per pass until its
/// hand-over ends, for at most the hand-over's own twenty seconds.
struct Retired {
    server: crate::server::Server<Udp>,
    search: Box<p2p::Attempt>,
    /// Its last pass.
    last: u64,
}

/// The visit of a room ended. True when it was a creator's room by code whose hand-over
/// runs: the room is taken out of the session and kept for that hand-over alone. False for
/// every other room, which ends as it always did.
#[inline(never)]
fn retire(retired: &mut Option<Box<Retired>>, last: u64, session: &mut Option<Session>, attempt: &mut Option<Box<p2p::Attempt>>) -> bool {
    let (state, began) = match (&*session, attempt.as_deref()) {
        (Some(Session::Host(..)), Some(search)) => search.handing(),
        _ => return false,
    };
    if !crate::p2p::handover::retires(state) || !normal_io() { return false; }
    let Some(Session::Host(mut server, _)) = session.take() else { return false };
    let Some(search) = attempt.take() else { return false };
    // A completed handshake alone can put an attaching address in the socket gate.
    keep_joined(&mut server);
    server.retire();
    server.socket_mut().4.retire(began);
    // For this console the room by code is over: a new one starts from nothing.
    crate::p2p::state::P2P.ended(crate::p2p::state::End::None);
    let now = mode_provider::now_ms();
    event(&format!("p2p handover retiring=1 members={} ms={}", server.member_count().saturating_sub(1), now.saturating_sub(began)));
    *retired = Some(Box::new(Retired { server, search, last }));
    true
}

/// One turn of a retiring room, or its end. `superseded`: this console has, looks for or
/// asks for another room. The turn reads and answers the room's members for the hand-over
/// and takes the hand-over one step; see `Server::retire` for what the room still carries.
#[inline(never)]
fn retired_turn(retired: &mut Option<Box<Retired>>, superseded: bool, routing: &mut Routing) {
    let Some(room) = retired.as_deref_mut() else { return };
    let now = mode_provider::now_ms();
    let (state, began) = room.search.handing();
    let mut end = crate::p2p::handover::retiring(state, began, room.last, now, superseded, normal_io()).err();
    if end.is_none() {
        room.last = now;
        let Retired { server, search, .. } = room;
        server.socket_mut().5.refill();
        let seats: &mut dyn crate::server::Seats<SocketAddrV4> = &mut **search;
        if server.tick(normal_io, |_: &[u8], _: &mut [u8]| None, |_| (), seats).is_err() {
            end = Some("socket");
        } else {
            keep_joined(server);
            let state = search.transfer(server);
            // Do not keep the old transport for another turn after completion.
            end = crate::p2p::handover::retiring(state, began, now, mode_provider::now_ms(), false, normal_io()).err();
        }
    }
    if let Some(why) = end {
        // Frames between two members are not forwarded by a retiring host: a hand-over
        // that needed one did not finish, and the count says so.
        let (unforwarded, left_out) = retired.take().map_or((0, 0), |mut room| { room.search.release(routing); (room.server.unforwarded(), room.server.socket_mut().4.left_out()) });
        event(&format!("p2p handover retired={why} member_frames_unforwarded={unforwarded} reliable_left_out={left_out} ms={}", now.saturating_sub(began)));
    }
}

/// The player left its native room and is at the Rooms List: the room it was in ends,
/// except a room by code that its creator leaves with a guest inside. That one is handed
/// over first, and the creator's leaving waits for the end of the hand-over. Some when the
/// room ends now, with the hand-over's last text if its leaving waited on one.
/// A lobby of a room by code that the game itself ended by an error is no leaving: the player is
/// at the Rooms List of the same room, as a creator with its code there.
#[inline(never)]
fn native_leave(exit: &mut crate::local_mode::NativeExit, lobby: &crate::kept_room::Lobby, session: &mut Option<Session>, attempt: &mut Option<Box<p2p::Attempt>>, admitted: bool, epoch: u64, official: bool) -> Option<Option<crate::p2p::handover::Notice>> {
    let list = dashboard::list_tick();
    if !exit.held() && lobby.broke(local_scene::BROKEN.at()) && session.as_mut().is_some_and(Session::by_code) && exit.left(admitted, epoch, list, official) {
        exit.clear();
        event("p2p room stays cause=lobby_error");
        return None;
    }
    if let (Some(Session::Host(server, _)), Some(search)) = (session.as_mut(), attempt.as_deref_mut()) {
        let left = exit.left(admitted, epoch, list, official);
        let guests = server.member_count() > 1;
        let ended = search.exit(left, guests, &mut |member, message| server.send_member(member, message));
        exit.hold(search.waiting());
        let why = ended?;
        exit.clear();
        // Tells this Leave from the player's own in the log.
        if why.is_empty() { event("leave cause=native_exit"); } else { event(&format!("leave cause=native_exit handover={why}")); }
        return Some(if why.is_empty() || why == "not_ready" { None } else { search.ended() });
    }
    exit.hold(false);
    if !exit.should_leave(admitted, epoch, list, official) { return None; }
    event("leave cause=native_exit");
    Some(None)
}

/// The status line of a room by code's host.
#[inline(never)]
fn host_status(search: Option<&mut p2p::Attempt>, room: model::Occupancy) -> Status {
    match search {
        Some(search) => search.status(room),
        None => Status::ByCode(None, room, true),
    }
}

/// The status line of a guest in a room by code.
#[inline(never)]
fn guest_status(client: &mut Client<Udp>) -> Status {
    use crate::p2p::handover::Notice;
    match client.links.as_mut().and_then(|links| links.handing()) {
        Some(true) => Status::Handover(Some(Notice::NewHost), client.roster, false),
        Some(false) => Status::Handover(Some(Notice::Running), client.roster, false),
        // A room kept after a hand-over that nobody took (see `moved`).
        None if client.links.as_ref().is_some_and(|links| links.kept()) => Status::Handover(Some(Notice::Kept), client.roster, false),
        // While this guest forwards for two others (step S5); the usual line once it stops.
        None => match client.links.as_ref().map_or(0, |links| links.relaying()) {
            0 => Status::ByCode(None, client.roster, false),
            players => Status::Relaying(players, client.roster),
        },
    }
}

/// A guest's standby queue on its room socket follows its stage (stage 3b): made when it
/// stages a hand-over with members that follow, freed when the stage goes.
#[inline(never)]
fn stand_by(client: &mut Client<Udp>) {
    let peers = client.links.as_ref().and_then(|links| links.staging()).filter(|peers| !peers.is_empty());
    let gate = &mut client.socket_mut().4;
    match peers {
        Some(peers) if !gate.standing_by() => {
            let Some(standby) = crate::p2p::gate::Standby::new(&peers) else { return };
            gate.stand_by(Some(standby.clone()));
            // Its standby host reads the same queue, on the same socket.
            if let Some(links) = client.links.as_mut() { links.stand_by(Some(&standby)); }
        }
        None if gate.standing_by() => {
            // The host goes before the queue it reads.
            if let Some(links) = client.links.as_mut() { links.stand_by(None); }
            let dropped = client.socket_mut().4.stand_by(None);
            event(&format!("p2p standby ended dropped={dropped}"));
        }
        _ => {}
    }
    if let Some(links) = client.links.as_mut() { links.standby_turn(); }
}

/// After a guest's room turn: what a hand-over of its room made of it on this pass. A guest
/// that took the room over is the room's host from here. The room it becomes never passes
/// through the worker's own frame.
#[inline(never)]
fn handed_over(session: &mut Session, nick: &str, attempt: &mut Option<Box<p2p::Attempt>>) {
    let Session::Guest(client, to) = session else { return };
    stand_by(client);
    if let Some((room, ms)) = moved(client, to, nick, attempt) {
        if let Session::Guest(old, _) = std::mem::replace(session, room) {
            if let Some(search) = attempt { search.report(old, ms); }
        }
    }
}

// One worker pass of a room by code, in its own frame. A host's failed search is returned so
// that its waiting room ends with that reason; a guest's is published here.
#[inline(never)]
fn search_room(attempt: &mut Option<Box<p2p::Attempt>>, session: &mut Option<Session>, nick: &str, bootstrap: &mut p2p::Resolver, routing: &mut Routing, keys: &mut p2p::Keys) -> Option<&'static str> {
    // A search that failed under a host with guests stays for what it holds of them: their
    // seats and the host's sealed word to each. It is not serviced again.
    let Some(search) = attempt.as_mut().filter(|search| !search.stopped()) else {
        if keys.is_some() { keys.discard_finished(); }
        match session {
            Some(Session::Host(server, _)) => if matches!(server.socket_mut().4, p2p::Gate::Members(..)) {
                keep_joined(server);
                if server.member_count() <= 1 {
                    let end = crate::p2p::state::End::Stopped;
                    crate::p2p::state::P2P.ended(end);
                    *attempt = None;
                    return Some(end.token());
                }
            },
            _ => *attempt = None,
        }
        return None;
    };
    // A host takes players only while a screen that shows its code is up, and starts key
    // work only while a seat is free.
    let vacant = match session {
        Some(Session::Host(server, _)) => {
            let room = server.occupancy();
            room.members < room.capacity
        }
        _ => true,
    };
    let code_screen = crate::p2p::admission::code_screen_up::<dashboard::Scene>();
    // Sample before the search turn and again before handing its socket to ENet.
    let guest = session.is_none();
    let cancelled = || guest && crate::p2p::cancel::CANCEL.requested();
    let turn = (!cancelled()).then(|| search.service(bootstrap, routing, keys, code_screen, vacant));
    let Some(outcome) = turn.filter(|_| !cancelled()) else {
        end_attempt(attempt, session, routing);
        room_error("p2p_cancelled"); local_scene::clear(); socket_error_summary();
        return None;
    };
    match outcome {
        p2p::Outcome::Reporting => None,
        p2p::Outcome::Running => {
            if let Some(Session::Host(server, _)) = session { follow_seats(search, server); }
            None
        }
        p2p::Outcome::Failed(end) => match session {
            // The members stay, and with them what tells them about each other: a guest
            // that leaves later must still be taken out of every other guest's links.
            Some(Session::Host(server, _)) if server.member_count() > 1 => {
                server.socket_mut().4.stop_discovery();
                keep_joined(server);
                admission_closed(end, server.member_count());
                None
            }
            Some(_) => { *attempt = None; Some(end.token()) }
            None => { *attempt = None; room_error(end.token()); local_scene::clear(); socket_error_summary(); None }
        },
        p2p::Outcome::Connected(done) => {
            // A guest verified its host. The DHT node goes first: from here the room transport
            // is the only reader, and it hears only that host.
            let (socket, visit) = (search.socket(), search.visit());
            *attempt = None;
            let p2p::Connected { peer, mut seat, tunnel, kept, join } = *done;
            let Some((report, local)) = p2p::local_report(&mut seat, &socket) else {
                crate::p2p::state::P2P.ended(crate::p2p::state::End::Socket);
                room_error("p2p_socket"); local_scene::clear();
                return None;
            };
            // Transfer the channel after sealing the report, so its sequence carries on.
            let (control, linked) = (seat.take_member_control(), socket.clone());
            // co11/R6: the joined room record's creator endpoints, for a carried guest's creator
            // pair; R5/§12: the seat's session kept across paths (given out once), for its room
            // path: the tunnel through its carrier, or a direct seat's clear path (every seat holds
            // its session). Both before `seat` goes to the join's proof below.
            let creator_room = seat.creator_room();
            let tunneled = tunnel.is_some();
            // Ruling 1407 (R1407b): the seat handle's gate, filled by the links with its own lookups' replies.
            let seat_gate = join.as_ref().map(p2p::JoinRoom::gate);
            // §4a: with the join's rendezvous, for the volunteer lane.
            let route = tunnel.unwrap_or_else(|| crate::p2p::tunnel::GuestTunnel::plain(peer)).with_session(seat.take_seat_session())
                .with_worker(join.map(|join| Box::new(join) as Box<dyn crate::p2p::tunnel::JoinWorker>));
            match session {
                Some(_) => (),
                None => match {
                    // 0.3.2 admission: through a carrier, ENet offers the tunnel's size before CONNECT.
                    let udp = Udp(socket, visit, None, None, p2p::Gate::host(peer), crate::p2p::gate::Budget::handed_off(), Some(route));
                    let prove: crate::client::Prove = Box::new(move |challenge, join| seat.attach_proof(challenge, join));
                    if tunneled { Client::by_code_tunneled(udp, peer, nick, prove, report) } else { Client::by_code_with_report(udp, peer, nick, prove, report) }
                } {
                    Ok(mut guest) => {
                        guest.profile = Profile::Eden;
                        // Ruling 1333 C: through a carrier, a room packet goes to ENet only while the
                        // tunnel's up window has game room for it; nothing is asked otherwise.
                        if let Some(window) = guest.socket_mut().6.as_deref().filter(|_| tunneled).map(crate::p2p::tunnel::GuestTunnel::game_window) {
                            guest.game_gate = Some(Box::new(move |len| window.admit(len, mode_provider::now_ms())));
                        }
                        if let Some(control) = control { guest.links = Some(p2p::links(control, linked, visit, &mut guest.socket_mut().4, local, peer, (tunneled, creator_room), kept, seat_gate)); }
                        *session = Some(Session::Guest(guest, peer));
                    }
                    Err(reason) => {
                        crate::p2p::state::P2P.ended(crate::p2p::state::End::Socket);
                        room_error(reason); local_scene::clear(); socket_error_summary();
                    }
                },
            }
            None
        }
    }
}

/// R5 (co11) and §12, once per full pass: a carried guest's room connection proves the creator's
/// tuple once its pair with the creator completed a direct cutover, and the proof's steps are
/// sent again when due. When the transport's own acknowledgements stall past the detection time
/// the seat resumes one lane at a time, keeping its seat: each other member's lane, then the
/// volunteer lane on the join's kept rendezvous (§4a). Every by-code guest has a room path.
#[inline(never)]
fn seat_path_turn(client: &mut Client<Udp>) {
    if client.socket_mut().6.is_none() { return; }
    let now = mode_provider::now_ms();
    let unacked = client.unacked_since(now);
    let cutover = client.links.as_mut().and_then(|links| links.take_creator_direct());
    let due = client.socket_mut().6.as_deref_mut().is_some_and(|tunnel| tunnel.detect(unacked, now));
    let members = client.links.as_deref().filter(|_| due).map_or_else(Vec::new, |links| links.resume_members());
    // Ruling 1407: what the seat knew, on every pass, for the core's spare volunteer too.
    let context = client.links.as_deref().and_then(|links| links.seat_context());
    let switched = {
        let Udp(udp, visit, _, _, _, _, tunnel) = client.socket_mut();
        let Some(tunnel) = tunnel.as_deref_mut() else { return };
        if !(normal_io() && local_scene::MODE.permits(Some(*visit))) { return; }
        let mut write = |at: SocketAddrV4, wire: &[u8]| udp.write(at, wire).is_ok_and(|n| n == wire.len());
        if let Some(to) = cutover { tunnel.cut_over(to, now, &mut write); }
        tunnel.proof_pass(now, &mut write);
        if due { tunnel.resume_pass(now, (members.as_slice(), context), &mut |bytes| crate::entropy::fill(bytes).is_ok(), &mut write); }
        else { tunnel.spare_pass(now, context, &mut |bytes| crate::entropy::fill(bytes).is_ok()); }
        (tunnel.take_switched(), tunnel.take_unproven())
    };
    let (switched, unproven) = switched;
    // One line when a stall starts and when the seat's room connection moved (no address).
    static RESUME_DUE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if RESUME_DUE.swap(due, Relaxed) != due { event(if due { "p2p seat resume due" } else { "p2p seat resume ended" }); }
    // FFI-CHANGES-paths row 8: the room connection's path changed; its reliable commands go
    // out again at once.
    if switched {
        event(if cutover.is_some() { "p2p seat path moved via=direct" } else { "p2p seat path moved via=resume" });
        // Only the creator's word restarts the transport's timeout clock (`Client::resend_now`).
        client.resend_now(!unproven);
    }
}

/// 0.3.2 outside admission (Ruling 1273 A): the lease renewal of a guest's route through an
/// outside volunteer, on the room socket. A member's tunnel and a direct guest have none.
#[inline(never)]
fn renew_lease(client: &mut Client<Udp>) {
    let Udp(udp, visit, _, _, _, _, tunnel) = client.socket_mut();
    let Some(tunnel) = tunnel.as_deref_mut() else { return };
    if !(normal_io() && local_scene::MODE.permits(Some(*visit))) { return; }
    tunnel.renew(mode_provider::now_ms(), &mut |at, wire| udp.write(at, wire).is_ok_and(|n| n == wire.len()));
}

/// The volunteer's own resolver turn: the bootstrap names, one at a time, only while no search
/// uses the shared resolver (a search's own answers are never taken). The answers it gets.
#[derive(Default)]
struct VolunteerSeeds { next: usize }

impl VolunteerSeeds {
    fn turn(&mut self, resolver: &mut p2p::Resolver, searching: bool, visit: Option<std::num::NonZeroU64>) -> Option<Vec<SocketAddrV4>> {
        if searching { return None; }
        let visit = visit?;
        let (answer, next) = p2p::volunteer_seed(resolver, self.next, visit);
        self.next = next;
        answer
    }
}

/// The volunteering setting's file on the card: read once, written only when the player
/// changes it.
const VOLUNTEER_FILE: &str = "volunteer";

/// 0.3.2 volunteering on the room worker: the runner, the setting as stored, the visit the live
/// worker was opened in, its seed turn and the counts last logged.
#[derive(Default)]
struct VolunteerState {
    worker: crate::p2p::volunteer::Volunteer<p2p::Volunteering>,
    stored: Option<bool>,
    visit: Option<std::num::NonZeroU64>,
    seeds: VolunteerSeeds,
    logged: crate::p2p::volunteer::Counts,
}

/// A guest's room links, whose member forwarder an outside route shares while it is in a room.
struct RoomShare<'a>(Option<&'a mut (dyn crate::client::Links + 'static)>);

impl crate::p2p::volunteer::Share for RoomShare<'_> {
    fn outside(&mut self, forward: &mut dyn FnMut(&mut eden_mainline_adapter::secure::relay::RelayForwarder, bool) -> bool) -> Option<bool> {
        self.0.as_deref_mut()?.outside(forward)
    }
}

/// One full pass of volunteering, before the pass's room work: the player's setting (read from
/// the card once, written when it changes), an eligible screen (one that runs SSC's P2P) in the
/// worker's own visit, the own match and the reclaim (Ruling 1292); then the live worker's
/// service and pass, or its stop in this same pass; one count-only line per change.
#[inline(never)]
fn volunteer_turn(state: &mut VolunteerState, session: &mut Option<Session>, searching: bool, bootstrap: &mut p2p::Resolver, routing: &mut Routing) {
    use crate::p2p::volunteer;
    let path = Path::new(P2P_ROOT).join(VOLUNTEER_FILE);
    let on = volunteer::enabled();
    let stored = &mut state.stored;
    match *stored {
        // Absent or unreadable: off. Only "on" turns it on.
        None => {
            let read = std::fs::read(&path).is_ok_and(|text| text.starts_with(b"on"));
            if read { volunteer::set(true); }
            *stored = Some(read);
        }
        Some(was) if was != on => {
            let text: &[u8] = if on { b"on\n" } else { b"off\n" };
            // The card file is created with its length before the write, as elsewhere.
            let _ = crate::https::store::remove(&path);
            let written = crate::https::store::reserve(&path, text.len()).map(|mut file| io::Write::write_all(&mut file, text));
            event(&format!("p2p volunteer setting={} stored={}", if on { "on" } else { "off" }, u8::from(matches!(written, Ok(Ok(()))))));
            *stored = Some(on);
        }
        Some(_) => {}
    }
    // One socket per visit: a worker opened in another visit stops in this pass, and the next
    // pass opens one in the current visit.
    let visit = local_scene::MODE.visit();
    let same_visit = state.visit.is_none() || state.visit == visit;
    let mut links: Option<&mut (dyn crate::client::Links + 'static)> = match session { Some(Session::Guest(client, _)) => client.links.as_deref_mut(), _ => None };
    let now = mode_provider::now_ms();
    let inputs = volunteer::Inputs {
        setting: volunteer::enabled(),
        eligible: crate::p2p::admission::code_screen_up::<dashboard::Scene>() && visit.is_some() && same_visit,
        own_match: dashboard::WAITING.read() == 0,
        exiting: false,
        // Ruling 1292: only an installed blocked-pair grant of this member's room.
        // Ruling 1366 row 3: also a join of the own room that waits beside an outside route.
        reclaim: links.as_deref_mut().is_some_and(|links| links.take_reclaim(now)),
        refresh: false,
    };
    let VolunteerState { worker, visit: opened_in, seeds, logged, .. } = state;
    let running = worker.turn(inputs, now, || {
        let at = visit?;
        let live = p2p::open_volunteer(at, routing)?;
        (*opened_in, *seeds) = (Some(at), VolunteerSeeds::default());
        Some(live)
    });
    if running {
        let answer = seeds.turn(bootstrap, searching, *opened_in);
        worker.pass(now, answer.as_deref(), &mut RoomShare(links));
    } else {
        *opened_in = None;
    }
    if let Some(line) = worker.counts.line(logged) { event(&line); }
}

/// What the take exports may see of this worker's room (take.rs). Worker only.
#[inline(never)]
fn take_facts(session: &mut Option<Session>, attempt: &Option<Box<p2p::Attempt>>, forwarding: bool) -> crate::take::Facts {
    use crate::take::Room;
    let room = match session {
        None if attempt.is_some() => Room::CodeSearch,
        None => Room::None,
        Some(Session::OfficialEntry { .. } | Session::AccountVisit { .. } | Session::Private(_)) => Room::Service,
        Some(room) => match (room.by_code(), matches!(room, Session::Host(..))) {
            (true, true) => Room::CodeHost,
            (true, false) => Room::CodeGuest,
            (false, _) => Room::Other,
        },
    };
    crate::take::Facts { visit: local_scene::MODE.visit(), online: forwarding, room }
}

/// A take operation the Bridge posted, checked again against this pass's facts and handed to `dispatch` like the
/// menu's Join and Leave. The code goes to dispatch only, is wiped after, and no line here holds it. Worker only.
#[inline(never)]
fn take_op(op: crate::take::Op, facts: &crate::take::Facts, dispatch: impl FnOnce(Command<'_>)) {
    use crate::take::Op;
    match op {
        Op::Join(mut code) => {
            match crate::take::gate_join(facts) {
                Ok(()) => {
                    event("take join");
                    if let Ok(text) = std::str::from_utf8(&code) {
                        dispatch(Command::CodeJoin(text));
                    }
                }
                Err(result) => event(&format!("take join dropped cause={}", crate::take::token(result))),
            }
            crate::take::wipe(&mut code);
        }
        Op::Leave => match crate::take::gate_leave(facts) {
            Ok(()) => {
                event("take leave");
                dispatch(Command::Leave);
            }
            Err(result) => event(&format!("take leave dropped cause={}", crate::take::token(result))),
        },
    }
}

fn dispatch(cmd: Command<'_>, profile: Profile, session: &mut Option<Session>, nick: &str, new_host: &mut bool, attempt: &mut Option<Box<p2p::Attempt>>, routing: &mut Routing) {
    // An occupied room by code already renews its invitation in the lobby. Create there
    // leaves its room, members and socket in place. Other rooms follow the usual Create path.
    if let (Command::CodeHost, Some(Session::Host(server, _))) = (&cmd, session.as_mut()) {
        if (server.member_count() > 1 || attempt.as_deref().is_some_and(p2p::Attempt::frozen)) && !matches!(server.socket_mut().4, p2p::Gate::Open) {
            // No new Joined edge will release a deferred parent on this route.
            editor::release_native();
            return;
        }
    }
    end_attempt(attempt, session, routing);
    let prepare = |to: Option<SocketAddrV4>, session: &mut Option<Session>| {
        // restriction: LW-SCOPE
        let visit = local_scene::MODE.visit().ok_or("unavailable: not in local wireless")?;
        // restriction: NATIVE-GUARD
        if !game::available() { return Err("unavailable: guard"); }
        finish_creator_before_release(session);
        game::actions::terminate();
        game::retire();
        if let Some(to) = to { room_status::publish(Status::Connecting(to)); }
        leave_room(session);
        CONTROL_FAILED.store(false,Relaxed);
        Ok(visit)
    };
    let open = |port,to,session: &mut Option<Session>| {
        Udp::open(port, prepare(to,session)?).map_err(|_| "socket_open")
    };
    let started = match cmd {
        Command::Leave => {
            finish_creator_before_release(session);
            game::actions::terminate();
            local_scene::clear();
            game::retire();
            leave_room(session);
            room_status::publish(Status::Left);
            event("leave");
            return;
        }
        Command::OfficialJoin(region, code) => {
            let visit=match prepare(None,session) { Ok(v)=>v, Err(e)=>{room_error(e);return;} };
            local_scene::bind(visit);
            *session = Some(Session::OfficialEntry { region, code:code.to_owned(), stage:0 });
            return;
        }
        Command::SignIn {file} => {
            let visit=match prepare(None,session) {Ok(v)=>v,Err(reason)=>{room_error(reason);return;}};
            local_scene::bind(visit);
            *new_host=true;
            // The explicit signin-file command belongs to OpenSmash. Pin
            // the dashboard choice for the entire lifetime of this visit.
            let pando = !file && https_probe::pando_page();
            *session=Some(Session::AccountVisit {file, pando});
            return;
        }
        Command::CodeJoin(text) => {
            let started = crate::p2p::code::normalise(text).ok_or("p2p_no_room")
                .and_then(|code| Ok((code, prepare(None, session)?)))
                .and_then(|(code, visit)| {
                    // Armed before the keys are derived: a tap during that second counts.
                    crate::p2p::cancel::CANCEL.arm(visit.get());
                    p2p::Attempt::start(false, Some(code), visit).map_err(|end| end.token())
                });
            match started {
                Ok(search) => {
                    // No room yet: the native parent stays held until the search ends.
                    local_scene::bind(search.visit());
                    room_status::publish(Status::Finding);
                    *attempt = Some(search);
                }
                Err(reason) => { room_error(reason); socket_error_summary(); }
            }
            return;
        }
        Command::CodeHost => prepare(None, session)
            .and_then(|visit| p2p::Attempt::start(true, None, visit).map_err(|end| end.token()))
            .and_then(|search| {
                // The host sits in its room at once, as with Host Eden room. Nobody reaches the
                // room transport before proving the code: the gate passes no address until
                // the adapter holds a seat for it.
                let room: Result<_, &'static str> = (|| {
                    let socket = Udp(search.socket(), search.visit(), None, None, p2p::Gate::Rendezvous, Default::default(), None);
                    let port = socket.0.bound_address().map_or(0, |bound| bound.port());
                    let mut host = crate::server::Server::by_code(socket, port, nick, crate::model::RoomSeats::BY_CODE)?;
                    host.profile = Profile::Eden;
                    Ok(Session::Host(host, port))
                })();
                match room {
                    Ok(room) => { *attempt = Some(search); Ok(room) }
                    Err(reason) => { crate::p2p::state::P2P.ended(crate::p2p::state::End::Socket); Err(reason) }
                }
            }),
        Command::PrivateJoin(to) => open(0, Some(to), session)
            .and_then(|s| private::Private::new(s, Some(to), 0, nick)).map(Session::Private),
        Command::PrivateHost(port) => open(port, None, session)
            .and_then(|s| private::Private::new(s, None, port, nick)).map(Session::Private),
        Command::Join(to, pw) => open(0, Some(to), session).and_then(|s| {
            event("join");
            let mut guest = Client::new(s, to, nick, pw)?;
            guest.profile = profile;
            Ok(Session::Guest(guest, to))
        }),
        Command::Host(port, pw, seats) => open(port, None, session).and_then(|s| {
            let mut host = crate::server::Server::with_seats(s, port, pw, nick, seats)?;
            host.profile = profile;
            Ok(Session::Host(host, port))
        }),
    };
    match started {
        Ok(mut room) => {
            local_scene::bind(room.socket().1);
            *new_host = matches!(cmd, Command::Host(..) | Command::PrivateHost(_) | Command::CodeHost);
            *session = Some(room);
        }
        Err(reason) => {
            room_error(reason);
            if session.is_none() { socket_error_summary(); }
        }
    }
}

pub(crate) fn entry_exists(path: &std::ffi::CStr) -> io::Result<bool> {
    let mut entry = 0;
    model::entry_present(unsafe { nn::fs::GetEntryType(&mut entry, path.as_ptr().cast()) } as u32)
}

fn last_session() -> io::Result<crate::last_session::LastSession> {
    let new = c"sd:/ultimate/smash-switch-connect/last-host.txt";
    let old = c"sd:/ultimate/eden-connect/last-host.txt";
    crate::last_session::load(Path::new(LAST), entry_exists(new)?, || {
        Ok(entry_exists(old)?.then(|| Path::new(old.to_str().unwrap())))
    })
}

fn remember(update: impl FnOnce(&mut crate::last_session::LastSession)) {
    if let Ok(mut last) = last_session() {
        update(&mut last);
        let _ = fs::write(LAST, last.encode());
    }
}

fn in_network()->bool {
    let state=game::actions::state(game::visit());
    state==crate::ldn::State::Connected as u32 || state==crate::ldn::State::Created as u32
}
/// The room socket the readiness waiter may watch: a joined room whose transport reads it on
/// every pass. Anything else: none (-1).
#[inline(never)]
fn room_fd(session: &mut Option<Session>) -> i32 {
    let Some(room) = session else { return -1 };
    if matches!(room, Session::OfficialEntry { .. } | Session::AccountVisit { .. }) || !matches!(room.state(), State::Joined(_)) { return -1; }
    let socket = room.socket();
    if socket.2.is_some() || matches!(socket.4, p2p::Gate::Rendezvous) { return -1; }
    socket.0.fd()
}
fn udp_received() -> u64 { UDP_RECEIVED.load(Relaxed) }
extern "C" fn worker(_: *mut libc::c_void) {
    heap::identify_worker();

    let nick = format!("Switch{:08x}", unsafe { nn::os::GetSystemTick() } as u32);
    let mut session: Option<Session> = None;
    let incoming=INCOMING.get_or_init(crate::incoming::Incoming::default);
    let (writer, mut outbound) = crate::outbox::channel();
    let mut actions=game::actions::prepare();
    let mut native_exit=crate::local_mode::NativeExit::default();
    let mut retired: Option<Box<Retired>> = None;
    // 0.3.4: a room whose lobby was lost, while the player passes the main menu.
    let mut kept: Option<Box<parked::Kept>> = None;
    let mut lobby = crate::kept_room::Lobby::default();
    // Before the hook can see the outbox: the hook wakes the worker through it.
    let (wake, watching) = crate::wake::horizon::install(udp_received);
    if OUTBOX.set(writer).is_err() { return; }
    if let Err(reason) = shared_game_hooks() { event(reason); if reason != "unavailable: guard" { return; } }
    heap::arm();
    let (other, peak)=heap::reading();
    let image = match main_image::main_image() {
        (text, Some(b)) => format!("main_image=text:{text:#x},bss:{:#x}-{:#x},end:{:#x}", b.bss_start, b.bss_end, b.end),
        (text, None) => format!("main_image=text:{text:#x},refused"),
    };
    event(&format!("smash-switch-connect/{} result=installed rev={} {image} heap_allocations={other} rust_heap_peak_bytes={peak}",env!("CARGO_PKG_VERSION"),env!("EDEN_CONNECT_REV")));
    {
        use crate::thread_cores::{line, placed, WAITER, WORKER};
        event(&line("worker", placed(WORKER)));
        if watching { event(&line("waiter", placed(WAITER))); }
    }
    // Ruling 1366: Smash's busiest 1.071 s window, both directions, of one routed pair and of a
    // join tunnel per other member (measured on core 207511a, a room of eight at 64/s).
    crate::p2p::peaks::set(87_456, 26_238);
    // Before any account store is used: where SSC runs decides whether a store may use SSC's own id.
    quickplay::publish_store_host();
    let mut new_host=false;
    let mut attempt: Option<Box<p2p::Attempt>> = None;
    let mut keys = p2p::Keys::new();
    let mut resolver = public_address::Resolver::default();
    let mut bootstrap = p2p::Resolver::default();
    let mut routing = Routing::default();
    let mut editor = editor::Editor::new();
    let mut epoch = 0u32;
    let mut scratch = vec![0; crate::proxy::MAX_UDP];
    let mut encoded = vec![0; crate::proxy::MAX_UDP + 40];
    let mut seen = MARKS.cursor();
    let mut ingress=crate::incoming::Producer::default();
    let mut counts = [0u64;2];
    let mut losses = [0u64;4];
    // `losses[1]` by cause: no tagged socket, unreadable route, port, not addressed to this seat, frame decode.
    let mut rejects = [0u64;5];
    let mut ldn_received = 0u64;
    let mut room_log = event_log::RoomLog::default();
    let mut rating_seen = 0u64;
    let mut report_at=Instant::now();
    let mut idle_report=None;
    let mut previous_pass = mode_provider::now_ms();
    let mut mode_provider=mode_provider::Provider::default();
    if !watching { event("room wake waiter not started"); }
    // A pass woken by an event serves only the room socket and the outbox; the full pass
    // keeps its period. Any `continue` makes the next pass a full one.
    let mut light_next = false;
    let mut volunteer = VolunteerState::default();
    let mut next_full = Instant::now();
    let mut not_before = None;
    loop {
        // The floor follows what woke the pass, not its kind: an event pass made full by a
        // lost scene still counts against the 500 us floor.
        let by_event = std::mem::take(&mut light_next);
        let full = !by_event || !local_scene::active();
        not_before = crate::wake::event_floor(not_before, by_event, Instant::now());
        wake.begin();
        if full {
        mode_provider.service();
        // 0.3.2 volunteering (Ruling 1283): the setting, the screens and the same-pass stop.
        volunteer_turn(&mut volunteer, &mut session, attempt.is_some(), &mut bootstrap, &mut routing);
        // Include a suspend across the transition from the live to the retired room.
        let last = std::mem::replace(&mut previous_pass, mode_provider::now_ms());
        // As the last pass left them: a room that ended there writes its routing snapshot now.
        routing_end(&mut routing, session.is_some() || attempt.is_some() || retired.is_some() || kept.is_some());
        if session.is_some() && !local_scene::active() {
            crate::p2p::cancel::CANCEL.disarm();
            // A room whose lobby was lost waits for the next visit. A creator's room whose
            // hand-over runs is kept for it; every other room ends.
            if !parked::keep(&mut kept, last, &mut session, &mut attempt) {
            if !retire(&mut retired, last, &mut session, &mut attempt) {
                end_attempt(&mut attempt, &mut session, &mut routing);
                session.take().unwrap().end_visit();
                socket_error_summary();
            }
            dispatch(Command::Leave,Profile::Eden,&mut session,&nick,&mut new_host,&mut attempt,&mut routing);
            }
        }
        // Back in Local Wireless: admitted below under a new epoch, as a room just joined.
        if parked::turn(&mut kept, &nick, &mut bootstrap, &mut routing, &mut keys, &mut session, &mut attempt) { new_host = true; }
        retired_turn(&mut retired, session.is_some() || attempt.is_some() || editor::command_pending(), &mut routing);
        // A guest's search has no room yet: it ends with its visit.
        if session.is_none() && attempt.as_ref().is_some_and(|search| !local_scene::MODE.permits(Some(search.visit()))) {
            editor::release_native();
            dispatch(Command::Leave,Profile::Eden,&mut session,&nick,&mut new_host,&mut attempt,&mut routing);
        }
        editor.service(&mut scratch, |cmd,profile| dispatch(cmd,profile,&mut session,&nick,&mut new_host,&mut attempt,&mut routing));
        // Take exports (take.rs, Ruling 1328): what the Bridge's take verbs may see, then what they posted, through
        // this worker's own dispatch.
        let facts = take_facts(&mut session, &attempt, editor.forwarding());
        crate::take::CONTEXT.publish(&facts);
        if let Some(op) = crate::take::MAILBOX.take() {
            let search = matches!(op, crate::take::Op::Leave) && facts.room == crate::take::Room::CodeSearch;
            take_op(op, &facts, |cmd| dispatch(cmd,Profile::Eden,&mut session,&nick,&mut new_host,&mut attempt,&mut routing));
            // It ended a search, whose parent may still be held: that one goes back to the panel.
            if search && attempt.is_none() { editor::refuse_native(); }
        }
        }
        // Refill only a socket already owned by ENet at the start of the pass.
        // A guest handing off below has already given the adapter this pass's reads.
        match &mut session {
            Some(Session::Guest(client, _)) => client.socket_mut().5.refill(),
            Some(Session::Host(server, _)) => server.socket_mut().5.refill(),
            _ => (),
        }
        // 0.3.2 outside admission: a guest whose room connection runs through a volunteer
        // keeps that route's lease, on every full pass's refresh opportunity (Ruling 1289 C3).
        if full { if let Some(Session::Guest(client, _)) = &mut session { renew_lease(client); seat_path_turn(client); } }
        // A room by code: the search runs on this worker until it ends or hands the socket on.
        let p2p_failure = if full && kept.is_none() { search_room(&mut attempt, &mut session, &nick, &mut bootstrap, &mut routing, &mut keys) } else { None };
        if full {
        flush_socket_errors();
        if let Some(line) = title_version::noted() { event(line); }
        if let Some(line) = quickplay::rating_write_line(&mut rating_seen) { event(&line); }
        if let Some(line) = quickplay::birthday_line() { event(line); }
        if let Some(line) = quickplay::selection_line() { event(line); }
        if session.is_none(){
            room_log.close(mode_provider::now_ms(),event);
            game::actions::discard_idle(&mut actions);
            let visit=game::visit();
            if idle_report.is_none_or(|(previous,at)|previous!=visit || Instant::now()>=at) {
                let sent=UDP_SENT.load(Relaxed);
                let received=UDP_RECEIVED.load(Relaxed);
                log_only(&format!("transport_idle virtual_visit={} udp_sent_total={sent} udp_received_total={received}",visit!=0));
                idle_report=Some((visit,Instant::now()+Duration::from_secs(10)));
            }
        } else {idle_report=None;}
        if let Some(Session::OfficialEntry {region, code, stage}) = session.as_mut() {
            if let Some(next_id) = epoch.checked_add(1).and_then(NonZeroU32::new) {
                local_scene::reserve_account(next_id);
                match editor.trial.prepare_region(*region, code, stage) {
                    Ok(Some(room)) => { session = Some(Session::Private(room)); new_host = true; }
                    Ok(None) => { std::thread::sleep(Duration::from_millis(5)); continue; }
                    Err(reason) => { editor.trial.leave_region(); room_error(reason); local_scene::clear(); session=None; socket_error_summary(); }
                }
            } else { room_error("generation_exhausted"); local_scene::clear(); session=None; }
        }
        }
        let mut recovery_turn = false;
        if let Some(c) = &mut session {
            let prev = if std::mem::take(&mut new_host) { State::Connecting } else { c.state() };
            if !matches!(prev, State::Joined(_)) {
                counts = [0;2];
                LDN_SENT.store(0, Relaxed);
                ldn_received = 0;
            }
            let by_code=c.by_code();
            let mut failure=p2p_failure;
            // The peer is verified and the room has not admitted this guest yet: B still ends it.
            let returning = matches!(c, Session::Guest(client, _) if client.returning_address().is_some());
            let held_guest = !returning && by_code && !matches!(prev, State::Joined(_)) && matches!(c, Session::Guest(..));
            let mut cancelled = held_guest && crate::p2p::cancel::CANCEL.requested();
            if cancelled { failure = Some("p2p_cancelled"); }
            else if returning && (ADMISSION.epoch()!=epoch || ADMISSION.assigned().is_none()) { failure=Some("control_error"); }
            else if let Err(e)=if full {game::service(c,&mut actions,&mut native_exit)} else {Ok(())} {failure=Some(e);}
            if matches!(prev,State::Joined(_)) && ADMISSION.epoch()==0{failure=Some("control_error");}
            let private=matches!(c,Session::Private(_));
            let hosting=matches!(c,Session::Host(..));
            let profile=match c { Session::OfficialEntry { .. }=>unreachable!(),Session::AccountVisit { .. }=>Profile::Eden,Session::Private(_)=>Profile::OpenSmash,Session::Guest(client,_)=>client.profile, Session::Host(server,_)=>server.profile };
            let generation=||BOOK.tag().map_or(0,|t|t.generation);
            let mut receive=|wire:&[u8], out:&mut [u8]| {
                if private || wire[0] == 5 {
                    counts[1] = counts[1].saturating_add(1);
                    let Some(net)=game::network() else{losses[0]+=1;return None;};
                    let Some(tag)=BOOK.tag().filter(|t|t.session==u64::from(epoch)) else{losses[1]+=1;rejects[0]+=1;return None;};
                    let Some((route,frame))=(if private{crate::relay::read_data(wire)}else{crate::proxy::Route::read_for(profile,wire)}) else{losses[1]+=1;rejects[1]+=1;return None;};
                    let options=BOOK.options(tag).unwrap_or(0);
                    if options as u16!=route.to.port() || options as u16==0{losses[1]+=1;rejects[2]+=1;return None;}
                    // A hosted room hands its own game only what its routing chose for it, and a
                    // broadcast address reaches a seat without the flag too.
                    let (mine,to)=(ADMISSION.assigned(),route.to.ip().octets());
                    let named=mine==Some(to) || hosting || to==[255;4] || mine.is_some_and(|ip|model::directed_broadcast(ip,to,private));
                    if (route.broadcast && options&crate::socket_book::BROADCAST==0)
                        || (!route.broadcast && !named){losses[1]+=1;rejects[3]+=1;return None;}
                    // A sender the game's network record does not list is admitted and counted, not
                    // dropped: the room or relay delivered it.
                    if !crate::datagram::active_node(&net,*route.from.ip()){crate::net_state::widened(crate::net_state::Wide::Node);}
                    let data=if private{frame}else{let Some(n)=crate::proxy::decode_frame(frame,&mut scratch) else{losses[1]+=1;rejects[4]+=1;return None;}; &scratch[..n]};
                    if ingress.deliver(incoming,tag.generation,route.from,data){
                        MARKS.mark(epoch.into(),Verb::ProxyDelivered);
                    }else{losses[2]+=1;MARKS.mark(epoch.into(),Verb::IngressFull);}
                    None
                } else {
                    ldn_received+=1;
                    game::receive(wire, out)
                }
            };
            if crate::closing::normal_service(failure,CONTROL_FAILED.load(Relaxed)) {
                match c {
                Session::OfficialEntry { .. }|Session::AccountVisit { .. }=>(),
                Session::Private(p) => {
                    let now = p.now();
                    let renewal = p.room.region().map_or(Ok(()), |c| editor.trial.maintain(c, now));
                    if let Err(e) = renewal.and_then(|_| p.tick(&mut encoded, |w| {receive(w, &mut []);})){
                        failure = Some(e);
                    }
                }
                Session::Guest(client,to)=>{
                    client.tick_room(normal_io, receive);
                    // 0.3.2 admission: a room connection through a carrier tells the core of its Join once.
                    if matches!(client.state, State::Joined(_)) {
                        if let Some(tunnel) = client.socket_mut().6.as_deref_mut() { tunnel.joined(mode_provider::now_ms()); }
                    }
                    // R1265 D: the guest's tunnel counts, one line when due.
                    if let Some(line) = client.socket_mut().6.as_deref_mut().and_then(crate::p2p::tunnel::GuestTunnel::trace) { event(&line); }
                    let ending = match client.state { State::End(reason) => Some(reason), _ => None };
                    let permitted = local_scene::MODE.permits(Some(client.socket_mut().1));
                    // As for the host below: the next pass runs end_visit.
                    if crate::closing::guest_visit_ended(ending, permitted, CONTROL_FAILED.load(Relaxed)) { continue; }
                }
                Session::Host(server,_)=>if let Err(error) = {
                    // No challenges to followers while the old report owns the
                    // socket. Their replies would reach the old client and be lost.
                    if matches!(server.socket_mut().4, p2p::Gate::Rendezvous) {
                        Ok(())
                    } else {
                        // The seats of a room by code are its search's; any other room has none.
                        let mut none = ();
                        let seats: &mut dyn crate::server::Seats<SocketAddrV4> = match attempt.as_deref_mut() { Some(search) => search, None => &mut none };
                        let served = server.tick(normal_io, receive, game::lost, seats);
                        // Ruling 1250 Goal A: what the server's hooks made for the creator's links.
                        if let Some(search) = attempt.as_deref_mut() { search.own_flush(server); }
                        if let Some(search) = attempt.as_deref_mut().filter(|_| full) { room_turn(search, server); }
                        served
                    }
                } {
                    let permitted = local_scene::MODE.permits(Some(server.socket_mut().1));
                    if crate::closing::host_visit_ended(&error, permitted, CONTROL_FAILED.load(Relaxed)) {
                        // The next pass runs end_visit before accepting another command.
                        continue;
                    }
                    failure = Some("socket_error");
                },
            }
            handed_over(c, &nick, &mut attempt);
            }
            // Stamp the completed room turn before the later metrics and SD log. Emit on the
            // existing success paths, after cancellation and native admission checks.
            let room_at = if by_code { mode_provider::now_ms() } else { 0 };
            if CONTROL_FAILED.load(Relaxed){failure=Some("control_error");}
            // A B edge can arrive *inside* the tick that receives admission. Consume it
            // before any joined-state action, or close sampling and let admission proceed.
            if held_guest && (failure.is_some() || matches!(c.state(), State::Joined(_) | State::End(_))) {
                cancelled |= crate::p2p::cancel::CANCEL.finish();
                if cancelled {
                    crate::p2p::state::P2P.ended(crate::p2p::state::End::Cancelled);
                    cancelled_line();
                    failure = Some("p2p_cancelled");
                }
            }
            // Never borrow an admission or return pass. A full outbound batch
            // leaves the next gameplay packet ahead of any recovery probe.
            let (mut spare_sends, mut flush) = (true, false);
            recovery_turn = by_code && !returning && matches!(prev, State::Joined(_)) && matches!(c, Session::Guest(..));
            if crate::closing::normal_service(failure,CONTROL_FAILED.load(Relaxed)) && matches!(c.state(), State::Joined(_)) && in_network()
            {
                let before = counts[0];
                let mut full_batch = true;
                let mut taken = 0;
                for _ in 0..32 {
                    let Some(next) = outbound.next_unless(epoch.into(),generation(),
                        |route| matches!(c, Session::Guest(client, _) if client.links.as_ref().is_some_and(|links| links.holds(route))),
                        |r,p|if private{crate::relay::data(r,p,&mut encoded)}else{r.encode_for(profile,p,&mut encoded)}) else { full_batch = false; break };
                    taken += 1;
                    let Some(n) = next else {losses[3]+=1;continue};
                    if let Session::Private(p) = c { encoded[2] = p.room.version(); }
                    // Ruling 1250 Goal A: the creator's own links first, in this same batch.
                    let own = match (&mut *c, attempt.as_deref_mut()) {
                        (Session::Host(server, _), Some(search)) => search.own_route(server, &encoded[..n]),
                        _ => None,
                    };
                    let queued = match own { Some(queued) => queued, None => c.send_room(&encoded[..n]) };
                    if queued { counts[0] = counts[0].saturating_add(1); }
                    MARKS.mark(epoch.into(), if queued { Verb::ProxyQueued } else { Verb::ProxyQueueFailed });
                    if !queued {
                        failure=Some("send_failed");
                        break;
                    }
                }
                flush = failure.is_none() && counts[0] != before;
                recovery_turn &= !full_batch;
                spare_sends = !full_batch;
                // The batch bound left frames queued: the next pass comes after the floor.
                if taken == 32 { wake.more(); }
            }
            if let (Session::Host(server, _), Some(search)) = (&mut *c, attempt.as_deref_mut()) {
                let spare = spare_sends && failure.is_none() && normal_io() && local_scene::MODE.permits(Some(server.socket_mut().1));
                flush |= server.chair_turn(spare, search);
            }
            if flush { c.flush(); }
            let (peak,reliable_declined)=c.backlog();
            if (full && Instant::now()>=report_at) || failure.is_some(){
                report_at=Instant::now()+Duration::from_secs(10);
                let (allocations,heap_peak)=heap::reading();
                if let Session::Host(server,_) = c {
                    let d=&server.delivery;
                    log_only(&format!("host_delivery failures={} partial={} expired={} rejected={}", d.failures,d.partial,d.expired,d.rejected));
                }
                let invalid=game::invalid_records();let retired=game::actions::purged();let pool_declined=OUTBOX.get().unwrap().refused.load(std::sync::atomic::Ordering::Relaxed);let publication_retries=ADMISSION.exhausted.load(std::sync::atomic::Ordering::Relaxed);
                log_only(&format!("metrics rust_heap_peak_bytes={heap_peak} heap_allocations={allocations} reliable_peak_charge={peak} reliable_declined={reliable_declined} pre_network={} rejected={} ingress_full={} outbound_stale={} ingress_purged={} invalid_ldn={invalid} outbox_declined={pool_declined} retired_actions={retired} publication_exhausted={publication_retries}",losses[0],losses[1],losses[2],losses[3],ingress.purged));
            }
            if failure.is_some() {event(&format!("room_failure reliable_peak_charge={peak} reliable_declined={reliable_declined}"));}
            let state=failure.map_or_else(||c.state(),State::End);
            if state != prev {
                match state {
                    State::Joined(ip) if returning => {
                        if ADMISSION.assigned() != Some(ip.octets()) {
                            failure = Some("protocol_error");
                        } else if let Session::Guest(client, to) = c {
                            if client.socket_mut().4.seat(*to) { admitted_line(room_at, client.roster.members); }
                        }
                    }
                    State::Joined(ip) => {
                        if let Some(id) = epoch.checked_add(1).and_then(NonZeroU32::new) {
                            epoch = id.get();
                            game::admit(id, ip.octets(), Notice::new(id));
                            if ADMISSION.admit(id, ip.octets(), private) {
                                game::activate(id);
                                editor::release_native();
                                match c {
                                    Session::OfficialEntry { .. }=>unreachable!(),
                                    Session::AccountVisit {file, pando} => if *pando { https_probe::pando_account().start() } else { editor.trial.start(false, *file) },
                                    Session::Private(p)=>{
                                        if p.room.region().is_some(){event("official relay admitted");}
                                        else if let Some(to)=p.room.server(){remember(|last|last.private_join=Some(to));event("private relay joined");}
                                        else{remember(|last|last.private_port=p.port);log_only("private relay hosting");}
                                    }
                                    Session::Guest(client,to)=>{
                                        log_only(&format!("joined members={}",client.roster.members));
                                        // The peer of a room by code is never written to the card.
                                        if by_code { if client.socket_mut().4.seat(*to) { admitted_line(room_at, client.roster.members); } }
                                        else { remember(|last| {last.join = Some(*to);last.join_profile=profile;}); }
                                    }
                                    Session::Host(server,port)=>{
                                        if !by_code {
                                            server.socket_mut().3 = public_address::Probe::new();
                                            remember(|last| {last.host_port = *port;last.host_profile=profile;last.host_seats=server.seats();});
                                        }
                                        log_only("hosting members=1");
                                    }
                                }
                            } else {
                                event("admission_publication_failed");
                                failure=Some("admission_publication_failed");
                            }
                        } else {
                            failure=Some("generation_exhausted");
                        }
                    }
                    // A room by code has no password: a seat proof its host did not accept
                    // reads as the join that could not be verified.
                    State::End("wrong_password") if by_code => room_error(crate::p2p::state::End::Unverified.token()),
                    State::End(reason @ ("room_closed" | "disconnected")) if by_code && matches!(prev, State::Joined(_)) && matches!(c, Session::Guest(..)) => {
                        game::closed_station(epoch);
                        room_error(reason);
                    }
                    State::End(reason) => room_error(reason),
                    _ => (),
                }
            }
            // The room's record on the card: counts and classes only.
            if matches!(prev,State::Joined(_)) || matches!(state,State::Joined(_)) {
                let mut room=event_log::RoomCounts {
                    role:"relay", epoch,
                    kinds:[counts[0],counts[1],LDN_SENT.load(Relaxed),ldn_received],
                    loss:[losses[0],rejects[0],rejects[1],rejects[2],rejects[3],rejects[4],losses[2],losses[3]],
                    ..Default::default()
                };
                match &mut *c {
                    Session::OfficialEntry { .. }|Session::AccountVisit { .. }=>room.role="account",
                    Session::Private(p)=>room.members=p.room.members(),
                    Session::Guest(client,_)=>{room.role="guest";room.members=client.roster.members;room.end_code=client.end_code;}
                    Session::Host(server,_)=>{
                        room.role="host";room.members=server.member_count() as u32;
                        let d=&mut server.delivery;
                        room.host=[d.failures,d.partial,d.expired,d.rejected,d.subnet_broadcast,d.limited_broadcast,d.unknown_dst,d.spoofed];
                        room.left=d.left;room.left_code=d.left_code;room.refused=d.refused;room.refusal=d.refusal;room.turned=d.turned;
                        // The first datagrams of this room that were not plainly routed, one line each.
                        for note in d.notes.drain(..) { event(&note.line()); }
                    }
                }
                room_log.service(&room,mode_provider::now_ms(),event);
            }
            if !local_scene::active() { continue; }
            if full && failure.is_none() && matches!(state,State::Joined(_)) {
                let status = match c {
                    Session::OfficialEntry { .. }=>unreachable!(),
                    Session::AccountVisit {pando, ..} => Status::Account(if *pando { https_probe::pando_account().message() } else { editor.trial.message() }),
                    Session::Private(p)=>if let Some(connection)=p.room.region() {
                        Status::Regional(connection.server_name(),connection.members())
                    } else { match p.room.server(){
                        Some(to)=>Status::Connected(to,model::Occupancy { members:p.room.members(), capacity:8 },profile),
                        None=>Status::Hosting(public_address::Address::Pending,p.port,model::Occupancy { members:p.room.members(), capacity:8 },profile)
                    } },
                    Session::Guest(client,_) if by_code => guest_status(client),
                    Session::Guest(client,to) => Status::Connected(*to,client.roster,profile),
                    Session::Host(server,_) if by_code => {
                        seat_members(server, room_at);
                        host_status(attempt.as_deref_mut(), server.occupancy())
                    }
                    Session::Host(server,port) => {
                        let occupancy = server.occupancy();
                        let socket = server.socket_mut();
                        resolver.service(socket, epoch, occupancy.members == 1 && !in_network());
                        let address = socket.3.as_ref().map_or(public_address::Address::Unavailable, |p| p.address);
                        Status::Hosting(address,*port,occupancy,profile)
                    }
                };
                if let Some(fixed) = room_status::store(status) {
                    if by_code && hosting { if let Some(search) = attempt.as_mut() { search.line_stored(); } }
                    log_status(&fixed);
                    room_status::relaying_event(status);
                }
            }
            if let Some(reason)=failure { editor::refuse_native(); room_status::publish(Status::Failed(reason)); }
            if failure.is_some() || matches!(state, State::End(_)) {
                let pending_destroy = matches!(c, Session::Host(server, _) if server.has_unsent_destroy());
                let closed = pending_destroy && close_creator(c);
                game::actions::terminate();
                game::retire();
                if !closed { c.leave(); }
                if p2p_failure.is_none() && !cancelled { end_attempt(&mut attempt, &mut session, &mut routing); }
                session = None;
                local_scene::clear();
                socket_error_summary();
            }
        }
        // The attempt is over and its sockets are closed: only now does the parent leave.
        if session.is_none() && attempt.is_none() && editor.turn_back() { event("room entry ended back=panel"); }
        if full {
        let official = matches!(&session, Some(Session::Private(p)) if p.room.is_official());
        // The epoch is the last admitted room's until the next room is admitted, so a room
        // that is not in yet must not be asked with it.
        let admitted = session.as_ref().is_some_and(|room| matches!(room.state(), State::Joined(_)));
        if let Some(kept) = native_leave(&mut native_exit, &lobby, &mut session, &mut attempt, admitted, epoch.into(), official) {
            dispatch(Command::Leave,Profile::Eden,&mut session,&nick,&mut new_host,&mut attempt,&mut routing);
            // What the hand-over came to stays in the line of a creator whose leaving waited on it.
            if let Some(notice) = kept { room_status::publish(Status::Handed(notice)); }
        }
        parked::arm(&mut lobby, &mut session, &attempt);
        MARKS.drain(&mut seen, |_, verb, value| {
            let observed = verb.observation(value);
            let (other, peak) = heap::reading();
            let (reliable_peak_charge,reliable_declined)=session.as_ref().map_or((0,0),Session::backlog);
            log_only(&format!("station reliable_peak_charge={reliable_peak_charge} reliable_declined={reliable_declined} observed={observed} proxy_tx_queued={} proxy_rx={} heap_allocations={other} rust_heap_peak_bytes={peak}",counts[0],counts[1]));
            event_log::append(&format!("ldn first {observed}"));
        });
        }
        // A pass that stopped reading the room socket with datagrams still queued comes back
        // after the shortest wait instead of its usual period: the worker still yields the
        // core, and the queue is not left to fill.
        let behind = session.as_mut().is_some_and(Session::behind);
        // GuestLinks::service runs inside tick_room, before the gameplay drain.
        // Poll the same socket only if the room survived the native Leave check.
        // Only a full pass probes, so recovery keeps the cadence of the sleep the wait replaced.
        if let Some(Session::Guest(client, _)) = session.as_mut() {
            // Forward only after this pass's own inputs, sends, hand-over and
            // Leave. A spent batch or socket backlog gets the next turn first.
            let spare = recovery_turn && !behind && normal_io() && local_scene::MODE.permits(Some(client.socket_mut().1));
            if spare { client.forward_transit(); }
            client.recover(full && spare && normal_io());
        }
        wake.rx.finished(room_fd(&mut session), full);
        // Without an event this waits exactly as long as the sleep it replaces.
        let period = Duration::from_millis(crate::wake::period_ms(behind, session.is_some() || attempt.is_some() || kept.is_some(), editor.forwarding()));
        let now = Instant::now();
        if full { next_full = now + period; } else if behind { next_full = next_full.min(now + period); }
        light_next = wake.wait(next_full, not_before) == crate::wake::Woken::Event;
    }
}

const STACK_BYTES: usize = 131072;
/// Filled into the worker stack before the thread starts. The lowest byte that no longer holds
/// it is the worker's deepest stack use, read from guest memory (docs: STACK-AUDIT).
const STACK_PAINT: u8 = 0xA5;
#[repr(align(4096))]
struct Stack(UnsafeCell<[u8; STACK_BYTES]>);
// The static stack and thread object are assigned once at installation.
unsafe impl Sync for Stack {}
static STACK: Stack = Stack(UnsafeCell::new([0; STACK_BYTES]));
static mut THREAD: MaybeUninit<nn::os::ThreadType> = MaybeUninit::uninit();
#[skyline::main(name = "smash-switch-connect")]
pub fn main() {
    install();
}
fn supported_install() -> Result<(), &'static str> {
    let mut v = nn::oe::DisplayVersion { name: [0; 16] };
    unsafe { nn::oe::GetDisplayVersion(&mut v) };
    if v.name.split(|&ch| ch == 0).next() != Some(model::SUPPORTED_VERSION.as_bytes()) {
        return Err("result=unsupported_version");
    }
    let old = c"sd:/atmosphere/contents/01006A800016E000/romfs/skyline/plugins/libssbu_eden_connect.nro";
    match entry_exists(old) {
        Ok(false) => Ok(()),
        Ok(true) => Err("Remove libssbu_eden_connect.nro before starting Smash Switch Connect"),
        Err(_) => Err("Legacy NRO check failed"),
    }
}

static GAME_HOOKS: std::sync::OnceLock<Result<(), &'static str>> = std::sync::OnceLock::new();

fn shared_game_hooks() -> Result<(), &'static str> {
    // restriction: NATIVE-GUARD
    GAME_HOOKS.get().copied().unwrap_or(Err("Shared game hooks unavailable"))
}

fn install() {
    let _ = fs::create_dir_all(DIR);
    let boot = quickplay::boot();
    if let Err(message) = supported_install() {
        event(message);
        if boot != crate::relay::quickplay::profile::Boot::Ordinary {
            // restriction: INTERNAL-ONLINE
            std::process::exit(1);
        }
        return;
    }
    // restriction: NATIVE-GUARD
    game::warm();
    let _ = GAME_HOOKS.get_or_init(game::install);
    quickplay::install(boot);
    if !local_scene::install() { event("local wireless scene guard unavailable"); }
    // restriction: NATIVE-GUARD
    if dashboard_asset::register().is_some() { dashboard::install(); } else { event("dashboard resource service unavailable"); }
    // restriction: NATIVE-GUARD
    if !title_version::install() { event("title version line not installed"); }
    unsafe {
        let t = (&raw mut THREAD).cast::<nn::os::ThreadType>();
        let p = nn::os::GetThreadPriority(nn::os::GetCurrentThread());
        // No thread uses the stack yet: install runs once, before the worker exists.
        STACK.0.get().cast::<u8>().write_bytes(STACK_PAINT, STACK_BYTES);
        if nn::os::CreateThread(
            t,
            worker,
            std::ptr::null_mut(),
            STACK.0.get().cast(),
            STACK_BYTES,
            p,
        ) != 0
        {
            event("result=thread_error");
            return;
        }
        nn::os::SetThreadNamePointer(t, c"smash-switch-connect".as_ptr().cast());
        // Off core 0 when idle cores allow; priority unchanged (see thread_cores).
        crate::thread_cores::store(crate::thread_cores::WORKER, crate::thread_cores::apply(t));
        nn::os::StartThread(t);
    }
}
