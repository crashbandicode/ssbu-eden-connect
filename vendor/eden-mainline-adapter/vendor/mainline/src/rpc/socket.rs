//! UDP socket layer managing incoming/outgoing requests and responses.

mod inflight_requests;
#[cfg(feature = "eden")]
mod limits;

#[cfg(feature = "eden")]
use std::collections::VecDeque;
use crate::common::{ErrorSpecific, Message, MessageType, RequestSpecific, ResponseSpecific};
use inflight_requests::InflightRequests;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};
use tracing::{debug, trace, warn};

use super::config::Config;
#[cfg(feature = "eden")]
use super::eden::{discovery_shape, outbound_room_shape, room_packet_shape, room_update_shape, DatagramSocket, EdenPacket, EdenReply};

const VERSION: [u8; 4] = [82, 83, 0, 5]; // "RS" version 05
const MTU: usize = 2048;

pub const DEFAULT_PORT: u16 = 6881;
/// Default request timeout before abandoning an inflight request to a non-responding node.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(2000); // 2 seconds

pub const READ_TIMEOUT: Duration = Duration::from_millis(50);

/// Cleanup interval for expired inflight requests to avoid overhead on every recv
const INFLIGHT_CLEANUP_INTERVAL: Duration = Duration::from_millis(200);

/// A UdpSocket wrapper that formats and correlates DHT requests and responses.
#[derive(Debug)]
pub struct KrpcSocket {
    next_tid: u32,
    socket: Transport,
    pub(crate) server_mode: bool,
    inflight_requests: InflightRequests,
    last_cleanup: Instant,
    local_addr: SocketAddrV4,
    #[cfg(feature = "eden")]
    eden: bool,
    #[cfg(feature = "eden")]
    eden_lan: bool,
    #[cfg(feature = "eden")]
    eden_packet: Option<EdenPacket>,
    #[cfg(feature = "eden")]
    eden_krpc_window: VecDeque<(Instant, std::net::Ipv4Addr)>,
    #[cfg(feature = "eden")]
    eden_limits: limits::Limits,
    /// Ports for questions that must not show this one (native transport; a caller keeps its own).
    #[cfg(feature = "eden")]
    aside: super::eden::AsidePorts,
    #[cfg(feature = "eden")]
    received_datagram: bool,
    #[cfg(feature = "eden")]
    eden_visit_order: u64,
    #[cfg(feature = "eden")]
    eden_outside: Vec<crate::Id>,
    #[cfg(feature = "eden")]
    eden_room_searches: Vec<crate::Id>,
    /// Ruling 1407: a worker with no room (a volunteer) learns its address from its outside replies too.
    eden_outside_votes: bool,
}

// Keep DHT referrals on public unicast even when LAN discovery is enabled.
// Loopback is confined to an explicitly loopback-bound offline transport.
#[cfg(feature = "eden")]
const EDEN_KRPC_PER_SECOND: usize = 256;
#[cfg(feature = "eden")]
const EDEN_KRPC_PER_IP_SECOND: usize = 4;

#[cfg(feature = "eden")]
fn eden_destination(to: SocketAddrV4, offline: bool, private_lan: bool) -> bool {
    let ip = to.ip();
    let [a, b, c, _] = ip.octets();
    if to.port() == 0 {
        return false;
    }
    if offline || ip.is_loopback() {
        return offline && ip.is_loopback();
    }
    if ip.is_private() || (a == 100 && (64..128).contains(&b)) {
        return private_lan;
    }
    a != 0 && a < 224 && !ip.is_link_local() && !ip.is_documentation()
        && !(a == 192 && b == 0 && c == 0)
        && !(a == 198 && (b == 18 || b == 19))
}

/// Windows reports a datagram of ours that died on the way as an error of the next read (WSAENETRESET), also to who
/// reads the socket after us. Here such datagrams are meant to die.
#[cfg(all(windows, feature = "eden"))]
fn ignore_expired_datagrams(socket: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            socket: usize, code: u32, input: *const u32, input_bytes: u32, output: *mut u8, output_bytes: u32,
            returned: *mut u32, overlapped: *mut u8, completion: *mut u8,
        ) -> i32;
    }
    const SIO_UDP_NETRESET: u32 = 0x9800_000F;
    let (off, mut returned) = (0u32, 0u32);
    // SAFETY: an open socket of ours, four readable bytes, no output and no overlapped call. A refusal changes nothing.
    unsafe {
        WSAIoctl(socket.as_raw_socket() as usize, SIO_UDP_NETRESET, &off, 4, std::ptr::null_mut(), 0, &mut returned,
            std::ptr::null_mut(), std::ptr::null_mut());
    }
}

#[derive(Debug)]
enum Transport {
    Native(UdpSocket),
    #[cfg(feature = "eden")]
    Caller(Box<dyn DatagramSocket>),
}

impl Transport {
    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> std::io::Result<()> {
        match self {
            Self::Native(socket) => {
                if socket.send_to(bytes, to)? != bytes.len() {
                    return Err(ErrorKind::WriteZero.into());
                }
                Ok(())
            }
            #[cfg(feature = "eden")]
            Self::Caller(socket) => socket.send_to(bytes, to),
        }
    }

    #[cfg(feature = "eden")]
    fn send_short(&mut self, bytes: &[u8], to: SocketAddrV4, hops: u32) -> std::io::Result<()> {
        match self {
            Self::Native(socket) => {
                let usual = socket.ttl()?;
                socket.set_ttl(hops)?;
                let sent = socket.send_to(bytes, to);
                socket.set_ttl(usual)?;
                sent.map(|_| ())
            }
            Self::Caller(socket) => socket.send_short(bytes, to, hops),
        }
    }

    /// Set, read back and set back: an operating system may refuse it, or only pretend.
    #[cfg(feature = "eden")]
    fn can_send_short(&mut self, hops: u32) -> bool {
        match self {
            Self::Native(socket) => {
                let Ok(usual) = socket.ttl() else { return false };
                let taken = socket.set_ttl(hops).is_ok() && socket.ttl().is_ok_and(|now| now == hops);
                #[cfg(windows)]
                if taken { ignore_expired_datagrams(socket); }
                socket.set_ttl(usual).is_ok() && taken
            }
            Self::Caller(socket) => socket.can_send_short(hops),
        }
    }

    fn recv_from(&mut self, bytes: &mut [u8]) -> std::io::Result<Option<(usize, SocketAddr)>> {
        match self {
            Self::Native(socket) => socket.recv_from(bytes).map(Some),
            #[cfg(feature = "eden")]
            Self::Caller(socket) => match socket.read_datagram(bytes)? {
                crate::DatagramRead::Packet(from, count) if count <= bytes.len() => {
                    Ok(Some((count, from.into())))
                }
                crate::DatagramRead::Packet(..) | crate::DatagramRead::Discarded => Ok(None),
                crate::DatagramRead::Empty => Err(ErrorKind::WouldBlock.into()),
            },
        }
    }
}

impl KrpcSocket {
    pub(crate) fn new(config: &Config) -> Result<Self, std::io::Error> {
        let port = config.port;
        let bind_addr = config.bind_address.unwrap_or(Ipv4Addr::UNSPECIFIED);

        let socket = if let Some(port) = port {
            UdpSocket::bind(SocketAddr::from((bind_addr, port)))?
        } else {
            match UdpSocket::bind(SocketAddr::from((bind_addr, DEFAULT_PORT))) {
                Ok(socket) => Ok(socket),
                Err(_) => UdpSocket::bind(SocketAddr::from((bind_addr, 0))),
            }?
        };

        let local_addr = match socket.local_addr()? {
            SocketAddr::V4(addr) => addr,
            SocketAddr::V6(_) => unimplemented!("KrpcSocket does not support Ipv6"),
        };

        socket.set_read_timeout(Some(READ_TIMEOUT))?;

        Ok(Self::with_transport(config, Transport::Native(socket), local_addr))
    }

    #[cfg(feature = "eden")]
    pub(super) fn with_datagram(
        config: &Config,
        socket: Box<dyn DatagramSocket>,
    ) -> std::io::Result<Self> {
        let local_addr = socket.local_addr()?;
        if local_addr.port() == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(Self::with_transport(config, Transport::Caller(socket), local_addr))
    }

    fn with_transport(config: &Config, socket: Transport, local_addr: SocketAddrV4) -> Self {
        Self {
            socket,
            next_tid: 0,
            server_mode: config.server_mode,
            inflight_requests: InflightRequests::new(config.request_timeout),
            last_cleanup: crate::eden_now(),
            local_addr,
            #[cfg(feature = "eden")]
            eden: false,
            #[cfg(feature = "eden")]
            eden_lan: false,
            #[cfg(feature = "eden")]
            eden_packet: None,
            #[cfg(feature = "eden")]
            eden_krpc_window: VecDeque::new(),
            #[cfg(feature = "eden")]
            eden_limits: limits::Limits::new(crate::eden_now()),
            #[cfg(feature = "eden")]
            aside: super::eden::AsidePorts::default(),
            #[cfg(feature = "eden")]
            received_datagram: false,
            #[cfg(feature = "eden")]
            eden_visit_order: 0,
            #[cfg(feature = "eden")]
            eden_outside: Vec::new(),
            #[cfg(feature = "eden")]
            eden_room_searches: Vec::new(),
            eden_outside_votes: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn server() -> Result<Self, std::io::Error> {
        Self::new(&Config {
            server_mode: true,
            bind_address: Some(Ipv4Addr::LOCALHOST),
            ..Default::default()
        })
    }

    #[cfg(test)]
    pub(crate) fn client() -> Result<Self, std::io::Error> {
        Self::new(&Config {
            bind_address: Some(Ipv4Addr::LOCALHOST),
            ..Default::default()
        })
    }

    #[cfg(all(feature = "eden", not(target_os = "switch")))]
    pub(super) fn handoff_native(
        &mut self, wrap: impl FnOnce(UdpSocket) -> Box<dyn DatagramSocket>,
    ) -> std::io::Result<UdpSocket> {
        let Transport::Native(socket) = &self.socket else {
            return Err(ErrorKind::InvalidInput.into());
        };
        let pushed = Transport::Caller(wrap(socket.try_clone()?));
        let Transport::Native(reader) = std::mem::replace(&mut self.socket, pushed) else {
            unreachable!("the native reader was checked before replacement");
        };
        Ok(reader)
    }

    #[cfg(all(feature = "eden", not(target_os = "switch")))]
    pub(super) fn into_native(self) -> Option<UdpSocket> {
        match self.socket {
            Transport::Native(socket) => Some(socket),
            Transport::Caller(_) => None,
        }
    }

    // === Getters ===

    /// Returns the address the server is listening to.
    #[inline]
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.local_addr
    }

    // === Public Methods ===

    /// Returns true if this message's transaction_id is still inflight
    pub fn inflight(&self, transaction_id: u32) -> bool {
        self.inflight_requests.contains(transaction_id)
    }

    #[cfg(feature = "eden-test-clock")]
    pub(super) fn fixture_request_time(&mut self, now: Instant) {
        self.inflight_requests.set_fixture_time(now);
    }

    /// Send a request to the given address and return the transaction_id
    pub fn request(&mut self, address: SocketAddrV4, request: RequestSpecific) -> u32 {
        let (tid, result) = self.try_request(address, request);
        if let Err(error) = result {
            debug!(?error, "Error sending request message");
        }
        tid
    }

    pub(super) fn try_request(
        &mut self,
        address: SocketAddrV4,
        request: RequestSpecific,
    ) -> (u32, std::io::Result<()>) {
        self.send_request(address, request, false)
    }

    #[cfg(feature = "eden")]
    pub(super) fn try_fast_get_peers(
        &mut self,
        address: SocketAddrV4,
        request: RequestSpecific,
    ) -> (u32, std::io::Result<()>) {
        self.send_request(address, request, true)
    }

    fn send_request(
        &mut self,
        address: SocketAddrV4,
        request: RequestSpecific,
        _fast: bool,
    ) -> (u32, std::io::Result<()>) {
        #[cfg(feature = "eden")]
        let target = match &request.request_type {
            crate::common::RequestTypeSpecific::GetPeers(args) => Some(args.info_hash),
            _ => None,
        };
        #[cfg(feature = "eden")]
        let outside = target.or_else(|| match &request.request_type {
            crate::common::RequestTypeSpecific::Put(put) => match &put.put_request_type {
                crate::common::PutRequestSpecific::AnnouncePeer(args) => Some(args.info_hash),
                _ => None,
            },
            _ => None,
        }).filter(|id| self.eden_outside.contains(id));
        let message = self.request_message(request);
        let tid = message.transaction_id;
        #[cfg(feature = "eden")]
        if self.eden && (self.inflight_requests.len() >= 256 ||
            self.inflight_requests.overlaps_fast_query(address, _fast)
            || (outside.is_some() && self.eden_outside_must_yield(address)))
        {
            return (tid, Err(std::io::Error::from(ErrorKind::WouldBlock)));
        }
        #[cfg(feature = "eden")]
        let kind = match target {
            None => limits::Kind::Announce,
            Some(target) if _fast || self.room_search(target) => limits::Kind::Room,
            Some(_) => limits::Kind::Search,
        };
        #[cfg(feature = "eden")]
        if self.eden {
            if self.inflight_requests.ran_out_at(&address) { self.cleanup(crate::eden_now()); }
            match self.eden_limits.check(*address.ip(), crate::eden_now(), kind) {
                Ok(()) => {}
                Err(limits::Refusal::Until(_)) => return (tid, Err(ErrorKind::WouldBlock.into())),
                Err(limits::Refusal::Silent) => return (tid, Err(ErrorKind::HostUnreachable.into())),
            }
        }

        let result = self.send(address, message);
        if result.is_ok() {
            self.inflight_requests.add(tid, address);
            #[cfg(feature = "eden")]
            if self.eden {
                self.eden_limits.sent(*address.ip(), crate::eden_now());
                if let Some(target) = target {
                    self.inflight_requests.mark_get_peers(tid, target, _fast);
                }
                if let Some(target) = outside {
                    self.inflight_requests.mark_outside(tid, target);
                } else if _fast {
                    // A lower-priority transaction must not hold this tuple
                    // until its timeout. Drop its late reply after the fast
                    // request has secured a real send, not on WouldBlock.
                    self.inflight_requests.retire_outside_at(address);
                }
            }
        }
        (tid, result.map_err(|error| match error {
            SendMessageError::IO(error) => error,
            SendMessageError::BencodeError(error) => std::io::Error::new(ErrorKind::InvalidData, error),
        }))
    }

    #[cfg(feature = "eden")]
    fn eden_outside_must_yield(&self, address: SocketAddrV4) -> bool {
        let now = crate::eden_now();
        let recent = self.eden_krpc_window.iter().rev()
            .take_while(|(sent, _)| now.saturating_duration_since(*sent) < Duration::from_secs(1));
        // Leave the shared scheduler a full ordinary destination turn
        // globally and its final per-destination slot within this window.
        self.inflight_requests.len() >= EDEN_KRPC_PER_SECOND - EDEN_KRPC_PER_IP_SECOND
            || recent.clone().count() >= EDEN_KRPC_PER_SECOND - EDEN_KRPC_PER_IP_SECOND
            || recent.filter(|(_, ip)| ip == address.ip()).count() >= EDEN_KRPC_PER_IP_SECOND - 1
    }

    #[cfg(feature = "eden")]
    pub(super) fn set_outside_votes(&mut self, enabled: bool) {
        self.eden_outside_votes = enabled;
    }

    pub(super) fn set_outside(&mut self, target: crate::Id, enabled: bool) {
        if enabled {
            if !self.eden_outside.contains(&target) {
                self.eden_outside.push(target);
            }
        } else {
            self.eden_outside.retain(|id| *id != target);
            self.inflight_requests.retire_outside(target);
        }
    }

    #[cfg(feature = "eden")]
    pub(super) fn enable_eden(&mut self, lan: bool) -> std::io::Result<()> {
        if let Transport::Native(socket) = &self.socket {
            socket.set_nonblocking(true)?;
            socket.set_broadcast(lan)?;
        }
        self.eden_lan = lan;
        self.eden = true;
        Ok(())
    }

    #[cfg(feature = "eden")]
    pub(super) fn next_eden_visit(&mut self) -> u64 {
        let order = self.eden_visit_order;
        self.eden_visit_order += 1;
        order
    }

    #[cfg(feature = "eden")]
    pub(super) fn eden_inflight_destination(&self, tid: u32) -> Option<SocketAddrV4> {
        self.inflight_requests.live(tid).map(|request| request.to)
    }

    #[cfg(feature = "eden")]
    pub(super) fn eden_token_probe(&self, tid: u32, target: crate::Id, now: Instant) -> Option<SocketAddrV4> {
        self.inflight_requests.live(tid).filter(|request| {
            request.get_peers_target == Some(target)
                && now.saturating_duration_since(request.sent_at) >= Duration::from_secs(1)
        }).map(|request| request.to)
    }

    #[cfg(feature = "eden")]
    pub(super) fn retire_eden_probe(&mut self, tid: u32, address: SocketAddrV4) {
        self.inflight_requests.remove(tid, &address);
    }

    #[cfg(feature = "eden")]
    pub(super) fn eden_rate_ready_at(&self, address: SocketAddrV4, now: Instant) -> Option<Instant> {
        let window = Duration::from_secs(1);
        let mut live = self.eden_krpc_window.iter()
            .skip_while(|(sent, _)| now.duration_since(*sent) >= window);
        if live.clone().count() >= EDEN_KRPC_PER_SECOND {
            live.next().map(|(sent, _)| *sent + window)
        } else {
            let mut destination = live.filter(|(_, ip)| *ip == *address.ip());
            destination.next().and_then(|(sent, _)| {
                (destination.count() + 1 >= EDEN_KRPC_PER_IP_SECOND).then_some(*sent + window)
            }).max(self.eden_limits.node_ready_at(*address.ip(), now))
        }
    }

    #[cfg(feature = "eden")]
    pub(super) fn set_room_searches(&mut self, targets: Vec<crate::Id>) { self.eden_room_searches = targets; }

    #[cfg(feature = "eden")]
    pub(super) fn room_search(&self, target: crate::Id) -> bool { self.eden_room_searches.contains(&target) }

    #[cfg(feature = "eden")]
    pub(super) fn minute_spent(&mut self) -> bool { self.eden_limits.minute_spent(crate::eden_now()) }

    #[cfg(feature = "eden")]
    pub(super) fn eden_global_limit(&mut self) -> bool {
        self.eden_limits.minute_spent(crate::eden_now()) || self.inflight_requests.len() >= 256
            || (self.eden_krpc_window.len() >= EDEN_KRPC_PER_SECOND
                && self.eden_krpc_window.front().is_some_and(|(at, _)| crate::eden_now().saturating_duration_since(*at) < Duration::from_secs(1)))
    }

    #[cfg(feature = "eden")]
    pub(super) fn eden_enabled(&self) -> bool {
        self.eden
    }

    #[cfg(feature = "eden")]
    pub(super) fn take_eden_packet(&mut self) -> (bool, Option<EdenPacket>) {
        (self.received_datagram, self.eden_packet.take())
    }

    #[cfg(feature = "eden")]
    pub(super) fn send_room_packet(&mut self, to: SocketAddrV4, bytes: &[u8]) -> std::io::Result<()> {
        let offline = self.local_addr.ip().is_loopback();
        let discovery = discovery_shape(bytes);
        let limited_broadcast = discovery && self.eden_lan && !offline && to.ip().is_broadcast() && to.port() != 0;
        let unicast_update = room_update_shape(bytes) && !to.ip().is_broadcast();
        if !(outbound_room_shape(bytes) || unicast_update)
            || !(limited_broadcast || eden_destination(to, offline, self.eden_lan))
        {
            return Err(std::io::Error::from(ErrorKind::InvalidInput));
        }
        self.socket.send_to(bytes, to)
    }

    /// The same check for a datagram that only opens this side's own router, to a public address.
    #[cfg(feature = "eden")]
    pub(super) fn send_room_opening(&mut self, to: SocketAddrV4, bytes: &[u8], hops: u32) -> std::io::Result<()> {
        if !outbound_room_shape(bytes) || !eden_destination(to, self.local_addr.ip().is_loopback(), false) {
            return Err(std::io::Error::from(ErrorKind::InvalidInput));
        }
        self.socket.send_short(bytes, to, hops)
    }

    #[cfg(feature = "eden")]
    pub(super) fn can_send_short(&mut self, hops: u32) -> bool { self.socket.can_send_short(hops) }

    #[cfg(feature = "eden")]
    pub(super) fn send_room_aside(&mut self, to: SocketAddrV4, bytes: &[u8], hops: Option<u32>) -> std::io::Result<()> {
        if !outbound_room_shape(bytes) || !eden_destination(to, self.local_addr.ip().is_loopback(), false) {
            return Err(std::io::Error::from(ErrorKind::InvalidInput));
        }
        match &mut self.socket {
            Transport::Caller(socket) => socket.send_aside(bytes, to, hops),
            Transport::Native(_) => self.aside.send(*self.local_addr.ip(), bytes, to, hops),
        }
    }

    #[cfg(feature = "eden")]
    pub(super) fn recv_aside(&mut self) -> std::io::Result<Option<(SocketAddrV4, Vec<u8>)>> {
        let mut bytes = [0; MTU];
        let received = match &mut self.socket {
            Transport::Caller(socket) => socket.recv_aside(&mut bytes),
            Transport::Native(_) => self.aside.recv(&mut bytes),
        }?;
        Ok(received.and_then(|(from, count)| Some((from, bytes.get(..count)?.to_vec()))))
    }

    #[cfg(feature = "eden")]
    pub(super) fn close_aside(&mut self) {
        self.aside.close();
        if let Transport::Caller(socket) = &mut self.socket { socket.close_aside(); }
    }

    /// Send a response to the given address.
    pub fn response(
        &mut self,
        address: SocketAddrV4,
        transaction_id: u32,
        response: ResponseSpecific,
    ) {
        let message =
            self.response_message(MessageType::Response(response), address, transaction_id);
        trace!(context = "socket_message_sending", message = ?message);
        let _ = self.send(address, message).map_err(|e| {
            debug!(?e, "Error sending response message");
        });
    }

    /// Send an error to the given address.
    pub fn error(&mut self, address: SocketAddrV4, transaction_id: u32, error: ErrorSpecific) {
        let message = self.response_message(MessageType::Error(error), address, transaction_id);
        let _ = self.send(address, message).map_err(|e| {
            debug!(?e, "Error sending error message");
        });
    }

    fn cleanup(&mut self, now: Instant) {
        self.last_cleanup = now;
        self.inflight_requests.cleanup(|_to, _sent_at| {
            #[cfg(feature = "eden")]
            self.eden_limits.ran_out(*_to.ip(), _sent_at, now);
        });
    }

    /// Receives a single krpc message on the socket.
    /// On success, returns the dht message and the origin.
    pub fn recv_from(&mut self) -> Option<(Message, SocketAddrV4)> {
        let mut buf = [0u8; MTU];
        #[cfg(feature = "eden")]
        {
            self.received_datagram = false;
        }

        let now = crate::eden_now();
        if now.duration_since(self.last_cleanup) > INFLIGHT_CLEANUP_INTERVAL {
            self.cleanup(now);
        }

        match self.socket.recv_from(&mut buf) {
            Ok(Some((amt, SocketAddr::V4(from)))) => {
                let bytes = &buf[..amt];
                #[cfg(feature = "eden")]
                {
                    self.received_datagram = true;
                    if self.eden {
                        let room_packet = room_packet_shape(bytes);
                        if room_packet && from.port() != 0 {
                            self.eden_packet = Some(EdenPacket::Raw(from, bytes.to_vec()));
                        }
                        // Malformed EDRA is still room traffic and must not
                        // reach the DHT decoder or its invalid-packet trace.
                        if room_packet || bytes.starts_with(b"EDRA") {
                            return None;
                        }
                    }
                }

                if from.port() == 0 {
                    trace!(
                        context = "socket_validation",
                        message = "Response from port 0"
                    );
                    return None;
                }

                match Message::from_bytes(bytes) {
                    Ok(mut message) => {
                        let should_return = match message.message_type {
                            MessageType::Request(_) => {
                                trace!(
                                    context = "socket_message_receiving",
                                    ?message,
                                    ?from,
                                    "Received request message"
                                );
                                true
                            }
                            MessageType::Response(_) => {
                                trace!(
                                    context = "socket_message_receiving",
                                    ?message,
                                    ?from,
                                    "Received response message"
                                );
                                self.is_expected_response(&mut message, &from)
                            }
                            MessageType::Error(_) => {
                                trace!(
                                    context = "socket_message_receiving",
                                    ?message,
                                    ?from,
                                    "Received error message"
                                );
                                self.is_expected_response(&mut message, &from)
                            }
                        };

                        if should_return {
                            return Some((message, from));
                        }
                    }
                    Err(error) => {
                        trace!(
                            context = "socket_error",
                            ?error,
                            ?from,
                            message = ?String::from_utf8_lossy(bytes),
                            "Received invalid Bencode message."
                        );
                    }
                }
            }
            Ok(_) => {
                // A filtered or unsupported packet still used one receive turn.
                #[cfg(feature = "eden")]
                {
                    self.received_datagram = true;
                }
            }
            Err(error) => match error.kind() {
                ErrorKind::WouldBlock => {}
                _ => {
                    warn!("IO error {error}")
                }
            },
        }

        None
    }

    // === Private Methods ===

    fn is_expected_response(&mut self, message: &mut Message, from: &SocketAddrV4) -> bool {
        // Also one that comes too late shows that the node is there.
        #[cfg(feature = "eden")]
        self.eden_limits.answered(*from.ip(), crate::eden_now());
        // Find and remove the matching inflight request
        if let Some(_request) = self.inflight_requests.remove(message.transaction_id, from) {
            #[cfg(feature = "eden")]
            if self.eden && _request.to == *from {
                if _request.outside.is_some() && !self.eden_outside_votes {
                    // Exclude outside-target observations from both the raw
                    // room event and the iterative query's mapping vote.
                    message.requester_ip = None;
                }
                self.eden_packet = Some(EdenPacket::Reply(EdenReply::new(
                    *from, message, _request.get_peers_target, _request.sent_at,
                )));
            }
            return true;
        } else {
            trace!(
                context = "socket_validation",
                message = "Unexpected response id or wrong address"
            );
        }
        false
    }

    /// Increments self.next_tid and returns the previous value.
    fn tid(&mut self) -> u32 {
        // We don't bother much with reusing freed transaction ids,
        // since the timeout is so short we are unlikely to run out
        // of 4294967295 ids in 2 seconds.
        let tid = self.next_tid;
        self.next_tid = self.next_tid.wrapping_add(1);
        tid
    }

    /// Set transactin_id, version and read_only
    fn request_message(&mut self, message: RequestSpecific) -> Message {
        let transaction_id = self.tid();

        Message {
            transaction_id,
            message_type: MessageType::Request(message),
            version: Some(VERSION),
            read_only: !self.server_mode,
            requester_ip: None,
        }
    }

    /// Same as request_message but with request transaction_id and the requester_ip.
    fn response_message(
        &mut self,
        message: MessageType,
        requester_ip: SocketAddrV4,
        request_tid: u32,
    ) -> Message {
        Message {
            transaction_id: request_tid,
            message_type: message,
            version: Some(VERSION),
            read_only: !self.server_mode,
            // BEP_0042 Only relevant in responses.
            requester_ip: Some(requester_ip),
        }
    }

    /// Send a raw dht message
    fn send(&mut self, address: SocketAddrV4, message: Message) -> Result<(), SendMessageError> {
        #[cfg(feature = "eden")]
        if self.eden {
            if !eden_destination(address, self.local_addr.ip().is_loopback(), false) {
                return Err(std::io::Error::from(ErrorKind::PermissionDenied).into());
            }
            let now = crate::eden_now();
            while self.eden_krpc_window.front().is_some_and(|(sent_at, _)| now.duration_since(*sent_at) >= Duration::from_secs(1)) {
                self.eden_krpc_window.pop_front();
            }
            if self.eden_krpc_window.len() >= EDEN_KRPC_PER_SECOND ||
                self.eden_krpc_window.iter().filter(|(_, addr)| addr == address.ip()).count() >= EDEN_KRPC_PER_IP_SECOND
            {
                return Err(std::io::Error::from(ErrorKind::WouldBlock).into());
            }
        }
        self.socket.send_to(&message.to_bytes()?, address)?;
        #[cfg(feature = "eden")]
        if self.eden {
            self.eden_krpc_window.push_back((crate::eden_now(), *address.ip()));
        }
        trace!(context = "socket_message_sending", message = ?message);
        Ok(())
    }
}

#[derive(thiserror::Error, Debug)]
/// Mainline crate error enum.
pub enum SendMessageError {
    /// Errors related to parsing DHT messages.
    #[error("Failed to parse packet bytes: {0}")]
    BencodeError(#[from] serde_bencode::Error),

    #[error(transparent)]
    /// Transparent [std::io::Error]
    IO(#[from] std::io::Error),
}

#[cfg(test)]
mod test {
    use std::thread;

    use crate::common::{Id, PingResponseArguments, RequestTypeSpecific};

    use super::*;

    #[test]
    fn tid() {
        let mut socket = KrpcSocket::server().unwrap();

        assert_eq!(socket.tid(), 0);
        assert_eq!(socket.tid(), 1);
        assert_eq!(socket.tid(), 2);

        socket.next_tid = u32::MAX;

        assert_eq!(socket.tid(), 4294967295);
        assert_eq!(socket.tid(), 0);
    }

    #[test]
    fn recv_request() {
        let mut server = KrpcSocket::server().unwrap();
        let server_address = server.local_addr();

        let mut client = KrpcSocket::client().unwrap();
        client.next_tid = 120;

        let client_address = client.local_addr();
        let request = RequestSpecific {
            requester_id: Id::random(),
            request_type: RequestTypeSpecific::Ping,
        };

        let expected_request = request.clone();

        let server_thread = thread::spawn(move || loop {
            if let Some((message, from)) = server.recv_from() {
                assert_eq!(from.port(), client_address.port());
                assert_eq!(message.transaction_id, 120);
                assert!(message.read_only, "Read-only should be true");
                assert_eq!(message.version, Some(VERSION), "Version should be 'RS'");
                assert_eq!(message.message_type, MessageType::Request(expected_request));
                break;
            }
        });

        client.request(server_address, request);

        server_thread.join().unwrap();
    }

    #[test]
    fn recv_response() {
        let (tx, rx) = flume::bounded(1);

        let mut client = KrpcSocket::client().unwrap();
        let client_address = client.local_addr();

        let responder_id = Id::random();
        let response = ResponseSpecific::Ping(PingResponseArguments { responder_id });

        let server_thread = thread::spawn(move || {
            let mut server = KrpcSocket::client().unwrap();
            let server_address = server.local_addr();
            tx.send(server_address).unwrap();

            loop {
                server.inflight_requests.add(8, client_address);

                if let Some((message, from)) = server.recv_from() {
                    assert_eq!(from.port(), client_address.port());
                    assert_eq!(message.transaction_id, 8);
                    assert!(message.read_only, "Read-only should be true");
                    assert_eq!(message.version, Some(VERSION), "Version should be 'RS'");
                    assert_eq!(
                        message.message_type,
                        MessageType::Response(ResponseSpecific::Ping(PingResponseArguments {
                            responder_id,
                        }))
                    );
                    break;
                }
            }
        });

        let server_address = rx.recv().unwrap();

        client.response(server_address, 8, response);

        server_thread.join().unwrap();
    }

    #[test]
    fn ignore_response_from_wrong_address() {
        let mut server = KrpcSocket::client().unwrap();
        let server_address = server.local_addr();

        let mut client = KrpcSocket::client().unwrap();

        let client_address = client.local_addr();

        server.inflight_requests.add(
            8,
            SocketAddrV4::new([127, 0, 0, 1].into(), client_address.port() + 1),
        );

        let response = ResponseSpecific::Ping(PingResponseArguments {
            responder_id: Id::random(),
        });

        let _ = response.clone();

        let server_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(5));
            assert!(
                server.recv_from().is_none(),
                "Should not receive a response from wrong address"
            );
        });

        client.response(server_address, 8, response);

        server_thread.join().unwrap();
    }
}
