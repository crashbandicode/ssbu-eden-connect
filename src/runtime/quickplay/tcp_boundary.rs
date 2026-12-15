//! Visit-owned NEX TCP proxy. The qualified retail Connect still uses the
//! original TCP descriptor and original SDK operation. The worker is the
//! only caller of the listeners and relay transport.

use crate::{https::Visit, relay::quickplay::{profile::NativeProfile, NativeRelay, OnlineMode}};
#[cfg(target_os = "switch")]
use crate::runtime::https_probe::sdk::{self, Fd as TcpListener, Fd as TcpStream};
#[cfg(not(target_os = "switch"))]
use std::net::{TcpListener, TcpStream};
use std::time::Duration;
#[cfg(target_os = "switch")]
use std::time::Instant;
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4},
    num::NonZeroU32,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

#[derive(Clone, Copy)]
pub(crate) enum Service {
    Auth = 0,
    Secure = 1,
}

impl Service {
    const BOTH: [Self; 2] = [Self::Auth, Self::Secure];

    pub(super) fn from_native_port(port: u16) -> Option<Self> {
        match port {
            60000 => Some(Self::Auth),
            60001 => Some(Self::Secure),
            _ => None,
        }
    }

    pub(super) fn port(self) -> u16 {
        match self {
            Self::Auth => 60000,
            Self::Secure => 60001,
        }
    }
}

#[derive(Default)]
struct Publication {
    listeners: AtomicU64,
    permits: [AtomicU64; 2],
}

static PUBLICATIONS: [Publication; 2] = [const {
    Publication {
        listeners: AtomicU64::new(0),
        permits: [AtomicU64::new(0), AtomicU64::new(0)],
    }
}; 2];

fn publication_for(visit: Visit) -> Option<(&'static Publication, NonZeroU32)> {
    let profile = NativeProfile::from_key(visit.admission.get())?;
    let generation = NonZeroU32::new(u32::try_from(visit.scene.get()).ok()?)?;
    (profile.key(generation.get()) == visit.admission.get())
        .then_some((&PUBLICATIONS[profile as usize], generation))
}

fn listener_word(generation: NonZeroU32, ports: [u16; 2]) -> u64 {
    (u64::from(generation.get()) << 32) | (u64::from(ports[1]) << 16) | u64::from(ports[0])
}

fn permit_word(generation: NonZeroU32, source: u16) -> u64 {
    (u64::from(generation.get()) << 32) | u64::from(source)
}

impl Publication {
    fn authorize(
        &self,
        generation: NonZeroU32,
        service: Service,
        source: u16,
    ) -> Option<SocketAddrV4> {
        let listeners = self.listeners.load(Ordering::Acquire);
        if source == 0 || listeners >> 32 != u64::from(generation.get()) {
            return None;
        }
        let permit = &self.permits[service as usize];
        let previous = permit.load(Ordering::Acquire);
        if self.listeners.load(Ordering::Acquire) != listeners {
            return None;
        }
        permit
            .compare_exchange(
                previous,
                permit_word(generation, source),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()?;
        if self.listeners.load(Ordering::Acquire) != listeners {
            self.cancel(generation, service, source);
            return None;
        }
        let port = (listeners >> (16 * service as usize)) as u16;
        Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    }

    fn cancel(&self, generation: NonZeroU32, service: Service, source: u16) {
        self.consume(generation, service, source);
    }

    fn consume(&self, generation: NonZeroU32, service: Service, source: u16) -> bool {
        self.permits[service as usize]
            .compare_exchange(
                permit_word(generation, source),
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

// The adapter calls this only after qualifying the native caller, hostname,
// and resolved virtual destination against the current admitted generation.
// A live original socket must own source_port before the permit is published.
pub(super) fn authorize(
    visit: Visit,
    service: Service,
    source_port: u16,
) -> Option<SocketAddrV4> {
    let (publication, generation) = publication_for(visit)?;
    publication.authorize(generation, service, source_port)
}

pub(super) fn cancel(visit: Visit, service: Service, source_port: u16) {
    if let Some((publication, generation)) = publication_for(visit) {
        publication.cancel(generation, service, source_port);
    }
}

// NativeRelay owns this wrapper so retiring the relay interrupts a pending
// game stream even if the forwarding channel still has a reference.
pub(crate) struct RelayStream {
    socket: Arc<TcpStream>,
    #[cfg(target_os = "switch")]
    preface_deadline: Option<Instant>,
}

impl Read for RelayStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.as_ref().read(bytes)
    }
}

impl Write for RelayStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let result = self.socket.as_ref().write(bytes);
        #[cfg(target_os = "switch")]
        if let Some(deadline) = self.preface_deadline {
            match &result {
                // NativeRelay writes the unconsumed suffix of its preface.
                Ok(written) if *written == bytes.len() => self.preface_deadline = None,
                Err(err) if retryable(err) => {
                    if Instant::now() >= deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    self.socket.poll_writable()?;
                    // NativeRelay checks visit admission before each retry.
                    return Err(io::ErrorKind::Interrupted.into());
                }
                _ => {}
            }
        }
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.as_ref().flush()
    }
}

impl Drop for RelayStream {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

pub(crate) type Relay = NativeRelay<RelayStream>;

pub(crate) trait NexBackend {
    fn confirmed(&mut self, mode: OnlineMode, now: u64) -> io::Result<bool>;
    fn open(
        &mut self,
        service: Service,
        source_port: u16,
        destination: SocketAddrV4,
        current: &dyn Fn() -> (OnlineMode, u64),
    ) -> io::Result<Arc<TcpStream>>;
    fn close(&mut self, service: Service);
}

impl NexBackend for Relay {
    fn confirmed(&mut self, mode: OnlineMode, now: u64) -> io::Result<bool> {
        NativeRelay::confirmed(self, mode, now)
    }

    fn open(
        &mut self,
        service: Service,
        source_port: u16,
        destination: SocketAddrV4,
        current: &dyn Fn() -> (OnlineMode, u64),
    ) -> io::Result<Arc<TcpStream>> {
        open_relay(self, service, source_port, destination, current)
    }

    fn close(&mut self, service: Service) {
        self.close_stream(service as i32);
    }
}

pub(crate) struct TcpForward<B: NexBackend = Relay> {
    backend: std::marker::PhantomData<fn(&mut B)>,
    generation: NonZeroU32,
    mode: OnlineMode,
    virtual_service: Ipv4Addr,
    listeners: [TcpListener; 2],
    channels: [Option<Channel>; 2],
    store: &'static Publication,
    publication: u64,
}

impl<B: NexBackend> TcpForward<B> {
    // The owner calls bind after its first confirmed PONG, on the worker.
    pub(super) fn bind(mode: OnlineMode, virtual_service: Ipv4Addr) -> io::Result<Self> {
        let OnlineMode::Internal(visit) = mode else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        let (store, generation) = publication_for(visit).ok_or(io::ErrorKind::PermissionDenied)?;
        let auth = listen()?;
        let secure = listen()?;
        let ports = [auth.local_addr()?.port(), secure.local_addr()?.port()];
        if ports.contains(&0) || ports[0] == ports[1] {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let publication = listener_word(generation, ports);
        store
            .listeners
            .compare_exchange(0, publication, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| io::ErrorKind::AlreadyExists)?;
        Ok(Self {
            backend: std::marker::PhantomData,
            generation,
            mode,
            virtual_service,
            listeners: [auth, secure],
            channels: [None, None],
            store,
            publication,
        })
    }

    pub(super) fn drained(&self) -> bool {
        self.channels.iter().all(Option::is_none)
    }

    // Serve existing streams first, then permit at most one relay connect per
    // worker turn. A stream error tears down only that game's socket.
    pub(super) fn service(
        &mut self,
        backend: &mut B,
        current: impl Fn() -> (OnlineMode, u64),
    ) -> io::Result<()> {
        let (mode, now) = current();
        if mode != self.mode || !matches!(backend.confirmed(mode, now), Ok(true)) {
            self.withdraw();
            self.close(backend);
            return Err(io::ErrorKind::NotConnected.into());
        }
        for service in Service::BOTH {
            let key = service as usize;
            if let Some(channel) = &mut self.channels[key] {
                if !matches!(channel.pump(), Ok(true)) {
                    backend.close(service);
                    self.channels[key] = None;
                }
            }
        }
        for service in Service::BOTH {
            let key = service as usize;
            if self.channels[key].is_some() {
                continue;
            }
            let (guest, source) = match self.listeners[key].accept() {
                Ok((guest, SocketAddr::V4(source))) if *source.ip() == Ipv4Addr::LOCALHOST => {
                    (guest, source)
                }
                Ok(_) => continue,
                Err(err) if retryable(&err) => continue,
                Err(err) => return Err(err),
            };
            if !self.store.consume(self.generation, service, source.port()) {
                continue;
            }
            let destination = SocketAddrV4::new(self.virtual_service, service.port());
            #[cfg(not(target_os = "switch"))]
            if guest.set_nonblocking(true).is_err() {
                break;
            }
            if let Ok(upstream) = backend.open(service, source.port(), destination, &current) {
                self.channels[key] = Some(Channel::new(guest, upstream));
            }
            break;
        }
        Ok(())
    }

    fn close(&mut self, backend: &mut B) {
        for service in Service::BOTH {
            backend.close(service);
            self.channels[service as usize] = None;
        }
    }

    fn withdraw(&self) {
        let _ = self.store.listeners.compare_exchange(
            self.publication,
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        for permit in &self.store.permits {
            let old = permit.load(Ordering::Acquire);
            if old >> 32 == u64::from(self.generation.get()) {
                let _ = permit.compare_exchange(old, 0, Ordering::AcqRel, Ordering::Acquire);
            }
        }
    }
}

impl<B: NexBackend> Drop for TcpForward<B> {
    fn drop(&mut self) {
        self.withdraw();
    }
}

fn listen() -> io::Result<TcpListener> {
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    #[cfg(target_os = "switch")]
    {
        sdk::tcp_listener(address)
    }
    #[cfg(not(target_os = "switch"))]
    {
        let socket = TcpListener::bind(address)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

#[cfg(target_os = "switch")]
pub(super) fn connect_raw(
    address: SocketAddrV4,
    timeout: Duration,
    mode: OnlineMode,
    current: &dyn Fn() -> (OnlineMode, u64),
) -> io::Result<Arc<TcpStream>> {
    let deadline = Instant::now() + timeout;
    sdk::connect_tcp(address, || {
        if current().0 != mode {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    })
    .map(Arc::new)
}

// The host socket stays blocking through any provider preface. The backend
// switches it to nonblocking before returning it to the channel pump.
#[cfg(not(target_os = "switch"))]
pub(super) fn connect_raw(
    address: SocketAddrV4,
    timeout: Duration,
    _mode: OnlineMode,
    _current: &dyn Fn() -> (OnlineMode, u64),
) -> io::Result<Arc<TcpStream>> {
    let socket = TcpStream::connect_timeout(&SocketAddr::V4(address), timeout)?;
    socket.set_write_timeout(Some(timeout))?;
    Ok(Arc::new(socket))
}

fn open_relay(
    relay: &mut Relay,
    service: Service,
    source_port: u16,
    destination: SocketAddrV4,
    current: &dyn Fn() -> (OnlineMode, u64),
) -> io::Result<Arc<TcpStream>> {
    let mut opened = None;
    let (mode, _) = current();
    relay.open_stream(service as i32, source_port, destination, current, |address, timeout| {
        let socket = connect_raw(address, timeout, mode, current)?;
        opened = Some(Arc::clone(&socket));
        Ok(RelayStream {
            socket,
            #[cfg(target_os = "switch")]
            preface_deadline: Some(Instant::now() + timeout),
        })
    })?;
    let socket = opened.ok_or(io::ErrorKind::NotConnected)?;
    #[cfg(not(target_os = "switch"))]
    if let Err(err) = socket.set_nonblocking(true) {
        relay.close_stream(service as i32);
        return Err(err);
    }
    Ok(socket)
}

struct Channel {
    guest: TcpStream,
    upstream: Arc<TcpStream>,
    outbound: Pipe,
    inbound: Pipe,
}

impl Channel {
    fn new(guest: TcpStream, upstream: Arc<TcpStream>) -> Self {
        Self {
            guest,
            upstream,
            outbound: Pipe::new(),
            inbound: Pipe::new(),
        }
    }

    fn pump(&mut self) -> io::Result<bool> {
        let outward = self.outbound.pump(&self.guest, &self.upstream)?;
        let inward = self.inbound.pump(&self.upstream, &self.guest)?;
        Ok(outward || inward)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        let _ = self.upstream.shutdown(Shutdown::Both);
    }
}

struct Pipe {
    bytes: Box<[u8]>,
    start: usize,
    end: usize,
    eof: bool,
}

impl Pipe {
    fn new() -> Self {
        Self {
            bytes: vec![0; 8192].into_boxed_slice(),
            start: 0,
            end: 0,
            eof: false,
        }
    }

    fn pump(&mut self, mut from: &TcpStream, mut to: &TcpStream) -> io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        if self.start == self.end {
            match from.read(&mut self.bytes) {
                Ok(0) => {
                    self.eof = true;
                    to.shutdown(Shutdown::Write)?;
                    return Ok(false);
                }
                Ok(count) => {
                    self.start = 0;
                    self.end = count;
                }
                Err(err) if retryable(&err) => return Ok(true),
                Err(err) => return Err(err),
            }
        }
        match to.write(&self.bytes[self.start..self.end]) {
            Ok(0) => Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => {
                self.start += count;
                Ok(true)
            }
            Err(err) if retryable(&err) => Ok(true),
            Err(err) => Err(err),
        }
    }
}

fn retryable(err: &io::Error) -> bool {
    #[cfg(target_os = "switch")]
    if crate::model::would_block(err.raw_os_error()) {
        return true;
    }
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(all(test, not(target_os = "switch")))]
mod tests;
