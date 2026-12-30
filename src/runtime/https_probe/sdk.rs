//! 13.0.5 nn::ssl C++ entry points. The SDK owns its SSL service objects.
//! The caller keeps exclusive ownership of the TCP descriptor throughout.
use super::super::{close_udp, errno, libc, native};
use super::Attempt;
use crate::relay::park_transport::{ManagedSocket, REGISTRY};
use crate::runtime::quickplay::{BoundService, park};
use crate::helper::Runner;
use crate::https::failure as fail;
use crate::relay::quickplay::pando::key_pin::{self, Seen, Step};
use std::sync::atomic::AtomicU8;
use std::sync::{Mutex, PoisonError};
use std::{
    ffi::CStr,
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4},
    thread,
    time::Duration,
};

#[repr(C)]
struct Context(u64);
#[repr(C)]
struct Connection([u64; 5]);
unsafe extern "C" {
    #[link_name = "_ZN2nn3ssl10InitializeEv"]
    fn initialize() -> u32;
    #[link_name = "_ZN2nn3ssl8FinalizeEv"]
    fn finalize() -> u32;
    #[link_name = "_ZN2nn3ssl7ContextC1Ev"]
    fn construct_context(c: *mut Context);
    #[link_name = "_ZN2nn3ssl7Context6CreateENS1_10SslVersionE"]
    fn create_context(c: *mut Context, versions: u32) -> u32;
    #[link_name = "_ZN2nn3ssl7Context15ImportServerPkiEPmPKcjNS0_17CertificateFormatE"]
    fn import_server_pki(c: *mut Context, id: *mut u64, certificate: *const u8,
                         length: u32, format: u32) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection19SetSessionCacheModeENS1_16SessionCacheModeE"]
    fn set_session_cache(c: *mut Connection, mode: u32) -> u32;
    #[link_name = "_ZN2nn3ssl7Context7DestroyEv"]
    fn destroy_context(c: *mut Context) -> u32;
    #[link_name = "_ZN2nn3ssl7ContextD1Ev"]
    fn destruct_context(c: *mut Context);
    #[link_name = "_ZN2nn3ssl10ConnectionC1Ev"]
    fn construct_connection(c: *mut Connection);
    #[link_name = "_ZN2nn3ssl10Connection6CreateEPNS0_7ContextE"]
    fn create_connection(c: *mut Connection, context: *mut Context) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection9SetOptionENS1_10OptionTypeEb"]
    fn set_option(c: *mut Connection, option: u32, on: bool) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection19SetSocketDescriptorEi"]
    fn set_fd(c: *mut Connection, fd: i32) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection11SetHostNameEPKcj"]
    fn set_host(c: *mut Connection, name: *const i8, size: u32) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection15SetVerifyOptionENS1_12VerifyOptionE"]
    fn verify(c: *mut Connection, flags: u32) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection9SetIoModeENS1_6IoModeE"]
    fn io_mode(c: *mut Connection, mode: u32) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection11DoHandshakeEv"]
    fn handshake(c: *mut Connection) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection11DoHandshakeEPjS2_Pcj"]
    fn handshake_certificate(c: *mut Connection, size: *mut u32, count: *mut u32,
        buffer: *mut u8, capacity: u32) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection4ReadEPcPij"]
    fn read(c: *mut Connection, buf: *mut u8, count: *mut i32, len: u32) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection5WriteEPKcPij"]
    fn write(c: *mut Connection, buf: *const u8, count: *mut i32, len: u32) -> u32;
    #[link_name = "_ZN2nn3ssl10Connection7DestroyEv"]
    fn destroy_connection(c: *mut Connection) -> u32;
    #[link_name = "_ZN2nn3ssl10ConnectionD1Ev"]
    fn destruct_connection(c: *mut Connection);
}

// Ruling 1308 B: the step this thread's network work is in and the number its failure gave, for
// a sign-in's events.log line. Numbers only; the helper resets it at its start (`take_note`).
// Only the account helpers' own calls (`listen`, `resolve`, `exchange`) touch it, never the
// shared socket functions that other threads use.
thread_local! {
    static NOTE: std::cell::Cell<fail::Note> = const { std::cell::Cell::new(fail::Note { step: fail::Step::None, code: fail::Code::None }) };
}
/// getaddrinfo's last failing code on the lookup helper; read by the waiting caller.
static LOOKUP_CODE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

pub(in crate::runtime) fn begin(step: fail::Step) { NOTE.with(|n| n.set(fail::Note { step, code: fail::Code::None })); }
pub(in crate::runtime) fn failed(code: fail::Code) { NOTE.with(|n| n.set(fail::Note { code, ..n.get() })); }
fn failed_errno(error: &io::Error) { if let Some(errno) = error.raw_os_error() { failed(fail::Code::Errno(errno)); } }
/// An SDK result travels as the error's raw code (sdk).
fn failed_sdk(error: &io::Error) { if let Some(result) = error.raw_os_error() { failed(fail::Code::Sdk(result as u32)); } }
/// This thread's note, reset.
pub(in crate::runtime) fn take_note() -> fail::Note { NOTE.with(|n| n.replace(fail::Note::default())) }

fn sdk(result: u32) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result as i32))
    }
}

// The 13.0.5 SDK increments its shared count before reporting either
// AlreadyInitialized or an error opening its first service session.
struct SslReference(Option<BoundService>);
impl Drop for SslReference {
    fn drop(&mut self) {
        record_ssl_release(self.0, unsafe { finalize() });
    }
}

fn record_ssl_release(owner: Option<BoundService>, result: u32) {
    if let (Some(owner), true) = (owner, result != 0) {
        REGISTRY.uncertain(owner);
    }
}

pub(in crate::runtime) struct Fd(i32, Option<ManagedSocket<'static>>);
impl Drop for Fd {
    fn drop(&mut self) {
        let result = unsafe { close_udp(self.0) };
        if let Some(socket) = self.1.take() {
            socket.closed(result == 0);
        }
    }
}
struct Session {
    owner: Option<BoundService>,
    ctx: Context,
    conn: Connection,
    context_live: bool,
    connection_live: bool,
}
impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            if self.connection_live {
                record_ssl_release(self.owner, destroy_connection(&mut self.conn));
            }
            destruct_connection(&mut self.conn);
            if self.context_live {
                record_ssl_release(self.owner, destroy_context(&mut self.ctx));
            }
            destruct_context(&mut self.ctx);
        }
    }
}

fn lookup(name: &CStr) -> io::Result<Ipv4Addr> {
    unsafe {
        let mut hints: libc::addrinfo = std::mem::zeroed();
        hints.ai_family = libc::AF_INET;
        hints.ai_socktype = libc::SOCK_STREAM;
        let mut res = std::ptr::null_mut();
        let code = libc::getaddrinfo(name.as_ptr().cast(), std::ptr::null(), &hints, &mut res);
        if code != 0 || res.is_null() {
            LOOKUP_CODE.store(code, std::sync::atomic::Ordering::Relaxed);
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let entry = &*res;
        let ip = if entry.ai_family == libc::AF_INET
            && !entry.ai_addr.is_null()
            && entry.ai_addrlen as usize >= size_of::<libc::sockaddr_in>()
        {
            Ok(Ipv4Addr::from(
                (*entry.ai_addr.cast::<libc::sockaddr_in>())
                    .sin_addr
                    .s_addr
                    .to_ne_bytes(),
            ))
        } else {
            Err(io::ErrorKind::AddrNotAvailable.into())
        };
        libc::freeaddrinfo(res);
        ip
    }
}

const SLICE: Duration = Duration::from_millis(10);
pub(super) fn resolve(a: &Attempt, name: &'static CStr) -> io::Result<Ipv4Addr> {
    // getaddrinfo is synchronous, on one helper thread kept for good. An expired lookup may
    // only free its own result: its answer stays with the helper until the next call drops it.
    static DNS: Mutex<Runner<io::Result<Ipv4Addr>>> = Mutex::new(Runner::new());
    // Whether the lookup that is out belongs to an ending. An ending (`super::end`) runs beside
    // other account work: it waits for the helper, and others wait for it, each within its own
    // limit, so signing out of one service never fails the other's sign-in.
    static ENDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    use std::sync::atomic::Ordering::Relaxed;
    begin(fail::Step::Lookup);
    let ending = a.sent;
    let mut dns = loop {
        a.check()?;
        let mut dns = DNS.lock().unwrap_or_else(PoisonError::into_inner);
        if dns.is_none() { break dns; }
        if dns.is_finished() { let _ = dns.join(); break dns; }
        if !ending && !ENDING.load(Relaxed) { return Err(io::ErrorKind::WouldBlock.into()); }
        drop(dns);
        thread::sleep(SLICE);
    };
    let visit = a.visit;
    let deadline = a.deadline;
    let serial = a.trial_serial;
    ENDING.store(ending, Relaxed);
    if !dns.start("ssc-https-dns", Some(32 * 1024), move || {
            let live = if ending { Some(visit) } else {
                super::live(visit).filter(|_|serial.is_none_or(super::trial::valid))
            };
            visit
                .check(live, deadline)
                .and_then(|_| {
                    let owner = park::account_owner(visit)?;
                    let _permit = owner.map(park::permit).transpose()?;
                    lookup(name)
                })
        }) { return Err(io::ErrorKind::OutOfMemory.into()); }
    drop(dns);
    loop {
        a.check()?;
        let mut dns = DNS.lock().unwrap_or_else(PoisonError::into_inner);
        if dns.is_finished() {
            let answer = dns.join().ok_or(io::ErrorKind::BrokenPipe)?;
            if answer.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::AddrNotAvailable) {
                failed(fail::Code::Lookup(LOOKUP_CODE.load(std::sync::atomic::Ordering::Relaxed)));
            }
            return answer;
        }
        drop(dns);
        thread::sleep(SLICE);
    }
}

// Bind without listening, then close before ShowWebPage. The callback port is
// unused at launch and no game listener can receive the synthetic redirect.
pub(super) fn closed_callback_port(port: u16) -> bool {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return false;
    }
    let owner = Fd(fd, None);
    let address = native(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    unsafe {
        libc::bind(
            owner.0,
            (&address as *const libc::sockaddr_in).cast(),
            size_of_val(&address) as _,
        ) == 0
    }
}

fn nonblocking(owner: Option<BoundService>, open: impl FnOnce() -> i32) -> io::Result<Fd> {
    let (raw, managed) = park::open_socket(owner, open)?;
    let fd = Fd(raw, managed);
    unsafe {
        let flags = libc::fcntl(raw, libc::F_GETFL);
        if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(errno());
        }
    }
    Ok(fd)
}

// Switch std::net::TcpListener::bind submits a shared NIFM request. Use the
// same direct SDK socket and RAII owner as the existing outbound TLS path.
pub(in crate::runtime) fn tcp_listener(
    addr: SocketAddrV4,
    owner: Option<BoundService>,
) -> io::Result<Fd> {
    let listener = nonblocking(owner, || unsafe {
        libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0)
    })?;
    let _permit = owner.map(park::permit).transpose()?;
    let addr = native(addr);
    unsafe {
        if libc::bind(
            listener.0,
            (&addr as *const libc::sockaddr_in).cast(),
            size_of_val(&addr) as _,
        ) < 0
            || libc::listen(listener.0, 1) < 0
        {
            return Err(errno());
        }
    }
    Ok(listener)
}

pub(super) fn listen(addr: SocketAddrV4) -> io::Result<impl FnMut() -> io::Result<Fd>> {
    begin(fail::Step::Listen);
    // Ruling 1322: a listener the console closed while the game was suspended is opened again
    // at the same address for the same sign-in (`lan_page::Reopening`), or the sign-in ends.
    let mut listener = crate::https::lan_page::Reopening::new(move || {
        let listener = tcp_listener(addr, None).inspect_err(failed_errno)?;
        Ok(move || listener.accept_connection())
    })?;
    Ok(move || listener.accept())
}

fn ipv4(addr: libc::sockaddr_in, len: libc::socklen_t) -> io::Result<SocketAddrV4> {
    if (len as usize) < size_of::<libc::sockaddr_in>() || i32::from(addr.sin_family) != libc::AF_INET
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(SocketAddrV4::new(
        Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
        u16::from_be(addr.sin_port),
    ))
}

pub(in crate::runtime) fn local_addr(fd: i32) -> io::Result<SocketAddrV4> {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = size_of_val(&addr) as libc::socklen_t;
    let result = unsafe {
        libc::getsockname(fd, (&mut addr as *mut libc::sockaddr_in).cast(), &mut len)
    };
    if result < 0 {
        return Err(errno());
    }
    ipv4(addr, len)
}

impl Fd {
    fn owner(&self) -> Option<BoundService> {
        self.1.as_ref().map(ManagedSocket::owner)
    }

    fn accept_connection(&self) -> io::Result<Fd> {
        nonblocking(self.owner(), || unsafe {
            libc::accept(self.0, std::ptr::null_mut(), std::ptr::null_mut())
        })
    }

    pub(in crate::runtime) fn local_addr(&self) -> io::Result<SocketAddrV4> {
        local_addr(self.0)
    }

    pub(in crate::runtime) fn accept(&self) -> io::Result<(Fd, SocketAddr)> {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = size_of_val(&addr) as libc::socklen_t;
        let guest = nonblocking(self.owner(), || unsafe {
            libc::accept(self.0, (&mut addr as *mut libc::sockaddr_in).cast(), &mut len)
        })?;
        Ok((guest, SocketAddr::V4(ipv4(addr, len)?)))
    }

    pub(in crate::runtime) fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        let how = match how {
            Shutdown::Read => libc::SHUT_RD,
            Shutdown::Write => libc::SHUT_WR,
            Shutdown::Both => libc::SHUT_RDWR,
        };
        if unsafe { libc::shutdown(self.0, how) } < 0 {
            return Err(errno());
        }
        Ok(())
    }

    pub(in crate::runtime) fn poll_writable(&self) -> io::Result<bool> {
        let mut poll = libc::pollfd {
            fd: self.0,
            events: libc::POLLOUT,
            revents: 0,
        };
        let count = unsafe { libc::poll(&mut poll, 1, SLICE.as_millis() as i32) };
        if count < 0 {
            return Err(errno());
        }
        Ok(count != 0)
    }
}

impl Read for Fd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Read for &Fd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let _permit = self.owner().map(park::permit).transpose()?;
        let n = unsafe { libc::recv(self.0, buf.as_mut_ptr().cast(), buf.len(), 0) };
        usize::try_from(n).map_err(|_| errno())
    }
}

impl Write for Fd {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        (&*self).write(src)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for &Fd {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        let _permit = self.owner().map(park::permit).transpose()?;
        let n = unsafe { libc::send(self.0, src.as_ptr().cast(), src.len(), 0) };
        usize::try_from(n).map_err(|_| errno())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(in crate::runtime) fn connect_tcp(
    addr: SocketAddrV4,
    bound: Option<BoundService>,
    mut check: impl FnMut() -> io::Result<()>,
) -> io::Result<Fd> {
    check()?;

    let owner = nonblocking(bound, || unsafe {
        libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0)
    })?;
    let raw = owner.0;
    let addr = native(addr);
    check()?;
    let e = {
        let _permit = bound.map(park::permit).transpose()?;
        if unsafe {
            libc::connect(
                raw,
                (&addr as *const libc::sockaddr_in).cast(),
                size_of_val(&addr) as _,
            )
        } == 0
        {
            return Ok(owner);
        }
        errno()
    };
    unsafe {
        if e.raw_os_error() != Some(libc::EINPROGRESS)
            && e.kind() != io::ErrorKind::WouldBlock
            && !crate::model::would_block(e.raw_os_error())
        {
            return Err(e);
        }
        loop {
            check()?;
            if owner.poll_writable()? {
                break;
            }
        }
        let mut code = 0i32;
        let mut len = size_of_val(&code) as libc::socklen_t;
        if libc::getsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut code as *mut i32).cast(),
            &mut len,
        ) < 0
        {
            return Err(errno());
        }
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
    }
    Ok(owner)
}

pub(super) struct Stream<'a> {
    conn: &'a mut Connection,
    attempt: &'a mut Attempt,
    owner: Option<BoundService>,
}
impl Stream<'_> {
    fn retry(&mut self, mut op: impl FnMut(*mut Connection) -> u32) -> io::Result<()> {
        loop {
            self.attempt.check()?;
            let rc = {
                let _permit = self.owner.map(park::permit).transpose()?;
                op(self.conn)
            };
            if rc != 0x1987b {
                return sdk(rc);
            }
            thread::sleep(SLICE);
        }
    }
    /// The request has left. From here only its own deadline ends the read.
    pub(super) fn mark_sent(&mut self) {
        self.attempt.sent = true;
    }
    pub(super) fn send(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let mut n = 0;
            self.retry(|c| unsafe { write(c, bytes.as_ptr(), &mut n, bytes.len() as u32) })?;
            if n <= 0 || n as usize > bytes.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes = &bytes[n as usize..];
        }
        Ok(())
    }
}
impl Read for Stream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        self.retry(|c| unsafe { read(c, buf.as_mut_ptr(), &mut n, buf.len() as u32) })?;
        if n < 0 || n as usize > buf.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(n as usize)
    }
}

pub(super) fn exchange<T>(
    a: &mut Attempt,
    target: SocketAddrV4,
    name: &CStr,
    body: impl FnOnce(&mut Stream<'_>) -> io::Result<T>,
) -> io::Result<T> {
    let owner = park::account_owner(a.visit)?;
    begin(fail::Step::Connect);
    let fd = connect_tcp(target, owner, || a.check()).inspect_err(failed_errno)?;

    a.check()?;
    begin(fail::Step::Setup);

    with_connection(&fd, name, None, |connection| {
        let mut stream = Stream {
            conn: connection,
            attempt: a,
            owner,
        };
        begin(fail::Step::Handshake);
        stream.retry(|c| unsafe { handshake(c) }).inspect_err(failed_sdk)?;
        stream.attempt.check()?;
        begin(fail::Step::Exchange);
        let result = body(&mut stream).inspect_err(failed_sdk)?;
        stream.attempt.check()?;
        Ok(result)
    })
    // A set-up call's own SDK result (the steps inside noted theirs already).
    .inspect_err(|e| if NOTE.with(|n| n.get().step) == fail::Step::Setup { failed_sdk(e) })
}

unsafe fn import_ca(ctx: *mut Context, ca: &[u8]) -> io::Result<()> {
    if ca.is_empty() { return Err(io::ErrorKind::InvalidData.into()); }
    let length = u32::try_from(ca.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut id = 0;
    sdk(unsafe { import_server_pki(ctx, &mut id, ca.as_ptr(), length, 1) })
}

/// The caller is the checked retail callback. Only its freshly created
/// nn::ssl::Context is mutated, and retail retains its normal destructor.
pub(in crate::runtime) unsafe fn import_retail_ca(ctx: *mut std::ffi::c_void, ca: &[u8]) -> io::Result<()> {
    if ctx.is_null() { return Err(io::ErrorKind::InvalidInput.into()); }
    unsafe { import_ca(ctx.cast(), ca) }
}

pub(in crate::runtime) fn peer_addr(fd: i32) -> io::Result<SocketAddrV4> {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = size_of_val(&addr) as libc::socklen_t;
    if unsafe { libc::getpeername(fd, (&mut addr as *mut libc::sockaddr_in).cast(), &mut len) } < 0 {
        return Err(errno());
    }
    ipv4(addr, len)
}

fn with_connection<T>(
    fd: &Fd,
    name: &CStr,
    companion_ca: Option<&[u8]>,
    run: impl FnOnce(&mut Connection) -> io::Result<T>,
) -> io::Result<T> {
    let owner = fd.owner();
    let setup = owner.map(park::permit).transpose()?;
    let rc = unsafe { initialize() };
    // This guard outlives the context and connection, including every early return.
    let _ssl_reference = SslReference(owner);
    if rc != 0x1927b {
        sdk(rc)?;
    }
    let mut session = Session {
        owner,
        ctx: Context(0),
        conn: Connection([0; 5]),
        context_live: false,
        connection_live: false,
    };
    unsafe {
        construct_context(&mut session.ctx);
        construct_connection(&mut session.conn);

        sdk(create_context(&mut session.ctx, 1 << 5 | 1 << 6))?; // TLS 1.2 and 1.3 only
        session.context_live = true;

        if let Some(ca) = companion_ca {
            import_ca(&mut session.ctx, ca)?;
        }

        sdk(create_connection(&mut session.conn, &mut session.ctx))?;
        session.connection_live = true;
        let c = &mut session.conn;

        sdk(set_option(c, 0, true))?; // DoNotCloseSocket before SetSocketDescriptor

        sdk(set_fd(c, fd.0))?;
        sdk(set_host(
            c,
            name.as_ptr().cast(),
            name.to_bytes_with_nul().len() as u32,
        ))?;
        sdk(verify(c, 1 | 2 | 4))?; // trusted chain, DNS identity and certificate dates

        if companion_ca.is_some() {
            sdk(set_option(c, 2, false))?; // SkipDefaultVerify off
            sdk(set_session_cache(c, 0))?; // new handshake on every role and visit
        }
        sdk(io_mode(c, 2))?;
    }

    drop(setup);
    run(&mut session.conn)
}

// The SDK also trusts its process certificate store. A successful mask-7
// handshake must present the fixed receiver's provisioned public leaf.
unsafe fn pinned_handshake(connection: *mut Connection, buffer: &mut [u8], pin: &[u8; 32],
    size: &mut u32, count: &mut u32, seen: &mut Seen) -> u32 {
    unsafe { checked_handshake(connection, buffer, &|der| crate::https::store::digest(der) == *pin, size, count, seen) }.0
}

// The SSL service can report the total number of certificates even when
// the caller requested only the raw leaf. `check` sees what it returned.
// P2 C23: on a console in non-blocking mode the certificate arrives on whichever call filled
// the buffer, and the call that succeeds may leave it empty (libnx `ssl.h:551`). Every call's
// delivered certificate is checked and folded into `seen`; the successful call passes only when
// a delivered certificate passed and none failed. Returns the result and the call's class
// (`key_pin::Verdict`: NoCertificate when the handshake ended without any delivered certificate).
unsafe fn checked_handshake(connection: *mut Connection, buffer: &mut [u8], check: &dyn Fn(&[u8]) -> bool,
    size: &mut u32, count: &mut u32, seen: &mut Seen) -> (u32, key_pin::Verdict) {
    *size = 0;
    *count = 0;
    // SDK output without counters must come from this call, even if the title changed buffers.
    buffer.fill(0);
    let rc = unsafe { handshake_certificate(connection, size, count, buffer.as_mut_ptr(), buffer.len() as u32) };
    let checked = key_pin::observation(buffer, *size, *count, check);
    let step = key_pin::step(*seen, rc, checked);
    let verdict = key_pin::Verdict::of(step);
    match step {
        Step::Pending(next) => { *seen = next; (rc, verdict) }
        Step::Failed => { *seen = Seen::Other; (rc, verdict) }
        Step::Succeeded(Some(true)) => { *seen = Seen::Nothing; (0, verdict) }
        Step::Succeeded(_) => {
            *seen = Seen::Other;
            *size = 0;
            *count = 0;
            (0xbca7b, verdict)
        }
    }
}

/// Retail's bound-buffer shim reads the pointer at +24 and capacity at +32.
/// Preserve its returned certificate when the title supplied a buffer. A title
/// that requested no certificate retains its empty outputs.
pub(in crate::runtime) unsafe fn retail_pinned_handshake(conn: *mut std::ffi::c_void,
    size: *mut u32, count: *mut u32, state: &AtomicU8, pin: &[u8; 32]) -> u32 {
    unsafe { retail_checked_handshake(conn, size, count, state, &|der| crate::https::store::digest(der) == *pin) }.0
}

/// `retail_pinned_handshake` with any check of the returned certificate (P2 C22: the Pando
/// key pin). The same native call; a failed check, or a handshake that never delivered a
/// certificate, closes as a pin mismatch does. The verdict is `checked_handshake`'s.
pub(in crate::runtime) unsafe fn retail_checked_handshake(conn: *mut std::ffi::c_void,
    size: *mut u32, count: *mut u32, state: &AtomicU8, check: &dyn Fn(&[u8]) -> bool) -> (u32, key_pin::Verdict) {
    if conn.is_null() || size.is_null() || count.is_null() { return (0xbca7b, key_pin::Verdict::Failed); }
    key_pin::with_verdict(state, |seen| {
        let storage = conn.cast::<u8>();
        let pointer = unsafe { storage.add(24).cast::<*mut u8>().read() };
        let capacity = unsafe { storage.add(32).cast::<u32>().read() };
        if !pointer.is_null() && capacity != 0 {
            let buffer = unsafe { std::slice::from_raw_parts_mut(pointer, capacity as usize) };
            unsafe { checked_handshake(conn.cast(), buffer, check, &mut *size, &mut *count, seen) }
        } else {
            unsafe { *size = 0; *count = 0; }
            let mut buffer = vec![0; crate::https::BODY_LIMIT];
            unsafe { checked_handshake(conn.cast(), &mut buffer, check, &mut 0, &mut 0, seen) }
        }
    }).unwrap_or((key_pin::WOULD_BLOCK, key_pin::Verdict::Pending))
}

/// Editor-side pre-entry handshake. The numeric target and verification name
/// are read from the same provisioned role. No resolver or application write.
pub(in crate::runtime) fn verify_companion(
    bound: BoundService,
    target: SocketAddrV4,
    name: &CStr,
    pem_ca: &[u8],
    pin: &[u8; 32],
    check: impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    let fd = connect_tcp(target, Some(bound), &check)?;
    check()?;
    if peer_addr(fd.0)? != target { return Err(io::ErrorKind::PermissionDenied.into()); }
    with_connection(&fd, name, Some(pem_ca), |connection| {
        let mut buffer = vec![0; crate::https::BODY_LIMIT];
        let mut seen = Seen::Nothing;
        loop {
            check()?;
            let result = {
                let _permit = park::permit(bound)?;
                unsafe { pinned_handshake(connection, &mut buffer, pin, &mut 0, &mut 0, &mut seen) }
            };
            if result != 0x1987b {
                sdk(result)?;
                return check();
            }
            thread::sleep(SLICE);
        }
    })
}
