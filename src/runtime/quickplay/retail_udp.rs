//! Native Pia keeps its SDK descriptors and poll semantics. Only the visit
//! worker can forward their loopback datagrams to the admitted relay.
use super::{
    account::Scope,
    enum_serial::{live as serial_word, DeviceSerials, Lookup, BUSY, LOCAL, MISMATCH},
    native_scope, BoundService, BoundUdp, ServiceId, ServiceScope,
    udp_gate::{device_close, try_table, Direction, Ports, Scratch},
};
use crate::{
    https::Visit,
    imports::{self, Import},
    outbox::{Counts, Held, Offer, Refusal},
    proxy::Route,
    relay::{park_transport::{Error as RegistryError, Handle, IoPermit, Ticket, REGISTRY}, MAX_PAYLOAD},
};
use skyline::{
    hooks::{getRegionAddress, Region},
    libc,
    patching::Patch,
};
use std::{
    ffi::{c_char, c_void, CStr},
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
};

type Address = libc::sockaddr_in;
type Open = unsafe extern "C" fn(i32, i32, i32) -> i32;
type Bind = unsafe extern "C" fn(i32, *const Address, u32) -> i32;
type SendTo = unsafe extern "C" fn(i32, *const u8, usize, i32, *const Address, u32) -> isize;
type RecvFrom = unsafe extern "C" fn(i32, *mut u8, usize, i32, *mut Address, *mut u32) -> isize;
type Close = unsafe extern "C" fn(i32) -> i32;
// FcntlEiiz has two fixed int arguments and optional integer arguments.
type Fcntl = unsafe extern "C" fn(i32, i32, ...) -> i32;
type Resolve =
    unsafe extern "C" fn(*const c_char, *const c_char, *const c_void, *mut *mut c_void) -> i32;

const OPEN: Import = Import {
    plt: 0x39c11f0,
    slot: 0x529f7d8,
    symbol: c"_ZN2nn6socket6SocketEiii",
};
const FCNTL: Import = Import {
    plt: 0x39c1200,
    slot: 0x529f7e0,
    symbol: c"_ZN2nn6socket5FcntlEiiz",
};
const BIND: Import = Import {
    plt: 0x39c1210,
    slot: 0x529f7e8,
    symbol: c"_ZN2nn6socket4BindEiPK8sockaddrj",
};
const SEND: Import = Import {
    plt: 0x39c1260,
    slot: 0x529f810,
    symbol: c"_ZN2nn6socket6SendToEiPKvmiPK8sockaddrj",
};
const RECV: Import = Import {
    plt: 0x39c1240,
    slot: 0x529f800,
    symbol: c"_ZN2nn6socket8RecvFromEiPvmiP8sockaddrPj",
};
const RESOLVE: Import = Import {
    plt: 0x39c0b70,
    slot: 0x529f498,
    symbol: c"_ZN2nn6socket11GetAddrInfoEPKcS2_PKNS0_8AddrInfoEPPS3_",
};
const PRIMARY_NAT_NAME: usize = 0x4290c91;
const ALTERNATE_NAT_NAME: usize = 0x426f256;
const AI_NUMERICHOST: i32 = 4;

const WINDOWS: &[(usize, u32)] = &[
    // Caller-side device register setup and native fd loads/stores.
    (0x1bd638, 0x73cfcf99),
    (0x1bd708, 0x55717356),
    (0x1bd724, 0xd9bd3b1a),
    (0x1bd928, 0x23b5ed01),
    (0x1bd944, 0xf6e982e4),
    (0x1bda84, 0x75cd15f0),
    (0x1bdaa0, 0xd6fddea9),
    (0x1be0d0, 0x06fdbb35),
    (0x1be130, 0x4f48fda0),
    (0x1bd670, 0xc08fd8b7),
    (0x1bd690, 0xdef00ff8),
    (0x1bd6a0, 0x7e1b4cfc),
    (0x1be0ec, 0xfae0e2ce),
    (0x1be144, 0xc3a9e93f),
    (0x1bd740, 0x8cef01fb),
    (0x1bdae0, 0xda58f569),
    (0x1bd988, 0x31497f61),
    (0xc4f80, 0xa4c197f8),
    (0xc4fb8, 0x34da2894),
    (0xd1a98, 0xeadfab99),
];
struct Retail {
    open: Open,
    fcntl: Fcntl,
    close: Close,
    bind: Bind,
    send: SendTo,
    recv: RecvFrom,
    resolve: Resolve,
    base: usize,
}
static RETAIL: OnceLock<Retail> = OnceLock::new();
// Read by the shared Close stub before its Local Wireless idle tail-call.
pub(in crate::runtime) static NATIVE_CLOSE_READY: AtomicBool = AtomicBool::new(false);
static STATE: Mutex<State> = Mutex::new(State {
    active: None,
    fixed: None,
    slots: [None; 16],
    devices: [None; 32],
    next: 0,
    packet: None,
});

/// The relay ports this table's sockets hold, for the lease reader.
pub(super) static PORTS: Ports = Ports::new();

/// Packing buffers for the relay path of the send and receive hooks.
static SCRATCH: Scratch = Scratch::new(BUFFER);

/// The socket table for a hook: one immediate attempt, never a wait.
fn table() -> Option<MutexGuard<'static, State>> {
    try_table(&STATE)
}

// Lock-free mirror of `State::devices` for the game's send hooks. Written only
// by open_device and close_device while they hold STATE.
static SERIALS: DeviceSerials = DeviceSerials::new();

const HEADER: usize = 14;
const BUFFER: usize = HEADER + MAX_PAYLOAD;
const DONTWAIT: i32 = 0x80;

#[derive(Clone, Copy)]
struct Publication {
    visit: Visit,
    bound: BoundService,
    address: Ipv4Addr,
    loopback: SocketAddrV4,
}

#[derive(Clone, Copy)]
struct Descriptor {
    visit: Visit,
    serial: u64,
    fd: i32,
    port: u16,
}

#[derive(Clone, Copy)]
struct Device {
    native: usize,
    udp: bool,
    ticket: Ticket,
}

struct State {
    active: Option<Publication>,
    fixed: Option<BoundService>,
    slots: [Option<Descriptor>; 16],
    devices: [Option<Device>; 32],
    next: u64,
    packet: Option<Box<[u8]>>,
}

impl State {
    fn descriptor(&self, fd: i32) -> Option<usize> {
        self.slots
            .iter()
            .position(|entry| entry.is_some_and(|owner| owner.fd == fd))
    }

    fn device(&self, fd: i32, native: usize) -> Option<usize> {
        self.devices.iter().position(|entry| entry.is_some_and(|device|
            device.native == native && device.ticket.handle() == Handle::Fd(fd)))
    }

    fn datagram_ticket(&self, fd: i32) -> Option<Ticket> {
        self.devices.iter().flatten().find_map(|device|
            (device.udp && device.ticket.handle() == Handle::Fd(fd)).then_some(device.ticket))
    }

    fn fixed_owner(&self, visit: Visit) -> Option<BoundService> {
        let bound = self.fixed?;
        if visit.admission.get() != u64::from(bound.generation.get())
            || super::service_scope() != ServiceScope::Private(bound)
            || super::TEARDOWN.draining() { return None; }
        Some(bound)
    }

    fn active(&self, visit: Visit, scope: Scope) -> Option<Publication> {
        self.active.filter(|active| {
            active.visit == visit
                && matches!(scope, Scope::Internal(current) if current == visit)
                && owns(visit)
        })
    }
}

// Allocation belongs to the editor-side visit publication. Native hooks only
// borrow this scratch under the existing descriptor reservation lock.
/// P2 C21: a Pando visit's fixed datagram, counted by class only (one relaxed add). The game's own
/// datagram passes unchanged; only what keeps a service's data at its own service is declined.
fn pando_datagram(bound: BoundService, address: SocketAddrV4) -> Option<SocketAddrV4> {
    use crate::relay::quickplay::pando::visit::{StreamNote, STREAM_NOTES};
    let checked = super::account::pando_datagram(bound, address);
    STREAM_NOTES.note(checked.map_or_else(StreamNote::datagram_miss, |_| StreamNote::DatagramGame));
    checked.ok()
}

/// Ruling 946 B, outgoing only: as `pando_datagram`; a datagram to the visit's made-up secondary
/// NAT address goes to its primary NAT server on the same port (the alias never leaves the console).
fn pando_datagram_out(bound: BoundService, address: SocketAddrV4) -> Option<SocketAddrV4> {
    use crate::relay::quickplay::pando::visit::{StreamNote, STREAM_NOTES};
    let checked = super::account::pando_outbound(bound, address);
    STREAM_NOTES.note(checked.map_or_else(StreamNote::datagram_miss, |_| StreamNote::DatagramGame));
    checked.ok()
}

pub(super) fn prepare_fixed(bound: BoundService) -> io::Result<()> {
    let mut state = STATE.lock().map_err(|_| io::ErrorKind::Other)?;
    // Pando's fixed datagrams route only through its own route table (send/recv_guest).
    if !matches!(bound.service, ServiceId::EdenNso | ServiceId::Pando) || state.fixed.is_some() || state.active.is_some() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    state.packet = Some(vec![0; BUFFER].into_boxed_slice());
    state.fixed = Some(bound);
    // A Pando visit records the game's error paths as a relay visit does (P2 C15): its
    // `net leave why=...` lines; disarmed in `retire_fixed`.
    if bound.service == ServiceId::Pando { crate::net_state::LEAVES.arm(true); }
    Ok(())
}

pub(super) fn retire_fixed(bound: BoundService) {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if state.fixed == Some(bound) {
        state.fixed = None;
        state.packet = None;
        if bound.service == ServiceId::Pando { crate::net_state::LEAVES.arm(false); }
    }
}

pub(super) fn fixed_drained(bound: BoundService) -> bool {
    STATE.try_lock().is_ok_and(|state| !state.slots.iter().flatten().any(|fd|
        fd.serial == 0 && fd.visit.admission.get() == u64::from(bound.generation.get())))
}

/// P2 C22 (reference row 8, eden-nx `sockets/bsd.cpp`): Pia's NAT-check reply (16 bytes from
/// port 10025 or 10125: type, external port, external address, server address, big-endian)
/// names the external address and the external port of this socket's local port, for the
/// outgoing station rewrite. The datagram itself is the game's and passes unchanged.
fn pando_nat_reply(bound: BoundService, fd: i32, source: SocketAddrV4, raw: &[u8]) {
    if raw.len() != 16 || !matches!(source.port(), 10025 | 10125) { return; }
    let Ok(port) = u16::try_from(u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]])) else { return };
    let external = SocketAddrV4::new(Ipv4Addr::new(raw[8], raw[9], raw[10], raw[11]), port);
    let mut local = super::super::native(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    let mut len = size_of::<Address>() as u32;
    let local = if unsafe { local_address(fd, &mut local, &mut len) } == 0 {
        endpoint(&local).map_or(0, |address| address.port())
    } else { 0 };
    super::account::pando_observe_nat(bound, *source.ip(), local, external);
}

unsafe extern "C" {
    #[link_name = "_ZN2nn6socket12SetLastErrnoEi"]
    fn set_errno(code: i32);
    #[link_name = "_ZN2nn6socket11GetSockNameEiP8sockaddrPj"]
    fn local_address(fd: i32, output: *mut Address, len: *mut u32) -> i32;
}

fn fail(code: i32) -> isize {
    unsafe { set_errno(code) };
    -1
}

fn owns(visit: Visit) -> bool {
    matches!(native_scope(), Scope::Internal(current) if current == visit)
}

fn endpoint(address: &Address) -> Option<SocketAddrV4> {
    (i32::from(address.sin_family) == libc::AF_INET).then(|| {
        SocketAddrV4::new(
            address.sin_addr.s_addr.to_ne_bytes().into(),
            u16::from_be(address.sin_port),
        )
    })
}

fn pack(packet: &mut [u8], serial: u64, address: SocketAddrV4, payload: &[u8]) -> Option<usize> {
    let n = HEADER + payload.len();
    let out = packet.get_mut(..n)?;
    out[..8].copy_from_slice(&serial.to_be_bytes());
    out[8..12].copy_from_slice(&address.ip().octets());
    out[12..14].copy_from_slice(&address.port().to_be_bytes());
    out[HEADER..].copy_from_slice(payload);
    Some(n)
}

fn unpack(packet: &[u8]) -> Option<(u64, SocketAddrV4, &[u8])> {
    let (header, payload) = packet.split_at_checked(HEADER)?;
    let serial = u64::from_be_bytes(header[..8].try_into().ok()?);
    let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&header[8..12]).ok()?);
    let port = u16::from_be_bytes(header[12..14].try_into().ok()?);
    Some((serial, SocketAddrV4::new(ip, port), payload))
}

unsafe fn bind_loopback(bind: Bind, fd: i32, port: u16) -> Option<u16> {
    let mut address = super::super::native(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let mut len = size_of::<Address>() as u32;
    if unsafe { bind(fd, &address, len) } < 0
        || unsafe { local_address(fd, &mut address, &mut len) } < 0
    {
        return None;
    }
    endpoint(&address)
        .filter(|source| source.ip().is_loopback())
        .map(|source| source.port())
}

// Both qualified constructors supply the native device and their own SDK Socket target.
unsafe fn open_device(
    open: Open, close: Close, domain: i32, kind: i32, protocol: i32, native: usize,
) -> i32 {
    let udp = (domain, kind, protocol) == (2, 2, 17);
    if native == 0 || (!udp && (domain, kind, protocol) != (2, 1, 6)) {
        return fail(22) as i32;
    }
    let Some(bound) = super::park::owner() else { return fail(107) as i32 };
    let owner = match super::service_scope() {
        ServiceScope::Stock if bound.service == ServiceId::Nintendo => None,
        ServiceScope::Private(current) if current == bound => {
            super::NativeProfile::visit(u64::from(bound.generation.get()))
        }
        _ => return fail(107) as i32,
    };
    let Ok(permit) = REGISTRY.io_owner(bound) else { return fail(107) as i32 };
    let Ok(mut state) = STATE.try_lock() else { return fail(11) as i32 };
    forget_retired(&mut state);
    let Some(device) = state.devices.iter().position(Option::is_none) else {
        return fail(24) as i32;
    };
    if state.devices.iter().flatten().any(|record| record.native == native) {
        return fail(107) as i32;
    }
    let route = if let Some(visit) = owner.filter(|_| udp) {
        let fixed = state.fixed_owner(visit).is_some();
        if super::TEARDOWN.draining() || (!fixed && state.active(visit, Scope::Internal(visit)).is_none()) {
            return fail(107) as i32;
        }
        let Some(slot) = state.slots.iter().position(Option::is_none) else {
            return fail(24) as i32;
        };
        let Some(serial) = state.next.checked_add(1) else { return fail(24) as i32 };
        Some((slot, visit, fixed, serial))
    } else {
        None
    };
    let fd = unsafe { open(domain, kind, protocol) };
    if fd < 0 { return fd; }
    let ticket = match REGISTRY.enroll_native_fd(&permit, fd, &NATIVE_CLOSE_READY) {
        Ok(ticket) => ticket,
        Err(refused) => {
            if unsafe { close(fd) } != 0 { REGISTRY.uncertain(bound); }
            // A busy registry is transient: would-block, not descriptor exhaustion.
            return fail(if refused == RegistryError::Busy { 11 } else { 24 }) as i32;
        }
    };
    state.devices[device] = Some(Device { native, udp, ticket });
    SERIALS.publish(device, native, fd, ticket.serial());
    if let Some((slot, visit, fixed, serial)) = route {
        state.next = serial;
        state.slots[slot] = Some(Descriptor {
            visit, serial: if fixed { 0 } else { serial }, fd, port: 0,
        });
    }
    // Counted for events.log only (coordinator Ruling 531): one relaxed add.
    if udp { crate::net_state::ARRIVALS.opened(route.is_some()); }
    fd
}

// Main's Connect and UDP calls independently supply the raw device identity.
// Keep the issued ticket through the real SDK operation.
pub(super) fn device_ticket(fd: i32, native: usize) -> Option<Ticket> {
    try_device_ticket(fd, native).ok()
}

// Main Send can retry contention. Connect keeps its existing Option contract.
pub(super) fn try_device_ticket(fd: i32, native: usize) -> Result<Ticket, RegistryError> {
    Ticket::try_device(&STATE, |state| Some(state.devices[state.device(fd, native)?]?.ticket))
}

fn matched_device(fd: i32, native: usize) -> Result<Device, isize> {
    let state = table().ok_or_else(|| fail(11))?;
    let index = state.device(fd, native).ok_or_else(|| fail(107))?;
    state.devices[index].ok_or_else(|| fail(107))
}

fn device_io(device: Device) -> Result<(BoundService, IoPermit<'static>), isize> {
    let ticket = device.ticket;
    let bound = ticket.owner();
    let matches = match super::service_scope() {
        ServiceScope::Stock => bound.service == ServiceId::Nintendo,
        ServiceScope::Private(current) => bound == current,
        ServiceScope::Closed => false,
    };
    if !matches { return Err(fail(107)); }
    // Pia's send and receive threads and the visit worker share this table.
    REGISTRY.io(ticket).map(|permit| (bound, permit)).map_err(|refused| fail(refused.native_errno()))
}

unsafe fn bind_guest(bind: Bind, (fd, ticket): (i32, Ticket), address: *const Address, len: u32) -> i32 {
    let scope = native_scope();
    let Ok(mut state) = STATE.try_lock() else { return fail(11) as i32 };
    let Some(index) = state.descriptor(fd) else { return fail(107) as i32 };
    let mut owner = state.slots[index].unwrap();
    if owner.serial == 0 {
        if state.fixed_owner(owner.visit).is_none() { return fail(107) as i32; }
        if address.is_null() || len as usize != size_of::<Address>()
            || endpoint(&unsafe { address.read_unaligned() }).is_none() { return fail(22) as i32; }
        // Preserve native LAN source binding. Every remote datagram is gated separately.
        return unsafe { bind(fd, address, len) };
    }
    let Some(active) = state.active(owner.visit, scope) else {
        return fail(107) as i32;
    };
    if address.is_null() || len as usize != size_of::<Address>() || owner.port != 0 {
        return fail(22) as i32;
    }
    let Some(request) = endpoint(&unsafe { address.read_unaligned() }) else {
        return fail(22) as i32;
    };
    if !request.ip().is_unspecified() && *request.ip() != active.address {
        return fail(13) as i32;
    }
    let Some(port) = (unsafe { bind_loopback(bind, fd, request.port()) }) else {
        return -1;
    };
    owner.port = port;
    state.slots[index] = Some(owner);
    PORTS.set(index, port, ticket.serial());
    crate::net_state::ARRIVALS.bound(index, port, false);
    0
}

unsafe fn send_guest(
    (send, bind): (SendTo, Bind),
    (fd, ticket): (i32, Ticket),
    data: *const u8,
    n: usize,
    flags: i32,
    address: *const Address,
    len: u32,
) -> isize {
    // Each refusal this hook answers with is counted for the Bridge: one relaxed add.
    let refuse = |code: i32| {
        crate::net_state::TAPS.hook_refused(code);
        fail(code)
    };
    let scope = native_scope();
    let Some(mut state) = table() else { return refuse(11) };
    let Some(index) = state.descriptor(fd) else { return refuse(107) };
    let mut owner = state.slots[index].unwrap();
    if n > MAX_PAYLOAD {
        return refuse(90);
    }
    if address.is_null()
        || len as usize != size_of::<Address>()
        || (n != 0 && data.is_null())
        || flags & !DONTWAIT != 0
    {
        return refuse(22);
    }
    let Some(to) = endpoint(&unsafe { address.read_unaligned() }) else {
        return refuse(22);
    };
    if owner.serial == 0 {
        let Some(bound) = state.fixed_owner(owner.visit) else { return refuse(107) };
        let send_to = |target: SocketAddrV4| {
            let dest = super::super::native(target);
            unsafe { send(fd, data, n, flags | DONTWAIT, &dest, len) }
        };
        // Pando: the lock-free table passes the game's own datagram unchanged (P2 C21); nothing
        // is looked up. Ruling 946 B: only the made-up secondary NAT address is carried to the
        // primary NAT server on the same port.
        if bound.service == ServiceId::Pando {
            return pando_datagram_out(bound, to).map_or_else(|| refuse(13), send_to);
        }
        return super::account::with_companion(bound, |v| v.datagram(bound, to, false).map(send_to))
            .unwrap_or_else(|| refuse(13));
    }
    let Some(active) = state.active(owner.visit, scope) else {
        return refuse(107);
    };
    if to.port() == 0 {
        return refuse(13);
    }
    // Any peer the private relay hands over is reached (operator order 2026-12-20, coordinator
    // Ruling 502): the datagram only goes to the loopback forwarder, which sends it to the
    // relay endpoint that admitted this visit and never anywhere else.
    // Only the forwarder counts an admission, after validating the route.
    if owner.port == 0 {
        let Some(port) = (unsafe { bind_loopback(bind, fd, 0) }) else {
            return -1;
        };
        owner.port = port;
        state.slots[index] = Some(owner);
        PORTS.set(index, port, ticket.serial());
        crate::net_state::ARRIVALS.bound(index, port, true);
    }
    // The table is released before the native call: the forwarder and Pia's other
    // thread need it meanwhile. The caller's registry permit keeps the descriptor,
    // and the forwarder checks the serial packed here against the table again.
    let Some(mut scratch) = SCRATCH.claim(index, Direction::Send) else { return refuse(11) };
    drop(state);
    let data = if n == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data, n) }
    };
    let packet = scratch.bytes();
    let Some(length) = pack(packet, owner.serial, to, data) else {
        return refuse(90);
    };
    if !owns(owner.visit) {
        return refuse(107);
    }
    let bridge = super::super::native(active.loopback);
    let count = unsafe { send(fd, packet.as_ptr(), length, flags | DONTWAIT, &bridge, len) };
    match count {
        -1 => -1,
        count if count == length as isize => n as isize,
        _ => refuse(5),
    }
}

unsafe fn recv_guest(
    recv: RecvFrom,
    fd: i32,
    out: *mut u8,
    capacity: usize,
    flags: i32,
    address: *mut Address,
    len: *mut u32,
) -> isize {
    let scope = native_scope();
    let Some(mut state) = table() else { return fail(11) };
    let Some(index) = state.descriptor(fd) else { return fail(107) };
    let Some(owner) = state.slots[index] else { return fail(107) };
    let fixed = state.fixed_owner(owner.visit).filter(|_| owner.serial == 0);
    let relay = state.active(owner.visit, scope).filter(|_| owner.serial != 0);
    if fixed.is_none() && relay.is_none() { return fail(107); }
    if relay.is_some() && owner.port == 0 { return fail(11); }
    if (capacity != 0 && out.is_null())
        || (!address.is_null() && len.is_null())
        || flags & !DONTWAIT != 0
    {
        return fail(22);
    }
    // The relay path releases the table before the native call, as the send hook does;
    // what follows needs only the copies taken above and the visit's scope.
    let mut scratch = None;
    let packet = if fixed.is_some() {
        let Some(packet) = &mut state.packet else {
            return fail(107);
        };
        &mut packet[..]
    } else {
        let Some(claim) = SCRATCH.claim(index, Direction::Receive) else { return fail(11) };
        drop(state);
        scratch.insert(claim).bytes()
    };
    let mut source = super::super::native(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    let mut from_len = size_of::<Address>() as u32;
    let n = unsafe {
        recv(
            fd,
            packet.as_mut_ptr(),
            packet.len(),
            flags | DONTWAIT,
            &mut source,
            &mut from_len,
        )
    };
    if n < 0 {
        return n;
    }
    if from_len as usize != size_of::<Address>() || !owns(owner.visit) { return fail(11); }
    let Some(source) = endpoint(&source) else { return fail(11) };
    let Some(raw) = packet.get(..n as usize) else { return fail(11) };
    let (from, payload) = if let Some(bound) = fixed {
        if super::TEARDOWN.draining() { return fail(107); }
        let from = if bound.service == ServiceId::Pando {
            pando_datagram(bound, source)
        } else {
            super::account::with_companion(bound, |v| v.datagram(bound, source, true))
        };
        let Some(from) = from else { return fail(11) };
        if bound.service == ServiceId::Pando { pando_nat_reply(bound, fd, source, raw); }
        (from, raw)
    } else {
        let Some((serial, from, payload)) = unpack(raw) else { return fail(11) };
        if serial != owner.serial || !relay.is_some_and(|relay| source == relay.loopback) {
            return fail(11);
        }
        (from, payload)
    };
    let count = capacity.min(payload.len());
    if count != 0 {
        unsafe { std::ptr::copy_nonoverlapping(payload.as_ptr(), out, count) };
    }
    if !address.is_null() {
        let value = super::super::native(from);
        let actual = size_of::<Address>() as u32;
        let supplied = unsafe { len.read_unaligned() };
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&value as *const Address).cast::<u8>(),
                address.cast(),
                supplied.min(actual) as usize,
            );
            len.write_unaligned(actual);
        }
    }
    count as isize
}

// The shared enum Close has one separate Local Wireless caller. Online
// callers pass their raw device in X19 and clear its descriptor after Close.
pub(in crate::runtime) unsafe fn shared_close(
    fd: i32, original: usize, caller: usize, native: usize,
) -> Option<usize> {
    let retail = RETAIL.get()?;
    if !NATIVE_CLOSE_READY.load(Ordering::Acquire) { return None; }
    if !matches!(caller.checked_sub(retail.base), Some(0x1be0f0 | 0x1be148)) {
        // Local Wireless and other callers retain their close path for
        // unowned fds. A recycled number owned by Online cannot authorize
        // close without the exact Online device and its ticket.
        if fd < 0 { return None; }
        return match REGISTRY.lookup(Handle::Fd(fd)) {
            Ok(None) => None,
            Ok(Some(_)) => Some(fail(107) as usize),
            Err(_) => Some(fail(11) as usize),
        };
    }
    Some(unsafe { close_device(retail.close, original, fd, native) })
}

// Drop a closed device's row, its mirror entry and its relay slot.
fn forget(state: &mut State, index: usize, fd: i32) {
    state.devices[index] = None;
    SERIALS.clear(index);
    if let Some(slot) = state.descriptor(fd) {
        if let Some(owner) = state.slots[slot] {
            crate::net_state::ARRIVALS.closed(slot, owner.port);
        }
        state.slots[slot] = None;
        PORTS.set(slot, 0, 0);
    }
}

// Rows whose Close was made while another thread held this table. Every
// holder that can enroll or close a device clears them first, so a reused
// number never meets its predecessor's row.
fn forget_retired(state: &mut State) {
    for index in 0..state.devices.len() {
        let Some(device) = state.devices[index] else { continue };
        if let (true, Handle::Fd(fd)) = (REGISTRY.retired_by_game(device.ticket), device.ticket.handle()) {
            forget(state, index, fd);
        }
    }
}

unsafe fn close_device(close: Close, original: usize, fd: i32, native: usize) -> usize {
    if original != close as usize { return fail(107) as usize; }
    if fd < 0 { return unsafe { close(fd) } as usize; }
    // The game clears the fd even when Close fails, so contention must never
    // keep it open: a held table or registry, or I/O on another thread.
    let mut state = STATE.try_lock().ok();
    if let Some(state) = state.as_deref_mut() { forget_retired(state); }
    let row = state.as_deref().map(|state| state.device(fd, native));
    let ticket = |index: usize| state.as_deref().and_then(|state| state.devices[index]).map(|d| d.ticket);
    let operation = match device_close(&REGISTRY, row.map(|row| row.and_then(ticket)), || SERIALS.lookup(native, fd)) {
        Ok(operation) => operation,
        Err(kept) => {
            if let Some(owner) = kept.fault { REGISTRY.uncertain(owner); }
            crate::net_state::ARRIVALS.close_kept(kept.reason);
            return fail(kept.errno) as usize;
        }
    };
    let result = unsafe { close(fd) };
    operation.finish(result == 0);
    if result != 0 {
        crate::net_state::ARRIVALS.close_kept(3);
    } else if let (Some(state), Some(Some(index))) = (state.as_deref_mut(), row) {
        forget(state, index, fd);
    }
    result as usize
}

unsafe fn bind_device(
    (fd, device): (i32, Device), bind: Bind, address: *const Address, len: u32,
) -> i32 {
    let Ok((bound, _permit)) = device_io(device) else { return fail(107) as i32 };
    if bound.service == ServiceId::Nintendo || !device.udp {
        unsafe { bind(fd, address, len) }
    } else {
        unsafe { bind_guest(bind, (fd, device.ticket), address, len) }
    }
}

unsafe fn send_device(
    (fd, device): (i32, Device), (send, bind): (SendTo, Bind), data: *const u8,
    n: usize, flags: i32, address: *const Address, len: u32,
) -> isize {
    // Keep the errno device_io chose: a busy registry is would-block.
    let (bound, _permit) = match device_io(device) { Ok(io) => io, Err(result) => return result };
    if bound.service == ServiceId::Nintendo {
        unsafe { send(fd, data, n, flags, address, len) }
    } else if device.udp {
        unsafe { send_guest((send, bind), (fd, device.ticket), data, n, flags, address, len) }
    } else {
        fail(107)
    }
}

unsafe fn recv_device(
    (fd, device): (i32, Device), recv: RecvFrom, out: *mut u8, n: usize,
    flags: i32, address: *mut Address, len: *mut u32,
) -> isize {
    // Keep the errno device_io chose: a busy registry is would-block.
    let (bound, _permit) = match device_io(device) { Ok(io) => io, Err(result) => return result };
    if bound.service == ServiceId::Nintendo {
        unsafe { recv(fd, out, n, flags, address, len) }
    } else if device.udp {
        unsafe { recv_guest(recv, fd, out, n, flags, address, len) }
    } else {
        fail(107)
    }
}

// The two enum SendTo wrappers lose their raw device register before dispatch.
// Stash the incarnation from that exact device in the native call frame.
pub(in crate::runtime) unsafe fn enum_serial(native: usize) -> u64 {
    // Open and Close publish each enrollment through SERIALS while they hold
    // STATE, so the fd sampled here is judged without waiting on that lock.
    let fd = unsafe { (native as *const i32).read() };
    match SERIALS.lookup(native, fd) {
        Lookup::Serial(serial) => return serial_word(serial),
        Lookup::Mismatch => return MISMATCH,
        Lookup::Busy => return BUSY,
        Lookup::Absent => {}
    }
    // Zero explicitly identifies an untracked Local Wireless operation. A
    // deferred Online call with missing evidence must not inherit a later fd.
    let local = crate::runtime::BOOK.owns(fd)
        || crate::runtime::local_scene::MODE.visit().is_some()
        || crate::runtime::game::visit() != 0;
    if !local { return MISMATCH; }
    match REGISTRY.lookup(Handle::Fd(fd)) {
        Ok(None) => LOCAL,
        Err(RegistryError::Busy) => BUSY,
        _ => MISMATCH,
    }
}

// Contention reported to the game as the SDK's would-block, never a hard error.
pub(in crate::runtime) fn would_block() -> usize {
    fail(11) as usize
}

fn enum_send_device(fd: i32, serial: u32) -> Result<Device, isize> {
    if serial == 0 { return Err(fail(107)); }
    let state = table().ok_or_else(|| fail(11))?;
    state.devices.iter().flatten().copied().find(|device| {
        device.ticket.matches_fd(fd, serial)
    }).ok_or_else(|| fail(107))
}

// game::dispatch checks the exact retail caller and Local Wireless ownership.
// Use that caller's enum import directly, including the implicit UDP bind.
pub(in crate::runtime) unsafe fn enum_io(
    index: usize, args: *const usize, original: usize, native: usize, serial: u32, enum_bind: usize,
) -> usize {
    let Some(retail) = RETAIL.get() else { return fail(107) as usize };
    let get = |n: usize| unsafe { args.add(n).read() };
    let fd = get(0) as i32;
    if index == 15 {
        let open = unsafe { std::mem::transmute::<usize, Open>(original) };
        return unsafe { open_device(open, retail.close, fd, get(1) as i32, get(2) as i32, native) } as usize;
    }
    if index == 21 {
        return unsafe { close_device(retail.close, original, fd, native) };
    }

    let device = if index == 18 { enum_send_device(fd, serial) } else { matched_device(fd, native) };
    let device = match device { Ok(device) => device, Err(error) => return error as usize };
    match index {
        16 => {
            let bind = unsafe { std::mem::transmute::<usize, Bind>(original) };
            unsafe { bind_device((fd, device), bind, get(1) as *const Address, get(2) as u32) as usize }
        }
        18 => {
            let send = unsafe { std::mem::transmute::<usize, SendTo>(original) };
            let bind = unsafe { std::mem::transmute::<usize, Bind>(enum_bind) };
            unsafe {
                send_device((fd, device), (send, bind), get(1) as *const u8, get(2),
                    get(3) as i32, get(4) as *const Address, get(5) as u32) as usize
            }
        }
        19 => {
            let recv = unsafe { std::mem::transmute::<usize, RecvFrom>(original) };
            unsafe {
                recv_device((fd, device), recv, get(1) as *mut u8, get(2),
                    get(3) as i32, get(4) as *mut Address, get(5) as *mut u32) as usize
            }
        }
        _ => fail(107) as usize,
    }
}

#[unsafe(naked)]
unsafe extern "C" fn sdk_open_entry() {
    core::arch::naked_asm!("mov x3,x30", "mov x4,x20", "b {dispatch}", dispatch=sym sdk_open);
}

unsafe extern "C" fn sdk_open(
    domain: i32, kind: i32, protocol: i32, caller: usize, native: usize,
) -> i32 {
    let Some(retail) = RETAIL.get() else { return fail(107) as i32 };
    if caller.checked_sub(retail.base) != Some(0x1bd674) {
        return unsafe { (retail.open)(domain, kind, protocol) };
    }
    unsafe { open_device(retail.open, retail.close, domain, kind, protocol, native) }
}

#[unsafe(naked)]
unsafe extern "C" fn sdk_fcntl_entry() {
    core::arch::naked_asm!("mov x3,x30", "mov x4,x20", "b {dispatch}", dispatch=sym sdk_fcntl);
}

unsafe extern "C" fn sdk_fcntl(
    fd: i32, command: i32, value: i32, caller: usize, native: usize,
) -> i32 {
    let Some(retail) = RETAIL.get() else { return fail(107) as i32 };
    // Both genuine callers are in the constructor: GETFL and SETFL. The
    // remaining operations have no verified Main producer or alias close.
    let qualified = matches!(
        (caller.checked_sub(retail.base), command),
        (Some(0x1bd694), 3) | (Some(0x1bd6a4), 4)
    );
    if !qualified { return fail(22) as i32; }
    let device = match matched_device(fd, native) {
        Ok(device) => device,
        Err(result) => return result as i32,
    };
    let Ok((_bound, _permit)) = device_io(device) else { return fail(107) as i32 };
    unsafe { (retail.fcntl)(fd, command, value) }
}

#[unsafe(naked)]
unsafe extern "C" fn sdk_bind_entry() {
    core::arch::naked_asm!("mov x3,x30", "mov x4,x20", "b {dispatch}", dispatch=sym sdk_bind);
}

unsafe extern "C" fn sdk_bind(
    fd: i32, address: *const Address, len: u32, caller: usize, native: usize,
) -> i32 {
    let Some(retail) = RETAIL.get() else { return fail(107) as i32 };
    if caller.checked_sub(retail.base) != Some(0x1bd744) { return fail(107) as i32; }
    let device = match matched_device(fd, native) {
        Ok(device) => device,
        Err(result) => return result as i32,
    };
    unsafe { bind_device((fd, device), retail.bind, address, len) }
}

#[unsafe(naked)]
unsafe extern "C" fn sdk_send_entry() {
    core::arch::naked_asm!("mov x6,x30", "mov x7,x22", "b {dispatch}", dispatch=sym sdk_send);
}

unsafe extern "C" fn sdk_send(
    fd: i32, data: *const u8, n: usize, flags: i32, address: *const Address, len: u32,
    caller: usize, native: usize,
) -> isize {
    let Some(retail) = RETAIL.get() else { return fail(107) };
    if caller.checked_sub(retail.base) != Some(0x1bdae4) { return fail(107); }
    let device = match matched_device(fd, native) {
        Ok(device) => device,
        Err(result) => return result,
    };
    unsafe { send_device((fd, device), (retail.send, retail.bind), data, n, flags, address, len) }
}

#[unsafe(naked)]
unsafe extern "C" fn sdk_recv_entry() {
    core::arch::naked_asm!("mov x6,x30", "mov x7,x23", "b {dispatch}", dispatch=sym sdk_recv);
}

unsafe extern "C" fn sdk_recv(
    fd: i32, out: *mut u8, n: usize, flags: i32, address: *mut Address, len: *mut u32,
    caller: usize, native: usize,
) -> isize {
    let Some(retail) = RETAIL.get() else { return fail(107) };
    if caller.checked_sub(retail.base) != Some(0x1bd98c) { return fail(107); }
    let device = match matched_device(fd, native) {
        Ok(device) => device,
        Err(result) => return result,
    };
    unsafe { recv_device((fd, device), retail.recv, out, n, flags, address, len) }
}

// The Pia NAT caller supplies two immutable stock names. Other calls can
// resolve only numeric IPv4 literals, any range (operator order 2026-12-20,
// coordinator Ruling 502); a name is never looked up, which keeps Nintendo's
// names away from a private visit. Preserve SDK ownership
// of the allocated AddrInfo list so the original FreeAddrInfo can consume it.
unsafe extern "C" fn sdk_resolve(
    node: *const c_char,
    service: *const c_char,
    hints: *const c_void,
    result: *mut *mut c_void,
) -> i32 {
    let Some(retail) = RETAIL.get() else { return 8 };
    // Ruling 959 (F1 residual): a retail lookup holds Nintendo's registry permit across the call,
    // so the park cannot seal, and the NAT pair reset cannot run, while it is blocked in DNS.
    // No owner yet (hooks absent): unchanged. An owner already sealing: refused.
    let refuse = || { if !result.is_null() { unsafe { result.write(std::ptr::null_mut()) } } 8 };
    if !crate::runtime::quickplay::private_selected_this_boot() {
        let _stock = match super::park::owner() {
            Some(owner) => match super::park::permit(owner) { Ok(permit) => Some(permit), Err(_) => return 8 },
            None => None,
        };
        return unsafe { (retail.resolve)(node, service, hints, result) };
    }
    use crate::relay::quickplay::{eden_nso::Role, service::{ServiceId, ServiceScope}};
    if let Some(_stock) = crate::relay::park_transport::REGISTRY.stock_resolver(super::service_scope) {
        return unsafe { (retail.resolve)(node, service, hints, result) };
    }
    let scope = super::service_scope();
    if matches!(scope, ServiceScope::Stock) {
        return refuse();
    }
    if result.is_null() {
        return 8;
    }
    unsafe { result.write(std::ptr::null_mut()) };
    if node.is_null() || hints.is_null() || !service.is_null() {
        return 8;
    }
    let origin = (node as usize).checked_sub(retail.base);
    let address = match scope {
        ServiceScope::Private(bound) if bound.service == ServiceId::EdenNso => {
            // Both the qualified title literal and its declared role must match.
            let role = match origin {
                Some(PRIMARY_NAT_NAME) => Role::NatPrimary,
                Some(ALTERNATE_NAT_NAME) => Role::NatSecondary,
                _ => return 8,
            };
            let Ok(name) = unsafe { CStr::from_ptr(node) }.to_str() else { return 8 };
            super::account::with_companion(bound, |visit| visit.resolve_role(bound, role, name))
        }
        // Pando: the two qualified NAT literals only, from the visit's table; a name without a
        // route, or any other name, fails, and nothing is looked up (operator 2026-12-27: no
        // part of the NAT check goes to Nintendo). Ruling 946 B: the secondary is Pando's second
        // address, or SSC's made-up `NAT_ALIAS` (only while the primary route exists), which the
        // fixed send path carries to Pando's own NAT server on the same port.
        // P2 C17: each answer is counted by class (one relaxed add).
        ServiceScope::Private(bound) if bound.service == ServiceId::Pando => {
            use crate::relay::quickplay::pando::{nat_answer, visit::{StreamNote, STREAM_NOTES}, NatAnswer};
            let index = match origin {
                Some(PRIMARY_NAT_NAME) => Some(0),
                Some(ALTERNATE_NAT_NAME) => Some(1),
                _ => None,
            };
            let primary = super::account::pando_nat(bound, 0);
            let route = index.and_then(|index| super::account::pando_nat(bound, index));
            match nat_answer(index, primary, route) {
                NatAnswer::Route(address) => {
                    STREAM_NOTES.note(if index == Some(0) { StreamNote::NatPrimary } else { StreamNote::NatSecondary });
                    Some(address)
                }
                NatAnswer::Refused => {
                    STREAM_NOTES.note(if index.is_some() { StreamNote::NatRoute } else { StreamNote::NatName });
                    return 8;
                }
            }
        }
        _ => match origin {
            Some(PRIMARY_NAT_NAME) => Some(crate::relay::quickplay::GAME_SERVICE),
            Some(ALTERNATE_NAT_NAME) => Some(Ipv4Addr::new(10, 13, 255, 254)),
            _ => unsafe { CStr::from_ptr(node) }
                .to_str()
                .ok()
                .filter(|host| host.len() <= 15)
                .and_then(|host| host.parse::<Ipv4Addr>().ok())
                .inspect(|ip| if !crate::relay::relay_address(*ip) {
                    crate::net_state::widened(crate::net_state::Wide::Resolve);
                }),
        },
    };
    let Some(address) = address else { return 8 };
    let mut text = [0u8; 16];
    if io::Write::write_fmt(&mut &mut text[..15], format_args!("{address}")).is_err() {
        return 8;
    }

    // The checked Pia caller builds a 48-byte AddrInfo with int flags at zero.
    let mut numeric_hints = [0u64; 6];
    unsafe {
        std::ptr::copy_nonoverlapping(hints.cast::<u8>(), numeric_hints.as_mut_ptr().cast(), 48);
        let flags = numeric_hints.as_mut_ptr().cast::<i32>();
        flags.write(flags.read() | AI_NUMERICHOST);
        (retail.resolve)(
            text.as_ptr().cast(),
            service,
            numeric_hints.as_ptr().cast(),
            result,
        )
    }
}

pub(super) fn install() -> bool {
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    if !super::enum_udp::supported() || !super::save_native::windows_match_or_report(WINDOWS, |offset| {
        super::super::event(&format!("Online UDP/socket guard mismatch at Main+{offset:#x}"));
    }) {
        return false;
    }
    let sites = [&OPEN, &FCNTL, &BIND, &SEND, &RECV, &RESOLVE];
    let hooks = [
        sdk_open_entry as *const () as usize,
        sdk_fcntl_entry as *const () as usize,
        sdk_bind_entry as *const () as usize,
        sdk_send_entry as *const () as usize,
        sdk_recv_entry as *const () as usize,
        sdk_resolve as *const () as usize,
    ];
    let [Ok((open, a)), Ok((fcntl, b)), Ok((bind, c)), Ok((send, d)), Ok((recv, e)), Ok((resolve, f))] =
        sites.map(imports::qualify)
    else {
        return false;
    };
    let Some(close) = super::super::game::retail_close_original() else { return false };
    let previous = [a, b, c, d, e, f];
    if RETAIL
        .set(Retail {
            open: unsafe { std::mem::transmute::<usize, Open>(open) },
            fcntl: unsafe { std::mem::transmute::<usize, Fcntl>(fcntl) },
            close: unsafe { std::mem::transmute::<usize, Close>(close) },
            bind: unsafe { std::mem::transmute::<usize, Bind>(bind) },
            send: unsafe { std::mem::transmute::<usize, SendTo>(send) },
            recv: unsafe { std::mem::transmute::<usize, RecvFrom>(recv) },
            resolve: unsafe { std::mem::transmute::<usize, Resolve>(resolve) },
            base,
        })
        .is_err()
    {
        return false;
    }
    for (index, site) in sites.iter().enumerate() {
        let live = (base + site.slot) as *const usize;
        if unsafe { live.read_volatile() } == previous[index]
            && Patch::in_text(site.slot).data(hooks[index]).is_ok()
            && unsafe { live.read_volatile() } == hooks[index]
        {
            continue;
        }
        for n in (0..=index).rev() {
            let slot = sites[n].slot;
            if unsafe { ((base + slot) as *const usize).read_volatile() } == hooks[n] {
                let _ = Patch::in_text(slot).data(previous[n]);
            }
        }
        return false;
    }
    super::enum_udp::install();
    NATIVE_CLOSE_READY.store(true, Ordering::Release);
    true
}

pub(in crate::runtime) struct Forward {
    socket: BoundUdp,
    publication: Publication,
    // Scratch for relay-to-native packing.
    packet: Box<[u8]>,
    // The native-to-relay datagram last read, kept across passes while held.
    outgoing: Box<[u8]>,
    held: Held<SocketAddrV4>,
    // Per-visit counters, reported when this Forward drops.
    delivery: Arc<Counts>,
    forwarding: Counts,
}

impl Forward {
    pub(super) fn bind(visit: Visit, address: Ipv4Addr) -> io::Result<Self> {
        let bound = super::preparing_service(visit.admission.get()).ok_or(io::ErrorKind::NotConnected)?;
        let socket = BoundUdp::bind_scoped(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), Some(bound))?;
        let loopback = socket.bound_address()?;
        if *loopback.ip() != Ipv4Addr::LOCALHOST || loopback.port() == 0 {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let publication = Publication {
            visit,
            bound,
            address,
            loopback,
        };
        let mut state = STATE.lock().map_err(|_| io::ErrorKind::Other)?;
        if state.active.is_some() || state.fixed.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        SCRATCH.prepare();
        state.active = Some(publication);
        // From here the game's own-address questions get the relay's answer and its
        // error paths are recorded (coordinator Order R562); both end in Drop.
        crate::net_state::OWN.publish(bound.key(), address);
        crate::net_state::LEAVES.arm(true);
        Ok(Self {
            socket,
            publication,
            packet: vec![0; BUFFER].into_boxed_slice(),
            outgoing: vec![0; BUFFER].into_boxed_slice(),
            held: Held::new(),
            delivery: Arc::new(Counts::mirrored(crate::net_state::delivered)),
            // Held includes the local envelope. The log counts the game's bytes.
            forwarding: Counts::mirrored(|offer, len| crate::net_state::forwarded(offer, len.saturating_sub(HEADER))),
        })
    }

    /// Runs on the editor thread. STATE and then the registry are both only
    /// try-locked, so this path cannot wait on a game hook in either order
    /// (the open hook takes the registry before STATE). Contention on either
    /// is Busy: the datagram stays queued. STATE is released before the write.
    pub(super) fn deliver(&mut self, serial: u32, route: Route, payload: &[u8]) -> Offer {
        let visit = self.publication.visit;
        let state = match STATE.try_lock() {
            Ok(state) => state,
            Err(TryLockError::WouldBlock) => return Offer::Busy,
            Err(TryLockError::Poisoned(_)) => return Offer::Refused(Refusal::Poisoned),
        };
        if state.active(visit, Scope::Internal(visit)).is_none() || *route.to.ip() != self.publication.address {
            return Offer::Refused(Refusal::Inactive);
        }
        let Some(owner) = state
            .slots
            .iter()
            .flatten()
            .find(|owner| owner.visit == visit && owner.port == route.to.port())
            .copied()
        else {
            return Offer::Refused(Refusal::NoSlot);
        };
        let Some(ticket) = state.datagram_ticket(owner.fd)
            .filter(|ticket| ticket.owner() == self.publication.bound) else { return Offer::Refused(Refusal::NoTicket) };
        // A delayed frame cannot follow a port across Close, even if the fd number is reused.
        if !ticket.matches_fd(owner.fd, serial) { return Offer::Refused(Refusal::Stale); }
        let _permit = match REGISTRY.io(ticket) {
            Ok(permit) => permit,
            Err(RegistryError::Busy) => return Offer::Busy,
            Err(_) => return Offer::Refused(Refusal::Registry),
        };
        // The permit keeps the socket; the game's hooks get the table back before the write.
        drop(state);
        let Some(n) = pack(&mut self.packet, owner.serial, route.from, payload) else {
            return Offer::Refused(Refusal::Pack);
        };
        if !owns(visit) { return Offer::Refused(Refusal::NotReady); }
        let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, owner.port);
        Offer::from_loopback_write(self.socket.write_unlogged(destination, &self.packet[..n]), n)
    }

    /// Counters for [`Forward::deliver`]; the caller's drain records into them.
    pub(super) fn delivery(&self) -> Arc<Counts> {
        Arc::clone(&self.delivery)
    }

    /// Native-to-relay direction, on the editor thread. A datagram read from
    /// the forward socket cannot be put back, so it is kept in `outgoing`
    /// while STATE, the registry or the outer socket is busy and is sent
    /// first on the next pass. Every other outcome is counted by reason.
    /// `send` answers Retry when the outer socket would block and
    /// InvalidInput when the relay refuses the route.
    pub(super) fn service(
        &mut self,
        now_ms: u64,
        mut send: impl FnMut(Route, &[u8]) -> io::Result<Offer>,
    ) -> io::Result<()> {
        self.held.at(now_ms);
        let visit = self.publication.visit;
        let publication = self.publication;
        let socket = &self.socket;
        let outgoing = std::cell::RefCell::new(&mut self.outgoing[..]);
        self.held.pump(
            16,
            &self.forwarding,
            || {
                if !owns(visit) { return Ok(None); }
                socket.read(&mut outgoing.borrow_mut()[..])
            },
            |source: SocketAddrV4, len| {
                let outgoing = outgoing.borrow();
                if *source.ip() != Ipv4Addr::LOCALHOST {
                    return Ok(Offer::Refused(Refusal::Foreign));
                }
                let Some((serial, to, payload)) = unpack(&outgoing[..len]) else {
                    return Ok(Offer::Refused(Refusal::Foreign));
                };
                let state = match STATE.try_lock() {
                    Ok(state) => state,
                    Err(TryLockError::WouldBlock) => return Ok(Offer::Busy),
                    Err(TryLockError::Poisoned(_)) => return Ok(Offer::Refused(Refusal::Poisoned)),
                };
                if state.active(visit, Scope::Internal(visit)).is_none() {
                    return Ok(Offer::Refused(Refusal::Inactive));
                }
                let Some(owner) = state.slots.iter().flatten().find(|owner| {
                    owner.visit == visit && owner.serial == serial && owner.port == source.port()
                }) else { return Ok(Offer::Refused(Refusal::NoSlot)) };
                let Some(ticket) = state.datagram_ticket(owner.fd)
                    .filter(|ticket| ticket.owner() == publication.bound)
                    else { return Ok(Offer::Refused(Refusal::NoTicket)) };
                let _permit = match REGISTRY.io(ticket) {
                    Ok(permit) => permit,
                    Err(RegistryError::Busy) => return Ok(Offer::Busy),
                    Err(_) => return Ok(Offer::Refused(Refusal::Registry)),
                };
                drop(state);
                let route = Route {
                    from: SocketAddrV4::new(publication.address, source.port()),
                    to,
                    broadcast: false,
                };
                if !owns(visit) {
                    return Ok(Offer::Refused(Refusal::NotReady));
                }
                match send(route, payload) {
                    Ok(offer) => {
                        // Counted for events.log only (coordinator Ruling 531).
                        if offer == Offer::Delivered { crate::net_state::ARRIVALS.sent(*route.to.ip(), payload); }
                        Ok(offer)
                    }
                    Err(err) if err.kind() == io::ErrorKind::InvalidInput => Ok(Offer::Refused(Refusal::Denied)),
                    Err(err) => {
                        crate::net_state::TAPS.send_error(err.kind());
                        Err(err)
                    }
                }
            },
            std::thread::yield_now,
        )
    }
}

fn report(direction: &str, counts: &Counts) {
    let (delivered, retried, refused) = counts.take();
    let mut line = format!("Online UDP {direction}: delivered={delivered} retried={retried}");
    for (reason, count) in Refusal::ALL.iter().zip(refused) {
        line.push_str(&format!(" {reason:?}={count}"));
    }
    super::super::event(&line);
}

impl Drop for Forward {
    fn drop(&mut self) {
        if let Ok(mut state) = STATE.lock() {
            if state
                .active
                .is_some_and(|active| active.visit == self.publication.visit)
            {
                state.active = None;
                state.packet = None;
                crate::net_state::OWN.retire(self.publication.bound.key());
                crate::net_state::LEAVES.arm(false);
            }
        }
        report("delivery", &self.delivery);
        self.held.retire(&self.forwarding);
        report("forward", &self.forwarding);
        super::retail_tcp::report_unclosed();
    }
}
