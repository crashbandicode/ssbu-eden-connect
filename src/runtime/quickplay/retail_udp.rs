//! Native Pia keeps its SDK descriptors and poll semantics. Only the visit
//! worker can forward their loopback datagrams to the admitted relay.
use super::{account::Scope, native_scope, BoundService, BoundUdp, ServiceId, ServiceScope};
use crate::{
    https::Visit,
    imports::{self, Import},
    proxy::Route,
    relay::MAX_PAYLOAD,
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
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

type Address = libc::sockaddr_in;
type Open = unsafe extern "C" fn(i32, i32, i32) -> i32;
type Bind = unsafe extern "C" fn(i32, *const Address, u32) -> i32;
type SendTo = unsafe extern "C" fn(i32, *const u8, usize, i32, *const Address, u32) -> isize;
type RecvFrom = unsafe extern "C" fn(i32, *mut u8, usize, i32, *mut Address, *mut u32) -> isize;
type Close = unsafe extern "C" fn(i32) -> i32;
type Resolve =
    unsafe extern "C" fn(*const c_char, *const c_char, *const c_void, *mut *mut c_void) -> i32;

const OPEN: Import = Import {
    plt: 0x39c11f0,
    slot: 0x529f7d8,
    symbol: c"_ZN2nn6socket6SocketEiii",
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
    (0x1bd670, 0xc08fd8b7),
    (0x1bd740, 0x8cef01fb),
    (0x1bdae0, 0xda58f569),
    (0x1bd988, 0x31497f61),
    (0xba648, 0x8771f9fa),
    (0xba7f8, 0xfaea4ac2),
    (0xba4d0, 0xf1db4536),
    (0xba898, 0x91eb4f71),
    (0xc4f80, 0xa4c197f8),
    (0xc4fb8, 0x34da2894),
    (0xd1a98, 0xeadfab99),
];
struct Retail {
    open: Open,
    bind: Bind,
    send: SendTo,
    recv: RecvFrom,
    resolve: Resolve,
    base: usize,
}
static RETAIL: OnceLock<Retail> = OnceLock::new();
static HAS_DESCRIPTORS: AtomicBool = AtomicBool::new(false);
static STATE: Mutex<State> = Mutex::new(State {
    active: None,
    fixed: None,
    slots: [None; 16],
    next: 0,
    packet: None,
});

const HEADER: usize = 14;
const BUFFER: usize = HEADER + MAX_PAYLOAD;
const DONTWAIT: i32 = 0x80;

#[derive(Clone, Copy)]
struct Publication {
    visit: Visit,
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

struct State {
    active: Option<Publication>,
    fixed: Option<BoundService>,
    slots: [Option<Descriptor>; 16],
    next: u64,
    packet: Option<Box<[u8]>>,
}

impl State {
    fn descriptor(&self, fd: i32) -> Option<usize> {
        self.slots
            .iter()
            .position(|entry| entry.is_some_and(|owner| owner.fd == fd))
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
pub(super) fn prepare_fixed(bound: BoundService) -> io::Result<()> {
    let mut state = STATE.lock().map_err(|_| io::ErrorKind::Other)?;
    if bound.service != ServiceId::EdenNso || state.fixed.is_some() || state.active.is_some() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    state.packet = Some(vec![0; BUFFER].into_boxed_slice());
    state.fixed = Some(bound);
    Ok(())
}

pub(super) fn retire_fixed(bound: BoundService) {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if state.fixed == Some(bound) {
        state.fixed = None;
        state.packet = None;
    }
}

pub(super) fn fixed_drained(bound: BoundService) -> bool {
    STATE.try_lock().is_ok_and(|state| !state.slots.iter().flatten().any(|fd|
        fd.serial == 0 && fd.visit.admission.get() == u64::from(bound.generation.get())))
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

// Leave ordinary SDK calls on their existing no-lock path after a complete
// drain. If any private reservation remains, it takes precedence over Stock.
fn guest_state(scope: Scope) -> Result<Option<MutexGuard<'static, State>>, isize> {
    if matches!(scope, Scope::Stock) && !HAS_DESCRIPTORS.load(Ordering::Acquire) {
        return Ok(None);
    }
    STATE.try_lock().map(Some).map_err(|_| fail(11))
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

unsafe fn open_guest(open: Open, domain: i32, kind: i32, protocol: i32) -> i32 {
    let scope = native_scope();
    if matches!(scope, Scope::Stock) || (domain, kind, protocol) != (2, 2, 17) {
        return unsafe { open(domain, kind, protocol) };
    }
    let Scope::Internal(visit) = scope else {
        return fail(107) as i32;
    };
    let Ok(mut state) = STATE.try_lock() else {
        return fail(11) as i32;
    };
    let fixed = state.fixed_owner(visit).is_some();
    if super::TEARDOWN.draining() || (!fixed && state.active(visit, Scope::Internal(visit)).is_none()) {
        return fail(107) as i32;
    }
    let Some(slot) = state.slots.iter().position(Option::is_none) else {
        return fail(24) as i32;
    };
    let Some(serial) = state.next.checked_add(1) else {
        return fail(24) as i32;
    };
    let fd = unsafe { open(domain, kind, protocol) };
    if fd >= 0 {
        state.next = serial;
        state.slots[slot] = Some(Descriptor {
            visit,
            // Relay serials start at one. Zero reserves a direct companion fd.
            serial: if fixed { 0 } else { serial },
            fd,
            port: 0,
        });
        HAS_DESCRIPTORS.store(true, Ordering::Release);
    }
    fd
}

unsafe fn bind_guest(bind: Bind, fd: i32, address: *const Address, len: u32) -> i32 {
    let scope = native_scope();
    let mut state = match guest_state(scope) {
        Ok(Some(state)) => state,
        Ok(None) => return unsafe { bind(fd, address, len) },
        Err(rc) => return rc as i32,
    };
    let Some(index) = state.descriptor(fd) else {
        drop(state);
        return unsafe { bind(fd, address, len) };
    };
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
    0
}

unsafe fn send_guest(
    send: SendTo,
    fd: i32,
    data: *const u8,
    n: usize,
    flags: i32,
    address: *const Address,
    len: u32,
) -> isize {
    let scope = native_scope();
    let mut state = match guest_state(scope) {
        Ok(Some(state)) => state,
        Ok(None) => return unsafe { send(fd, data, n, flags, address, len) },
        Err(rc) => return rc,
    };
    let Some(index) = state.descriptor(fd) else {
        if matches!(scope, Scope::Stock) {
            drop(state);
            return unsafe { send(fd, data, n, flags, address, len) };
        }
        return fail(107);
    };
    let mut owner = state.slots[index].unwrap();
    if n > MAX_PAYLOAD {
        return fail(90);
    }
    if address.is_null()
        || len as usize != size_of::<Address>()
        || (n != 0 && data.is_null())
        || flags & !DONTWAIT != 0
    {
        return fail(22);
    }
    let Some(to) = endpoint(&unsafe { address.read_unaligned() }) else {
        return fail(22);
    };
    if owner.serial == 0 {
        let Some(bound) = state.fixed_owner(owner.visit) else { return fail(107) };
        return super::account::with_companion(bound, |v| {
            let target = v.datagram(bound, to, false)?;
            let dest = super::super::native(target);
            Some(unsafe { send(fd, data, n, flags | DONTWAIT, &dest, len) })
        }).unwrap_or_else(|| fail(13));
    }
    let Some(active) = state.active(owner.visit, scope) else {
        return fail(107);
    };
    if to.port() == 0 || !crate::relay::relay_address(*to.ip()) {
        return fail(13);
    }
    if owner.port == 0 {
        let Some(retail) = RETAIL.get() else {
            return fail(107);
        };
        let Some(port) = (unsafe { bind_loopback(retail.bind, fd, 0) }) else {
            return -1;
        };
        owner.port = port;
        state.slots[index] = Some(owner);
    }
    let data = if n == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data, n) }
    };
    let Some(packet) = &mut state.packet else {
        return fail(107);
    };
    let Some(length) = pack(packet, owner.serial, to, data) else {
        return fail(90);
    };
    let bridge = super::super::native(active.loopback);
    let count = unsafe { send(fd, packet.as_ptr(), length, flags | DONTWAIT, &bridge, len) };
    match count {
        -1 => -1,
        count if count == length as isize => n as isize,
        _ => fail(5),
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
    let mut state = match guest_state(scope) {
        Ok(Some(state)) => state,
        Ok(None) => return unsafe { recv(fd, out, capacity, flags, address, len) },
        Err(rc) => return rc,
    };
    let Some(owner) = state.descriptor(fd).and_then(|index| state.slots[index]) else {
        if matches!(scope, Scope::Stock) {
            drop(state);
            return unsafe { recv(fd, out, capacity, flags, address, len) };
        }
        return fail(107);
    };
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
    let Some(packet) = &mut state.packet else {
        return fail(107);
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
        let Some(from) = super::account::with_companion(bound, |v| v.datagram(bound, source, true))
            else { return fail(11) };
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

// Before calling SDK Close, exclude the loopback writer that owns the fd's
// current binding. The game's original close owns the SDK reservation.
unsafe fn close_guest(close: Close, fd: i32) -> Option<usize> {
    let Ok(mut state) = STATE.try_lock() else {
        return Some(fail(11) as usize);
    };
    let index = state.descriptor(fd)?;
    Some(unsafe { close_reserved(&mut state, index, close, fd) })
}

unsafe fn close_reserved(state: &mut State, index: usize, close: Close, fd: i32) -> usize {
    let rc = unsafe { close(fd) };
    if rc == 0 {
        state.slots[index] = None;
        HAS_DESCRIPTORS.store(state.slots.iter().any(Option::is_some), Ordering::Release);
    }
    rc as usize
}

// Main's enum imports already pass through the LDN stubs. A manufactured
// fixture uses this same entry, preserving a single owner of those GOT slots.
pub(in crate::runtime) unsafe fn shared(
    i: usize,
    get: &impl Fn(usize) -> usize,
    original: usize,
) -> Option<usize> {
    if !matches!(i, 15 | 16 | 18 | 19 | 21) {
        return None;
    }
    let fd = get(0) as i32;
    let scope = native_scope();
    if matches!(scope, Scope::Stock) {
        if i == 15 {
            return None;
        }
        let mut state = match guest_state(scope) {
            Ok(Some(state)) => state,
            Ok(None) => return None,
            Err(rc) => return Some(rc as usize),
        };
        let index = state.descriptor(fd)?;
        return Some(if i == 21 {
            unsafe {
                close_reserved(
                    &mut state,
                    index,
                    std::mem::transmute::<usize, Close>(original),
                    fd,
                )
            }
        } else {
            fail(107) as usize
        });
    }
    match i {
        15 => Some(unsafe {
            open_guest(
                std::mem::transmute::<usize, Open>(original),
                fd,
                get(1) as i32,
                get(2) as i32,
            )
        } as usize),
        16 => Some(unsafe {
            bind_guest(
                std::mem::transmute::<usize, Bind>(original),
                fd,
                get(1) as *const Address,
                get(2) as u32,
            )
        } as usize),
        18 => Some(unsafe {
            send_guest(
                std::mem::transmute::<usize, SendTo>(original),
                fd,
                get(1) as *const u8,
                get(2),
                get(3) as i32,
                get(4) as *const Address,
                get(5) as u32,
            )
        } as usize),
        19 => Some(unsafe {
            recv_guest(
                std::mem::transmute::<usize, RecvFrom>(original),
                fd,
                get(1) as *mut u8,
                get(2),
                get(3) as i32,
                get(4) as *mut Address,
                get(5) as *mut u32,
            )
        } as usize),
        21 => unsafe { close_guest(std::mem::transmute::<usize, Close>(original), fd) },
        _ => None,
    }
}

unsafe extern "C" fn sdk_open(domain: i32, kind: i32, protocol: i32) -> i32 {
    let Some(retail) = RETAIL.get() else {
        return fail(107) as i32;
    };
    if !crate::runtime::quickplay::private_selected_this_boot() { return unsafe { (retail.open)(domain, kind, protocol) }; }
    unsafe { open_guest(retail.open, domain, kind, protocol) }
}

unsafe extern "C" fn sdk_bind(fd: i32, address: *const Address, len: u32) -> i32 {
    let Some(retail) = RETAIL.get() else {
        return fail(107) as i32;
    };
    if !crate::runtime::quickplay::private_selected_this_boot() { return unsafe { (retail.bind)(fd, address, len) }; }
    unsafe { bind_guest(retail.bind, fd, address, len) }
}

unsafe extern "C" fn sdk_send(
    fd: i32,
    data: *const u8,
    n: usize,
    flags: i32,
    address: *const Address,
    len: u32,
) -> isize {
    let Some(retail) = RETAIL.get() else {
        return fail(107);
    };
    if !crate::runtime::quickplay::private_selected_this_boot() { return unsafe { (retail.send)(fd, data, n, flags, address, len) }; }
    unsafe { send_guest(retail.send, fd, data, n, flags, address, len) }
}

unsafe extern "C" fn sdk_recv(
    fd: i32,
    out: *mut u8,
    n: usize,
    flags: i32,
    address: *mut Address,
    len: *mut u32,
) -> isize {
    let Some(retail) = RETAIL.get() else {
        return fail(107);
    };
    if !crate::runtime::quickplay::private_selected_this_boot() { return unsafe { (retail.recv)(fd, out, n, flags, address, len) }; }
    unsafe { recv_guest(retail.recv, fd, out, n, flags, address, len) }
}

// The Pia NAT caller supplies two immutable stock names. Other calls can
// resolve only numeric addresses in the relay subnet. Preserve SDK ownership
// of the allocated AddrInfo list so the original FreeAddrInfo can consume it.
unsafe extern "C" fn sdk_resolve(
    node: *const c_char,
    service: *const c_char,
    hints: *const c_void,
    result: *mut *mut c_void,
) -> i32 {
    let Some(retail) = RETAIL.get() else { return 8 };
    if !crate::runtime::quickplay::private_selected_this_boot() { return unsafe { (retail.resolve)(node, service, hints, result) }; }
    use crate::relay::quickplay::{eden_nso::Role, service::{ServiceId, ServiceScope}};
    let scope = super::service_scope();
    if matches!(scope, ServiceScope::Stock) {
        return unsafe { (retail.resolve)(node, service, hints, result) };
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
        _ => match origin {
            Some(PRIMARY_NAT_NAME) => Some(crate::relay::quickplay::GAME_SERVICE),
            Some(ALTERNATE_NAT_NAME) => Some(Ipv4Addr::new(10, 13, 255, 254)),
            _ => unsafe { CStr::from_ptr(node) }
                .to_str()
                .ok()
                .filter(|host| host.len() <= 15)
                .and_then(|host| host.parse::<Ipv4Addr>().ok())
                .filter(|ip| crate::relay::relay_address(*ip)),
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
    if !WINDOWS.iter().all(|&(offset, expected)| {
        let bytes = unsafe { std::slice::from_raw_parts((base + offset) as *const u8, 64) };
        bytes.iter().fold(2166136261u32, |h, byte| {
            (h ^ u32::from(*byte)).wrapping_mul(16777619)
        }) == expected
    }) {
        return false;
    }
    let sites = [&OPEN, &BIND, &SEND, &RECV, &RESOLVE];
    let hooks = [
        sdk_open as *const () as usize,
        sdk_bind as *const () as usize,
        sdk_send as *const () as usize,
        sdk_recv as *const () as usize,
        sdk_resolve as *const () as usize,
    ];
    let [Ok((open, a)), Ok((bind, b)), Ok((send, c)), Ok((recv, d)), Ok((resolve, e))] =
        sites.map(imports::qualify)
    else {
        return false;
    };
    let previous = [a, b, c, d, e];
    if RETAIL
        .set(Retail {
            open: unsafe { std::mem::transmute::<usize, Open>(open) },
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
    true
}

pub(in crate::runtime) struct Forward {
    socket: BoundUdp,
    publication: Publication,
    packet: Box<[u8]>,
}

impl Forward {
    pub(super) fn bind(visit: Visit, address: Ipv4Addr) -> io::Result<Self> {
        let socket = BoundUdp::bind_address(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        let loopback = socket.bound_address()?;
        if *loopback.ip() != Ipv4Addr::LOCALHOST || loopback.port() == 0 {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let publication = Publication {
            visit,
            address,
            loopback,
        };
        let mut state = STATE.lock().map_err(|_| io::ErrorKind::Other)?;
        if state.active.is_some() || state.fixed.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state
            .packet
            .get_or_insert_with(|| vec![0; BUFFER].into_boxed_slice());
        state.active = Some(publication);
        Ok(Self {
            socket,
            publication,
            packet: vec![0; BUFFER].into_boxed_slice(),
        })
    }

    pub(super) fn drained(&self) -> bool {
        STATE.try_lock().is_ok_and(|state|
            !state.slots.iter().flatten().any(|fd| fd.visit == self.publication.visit))
    }

    pub(super) fn deliver(&mut self, route: Route, payload: &[u8]) {
        let visit = self.publication.visit;
        let Ok(state) = STATE.try_lock() else { return };
        if state.active(visit, Scope::Internal(visit)).is_none() || *route.to.ip() != self.publication.address {
            return;
        }
        let Some(owner) = state
            .slots
            .iter()
            .flatten()
            .find(|owner| owner.visit == visit && owner.port == route.to.port())
        else {
            return;
        };
        let Some(n) = pack(&mut self.packet, owner.serial, route.from, payload) else {
            return;
        };
        let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, owner.port);
        let _ = self.socket.write(destination, &self.packet[..n]);
    }

    pub(super) fn service(
        &mut self,
        mut send: impl FnMut(Route, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let visit = self.publication.visit;
        for _ in 0..16 {
            if !owns(visit) {
                break;
            }
            let Some((source, len)) = self.socket.read(&mut self.packet)? else {
                break;
            };
            if *source.ip() != Ipv4Addr::LOCALHOST {
                continue;
            }
            let Some((serial, to, payload)) = unpack(&self.packet[..len]) else {
                continue;
            };
            let Ok(state) = STATE.try_lock() else {
                continue;
            };
            if state.active(visit, Scope::Internal(visit)).is_none()
                || !state.slots.iter().flatten().any(|owner| {
                    owner.visit == visit && owner.serial == serial && owner.port == source.port()
                })
            {
                continue;
            }
            drop(state);
            let route = Route {
                from: SocketAddrV4::new(self.publication.address, source.port()),
                to,
                broadcast: false,
            };
            if !owns(visit) {
                break;
            }
            match send(route, payload) {
                Ok(()) => (),
                Err(err) if err.kind() == io::ErrorKind::InvalidInput => (),
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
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
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;

    unsafe extern "C" fn failed_close(_fd: i32) -> i32 {
        -1
    }

    unsafe extern "C" fn closed(fd: i32) -> i32 {
        i32::from(fd != 41)
    }

    #[test]
    fn stock_lookup_retains_private_fd_until_original_close_succeeds() {
        assert!(guest_state(Scope::Stock).unwrap().is_none());
        let visit = Visit {
            scene: NonZeroU64::new(1).unwrap(),
            admission: NonZeroU64::new(8).unwrap(),
        };
        let owner = Descriptor {
            visit,
            serial: 7,
            fd: 41,
            port: 0,
        };
        STATE.lock().unwrap().slots[0] = Some(owner);
        HAS_DESCRIPTORS.store(true, Ordering::Release);
        let mut state = guest_state(Scope::Stock).unwrap().unwrap();
        assert!(state.descriptor(42).is_none());
        let index = state.descriptor(owner.fd).unwrap();
        assert_eq!(
            unsafe { close_reserved(&mut state, index, failed_close, owner.fd) } as i32,
            -1
        );
        assert_eq!(state.descriptor(owner.fd), Some(index));
        assert_eq!(
            unsafe { close_reserved(&mut state, index, closed, owner.fd) },
            0
        );
        assert!(state.descriptor(owner.fd).is_none());
        drop(state);
        assert!(guest_state(Scope::Stock).unwrap().is_none());
    }
}
