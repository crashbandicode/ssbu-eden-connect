use super::*;
use std::sync::atomic::{AtomicI32, AtomicU32};
// Low 16 bits are the bound port, bit 16 carries SO_BROADCAST.
static TX_BIND: AtomicU32 = AtomicU32::new(0);
const BROADCAST: u32 = 1 << 16;
static FD: AtomicI32 = AtomicI32::new(-1);
static OWNER: AtomicU64 = AtomicU64::new(0);
unsafe extern "C" {
    #[link_name = "_ZN2nn6socket12SetLastErrnoEi"]
    fn set_errno(e: i32);
}
fn fail(e: i32) -> usize {
    unsafe { set_errno(e) };
    usize::MAX
}
fn again() -> usize {
    fail(11)
}
unsafe fn endpoint(ptr: usize, len: usize) -> Option<SocketAddrV4> {
    if ptr == 0 || len < 16 {
        return None;
    }
    let bytes = unsafe { (ptr as *const [u8; 8]).read() };
    if bytes[1] != 2 {
        return None;
    }
    Some(SocketAddrV4::new(
        Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]),
        u16::from_be_bytes([bytes[2], bytes[3]]),
    ))
}
pub(super) unsafe fn call(
    i: usize,
    epoch: u64,
    pc: usize,
    get: &impl Fn(usize) -> usize,
) -> Option<usize> {
    use crate::thread_gate::{BIND_RETURN, SOCKET_RETURN};
    if i == 20 {
        return None;
    } // The thread's real SDK errno also carries virtual errors.
    if i == 15 {
        if pc != SOCKET_RETURN
            || epoch == 0
            || epoch == u64::MAX
            || (get(0) as i32, get(1) as i32, get(2) as i32) != (2, 2, 17)
        {
            return None;
        }
        let valid = with_live(epoch, |l| {
            Ok(l.threads.station_call(pc, thread()) && l.service.worker.control.network().is_ok())
        });
        match valid {
            Ok(true) => (),
            Ok(false) => return None,
            Err(_) => return Some(again()),
        }
        let mut p = match SOCKETS.get()?.try_lock() {
            Ok(p) => p,
            Err(_) => return Some(again()),
        };
        if FD.load(Acquire) != -1 {
            return Some(fail(24));
        }
        let original: unsafe extern "C" fn(i32, i32, i32) -> i32 =
            unsafe { std::mem::transmute(ORIGINAL.get()?[15]) };
        let fd = unsafe { original(2, 2, 17) };
        if fd < 0 {
            return Some(usize::MAX);
        }
        if p.open(epoch, fd).is_none() {
            let close: unsafe extern "C" fn(i32) -> i32 =
                unsafe { std::mem::transmute(ORIGINAL.get()?[21]) };
            unsafe { close(fd) };
            return Some(fail(24));
        }
        TX_BIND.store(0, Release);
        SOCKET_GENERATION.store(p.tag().unwrap().generation, Release);
        OWNER.store(epoch, Release);
        FD.store(fd, Release);
        return Some(fd as usize);
    }
    let fd = get(0) as i32;
    if fd < 0 || FD.load(Acquire) != fd {
        return None;
    }
    if i == 18 {
        return Some(unsafe { send(fd, epoch, &get) });
    }
    let mut p = match SOCKETS.get()?.try_lock() {
        Ok(p) => p,
        Err(_) => return Some(again()),
    };
    let Some(t) = p.tag().filter(|t| t.fd == fd) else {
        return Some(fail(9));
    };
    if i == 21 {
        SOCKET_GENERATION.store(0, Release);
        p.close(t);
        FD.store(-1, Release);
        return None;
    } // original owns native reservation
    if OWNER.load(Acquire) != epoch
        || ADMISSION
            .session()
            .is_none_or(|(id, _)| u64::from(id.get()) != epoch)
        || LDN_STATE.load() != crate::ldn::State::Connected as u32
    {
        return Some(fail(107));
    }
    let val = match i {
        16 => {
            if pc != BIND_RETURN {
                return Some(fail(22));
            }
            let Some(mut a) = (unsafe { endpoint(get(1), get(2)) }) else {
                return Some(fail(22));
            };
            let Some(ip) = ADMISSION.assigned() else {
                return Some(fail(107));
            };
            if a.ip().is_unspecified() {
                a.set_ip(ip.into());
            }
            if a.ip().octets() != ip || a.port() == 0 || !p.bind(t, a) {
                fail(22)
            } else {
                TX_BIND.fetch_or(u32::from(a.port()), Release);
                0
            }
        }
        17 => {
            if get(1) as i32 != 0xffff || get(2) as i32 != 0x20 || get(4) != 4 || get(3) == 0 {
                return None;
            }
            let on = unsafe { (get(3) as *const i32).read_unaligned() } != 0;
            if p.broadcast(t, on) {
                if on {
                    TX_BIND.fetch_or(BROADCAST, Release);
                } else {
                    TX_BIND.fetch_and(!BROADCAST, Release);
                }
                0
            } else {
                fail(9)
            }
        }
        19 => {
            let n = get(2).min(crate::proxy::MAX_UDP);
            let flags = get(3);
            if flags & !0x82 != 0 || get(1) == 0 && n != 0 || get(4) != 0 && get(5) == 0 {
                return Some(fail(22));
            }
            let out = if n == 0 {
                &mut [][..]
            } else {
                unsafe { std::slice::from_raw_parts_mut(get(1) as *mut u8, n) }
            };
            let Some((from, size)) = p.receive(t, out, flags & 2 != 0) else {
                return Some(again());
            };
            if get(4) != 0 {
                let len = get(5) as *mut u32;
                let cap = unsafe { len.read_unaligned() } as usize;
                let mut bytes = [0u8; 16];
                bytes[0] = 16;
                bytes[1] = 2;
                bytes[2..4].copy_from_slice(&from.port().to_be_bytes());
                bytes[4..8].copy_from_slice(&from.ip().octets());
                unsafe {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), get(4) as *mut u8, cap.min(16));
                    len.write_unaligned(16);
                }
            }
            if size > n {
                fail(90)
            } else {
                size
            }
        }
        _ => return None,
    };
    Some(val)
}

/// Send uses its own preallocated producer. Worker ingress and queue drains
/// cannot refuse an otherwise admissible game send by holding a mutex.
unsafe fn send(fd: i32, epoch: u64, get: &impl Fn(usize) -> usize) -> usize {
    let generation = SOCKET_GENERATION.load(Acquire);
    let Some((id, ip)) = ADMISSION.session() else {
        return fail(107);
    };
    if generation == 0
        || u64::from(id.get()) != epoch
        || OWNER.load(Acquire) != epoch
        || LDN_STATE.load() != crate::ldn::State::Connected as u32
    {
        return fail(107);
    }
    let bound = TX_BIND.load(Acquire);
    if bound as u16 == 0 {
        return again();
    }
    let n = get(2);
    if n > crate::proxy::MAX_UDP {
        return fail(90);
    }
    if get(3) & !0x80 != 0 || get(1) == 0 && n != 0 {
        return fail(22);
    }
    let Some(to) = (unsafe { endpoint(get(4), get(5)) }) else {
        return fail(22);
    };
    let data = if n == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(get(1) as *const u8, n) }
    };
    let Some(outbox) = OUTBOX.get() else {
        return fail(107);
    };
    let Ok(mut writer) = outbox.try_lock() else {
        MARKS.mark(epoch, Verb::SendProducerBusy);
        return again();
    };
    if generation != SOCKET_GENERATION.load(Acquire) || fd != FD.load(Acquire) {
        return fail(9);
    }
    let tag = crate::datagram::Tag {
        fd,
        session: epoch,
        generation,
    };
    let route = crate::proxy::Route {
        from: SocketAddrV4::new(ip.into(), bound as u16),
        to,
        broadcast: bound & BROADCAST != 0 && to.ip().octets()[3] == 255,
    };
    if writer.send(tag, route, data) {
        n
    } else {
        MARKS.mark(epoch, Verb::SendOutboxFull);
        again()
    }
}
