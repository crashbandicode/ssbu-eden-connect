use super::*;
use crate::{datagram::Tag,socket_book::BROADCAST};
unsafe extern "C" {
    #[link_name = "_ZN2nn6socket12SetLastErrnoEi"]
    fn set_errno(e: i32);
}
fn fail(e: i32) -> usize {
    unsafe { set_errno(e) };
    usize::MAX
}
pub(super) fn disconnected() -> usize { fail(107) }
pub(super) unsafe fn native_open(domain: i32, ty: i32, protocol: i32) -> i32 {
    let open: unsafe extern "C" fn(i32, i32, i32) -> i32 =
        unsafe { std::mem::transmute(ORIGINAL.get().unwrap()[15]) };
    BOOK.native_open(|| unsafe { open(domain, ty, protocol) })
}
fn close_owned(fd: i32) -> Option<usize> {
    let close: unsafe extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(ORIGINAL.get()?[21]) };
    BOOK.close_with(fd, |fd| unsafe { close(fd) })
        .map(|rc| rc.map_or_else(fail, |value| value as usize))
}
pub(super) fn retained(i: usize, fd: i32) -> Option<usize> {
    if i == 21 { close_owned(fd) }
    else { BOOK.owns(fd).then(disconnected) }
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
// The game owns the actual SDK reservation until its native Close. Retirement
// cancels pending opens while preserving ownership of a published fd.
pub(super) fn retire() {
    BOOK.retire();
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
        if !in_network(){return Some(fail(107));}
        if !THREADS.station_call(pc,thread()){return None;}
        if BOOK.tag().is_some(){return Some(fail(24));}
        if !ADMISSION.session().is_some_and(|(id,_)|u64::from(id.get())==epoch){return Some(fail(107));}
        let original: unsafe extern "C" fn(i32, i32, i32) -> i32 =
            unsafe { std::mem::transmute(ORIGINAL.get()?[15]) };
        let close:unsafe extern "C" fn(i32)->i32=unsafe{std::mem::transmute(ORIGINAL.get()?[21])};
        return Some(match BOOK.open_with(epoch,||unsafe{original(2,2,17)},|fd|unsafe{close(fd)}) {
            Ok(tag)=>tag.fd as usize,Err(0)=>usize::MAX,Err(errno)=>fail(errno),
        });
    }
    let fd=get(0) as i32;
    if i == 21 { return close_owned(fd); }
    let Some(t) = BOOK.tag().filter(|t| t.fd == fd) else { return retained(i, fd); };
    if i==18{return Some(unsafe{send(t,epoch,&get)});}
    if t.session != epoch
        || ADMISSION
            .session()
            .is_none_or(|(id, _)| u64::from(id.get()) != epoch)
        || !in_network()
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
            if a.ip().octets() != ip || a.port() == 0 || !BOOK.bind(t, a.port()) {
                fail(22)
            } else {
                0
            }
        }
        17 => {
            if get(1) as i32 != 0xffff || get(2) as i32 != 0x20 || get(4) != 4 || get(3) == 0 {
                return None;
            }
            let on = unsafe { (get(3) as *const i32).read_unaligned() } != 0;
            if BOOK.broadcast(t,on){0}else{fail(9)}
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
            let Some((from, size)) = INCOMING.get()?.receive(t.generation,out,flags & 2 != 0) else {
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
unsafe fn send(t: Tag, epoch: u64, get: &impl Fn(usize) -> usize) -> usize {
    let generation = t.generation;
    let Some((id, ip, relay)) = ADMISSION.transport() else {
        return fail(107);
    };
    if generation == 0
        || u64::from(id.get()) != epoch
        || t.session != epoch
        || !in_network()
    {
        return fail(107);
    }
    let Some(bound)=BOOK.options(t) else{return fail(9);};
    if bound as u16 == 0 {
        return again();
    }
    let n = get(2);
    if n > crate::proxy::MAX_UDP || (n>crate::relay::MAX_PAYLOAD && relay) {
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
    let route = crate::proxy::Route {
        from: SocketAddrV4::new(ip.into(), bound as u16),
        to,
        broadcast: bound & BROADCAST != 0 && crate::model::directed_broadcast(ip,to.ip().octets(),relay),
    };
    if outbox.send(t, route, data) {
        // Atomics, and one non-blocking signal only when the worker waits.
        crate::wake::horizon::sent();
        n
    } else {
        MARKS.mark(epoch, Verb::SendOutboxFull);
        again()
    }
}
