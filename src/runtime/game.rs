//! Main-only callbacks. The ENet socket and SDK entry points are never patched.
use super::*;
use crate::{
    completion::sdk::Event,
    ldn::{Ip, Network, BAD_STATE, CONNECTION_FAILED},
    station::{Input, Service},
    thread_gate::Threads,
};
use std::{
    ptr::NonNull,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*},
        Mutex, OnceLock,
    },
};
mod sockets;
struct Live {
    epoch: NonZeroU32,
    service: Service<Event>,
    notice: Notice,
    threads: Threads,
}
impl Live {
    fn complete(&mut self, now: Instant) {
        if self.service.complete(now) { MARKS.mark(self.epoch.get().into(), Verb::CompletionCleanup); }
    }
    fn observe(&mut self) {
        self.notice.observe(&self.service.worker.control)
    }
}
static LIVE: Mutex<Option<Box<Live>>> = Mutex::new(None);
// 0 outside wireless, MAX a native visit. Loss never turns a room visit native.
static VISIT: AtomicU64 = AtomicU64::new(0);
static RESET: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicBool = AtomicBool::new(false);
static LOGGED: AtomicBool = AtomicBool::new(false);
static ENABLED: AtomicBool = AtomicBool::new(false);
static BASE: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL: OnceLock<[usize; 22]> = OnceLock::new();
unsafe extern "C" {
    #[link_name = "_ZN2nn2os11GetThreadIdEPKNS0_10ThreadTypeE"]
    fn tid(t: *const nn::os::ThreadType) -> u64;
}
fn thread() -> u64 {
    unsafe { tid(nn::os::GetCurrentThread()) }
}
pub(super) fn admit(epoch: NonZeroU32, ip: Ip, notice: Notice) {
    *LIVE.lock().unwrap() = Some(Box::new(Live {
        epoch,
        service: Service::new(epoch.get(), ip, Event::prepare()),
        notice,
        threads: Threads::default(),
    }));
}
pub(super) fn retire() {
    LIVE.lock().unwrap().take();
}
pub(super) fn network() -> Option<Network> {
    Some(
        *LIVE
            .lock()
            .ok()?
            .as_ref()?
            .service
            .worker
            .control
            .network()
            .ok()?,
    )
}
pub(super) fn receive(bytes: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut guard = LIVE.lock().ok()?;
    let l = guard.as_mut()?;
    let now = Instant::now();
    let epoch = u64::from(l.epoch.get());
    let (result, cleanup) = l.service.receive(now, bytes, out, |ok| {
        match ok {
            Ok(()) => MARKS.mark(epoch, Verb::SyncAccepted),
            Err(why) => MARKS.value(epoch, Verb::SyncRejected, match why {
                "encoding" => 1, "no_association" => 2, "broadcast" => 3, "destination" => 4,
                "sender" => 5, "expired" => 6, "room" => 7, "node_count" => 8, "member" => 9, _ => 10,
            }),
        }
    }, |control| l.notice.observe(control));
    if cleanup { MARKS.mark(epoch, Verb::CompletionCleanup); }
    result
}
pub(super) fn service(client: &mut Client<Udp>) {
    if REFUSED.swap(false, AcqRel) && !LOGGED.swap(true, AcqRel) {
        event("station_wait_refused thread_or_caller");
    }
    let reset = RESET.load(Acquire);
    if reset != 0 {
        let mut g = LIVE.lock().unwrap();
        if let Some(l) = g.as_ref() {
            if u64::from(l.epoch.get()) == reset {
                let epoch = l.epoch;
                let ip = l.service.worker.control.ip();
                g.take();
                drop(g);
                match Notice::new(epoch) {
                    Ok(n) => admit(epoch, ip, n),
                    Err(_) => {
                        client.state = State::End("state_event_error");
                        return;
                    }
                }
            }
        }
        RESET.store(0, Release);
    }
    let wire = {
        let mut g = LIVE.lock().unwrap();
        let Some(l) = g.as_mut() else {
            return;
        };
        l.complete(Instant::now());
        l.observe();
        l.service.replenish(Event::prepare);
        l.service.take_wire().map(|wire| (u64::from(l.epoch.get()), wire))
    };
    if let Some((epoch, (buf, n))) = wire {
        let queued = client.send_room(&buf[..n]);
        if buf[..n].starts_with(&[6, 2]) {
            MARKS.mark(epoch, if queued { Verb::ConnectQueued } else { Verb::ConnectQueueFailed });
        }
        if !queued {
            client.state = State::End("send_failed");
            retire();
        }
    }
}
fn with_live<T>(epoch: u64, f: impl FnOnce(&mut Live) -> Result<T, u32>) -> Result<T, u32> {
    let mut g = LIVE.try_lock().map_err(|_| BAD_STATE)?;
    let l = g.as_mut().ok_or(CONNECTION_FAILED)?;
    if u64::from(l.epoch.get()) != epoch || RESET.load(Acquire) != 0 || VISIT.load(Acquire) != epoch
    {
        return Err(CONNECTION_FAILED);
    }
    f(l)
}

// Six or fewer integer/pointer arguments for every selected main import. Save
// the main caller's LR at the entry, not in an inlined Rust stack frame. The
// untouched path restores the integer argument registers and tail-calls SDK.
#[repr(C)]
struct Outcome {
    value: usize,
    native: usize,
}
macro_rules! entry {($name:ident,$idx:literal)=>{
    #[unsafe(naked)] unsafe extern "C" fn $name(){core::arch::naked_asm!(
        "sub sp,sp,#64","stp x0,x1,[sp]","stp x2,x3,[sp,#16]","stp x4,x5,[sp,#32]","str x30,[sp,#48]",
        "mov x0,{index}","mov x1,sp","bl {dispatch}","ldr x30,[sp,#48]","cbz x1,2f","mov x16,x1",
        "ldp x0,x1,[sp]","ldp x2,x3,[sp,#16]","ldp x4,x5,[sp,#32]","add sp,sp,#64","br x16","2:","add sp,sp,#64","ret",
        index=const $idx,dispatch=sym dispatch);}
}}
entry!(init, 0);
entry!(fini, 1);
entry!(state, 2);
entry!(restrict, 3);
entry!(attach, 4);
entry!(netinfo, 5);
entry!(reason, 6);
entry!(ipv4, 7);
entry!(open, 8);
entry!(close_station, 9);
entry!(scan, 10);
entry!(connect, 11);
entry!(disconnect, 12);
entry!(config, 13);
entry!(security, 14);
entry!(socket, 15);
entry!(bind, 16);
entry!(opt, 17);
entry!(send, 18);
entry!(recv, 19);
entry!(errno_import, 20);
entry!(close, 21);
pub(super) fn install() -> Result<(), &'static str> {
    use skyline::{
        hooks::{getRegionAddress, Region},
        patching::Patch,
    };
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    let orig = crate::imports::qualify().map_err(|(i, why)| {
        let s = &crate::imports::GUEST[i];
        event(&format!(
            "guard import={:?} plt={:#x} slot={:#x} main={base:#x} {why:x?}",
            s.symbol, s.plt, s.slot
        ));
        "unavailable: guard"
    })?;
    let funcs: [unsafe extern "C" fn(); 22] = [
        init,
        fini,
        state,
        restrict,
        attach,
        netinfo,
        reason,
        ipv4,
        open,
        close_station,
        scan,
        connect,
        disconnect,
        config,
        security,
        socket,
        bind,
        opt,
        send,
        recv,
        errno_import,
        close,
    ];
    // Native dispatch always uses the looked-up SDK definition, never PLT0.
    ORIGINAL.set(orig.map(|(sdk, _)| sdk)).map_err(|_| "guest_import_duplicate")?;
    let resolver_mask = orig.iter().enumerate().fold(0u32, |bits,(i,(sdk,seen))| bits | (u32::from(sdk != seen) << i));
    event(&format!("guard slots resolver_mask={resolver_mask:#08x} order=GUEST remaining=sdk"));
    BASE.store(base, Release);
    for (i, site) in crate::imports::GUEST.iter().enumerate() {
        let slot = (base + site.slot) as *const usize;
        if unsafe { slot.read_volatile() } != orig[i].1
            || Patch::in_text(site.slot).data(funcs[i] as usize).is_err()
            || unsafe { slot.read_volatile() } != funcs[i] as usize
        {
            // Partial installs remain native even if a foreign owner has taken a slot.
            for j in (0..=i).rev() {
                let s = crate::imports::GUEST[j].slot;
                if unsafe { ((base + s) as *const usize).read_volatile() } == funcs[j] as usize {
                    let _ = Patch::in_text(s).data(orig[j].1);
                }
            }
            return Err("guest_import_install");
        }
    }
    ENABLED.store(true, Release);
    Ok(())
}
unsafe extern "C" fn dispatch(i: usize, args: *const usize) -> Outcome {
    // Restrict reads to arguments defined by the particular SDK signature.
    let get = |n: usize| unsafe { args.add(n).read() };
    let native = || Outcome {
        value: 0,
        native: ORIGINAL.get().unwrap()[i],
    };
    if !ENABLED.load(Acquire) {
        return native();
    }
    let mut epoch = VISIT.load(Acquire);
    if i == 0 && epoch == 0 {
        let selected = ADMISSION
            .session()
            .map_or(u64::MAX, |(id, _)| u64::from(id.get()));
        epoch = VISIT
            .compare_exchange(0, selected, AcqRel, Acquire)
            .err()
            .unwrap_or(selected);
    }
    let pc = get(6).wrapping_sub(BASE.load(Acquire));
    if i >= 15 {
        let outcome = unsafe { sockets::call(i, epoch, pc, &get) };
        match (i, outcome) {
            (15, v) if pc == crate::thread_gate::SOCKET_RETURN && (get(0),get(1),get(2)) == (2,2,17) =>
                MARKS.value(epoch, match v { Some(usize::MAX) => Verb::SocketFailed, Some(_) => Verb::SocketTagged, None => Verb::SocketNative }, v.unwrap_or(0) as u32),
            (16, Some(v)) => MARKS.value(epoch, if v == 0 { Verb::BindOk } else { Verb::BindFailed }, v as u32),
            (18, Some(v)) => MARKS.value(epoch, if v == usize::MAX { Verb::SendFailed } else { Verb::SendQueued }, v as u32),
            (19, Some(v)) => MARKS.value(epoch, if v == usize::MAX { Verb::RecvFailed } else { Verb::RecvOk }, v as u32),
            _ => (),
        }
        return match outcome {
            Some(value) => Outcome { value, native: 0 },
            None => native(),
        };
    }
    if epoch == 0 || epoch == u64::MAX {
        if i == 1 {
            VISIT.store(0, Release);
        }
        return native();
    }
    let rc = match i {
        1 => {
            RESET.store(epoch, Release);
            let _ = LIVE.try_lock().map(|mut g| {
                if let Some(l) = g.as_mut() {
                    l.service.cancel();
                }
            });
            VISIT.store(0, Release);
            0
        }
        2 => LDN_STATE.load(),
        6 => 0,
        10 => unsafe { request(i, epoch, pc, &get) },
        11 => {
            MARKS.mark(epoch,Verb::ConnectEntry);
            let start = Instant::now();
            let rc = unsafe { request(i, epoch, pc, &get) };
            MARKS.value(epoch,Verb::ConnectElapsedMs,start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32);
            rc
        }
        _ => with_live(epoch, |l| {
            let c = &mut l.service.worker.control;
            match i {
                0 => c.initialize(),
                3 => l.threads.observe(pc, thread()),
                4 => {
                    let out =
                        NonNull::new(get(0) as *mut nn::os::SystemEventType).ok_or(BAD_STATE)?;
                    let reader = Reader::take(&EVENT_READER, l.epoch).ok_or(BAD_STATE)?;
                    unsafe { reader.install(out) };
                }
                5 => unsafe { output(get(0), *c.network()?)? },
                7 => {
                    if get(0) == 0 || get(1) == 0 {
                        return Err(BAD_STATE);
                    }
                    unsafe {
                        output(get(0), u32::from_be_bytes(c.ip()))?;
                        output(get(1), 0xffff0000u32)?;
                    }
                }
                8 => {
                    c.open_station()?;
                    l.threads.observe(pc, thread());
                }
                9 => c.close_station()?,
                12 => l.service.disconnect()?,
                13 => unsafe { output(get(0), c.network_config()?)? },
                14 => unsafe { output(get(0), c.security_parameter()?)? },
                _ => return Err(BAD_STATE),
            }
            l.observe();
            Ok(())
        })
        .err()
        .unwrap_or(0),
    };
    if i == 11 { MARKS.value(epoch, if rc == 0 { Verb::ConnectOk } else { Verb::ConnectFailed }, rc); }
    if i == 12 { MARKS.value(epoch, if rc == 0 { Verb::GameDisconnectOk } else { Verb::GameDisconnectFailed }, rc); }
    if MARKS.has(epoch,Verb::ConnectOk) || MARKS.has(epoch,Verb::ConnectFailed) {
        let kind = match i {
            0=>Some(Verb::Initialize),1=>Some(Verb::Finalize),2=>Some(Verb::GetState),3=>Some(Verb::Restrict),
            4=>Some(Verb::AttachEvent),5=>Some(Verb::GetNetworkInfo),6=>Some(Verb::GetDisconnectReason),7=>Some(Verb::GetIpv4Address),
            8=>Some(Verb::OpenStation),9=>Some(Verb::CloseStation),10=>Some(Verb::Scan),13=>Some(Verb::GetNetworkConfig),14=>Some(Verb::GetSecurityParameter),_=>None,
        };
        if let Some(v) = kind { MARKS.value(epoch,v,rc); }
    }
    Outcome {
        value: rc as usize,
        native: 0,
    }
}
unsafe fn output<T>(address: usize, value: T) -> Result<(), u32> {
    if address == 0 {
        return Err(BAD_STATE);
    }
    unsafe { (address as *mut T).write_unaligned(value) };
    Ok(())
}
unsafe fn request(i: usize, epoch: u64, pc: usize, get: &impl Fn(usize) -> usize) -> u32 {
    let submitted = with_live(epoch, |l| {
        if !l.threads.station_call(pc, thread()) {
            REFUSED.store(true, Release);
            return Err(CONNECTION_FAILED);
        }
        let input = if i == 10 {
            if get(0) == 0 || get(1) == 0 || get(2) as i32 <= 0 || get(3) == 0 {
                return Err(BAD_STATE);
            }
            Input::Scan(unsafe { &*(get(3) as *const crate::discovery::Filter) })
        } else {
            if get(0) == 0 || get(2) == 0 {
                return Err(BAD_STATE);
            }
            Input::Connect {
                network: unsafe { &*(get(0) as *const Network) },
                user: unsafe { &*(get(2) as *const [u8; 48]) },
                version: get(3) as u16,
            }
        };
        l.service.submit(input, Instant::now())
    });
    let t = match submitted {
        Ok(t) => t,
        Err(rc) => return rc,
    };
    let rc = t.wait();
    if rc != 0 {
        return rc;
    }
    if ADMISSION
        .session()
        .is_none_or(|(id, _)| u64::from(id.get()) != epoch)
        || VISIT.load(Acquire) != epoch
    {
        return CONNECTION_FAILED;
    }
    if i == 10 {
        let Some(rows) = t.scan_output() else {
            return CONNECTION_FAILED;
        };
        let n = rows.len().min(get(2) as i32 as usize);
        unsafe {
            std::ptr::copy_nonoverlapping(rows.as_ptr(), get(0) as *mut Network, n);
            (get(1) as *mut i32).write(n as i32);
        }
    }
    0
}
