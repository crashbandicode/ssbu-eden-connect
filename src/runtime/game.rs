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
static HOST_EPOCH: AtomicU64 = AtomicU64::new(0);
static ROLES: AtomicUsize = AtomicUsize::new(0);
pub(super) fn available(role: u8) -> bool { ROLES.load(Acquire) & usize::from(role) != 0 }
static ORIGINAL: OnceLock<[usize; crate::imports::COUNT]> = OnceLock::new();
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
pub(super) fn set_role(epoch:NonZeroU32,host:bool){HOST_EPOCH.store(if host {epoch.get().into()}else{0},Release);}
pub(super) fn warm(){drop(LIVE.lock().unwrap());}
pub(super) fn retire() {
    sockets::retire();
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
    if l.service.worker.invalid_records>0 {MARKS.value(epoch,Verb::InvalidRecord,l.service.worker.invalid_records.min(u32::MAX.into()) as u32);}
    if cleanup { MARKS.mark(epoch, Verb::CompletionCleanup); }
    result
}
pub(super) fn invalid_records()->u64{LIVE.lock().unwrap().as_ref().map_or(0,|l|l.service.worker.invalid_records)}
pub(super) fn lost(ip: Ip) {
    if let Some(l)=LIVE.lock().unwrap().as_mut() {
        l.service.worker.control.remove_guest(ip);
        l.observe();
    }
}
pub(super) fn service(client: &mut Session) -> Result<(), &'static str> {
    sockets::reap();
    if REFUSED.swap(false, AcqRel) && !LOGGED.swap(true, AcqRel) {
        event("station_wait_refused thread_or_caller");
    }
    let reset = RESET.load(Acquire);
    if reset != 0 {
        let mut g = LIVE.lock().unwrap();
        if let Some(l) = g.as_mut() {
            if u64::from(l.epoch.get()) == reset {
                if let Some((buf,n))=l.service.final_wire()? {
                    if !client.send_room(&buf[..n]){return Err("send_failed");}
                    client.flush();
                }
                let mut sent=true;
                l.service.worker.control.host_updates(|message|{
                    let mut buf=[0;15+0x480];
                    if let Some(n)=message.write(&mut buf){sent &= client.send_room(&buf[..n]);}
                });
                if !sent{return Err("send_failed");}
                sockets::retire();
                let epoch = l.epoch;
                let ip = l.service.worker.control.ip();
                g.take();
                drop(g);
                match Notice::new(epoch) {
                    Ok(n) => admit(epoch, ip, n),
                    Err(_) => {
                        return Err("state_event_error");
                    }
                }
            }
        }
        RESET.store(0, Release);
    }
    let mut host_updates=Vec::new();
    let wire = {
        let mut g = LIVE.lock().unwrap();
        let Some(l) = g.as_mut() else {
            return Ok(());
        };
        l.complete(Instant::now());
        l.observe();
        if matches!(client,Session::Host(..)){
            l.service.worker.control.host_updates(|message|{
                let mut buf=[0;15+0x480];
                if let Some(len)=message.write(&mut buf){host_updates.push(buf[..len].to_vec());}
            });
        }
        l.service.replenish(Event::prepare);
        l.service.take_wire().map(|wire| (u64::from(l.epoch.get()), wire))
    };
    for w in host_updates {if !client.send_room(&w){return Err("send_failed");}}
    if let Some((epoch, (buf, n))) = wire {
        let queued = client.send_room(&buf[..n]);
        if buf[..n].starts_with(&[6, 2]) {
            MARKS.mark(epoch, if queued { Verb::ConnectQueued } else { Verb::ConnectQueueFailed });
        }
        if !queued {
            return Err("send_failed");
        }
    }
    Ok(())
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
entry!(open_ap, 22);
entry!(close_ap, 23);
entry!(advertise, 24);
entry!(create, 25);
entry!(destroy, 26);
pub(super) fn install() -> Result<(), &'static str> {
    use skyline::{
        hooks::{getRegionAddress, Region},
        patching::Patch,
    };
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    use crate::imports::{self, COUNT, GUEST_ROLE, HOST_ROLE};
    let orig = std::array::from_fn::<_, COUNT, _>(|i| {
        let site=imports::site(i);
        if !imports::callers(i,base){event(&format!("guard caller import={:?}",site.symbol));return None;}
        imports::qualify(site).map_err(|why| event(&format!("guard import={:?} plt={:#x} slot={:#x} main={base:#x} {why:x?}",site.symbol,site.plt,site.slot))).ok()
    });
    let mut roles=imports::qualified_roles(&orig.map(|v|v.is_some()));
    if roles==0 { return Err("unavailable: guard"); }
    let funcs: [unsafe extern "C" fn(); COUNT] = [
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
        close, open_ap, close_ap, advertise, create, destroy,
    ];
    ORIGINAL.set(orig.map(|v|v.map_or(0,|v|v.0))).map_err(|_|"duplicate install")?;
    BASE.store(base, Release);
    for group in [GUEST_ROLE | HOST_ROLE, GUEST_ROLE, HOST_ROLE] {
        if roles & group == 0 { continue; }
        let mut installed=Vec::new();
        for i in (0..COUNT).filter(|&i|imports::roles(i)==group) {
            let site=imports::site(i);
            let previous=orig[i].unwrap().1;
            let target=(base+site.slot) as *const usize;
            if imports::callers(i,base) && unsafe {target.read_volatile()} == previous {
                installed.push(i);
                if Patch::in_text(site.slot).data(funcs[i] as usize).is_ok()
                    && unsafe {target.read_volatile()} == funcs[i] as usize {continue}
            }
            roles &= !group;
            for j in installed.into_iter().rev() {
                let slot=imports::site(j).slot;
                if unsafe {((base+slot) as *const usize).read_volatile()} == funcs[j] as usize {
                    let _=Patch::in_text(slot).data(orig[j].unwrap().1);
                }
            }
            break;
        }
    }
    if roles==0 { return Err("unavailable: guard"); }
    ROLES.store(roles.into(), Release);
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
        let selected=crate::control_hooks::visit_epoch(ADMISSION.session());
        epoch = VISIT
            .compare_exchange(0, selected, AcqRel, Acquire)
            .err()
            .unwrap_or(selected);
    }
    if i>=22 && (epoch==0 || HOST_EPOCH.load(Acquire)!=epoch){return native();}
    let pc = get(6).wrapping_sub(BASE.load(Acquire));
    if (15..=21).contains(&i) {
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
        4 => {
            // A virtual visit can only latch after STATE_EVENT publication.
            let out=NonNull::new(get(0) as *mut nn::os::SystemEventType).expect("Attach caller storage");
            unsafe {STATE_EVENT.get().unwrap().1.install(out)};
            0
        } ,
        5 => {
            if in_network() {
                NETWORK.get(epoch).ok_or(BAD_STATE).and_then(|net|unsafe {output(get(0),net)}).err().unwrap_or(0)
            } else {BAD_STATE}
        }
        7 => {
            let assigned=ADMISSION.session().filter(|(id,_)|u64::from(id.get())==epoch);
            match assigned {
                Some((_,ip)) if get(0)!=0 && get(1)!=0=>{
                    let (addr,mask)=crate::control_hooks::ipv4_address(ip);
                    unsafe {output(get(0),addr).and_then(|_|output(get(1),mask))}.err().unwrap_or(0)
                }
                _=>BAD_STATE
            }
        }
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
                22 => { c.open_ap()?; l.threads.observe(pc,thread()); }
                23 => c.close_station()?,
                24 => {
                    let n=get(1);
                    if n>384 || (n!=0 && get(0)==0){return Err(0x14cb);}
                    let data=if n==0 {&[]} else {unsafe {std::slice::from_raw_parts(get(0) as *const u8,n)}};
                    c.set_advertise_data(data)?;
                }
                25 => {
                    if (0..3).any(|n|get(n)==0){return Err(BAD_STATE);}
                    let mut id=[0u8;16];
                    unsafe {nn::os::GenerateRandomBytes(id.as_mut_ptr(),id.len() as u64);}
                    unsafe {c.create_from_config(&*(get(0) as *const [u8;32]),&*(get(1) as *const [u8;68]),&*(get(2) as *const [u8;48]),id)?;}
                }
                26 => c.destroy()?,
                8 => {
                    c.open_station()?;
                    l.threads.observe(pc, thread());
                }
                9 => l.service.close_station()?,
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
