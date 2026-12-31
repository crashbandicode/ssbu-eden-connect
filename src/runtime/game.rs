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
        atomic::{AtomicBool, AtomicUsize, Ordering::*},
        Mutex, OnceLock,
    },
};
mod sockets;
pub(super) mod actions;
static THREADS:Threads=Threads::new();
struct Live {
    epoch: NonZeroU32,
    service: Service<Event>,
    notice: Notice,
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
use crate::local_mode::Ownership;
static OWNER: Ownership = Ownership::new();
pub(super) fn visit() -> u64 { Ownership::visit(OWNER.snapshot()) }
static DISCONNECTED_STATE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
pub(super) fn prepare_disconnect() {
    use crate::ldn::State;
    let state=match ADMISSION.state(visit()) {
        State::Created | State::AccessPoint=>State::AccessPoint,
        State::Connected | State::Station=>State::Station,
        _=>State::Initialized,
    };
    DISCONNECTED_STATE.store(state as u32,Release);
}
static REFUSED: AtomicBool = AtomicBool::new(false);
static LOGGED: AtomicBool = AtomicBool::new(false);
static ENABLED: AtomicBool = AtomicBool::new(false);
static BASE: AtomicUsize = AtomicUsize::new(0);
pub(super) fn available() -> bool { ENABLED.load(Acquire) }
// Nonzero points to the immutable SDK table. Idle entry stubs preserve LR and
// every game argument and branch directly, without a frame or Rust dispatch.
static IDLE_TARGETS: AtomicUsize = AtomicUsize::new(0);
pub(super) fn release_scene() { OWNER.release(); STATE_EVENT.begin(); }
pub(super) fn activate(epoch: NonZeroU32) {
    if local_scene::active() { STATE_EVENT.begin(); OWNER.activate(epoch.get()); }
}
static ORIGINAL: OnceLock<[usize; crate::imports::COUNT]> = OnceLock::new();
unsafe extern "C" {
    #[link_name = "_ZN2nn2os11GetThreadIdEPKNS0_10ThreadTypeE"]
    fn tid(t: *const nn::os::ThreadType) -> u64;
}
fn thread() -> u64 {
    unsafe { tid(nn::os::GetCurrentThread()) }
}
pub(super) fn admit(epoch: NonZeroU32, ip: Ip, notice: Notice) {
    BOOK.admit(epoch.get().into());
    *LIVE.lock().unwrap() = Some(Box::new(Live {
        epoch,
        service: Service::new(epoch.get(), ip, Event::prepare()),
        notice,
    }));
}
pub(super) fn warm(){drop(LIVE.lock().unwrap());}
/// A creator may leave explicitly while its game's native AP is still open.
pub(super) fn finish_creator(server: &mut crate::server::Server<Udp>) {
    if let Some(l) = LIVE.lock().unwrap().as_mut().filter(|l| l.epoch.get() == ADMISSION.epoch()) {
        server.finish_native_ap(&mut l.service.worker.control);
    }
}

/// Only for a terminal, previously joined room. The transport has already
/// chosen End, so this cannot run on an in-place move to an Eden successor.
pub(super) fn closed_station(epoch: u32) {
    if let Some(l) = LIVE.lock().unwrap().as_mut().filter(|l| l.epoch.get() == epoch) {
        l.service.room_closed(Instant::now(), |control| l.notice.observe(control));
    }
}
pub(super) fn retire() {
    OWNER.retire();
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
pub(super) fn service(client: &mut Session,rx:&mut crate::action_queue::Consumer<actions::Action>,exit:&mut crate::local_mode::NativeExit) -> Result<(), &'static str> {
    if REFUSED.swap(false, AcqRel) && !LOGGED.swap(true, AcqRel) {
        event("station_wait_declined thread_or_caller");
    }
    if actions::SCAN_RAN_OUT.take_first() {
        event("ldn scan ran out of time; answered with no rooms (first this boot)");
    }
    if actions::SCAN_NO_SLOT.take_first() {
        event("ldn scan found no queue slot, worker behind; failed (first this boot)");
    }
    if actions::SCAN_NO_TICKET.take_first() {
        event("ldn scan found no spare ticket, worker behind; failed (first this boot)");
    }
    actions::drain(rx,client,exit)?;
    let mut host_updates=Vec::new();
    let wire = {
        let mut g = LIVE.lock().unwrap();
        let Some(l) = g.as_mut() else {
            return Ok(());
        };
        l.complete(Instant::now());
        l.observe();
        if CONTROL_FAILED.load(Relaxed){return Err("control_error");}
        l.service.worker.control.host_updates(|message|{
            let mut buf=[0;15+0x480];
            if let Some(len)=message.write(&mut buf){host_updates.push(buf[..len].to_vec());}
        });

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
fn reset(client:&mut Session,reset:u64)->Result<(),&'static str>{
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
                admit(epoch, ip, Notice::new(epoch));
            }
        }
    Ok(())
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
        "adrp x16,{owner}", "add x16,x16,:lo12:{owner}", "ldar x16,[x16]",
        "tst x16,#7", "b.ne 3f",
        ".if {index} >= 15 && {index} <= 21 && {index} != 20",
        "adrp x16,{fixture}","add x16,x16,:lo12:{fixture}","ldarb w16,[x16]","cbnz w16,3f",
        "adrp x16,{fds}", "add x16,x16,:lo12:{fds}", "ldar w16,[x16]", "cbnz w16,3f", ".endif",
        ".if {index} == 15 || {index} == 16 || {index} == 18 || {index} == 19 || {index} == 21",
        "adrp x16,{retail_close}", "add x16,x16,:lo12:{retail_close}", "ldarb w16,[x16]", "cbnz w16,3f",
        ".endif",
        "adrp x16,{idle}", "add x16,x16,:lo12:{idle}", "ldar x16,[x16]", "cbz x16,3f",
        "ldr x16,[x16,#{byte_offset}]", "br x16", "3:",
        "sub sp,sp,#80","stp x0,x1,[sp]","stp x2,x3,[sp,#16]","stp x4,x5,[sp,#32]","stp x30,x19,[sp,#48]",
        // Pia's enum calls share these imports with Local Wireless. Record
        // the callee-saved device, or the SendTo caller's frame, before Rust.
        ".if {index} == 15 || {index} == 21", "str x20,[sp,#64]",
        ".elseif {index} == 16", "str x21,[sp,#64]",
        ".elseif {index} == 18", "str x29,[sp,#64]",
        ".elseif {index} == 19", "str x22,[sp,#64]", ".endif",
        "mov x0,{index}","mov x1,sp","bl {dispatch}","ldr x30,[sp,#48]","cbz x1,2f","mov x16,x1",
        "ldp x0,x1,[sp]","ldp x2,x3,[sp,#16]","ldp x4,x5,[sp,#32]","add sp,sp,#80","br x16","2:","add sp,sp,#80","ret",
        index=const $idx,byte_offset=const ($idx*8),owner=sym OWNER,fds=sym BOOK,fixture=sym super::quickplay::PRIVATE_BOOT,idle=sym IDLE_TARGETS,retail_close=sym super::quickplay::retail_udp::NATIVE_CLOSE_READY,dispatch=sym dispatch);}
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
entry!(try_wait_event, 27);
entry!(create_private, 28);
entry!(scan_private, 29);
entry!(connect_private, 30);
entry!(accept_policy, 31);
entry!(reject, 32);
// Smash closes nnSdk's socket library on every way out of Local Wireless and opens it again on the
// next way in. The worker, the account jobs and the parked services use it in between. The answer is
// success and the library stays open, as under Skyline, which drops this call for every plugin; ozone
// does not. Both loaders answer the next Initialize themselves while it is open.
#[unsafe(naked)]
unsafe extern "C" fn keep_library() { core::arch::naked_asm!("mov x0,xzr", "ret") }
pub(super) fn install() -> Result<(), &'static str> {
    if ENABLED.load(Acquire) { return Ok(()); }
    use skyline::{
        hooks::{getRegionAddress, Region},
        patching::Patch,
    };
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    use crate::imports::{self, COUNT};
    let orig = std::array::from_fn::<_, COUNT, _>(|i| {
        let site=imports::site(i);
        if !imports::callers(i,base){event(&format!("guard caller import={:?}",site.symbol));return None;}
        imports::qualify(site).map_err(|_| super::log_only(&format!("guard import={:?} mismatch",site.symbol))).ok()
    });
    if !imports::all_qualified(&orig.map(|v|v.is_some())) { return Err("unavailable: guard"); }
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
        close, open_ap, close_ap, advertise, create, destroy, try_wait_event,
        create_private, scan_private, connect_private, accept_policy, reject,
        keep_library,
    ];
    ORIGINAL.set(orig.map(|v|v.map_or(0,|v|v.0))).map_err(|_|"duplicate install")?;
    IDLE_TARGETS.store(ORIGINAL.get().unwrap().as_ptr() as usize, Release);
    BASE.store(base, Release);
    // A transport guest can become an LDN access point between matches.
    // Install the complete SDK surface as one transaction for either role.
    for (i, function) in funcs.iter().enumerate() {
        let site = imports::site(i);
        let before = orig[i].unwrap().1;
        let slot = (base + site.slot) as *const usize;
        if imports::callers(i, base) && unsafe { slot.read_volatile() } == before
            && Patch::in_text(site.slot).data(*function as usize).is_ok()
            && unsafe { slot.read_volatile() } == *function as usize { continue; }
        for j in (0..=i).rev() {
            let old = imports::site(j).slot;
            if unsafe { ((base + old) as *const usize).read_volatile() } == funcs[j] as usize {
                let _ = Patch::in_text(old).data(orig[j].unwrap().1);
            }
        }
        return Err("unavailable: guard");
    }
    ENABLED.store(true, Release);
    Ok(())
}
pub(super) fn retail_close_original() -> Option<usize> {
    ENABLED.load(Acquire).then(|| ORIGINAL.get().unwrap()[21])
}

unsafe extern "C" fn dispatch(i: usize, args: *const usize) -> Outcome {
    // Restrict reads to arguments defined by the particular SDK signature.
    let get = |n: usize| unsafe { args.add(n).read() };
    let native = || {
        if i == 15 && BOOK.held() != 0 {
            let fd = unsafe { sockets::native_open(get(0) as i32, get(1) as i32, get(2) as i32) };
            Outcome { value: fd as usize, native: 0 }
        } else {
            Outcome { value: 0, native: ORIGINAL.get().unwrap()[i] }
        }
    };
    if !ENABLED.load(Acquire) {
        return native();
    }
    if matches!(i, 15 | 16 | 18 | 19 | 21) {
        let pc = get(6).wrapping_sub(BASE.load(Acquire));
        if let Some(value) = unsafe {
            super::quickplay::enum_udp::dispatch(i, pc, args, ORIGINAL.get().unwrap(), || {
                local_scene::MODE.visit().is_some() || Ownership::visit(OWNER.snapshot()) != 0
            })
        } {
            return Outcome { value, native: 0 };
        }
    }
    if i == 21 {
        if let Some(value) = unsafe {
            super::quickplay::retail_udp::shared_close(
                get(0) as i32, ORIGINAL.get().unwrap()[i], get(6), get(7),
            )
        } {
            return Outcome { value, native: 0 };
        }
    }
    // Classify this call once. Retirement between two admission reads must
    // never turn a call from an owned visit into an unqualified native call.
    let active=local_scene::active();
    let word = OWNER.snapshot();
    let previous = Ownership::visit(word);
    let epoch = word >> 32;
    let admitted = active && Ownership::admitted(word) && u64::from(ADMISSION.epoch()) == epoch;
    if i == 27 {
        if local_scene::MODE.visit().is_some() && previous != 0 {
            if let Some(signaled) = STATE_EVENT.poll(get(0)) {
                return Outcome { value: usize::from(signaled), native: 0 };
            }
        }
        return native();
    }
    if let Some(value) = OWNER.claimed_reply(word, i,
        || get(6).wrapping_sub(BASE.load(Acquire)) == crate::thread_gate::SOCKET_RETURN,
        || if admitted { actions::state(epoch) } else { DISCONNECTED_STATE.load(Acquire) },
        || {
            let rc = if admitted { unsafe { actions::dispatch(1, epoch, 0, &get) }.err().unwrap_or(0) } else { 0 };
            THREADS.reset();
            rc
        }, sockets::disconnected) {
        return Outcome { value, native: 0 };
    }
    let route = crate::local_mode::sdk_route(i, word, admitted, local_scene::MODE.visit().is_some());
    if i >= 28 && route != crate::local_mode::SdkRoute::Native {
        let state = if i == 31 && admitted { ADMISSION.state(epoch) } else { crate::ldn::State::None };
        let value = crate::local_mode::private_or_policy_reply(i, state, || get(0),
            || unsafe { output(get(1), 0i32) });
        return Outcome { value: value as usize, native: 0 };
    }
    if route != crate::local_mode::SdkRoute::Active {
        if (16..=21).contains(&i) && i != 20 && BOOK.held() != 0 {
            if let Some(value) = sockets::retained(i, get(0) as i32) {
                return Outcome { value, native: 0 };
            }
        }
        if route == crate::local_mode::SdkRoute::Native { return native(); }
        if (15..=21).contains(&i) {
            if i == 15 && get(6).wrapping_sub(BASE.load(Acquire)) == crate::thread_gate::SOCKET_RETURN {
                return Outcome { value: sockets::disconnected(), native: 0 };
            }
            return native();
        }
        // An already-owned LDN visit stays virtual through disconnect, including
        // a duplicate Initialize. Only Finalize or parent release gives it up.
        let rc=match i {
            1 => {
                OWNER.finalize(previous);
                THREADS.reset();
                0
            }
            4=>{
                if let Some(out)=NonNull::new(get(0) as *mut nn::os::SystemEventType) {
                    unsafe {STATE_EVENT.attach(out)};
                }
                0
            }
            10=>unsafe {output(get(1),0i32)}.err().unwrap_or(0),
            _=>crate::local_mode::disconnected_reply(i,&DISCONNECTED_STATE),
        };
        return Outcome{value:rc as usize,native:0};
    }
    let initializing = i == 0 && previous == 0;
    if initializing && !OWNER.begin(word) {
        return Outcome { value: CONNECTION_FAILED as usize, native: 0 };
    }
    let pc = get(6).wrapping_sub(BASE.load(Acquire));
    if (15..=21).contains(&i) {
        let outcome = unsafe { sockets::call(i, epoch, pc, &get) };
        match (i, outcome) {
            (15, Some(v)) => MARKS.value(epoch, if v==usize::MAX {Verb::SocketFailed} else {Verb::SocketTagged}, v as u32),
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
    let rc = match i {
        2 => actions::state(epoch),
        4 => {
            let out=NonNull::new(get(0) as *mut nn::os::SystemEventType).expect("Attach caller storage");
            unsafe {STATE_EVENT.attach(out)};
            0
        } ,
        5=>actions::net(epoch).and_then(|net|unsafe{output(get(0),net)}).err().unwrap_or(0),
        7 => {
            let assigned=ADMISSION.transport().filter(|(id,_,_)|u64::from(id.get())==epoch);
            match assigned {
                Some((_,ip,relay)) if get(0)!=0 && get(1)!=0=>{
                    let (addr,mask)=crate::control_hooks::ipv4_address(ip,relay);
                    unsafe {output(get(0),addr).and_then(|_|output(get(1),mask))}.err().unwrap_or(0)
                }
                _=>BAD_STATE
            }
        }
        6 => 0,
        _ => {
            let start=Instant::now();
            if i==11{MARKS.mark(epoch,Verb::ConnectEntry);}
            let rc=unsafe{actions::dispatch(i,epoch,pc,&get)}.err().unwrap_or(0);
            if initializing { OWNER.initialized(epoch, rc == 0); }
            if i == 1 { OWNER.finalize(epoch); }
            if i==1 {THREADS.reset();}
            if i==11{MARKS.value(epoch,Verb::ConnectElapsedMs,start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32);}
            rc
        }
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
