use super::*;
use crate::{action_queue::{self,Consumer,Queue},station::Ticket,completion::{SCAN_BOUND,CONNECT_BOUND}};
use std::sync::{Arc,atomic::AtomicPtr};
type Call=Ticket<Event>;
static QUEUE:OnceLock<Arc<Queue<Action>>>=OnceLock::new();
static SPARE:AtomicPtr<Call>=AtomicPtr::new(std::ptr::null_mut());
static NUMBER:AtomicU64=AtomicU64::new(1);
static APPLIED:AtomicU64=AtomicU64::new(0);
static PURGED:AtomicU64=AtomicU64::new(0);
static TICKETS:Mutex<Vec<Arc<Call>>>=Mutex::new(Vec::new());
/// Ruling 1062 B2: noted on the game's thread, logged once per boot by the worker.
pub(super) static SCAN_RAN_OUT:crate::completion::RanOut=crate::completion::RanOut::new();
/// Ruling 1065: a Scan that found no queue slot, or no spare ticket (the worker behind).
pub(super) static SCAN_NO_SLOT:crate::completion::RanOut=crate::completion::RanOut::new();
pub(super) static SCAN_NO_TICKET:crate::completion::RanOut=crate::completion::RanOut::new();
pub(in crate::runtime) fn applied()->u64{APPLIED.load(Acquire)}
pub(in crate::runtime) fn purged()->u64{PURGED.load(Relaxed)}
pub(in crate::runtime) fn terminate(){
    prepare_disconnect();
    ADMISSION.retire();
    // Worker only: includes a ticket already removed from SPARE whose action
    // has not yet made it into a FIFO slot. Dispatch rechecks after arming.
    for t in TICKETS.lock().unwrap().iter(){t.cancel();}
    if local_scene::MODE.visit().is_some() && visit() != 0 {
        STATE_EVENT.signal();
    }
}
enum Data{
    Plain, Advert([u8;384],usize), Create([u8;32],[u8;68],[u8;48]),
    Scan(crate::discovery::Filter),Connect(Network,[u8;48],u16),
}
pub(in crate::runtime) struct Action{
    epoch:u64,index:usize,data:Data,request:Option<(u64,Instant,Arc<Call>)>,
}
pub(in crate::runtime) fn prepare()->Consumer<Action>{
    let (queue,rx)=action_queue::channel();
    assert!(QUEUE.set(queue).is_ok());

    replenish();rx
}
fn replenish(){
    if SPARE.load(Acquire).is_null(){
        let t=Arc::new(Call::new(Event::prepare()));
        let mut owners=TICKETS.lock().unwrap();
        owners.retain(|t|Arc::strong_count(t)>1);
        owners.push(t.clone());
        let ptr=Arc::into_raw(t).cast_mut();
        // Only the room worker replenishes. The hook only swaps to null.
        SPARE.store(ptr,Release);
    }
}
pub(in crate::runtime) fn state(epoch:u64)->u32{ADMISSION.state(epoch) as u32}
pub(super) fn net(epoch:u64)->Result<Network,u32>{
    let v=ADMISSION.get(epoch).ok_or(BAD_STATE)?;
    if matches!(v.state,crate::ldn::State::Created|crate::ldn::State::Connected){Ok(v.network)}else{Err(BAD_STATE)}
}
fn check(epoch:u64)->Result<(),u32>{
    if visit()==epoch && ADMISSION.session().is_some_and(|(id,_)|u64::from(id.get())==epoch){Ok(())}else{Err(CONNECTION_FAILED)}
}
pub(super) unsafe fn dispatch(index:usize,epoch:u64,pc:usize,get:&impl Fn(usize)->usize)->Result<(),u32>{
    if index==0 {
        if u64::from(ADMISSION.epoch())!=epoch{return Err(CONNECTION_FAILED);}
    } else {check(epoch)?;}
    if index==3{THREADS.observe(pc,thread());return Ok(());}
    if matches!(index,13|14){
        let n=net(epoch)?;
        let out=if index==13{crate::ldn::Control::network_config_from(&n)}else{crate::ldn::Control::security_parameter_from(&n)};
        return unsafe{output(get(0),out)};
    }
    let data=match index{
        0|1|8|9|12|22|23|26=>Data::Plain,
        24=>{
            let n=get(1);if n>384 || (n>0 && get(0)==0){return Err(0x14cb);}
            let mut bytes=[0;384];
            if n>0{unsafe{std::ptr::copy_nonoverlapping(get(0) as *const u8,bytes.as_mut_ptr(),n);}}
            Data::Advert(bytes,n)
        }
        25=>{
            if (0..3).any(|i|get(i)==0){return Err(BAD_STATE);}
            if !THREADS.station_call(pc,thread()){return Err(CONNECTION_FAILED);}
            unsafe{Data::Create(*(get(0) as *const [u8;32]),*(get(1) as *const [u8;68]),*(get(2) as *const [u8;48]))}
        }
        10|11=>{
            if !THREADS.station_call(pc,thread()){REFUSED.store(true,Release);return Err(CONNECTION_FAILED);}
            if get(0)==0 || get(2)==0{return Err(BAD_STATE);}
            if index==10{
                if get(1)==0 || get(2) as i32<=0 || get(3)==0{return Err(BAD_STATE);}
                Data::Scan(unsafe{*(get(3) as *const crate::discovery::Filter)})
            }else{
                let n=unsafe{*(get(0) as *const Network)};if n[0x67]==0{return Err(0x3ccb);}
                Data::Connect(n,unsafe{*(get(2) as *const [u8;48])},get(3) as u16)
            }
        }
        _=>return Err(BAD_STATE)
    };
    // Ruling 1065: no free slot or no spare ticket means the worker is behind; a Scan still
    // fails there (a worker that never returns is noticed), but the first one is logged.
    let Some(slot)=QUEUE.get().and_then(|q|q.reserve(index)) else{
        if index==10{SCAN_NO_SLOT.note();}
        return Err(CONNECTION_FAILED);
    };
    let wait=if matches!(index,10|11|25){
        let ptr=SPARE.swap(std::ptr::null_mut(),AcqRel);if ptr.is_null(){if index==10{SCAN_NO_TICKET.note();}return Err(CONNECTION_FAILED);}
        let t=unsafe{Arc::from_raw(ptr)};let id=NUMBER.fetch_add(1,Relaxed);
        let deadline=Instant::now()+if index==10{SCAN_BOUND}else if index==11{crate::completion::connect_bound(ADMISSION.assigned())}else{CONNECT_BOUND};
        t.arm(epoch as u32,id,deadline)?;
        Some((id,deadline,t))
    }else{None};
    let seq=ADMISSION.change(epoch,|v|{
        let next=action_queue::transition(index,v.state)?;
        v.issued=v.issued.checked_add(1).ok_or(CONNECTION_FAILED)?;
        if !matches!(index,10|11|24|25){v.state_at=v.issued;}
        v.state=next;
        if let Data::Advert(bytes,n)=&data{
            v.network[0x26a..0x26c].copy_from_slice(&(*n as u16).to_le_bytes());
            v.network[0x26c..0x26c+*n].copy_from_slice(&bytes[..*n]);
            v.advert_at=v.issued;
        }
        Ok(v.issued)
    })?;
    slot.publish(epoch,seq,Action{epoch,index,data,request:wait.clone()});
    if matches!(index,8|22){THREADS.observe(pc,thread());}
    if let Some((_,_,t))=wait{
        check(epoch)?;
        if index==10{
            // Ruling 1062 B2: a search whose time ran out is success with no rooms (as Eden's
            // LANDiscovery::Scan); a room, session or epoch that ended is still a failure.
            let rows=t.wait_scan()?;check(epoch)?;
            if t.ran_out(){SCAN_RAN_OUT.note();}
            let n=rows.len().min(get(2) as i32 as usize);
            unsafe{std::ptr::copy_nonoverlapping(rows.as_ptr(),get(0) as *mut Network,n);(get(1) as *mut i32).write(n as i32);}
        }else{
            let rc=t.wait();if rc!=0{return Err(rc);}check(epoch)?;
        }
    }
    Ok(())
}
pub(in crate::runtime) fn discard_idle(rx:&mut Consumer<Action>){
    for _ in 0..action_queue::CAPACITY{
        let Some((_,action))=rx.take(0) else{break;};
        if let Some((_,_,t))=action.request{t.cancel();}
        PURGED.fetch_add(1,Relaxed);
    }
}
pub(super) fn drain(rx:&mut Consumer<Action>,client:&mut Session,exit:&mut crate::local_mode::NativeExit)->Result<(),&'static str>{
    replenish();
    for _ in 0..action_queue::CAPACITY{
        let epoch=u64::from(ADMISSION.epoch());
        let Some((stale,action))=rx.take(epoch) else{break;};
        if stale{
            if let Some((_,_,t))=action.request{t.cancel();}
            PURGED.fetch_add(1,Relaxed);continue;
        }
        APPLIED.store(rx.applied,Release);
        let mut guard=LIVE.lock().unwrap();
        let Some(l)=guard.as_mut().filter(|l|u64::from(l.epoch.get())==action.epoch)else{
            if let Some((_,_,t))=action.request{t.cancel();}continue;
        };
        let previous=l.service.worker.control.state();
        if action.index==1{
            exit.observe(epoch,1,previous,super::super::dashboard::tick());
            l.service.cancel();drop(guard);super::reset(client,action.epoch)?;continue;
        }
        // The account visit is synthetic: native room entry ends the LAN
        // handoff even if the outer Local Wireless scene is still alive.
        if matches!(client, Session::AccountVisit { .. })
            && matches!(action.data, Data::Create(..) | Data::Connect(..))
            && crate::runtime::https_probe::cancel_and_is_busy()
        {
            // Never publish a native room while the LAN job still owns its FD.
            if let Some((id, _, ticket)) = action.request {
                ticket.fail(action.epoch as u32, id, CONNECTION_FAILED);
            }
            continue;
        }
        // The creator's leaving waits on its hand-over: the room that is being left takes
        // no new native room. The ticket ends at once, as one that did not connect.
        let starting = matches!(action.data, Data::Create(..) | Data::Connect(..));
        let creator = starting && matches!(client, Session::Host(server, _) if server.member_count() > 1) && client.by_code();
        if starting && exit.blocks_start(epoch, super::super::dashboard::list_tick(), creator) {
            if let Some((id, _, ticket)) = action.request {
                ticket.fail(action.epoch as u32, id, CONNECTION_FAILED);
            }
            event(&format!("control_action_ended import={} cause=handover", action.index));
            continue;
        }
        let mut created=None;
        let c=&mut l.service.worker.control;
        let rc=match action.data{
            Data::Plain=>match action.index{
                0=>{c.initialize();Ok(())},8=>c.open_station(),9=>l.service.close_station(),
                12=>l.service.disconnect(),22=>c.open_ap(),23=>c.close_ap(),26=>c.destroy(),_=>Err(BAD_STATE)
            },
            Data::Advert(a,n)=>c.set_advertise_data(&a[..n]),
            Data::Create(cfg,security,user)=>{
                let (id,deadline,t)=action.request.unwrap();
                let mut random=[0;16];
                if Instant::now()>=deadline{t.cancel();continue;}
                let filled = crate::entropy::fill(&mut random);
                if Instant::now() >= deadline { t.cancel(); continue; }
                let rc = filled.map_err(|_| CONNECTION_FAILED)
                    .and_then(|_| c.create_from_config(&cfg, &security, &user, random));
                // The earlier native room was replaced before a qualifying list frame.
            if creator && rc.is_ok() { exit.clear(); }
            created=Some((id,t,rc));
                Ok(())
            },
            data=>{
                let (id,deadline,t)=action.request.unwrap();let now=Instant::now();
                // Taken after its deadline: its time ran out (a Scan then has no rooms).
                if now>=deadline{t.expire(now);continue;}
                if let (Session::Private(p),Data::Connect(n,_,_))=(&mut *client,&data){p.select(n);}
                if matches!(data, Data::Scan(_)) {
                    l.service.worker.preferred_host = match client {
                        Session::Private(p) => p.room.region().and_then(|c| c.preferred_host()),
                        _ => None,
                    };
                }
                let input=match &data{Data::Scan(f)=>Input::Scan(f),Data::Connect(n,user,v)=>Input::Connect{network:n,user,version:*v},_=>unreachable!()};
                if let Err(rc)=l.service.accept(input,now,id,t.clone()){t.fail(action.epoch as u32,id,rc);}
            else if creator { exit.clear(); }
                Ok(())
            }
        };
        if let Err(rc)=rc{event(&format!("control_action_failed import={} rc={rc:#x}",action.index));return Err("control_error");}
        if matches!(action.index,9|12|23|26){exit.observe(epoch,action.index,previous,super::super::dashboard::tick());}
        // Drain destroys and syncs before a later action can reuse their slots.
        let mut sent=true;
        l.service.worker.control.host_updates(|m|{
            let mut buf=[0;15+0x480];
            if let Some(n)=m.write(&mut buf){sent &=client.send_room(&buf[..n]);}
        });
        if !sent {return Err("send_failed");}
        l.observe();
        if CONTROL_FAILED.load(Relaxed){return Err("control_error");}
        if let Some((id,t,rc))=created{
            t.fail(action.epoch as u32,id,rc.err().unwrap_or(0));
            if rc.is_ok() && t.wait()!=0{return Err("create_timeout");}
        }
        // Preserve wire order across a queued Disconnect, Close and Finalize.
        if let Some((buf,n))=l.service.take_wire(){
            let queued=client.send_room(&buf[..n]);
            if buf[..n].starts_with(&[6,2]){MARKS.mark(action.epoch,if queued{Verb::ConnectQueued}else{Verb::ConnectQueueFailed});}
            if !queued{return Err("send_failed");}client.flush();
        }
    }
    Ok(())
}
