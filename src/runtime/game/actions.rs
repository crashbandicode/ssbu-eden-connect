use super::*;
use crate::{action_queue::{self,Consumer,Queue},station::Ticket,completion::{SCAN_BOUND,CONNECT_BOUND}};
use std::sync::{Arc,atomic::AtomicPtr};
type Call=Ticket<Event>;
static QUEUE:OnceLock<Arc<Queue<Action>>>=OnceLock::new();
static SPARE:AtomicPtr<Call>=AtomicPtr::new(std::ptr::null_mut());
static NUMBER:AtomicU64=AtomicU64::new(1);
use crate::network_snapshot::Recent;
struct Preview{created:Recent<288>,advert:Recent<97>,created_applied:AtomicU64}
static PREVIEW:OnceLock<Preview>=OnceLock::new();
enum Data{
    Plain, Advert([u8;384],usize), Create(Network),
    Scan(crate::discovery::Filter),Connect(Network,[u8;48],u16),
}
pub(in crate::runtime) struct Action{
    epoch:u64,index:usize,data:Data,request:Option<(u64,Instant,Arc<Call>)>,
}
pub(in crate::runtime) fn prepare()->Consumer<Action>{
    let (queue,rx)=action_queue::channel();
    assert!(QUEUE.set(queue).is_ok());
    PREVIEW.get_or_init(||Preview{created:Recent::default(),advert:Recent::default(),created_applied:AtomicU64::new(0)});
    replenish();rx
}
fn replenish(){
    if SPARE.load(Acquire).is_null(){
        let ptr=Arc::into_raw(Arc::new(Call::new(Event::prepare()))).cast_mut();
        // Only the room worker replenishes. The hook only swaps to null.
        SPARE.store(ptr,Release);
    }
}
pub(in crate::runtime) fn state()->u32{QUEUE.get().map_or(0,|q|q.state())}
pub(in crate::runtime) fn observe(s:crate::ldn::State){if let Some(q)=QUEUE.get(){q.observe(q.consumed(),s);}}
pub(super) fn net(epoch:u64)->Result<Network,u32>{
    if !in_network(){return Err(BAD_STATE);}
    let p=PREVIEW.get().ok_or(BAD_STATE)?;
    if state()==crate::ldn::State::Created as u32{
        let mut n=[0;0x480];
        if p.created.copy(epoch,&mut n).is_some_and(|seq|seq>p.created_applied.load(Acquire)){return Ok(n);}
    }
    NETWORK.get(epoch).ok_or(BAD_STATE)
}
fn check(epoch:u64)->Result<(),u32>{
    if VISIT.load(Acquire)==epoch && ADMISSION.session().is_some_and(|(id,_)|u64::from(id.get())==epoch){Ok(())}else{Err(CONNECTION_FAILED)}
}
pub(super) unsafe fn dispatch(index:usize,epoch:u64,pc:usize,get:&impl Fn(usize)->usize)->Result<(),u32>{
    if index==1 && check(epoch).is_err(){
        THREADS.reset();VISIT.store(0,Release);return Ok(());
    }
    check(epoch)?;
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
            let mut c=crate::ldn::Control::new(ADMISSION.assigned().ok_or(CONNECTION_FAILED)?);c.initialize();c.open_ap()?;
            let mut cache=[0;388];if PREVIEW.get().unwrap().advert.copy(epoch,&mut cache).is_some(){let n=u16::from_le_bytes([cache[0],cache[1]]) as usize;c.set_advertise_data(&cache[2..2+n])?;}
            let mut id=[0;16];unsafe{nn::os::GenerateRandomBytes(id.as_mut_ptr(),16);}
            unsafe{c.create_from_config(&*(get(0) as *const [u8;32]),&*(get(1) as *const [u8;68]),&*(get(2) as *const [u8;48]),id)?;}
            Data::Create(*c.network()?)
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
    let wait=if matches!(index,10|11){
        let ptr=SPARE.swap(std::ptr::null_mut(),AcqRel);if ptr.is_null(){return Err(CONNECTION_FAILED);}
        let t=unsafe{Arc::from_raw(ptr)};let id=NUMBER.fetch_add(1,Relaxed);
        let deadline=Instant::now()+if index==10{SCAN_BOUND}else{CONNECT_BOUND};
        t.arm(epoch as u32,id,deadline)?;
        Some((id,deadline,t))
    }else{None};
    QUEUE.get().ok_or(CONNECTION_FAILED)?.submit_with(index,Action{epoch,index,data,request:wait.clone()},|seq,a|{
        let p=PREVIEW.get().unwrap();
        match &a.data{
            Data::Create(n)=>p.created.publish(seq,epoch,n),
            Data::Advert(bytes,n)=>{let mut cache=[0;388];cache[..2].copy_from_slice(&(*n as u16).to_le_bytes());cache[2..2+n].copy_from_slice(&bytes[..*n]);p.advert.publish(seq,epoch,&cache);}
            _=>{}
        }
    })?;
    if matches!(index,8|22){THREADS.observe(pc,thread());}
    if index==1{THREADS.reset();VISIT.store(0,Release);}
    if let Some((_,_,t))=wait{
        let rc=t.wait();if rc!=0{return Err(rc);}check(epoch)?;
        if index==10{
            let rows=t.scan_output().ok_or(CONNECTION_FAILED)?;let n=rows.len().min(get(2) as i32 as usize);
            unsafe{std::ptr::copy_nonoverlapping(rows.as_ptr(),get(0) as *mut Network,n);(get(1) as *mut i32).write(n as i32);}
        }
    }
    Ok(())
}
pub(super) fn drain(rx:&mut Consumer<Action>,client:&mut Session)->Result<(),&'static str>{
    replenish();
    for _ in 0..action_queue::CAPACITY{
        let Some(action)=rx.take() else{break;};
        let mut guard=LIVE.lock().unwrap();
        let Some(l)=guard.as_mut().filter(|l|u64::from(l.epoch.get())==action.epoch)else{
            if let Some((_,_,t))=action.request{t.cancel();}continue;
        };
        if action.index==1{
            l.service.cancel();drop(guard);super::reset(client,action.epoch)?;continue;
        }
        let c=&mut l.service.worker.control;
        let rc=match action.data{
            Data::Plain=>match action.index{
                0=>{c.initialize();Ok(())},8=>c.open_station(),9=>l.service.close_station(),
                12=>l.service.disconnect(),22=>c.open_ap(),23=>c.close_ap(),26=>c.destroy(),_=>Err(BAD_STATE)
            },
            Data::Advert(a,n)=>c.set_advertise_data(&a[..n]),
            Data::Create(n)=>c.create_with_advert(n),
            data=>{
                let (id,deadline,t)=action.request.unwrap();let now=Instant::now();
                if now>=deadline{t.cancel();continue;}
                let input=match &data{Data::Scan(f)=>Input::Scan(f),Data::Connect(n,user,v)=>Input::Connect{network:n,user,version:*v},_=>unreachable!()};
                if let Err(rc)=l.service.accept(input,now,id,t.clone()){t.fail(action.epoch as u32,id,rc);}
                Ok(())
            }
        };
        if let Err(rc)=rc{event(&format!("control_action_failed import={} rc={rc:#x}",action.index));return Err("control_error");}
        // Drain destroys and syncs before a later action can reuse their slots.
        if matches!(client,Session::Host(..)){
            let mut sent=true;
            l.service.worker.control.host_updates(|m|{
                let mut buf=[0;15+0x480];
                if let Some(n)=m.write(&mut buf){sent &=client.send_room(&buf[..n]);}
            });
            if !sent {return Err("send_failed");}
        }
        l.observe();
        if action.index==25{PREVIEW.get().unwrap().created_applied.store(QUEUE.get().unwrap().consumed(),Release);}
        // Preserve wire order across a queued Disconnect, Close and Finalize.
        if let Some((buf,n))=l.service.take_wire(){
            let queued=client.send_room(&buf[..n]);
            if buf[..n].starts_with(&[6,2]){MARKS.mark(action.epoch,if queued{Verb::ConnectQueued}else{Verb::ConnectQueueFailed});}
            if !queued{return Err("send_failed");}client.flush();
        }
    }
    Ok(())
}
