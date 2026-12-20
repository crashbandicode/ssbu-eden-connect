//! One committed snapshot for native admission, LDN state and network data.
//! Publication swaps a versioned bank index. Read pins outlive preemption.
//! Termination is an independent atomic store and never needs a queue slot.
use crate::ldn::{Ip, Network, State, CONNECTION_FAILED};
use std::{cell::UnsafeCell, num::NonZeroU32, sync::atomic::{AtomicU32,AtomicU64,Ordering::SeqCst}};

const BANKS:usize=4;
const WRITER:u32=1<<31;
pub const ATTEMPTS:usize=8;

#[derive(Clone,Copy)]
pub struct View {
    pub epoch:u32,
    pub ip:Ip,
    // Direct rooms can assign addresses inside the relay prefix. Publish the
    // actual transport with the address under the same generation.
    pub relay:bool,
    pub state:State,
    pub network:Network,
    pub issued:u64,
    pub state_at:u64,
    pub advert_at:u64,
}
impl View {
    const EMPTY:Self=Self{epoch:0,ip:[0;4],relay:false,state:State::None,network:[0;0x480],issued:0,state_at:0,advert_at:0};
}
struct Bank {pins:AtomicU32, data:UnsafeCell<View>}
// A writer owns WRITER exclusively. A reader pins and validates the version
// before touching data. No writer may acquire a bank with a remaining read pin.
unsafe impl Sync for Bank {}
impl Bank {const fn new()->Self{Self{pins:AtomicU32::new(0),data:UnsafeCell::new(View::EMPTY)}}}
pub struct Store {
    head:AtomicU64,
    active:AtomicU32,
    banks:[Bank;BANKS],
    pub exhausted:AtomicU64,
}
impl Default for Store{fn default()->Self{Self::new()}}
impl Store {
    pub const fn new()->Self{Self{head:AtomicU64::new(0),active:AtomicU32::new(0),banks:[const{Bank::new()};BANKS],exhausted:AtomicU64::new(0)}}
    fn read<R>(&self,head:u64,f:impl FnOnce(&View)->R)->Option<R>{
        let b=&self.banks[head as usize% BANKS];
        let old=b.pins.fetch_add(1,SeqCst);
        let valid=old<WRITER && self.head.load(SeqCst)==head;
        let v=valid.then(||f(unsafe{&*b.data.get()}));
        b.pins.fetch_sub(1,SeqCst);
        v
    }
    fn replace(&self,head:u64,v:View)->bool{
        for i in 0..BANKS {
            if i==head as usize % BANKS {continue;}
            let b=&self.banks[i];
            if b.pins.compare_exchange(0,WRITER,SeqCst,SeqCst).is_err(){continue;}
            if self.head.load(SeqCst)!=head {
                b.pins.fetch_sub(WRITER,SeqCst);
                return false;
            }
            unsafe{*b.data.get()=v};
            // Downgrade to a read pin before making the completed record visible.
            // A paused publisher cannot block new readers after its successful CAS.
            b.pins.fetch_sub(WRITER-1,SeqCst);
            let next=(head / BANKS as u64 +1)*BANKS as u64+i as u64;
            let ok=self.head.compare_exchange(head,next,SeqCst,SeqCst).is_ok();
            b.pins.fetch_sub(1,SeqCst);
            return ok;
        }
        false
    }
    pub fn retire(&self){self.active.store(0,SeqCst);}
    /// Single room worker. A new epoch is visible only after its data is complete.
    pub fn admit(&self,epoch:NonZeroU32,ip:Ip,relay:bool)->bool {
        self.retire();
        for _ in 0..ATTEMPTS {
            if self.replace(self.head.load(SeqCst),View{epoch:epoch.get(),ip,relay,..View::EMPTY}) {
                self.active.store(epoch.get(),SeqCst);return true;
            }
        }
        self.exhausted.fetch_add(1,SeqCst);false
    }
    fn select<R>(&self,epoch:u64,f:impl Fn(&View)->R)->Option<R>{
        for _ in 0..ATTEMPTS {
            if epoch==0 || u64::from(self.active.load(SeqCst))!=epoch{return None;}
            if let Some((id,result))=self.read(self.head.load(SeqCst),|v|(v.epoch,f(v))){
                return (u64::from(id)==epoch && u64::from(self.active.load(SeqCst))==epoch).then_some(result);
            }
        }
        self.exhausted.fetch_add(1,SeqCst);None
    }
    pub fn get(&self,epoch:u64)->Option<View>{self.select(epoch,|v|*v)}
    pub fn state(&self,epoch:u64)->State{self.select(epoch,|v|v.state).unwrap_or(State::None)}
    pub fn epoch(&self)->u32{self.active.load(SeqCst)}
    pub fn transport(&self)->Option<(NonZeroU32,Ip,bool)>{
        let e=NonZeroU32::new(self.active.load(SeqCst))?;
        self.select(e.get().into(),|v|(e,v.ip,v.relay))
    }
    pub fn session(&self)->Option<(NonZeroU32,Ip)>{
        self.transport().map(|(id,ip,_)|(id,ip))
    }
    pub fn assigned(&self)->Option<Ip>{self.session().map(|(_,ip)|ip)}
    pub fn change<R>(&self,epoch:u64,mut edit:impl FnMut(&mut View)->Result<R,u32>)->Result<R,u32>{
        for _ in 0..ATTEMPTS {
            let h=self.head.load(SeqCst);
            if epoch==0 || u64::from(self.active.load(SeqCst))!=epoch{return Err(CONNECTION_FAILED);}
            let Some(mut v)=self.read(h,|v|*v) else{continue};
            if u64::from(v.epoch)!=epoch{return Err(CONNECTION_FAILED);}
            let result=edit(&mut v)?;
            if self.replace(h,v){
                return if u64::from(self.active.load(SeqCst))==epoch {Ok(result)} else {Err(CONNECTION_FAILED)};
            }
        }
        self.exhausted.fetch_add(1,SeqCst);Err(CONNECTION_FAILED)
    }
}