//! Ordered, preallocated game-to-worker actions. Reserving a slot commits the
//! caller-visible state and FIFO position in one operation. A delayed producer
//! cannot cause another producer to wait for it or publish its action out of order.
use crate::ldn::{BAD_STATE,CONNECTION_FAILED,State};
use std::{cell::UnsafeCell,mem::MaybeUninit,sync::atomic::{AtomicBool,AtomicU64,Ordering::*}};
pub const CAPACITY:usize=64;
struct Slot<T>{written:AtomicBool,value:UnsafeCell<MaybeUninit<T>>}
unsafe impl<T:Send> Sync for Slot<T>{}
pub struct Queue<T>{front:AtomicU64,drained:AtomicU64,slots:Box<[Slot<T>]>}
impl<T> Default for Queue<T>{fn default()->Self{
    Self{front:AtomicU64::new(0),drained:AtomicU64::new(0),slots:(0..CAPACITY).map(|_|Slot{written:AtomicBool::new(false),value:UnsafeCell::new(MaybeUninit::uninit())}).collect()}
}}
pub fn transition(index:usize,state:u32)->Result<u32,u32>{
    use State::*;
    let rc=match index {
        0 if state==None as u32=>Initialized as u32,
        0|3|24=>state,
        1=>None as u32,
        8 if state!=None as u32=>Station as u32,
        9|23 if state!=None as u32=>Initialized as u32,
        22 if state!=None as u32=>AccessPoint as u32,
        25 if state==AccessPoint as u32=>Created as u32,
        26 if state==Created as u32=>AccessPoint as u32,
        12 if state==Connected as u32=>Station as u32,
        10|11 if state==Station as u32=>state,
        _=>return Err(BAD_STATE)
    };Ok(rc)
}
impl<T> Queue<T>{
    pub fn state(&self)->u32{self.front.load(Acquire) as u8 as u32}
    pub fn submit(&self,index:usize,value:T)->Result<(),u32>{self.submit_with(index,value,|_,_|{})}
    pub fn submit_with(&self,index:usize,value:T,preview:impl FnOnce(u64,&T))->Result<(),u32>{
        let mut old=self.front.load(Acquire);
        loop{
            let seq=old>>8;
            if seq-self.drained.load(Acquire).min(seq)>=CAPACITY as u64 || seq==u64::MAX>>8{return Err(CONNECTION_FAILED);}
            let next=transition(index,old as u8 as u32)?;
            match self.front.compare_exchange_weak(old,((seq+1)<<8)|u64::from(next),AcqRel,Acquire){
                Ok(_)=>{let slot=&self.slots[seq as usize%CAPACITY];
                    preview(seq+1,&value);
                    unsafe{(*slot.value.get()).write(value);}
                    slot.written.store(true,Release);return Ok(());
                }
                Err(actual)=>old=actual
            }
        }
    }
    /// Only the room worker consumes this queue.
    fn take(&self,consumer:&mut u64)->Option<T>{
        let slot=&self.slots[*consumer as usize%CAPACITY];
        if !slot.written.swap(false,AcqRel){return None;}
        let value=unsafe{(*slot.value.get()).assume_init_read()};
        *consumer+=1;
        self.drained.store(*consumer,Release);
        Some(value)
    }
    pub fn observe(&self,through:u64,state:State){
        let _=self.front.fetch_update(AcqRel,Acquire,|v|(v>>8==through).then_some((through<<8)|state as u64));
    }
    pub fn consumed(&self)->u64{self.drained.load(Acquire)}
}
pub struct Consumer<T>{queue:std::sync::Arc<Queue<T>>,next:u64}
impl<T> Consumer<T>{
    pub fn take(&mut self)->Option<T>{self.queue.take(&mut self.next)}
}
pub fn channel<T>()->(std::sync::Arc<Queue<T>>,Consumer<T>){
    let queue=std::sync::Arc::new(Queue::default());
    (queue.clone(),Consumer{queue,next:0})
}
impl<T> Drop for Queue<T>{
    fn drop(&mut self){
        for slot in &mut self.slots{
            if *slot.written.get_mut(){unsafe{slot.value.get_mut().assume_init_drop();}}
        }
    }
}
