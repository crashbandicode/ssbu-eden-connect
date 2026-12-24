//! Fixed action slots. A producer reserves storage before changing the public
//! session record. Its successful record CAS assigns the FIFO number.
use crate::ldn::{State,BAD_STATE};
use std::{cell::UnsafeCell,mem::MaybeUninit,sync::atomic::{AtomicU8,Ordering::*}};

const ORDINARY:usize=8;
pub const CAPACITY:usize=ORDINARY+3;
struct Slot<T> {state:AtomicU8, value:UnsafeCell<MaybeUninit<(u64,u64,T)>>}
unsafe impl<T:Send> Sync for Slot<T>{}
pub struct Queue<T>{slots:[Slot<T>;CAPACITY]}
impl<T> Default for Queue<T>{fn default()->Self{
    Self{slots:std::array::from_fn(|_|Slot{state:AtomicU8::new(0),value:UnsafeCell::new(MaybeUninit::uninit())})}
}}
pub struct Reservation<'a,T>(&'a Slot<T>);
impl<T> Reservation<'_,T>{
    pub fn publish(self,epoch:u64,seq:u64,v:T){
        unsafe{(*self.0.value.get()).write((epoch,seq,v));}
        self.0.state.store(2,Release);std::mem::forget(self);
    }
}
impl<T> Drop for Reservation<'_,T>{fn drop(&mut self){self.0.state.store(0,Release);}}
impl<T> Queue<T>{
    pub fn reserve(&self,index:usize)->Option<Reservation<'_,T>>{
        let special=match index{1=>Some(ORDINARY),9=>Some(ORDINARY+1),23=>Some(ORDINARY+2),_=>None};
        (0..ORDINARY).chain(special).find_map(|i|{
            let s=&self.slots[i];
            s.state.compare_exchange(0,1,Acquire,Relaxed).ok().map(|_|Reservation(s))
        })
    }
    /// Only the room worker consumes slots. Retired epochs can be reclaimed
    /// out of order, including a producer finishing publication after teardown.
    fn take(&self,epoch:u64,next:u64)->Option<(bool,T)>{
        for s in &self.slots{
            if s.state.load(Acquire)!=2{continue;}
            let (e,n,_)=unsafe{(*s.value.get()).assume_init_ref()};
            let stale=*e!=epoch;
            if stale || *n==next {
                let (_,_,v)=unsafe{(*s.value.get()).assume_init_read()};
                s.state.store(0,Release);
                return Some((stale,v));
            }
        }
        None
    }
}
impl<T> Drop for Queue<T>{fn drop(&mut self){for s in &mut self.slots{if *s.state.get_mut()==2{unsafe{s.value.get_mut().assume_init_drop()};}}}}
pub struct Consumer<T>{queue:std::sync::Arc<Queue<T>>,epoch:u64,pub applied:u64}
impl<T> Consumer<T>{
    pub fn take(&mut self,epoch:u64)->Option<(bool,T)>{
        if self.epoch!=epoch{self.epoch=epoch;self.applied=0;}
        let (stale,v)=self.queue.take(epoch,self.applied+1)?;
        if !stale{self.applied+=1;}
        Some((stale,v))
    }
}
pub fn channel<T>()->(std::sync::Arc<Queue<T>>,Consumer<T>){
    // Built in place on the heap: as a value the queue would be a temporary in the
    // caller's frame, and the caller is the worker loop.
    let mut queue=std::sync::Arc::<Queue<T>>::new_uninit();
    let place=std::sync::Arc::get_mut(&mut queue).expect("new allocation").as_mut_ptr();
    let slots=unsafe{&raw mut (*place).slots}.cast::<Slot<T>>();
    for i in 0..CAPACITY{
        // The values stay uninitialised until a reservation publishes them.
        unsafe{(&raw mut (*slots.add(i)).state).write(AtomicU8::new(0));}
    }
    // Every state is written and the values are MaybeUninit.
    let queue=unsafe{queue.assume_init()};
    (queue.clone(),Consumer{queue,epoch:0,applied:0})
}
pub fn transition(index:usize,state:State)->Result<State,u32>{
    use State::*;
    Ok(match index {
        0 if state==None=>Initialized,
        0|3|24=>state,
        1=>None,
        8 if state!=None=>Station,
        9|23 if state!=None=>Initialized,
        22 if state!=None=>AccessPoint,
        // Create/Connect publish their result on the worker before waking the caller.
        25 if state==AccessPoint=>state,
        26 if state==Created=>AccessPoint,
        12 if state==Connected=>Station,
        10|11 if state==Station=>state,
        _=>return Err(BAD_STATE),
    })
}