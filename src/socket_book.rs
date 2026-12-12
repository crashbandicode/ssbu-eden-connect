//! Published reservation and socket options. The high word of each option
//! record identifies its descriptor generation, including across native fd reuse.
use std::sync::atomic::{AtomicU32,AtomicU64,Ordering::SeqCst};
use crate::datagram::Tag;
pub const BROADCAST:u32=1<<16;
#[derive(Default)]
pub struct Book { current:AtomicU64, serial:AtomicU32, options:AtomicU64,owner:AtomicU64 }
impl Book {
    pub const fn new()->Self{Self{current:AtomicU64::new(0),serial:AtomicU32::new(0),options:AtomicU64::new(0),owner:AtomicU64::new(0)}}
    pub fn open(&self,session:u64,fd:i32)->Option<Tag>{
        if fd<0 || session==0 {return None;}
        let gen=self.serial.fetch_update(SeqCst,SeqCst,|v|v.checked_add(1)).ok()?+1;
        let id=(u64::from(gen)<<32)|u64::from(fd as u32);
        // Only the verified station thread opens this socket. Reserve before
        // returning fd, and keep a retire racing publication from restoring it.
        self.current.compare_exchange(0,u64::MAX,SeqCst,SeqCst).ok()?;
        self.options.store(u64::from(gen)<<32,SeqCst);
        self.owner.store(session,SeqCst);
        self.current.compare_exchange(u64::MAX,id,SeqCst,SeqCst).ok()?;
        Some(Tag{fd,generation:gen.into(),session})
    }
    pub fn tag(&self)->Option<Tag>{
        let id=self.current.load(SeqCst);
        if id==0 || id==u64::MAX{return None;}
        let tag=Tag{fd:id as u32 as i32,generation:id>>32,session:self.owner.load(SeqCst)};
        (self.current.load(SeqCst)==id).then_some(tag)
    }
    fn id(t:Tag)->u64{(t.generation<<32)|u64::from(t.fd as u32)}
    pub fn close(&self,t:Tag)->bool{self.current.compare_exchange(Self::id(t),0,SeqCst,SeqCst).is_ok()}
    pub fn retire(&self){self.current.store(0,SeqCst);}
    pub fn options(&self,t:Tag)->Option<u32>{
        let bits=self.options.load(SeqCst);
        (bits>>32==t.generation && self.current.load(SeqCst)==Self::id(t)).then_some(bits as u32)
    }
    fn change(&self,t:Tag,f:impl Fn(u32)->Option<u32>)->bool{
        if self.current.load(SeqCst)!=Self::id(t){return false;}
        self.options.fetch_update(SeqCst,SeqCst,|v|{
            if v>>32!=t.generation{return None;}
            f(v as u32).map(|n|(t.generation<<32)|u64::from(n))
        }).is_ok()
    }
    pub fn bind(&self,t:Tag,port:u16)->bool{self.change(t,|v|(port!=0 && v as u16==0).then_some(v|u32::from(port)))}
    pub fn broadcast(&self,t:Tag,on:bool)->bool{self.change(t,|v|Some(if on {v|BROADCAST}else{v & !BROADCAST}))}
}
