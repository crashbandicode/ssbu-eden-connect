//! Published reservation and socket options. The high word of each option
//! record identifies its descriptor generation, including across native fd reuse.
use std::sync::atomic::{AtomicU32,AtomicU64,Ordering::SeqCst};
use crate::datagram::Tag;
pub const BROADCAST:u32=1<<16;
#[derive(Default)]
pub struct Book { current:AtomicU64, serial:AtomicU32, options:AtomicU64,owner:AtomicU64 }
impl Book {
    pub const fn new()->Self{Self{current:AtomicU64::new(0),serial:AtomicU32::new(0),options:AtomicU64::new(0),owner:AtomicU64::new(0)}}
    fn idle(session:u64)->u64{(session<<32)|u64::from(u32::MAX)}
    pub fn admit(&self,session:u64){self.current.store(Self::idle(session),SeqCst);}
    pub fn open_with(&self,session:u64,open:impl FnOnce()->i32,close:impl FnOnce(i32))->Result<Tag,i32>{
        if session==0 || session>u64::from(u32::MAX){return Err(107);}
        let last=self.serial.load(SeqCst);
        let gen=last.checked_add(1).ok_or(24)?;
        self.serial.compare_exchange(last,gen,SeqCst,SeqCst).map_err(|_|24)?;
        let prefix=u64::from(gen)<<32;
        let reservation=prefix|u64::from(u32::MAX-1);
        self.current.compare_exchange(Self::idle(session),reservation,SeqCst,SeqCst)
            .map_err(|actual|if actual==0 || actual as u32==u32::MAX {107}else{24})?;
        let fd=open();
        if fd<0{
            let _=self.current.compare_exchange(reservation,Self::idle(session),SeqCst,SeqCst);
            return Err(0); // Preserve native errno.
        }
        // Generation tags keep late stores from replacing a newer opener's data.
        self.options.fetch_max(prefix,SeqCst);
        self.owner.fetch_max(prefix|session,SeqCst);
        if self.current.compare_exchange(reservation,prefix|fd as u64,SeqCst,SeqCst).is_err(){
            close(fd);return Err(107);
        }
        Ok(Tag{fd,generation:gen.into(),session})
    }
    pub fn tag(&self)->Option<Tag>{
        let id=self.current.load(SeqCst);
        if id==0 || id as u32>i32::MAX as u32{return None;}
        let owner=self.owner.load(SeqCst);
        if owner>>32!=id>>32{return None;}
        let tag=Tag{fd:id as u32 as i32,generation:id>>32,session:u64::from(owner as u32)};
        (self.current.load(SeqCst)==id).then_some(tag)
    }
    fn id(t:Tag)->u64{(t.generation<<32)|u64::from(t.fd as u32)}
    pub fn close(&self,t:Tag)->bool{self.current.compare_exchange(Self::id(t),Self::idle(t.session),SeqCst,SeqCst).is_ok()}
    pub fn retire(&self){
        // Revoke pending opens, but leave a published SDK fd owned until Close.
        self.current.fetch_update(SeqCst,SeqCst,|id|
            (id as u32>i32::MAX as u32).then_some(0)).ok();
    }
    pub fn tail_refuses(&self,index:usize,pc:usize,fd:i32)->bool {
        match index {
            15=>pc==crate::thread_gate::SOCKET_RETURN,
            16..=19=>self.tag().is_some_and(|tag|tag.fd==fd),
            _=>false,
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disconnected_gameplay_fd_and_open_never_forward_to_sdk() {
        let book=Book::new();
        book.admit(3);
        let tag=book.open_with(3,||7,|_|panic!()).unwrap();
        book.retire();
        for i in 16..=19 {
            assert!(book.tail_refuses(i,0,7));
            assert!(!book.tail_refuses(i,0,8));
        }
        assert!(book.tail_refuses(15,crate::thread_gate::SOCKET_RETURN,0));
        assert!(!book.tail_refuses(15,0,0));
        assert!(book.close(tag));
        assert!(!book.tail_refuses(18,0,7));
    }
    #[test]
    fn native_open_returning_after_retirement_closes_only_its_fd(){
        let book=Book::new();book.admit(1);
        let mut closed=None;
        let old=book.open_with(1,||{
            book.retire();book.admit(2);
            book.open_with(2,||8,|_|panic!()).unwrap();
            7
        },|fd|closed=Some(fd));
        assert_eq!(old,Err(107));assert_eq!(closed,Some(7));
        let next=book.tag().unwrap();assert_eq!((next.fd,next.session),(8,2));
        assert!(book.bind(next,12345));
    }
}
