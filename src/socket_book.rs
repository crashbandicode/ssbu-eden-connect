//! Published reservation and socket options. The high word of each option
//! record identifies its descriptor generation, including across native fd reuse.
use std::sync::atomic::{AtomicU32,AtomicU64,Ordering::SeqCst};
use crate::datagram::Tag;
pub const BROADCAST:u32=1<<16;
// The stubs can bypass all fd inspection when the first word is zero.
#[repr(C)]
#[derive(Default)]
pub struct Book { held: AtomicU32, descriptors: [AtomicU64; 4], current:AtomicU64, serial:AtomicU32, options:AtomicU64,owner:AtomicU64 }
impl Book {
    pub const fn new()->Self{Self{held:AtomicU32::new(0),descriptors:[const { AtomicU64::new(0) }; 4],current:AtomicU64::new(0),serial:AtomicU32::new(0),options:AtomicU64::new(0),owner:AtomicU64::new(0)}}
    fn idle(session:u64)->u64{(session<<32)|u64::from(u32::MAX)}
    pub fn admit(&self,session:u64){self.current.store(Self::idle(session),SeqCst);}
    pub fn open_with(&self,session:u64,open:impl FnOnce()->i32,close:impl FnOnce(i32)->i32)->Result<Tag,i32>{
        if session==0 || session>u64::from(u32::MAX){return Err(107);}
        let last=self.serial.load(SeqCst);
        let gen=last.checked_add(1).ok_or(24)?;
        self.serial.compare_exchange(last,gen,SeqCst,SeqCst).map_err(|_|24)?;
        let prefix=u64::from(gen)<<32;
        let reservation=prefix|u64::from(u32::MAX-1);
        self.current.compare_exchange(Self::idle(session),reservation,SeqCst,SeqCst)
            .map_err(|actual|if actual==0 || actual as u32==u32::MAX {107}else{24})?;
        // Reserve attribution before calling the SDK; never evict an unclosed fd.
        let Some(slot) = self.descriptors.iter().find(|slot|
            slot.compare_exchange(0, reservation, SeqCst, SeqCst).is_ok()
        ) else {
            let _ = self.current.compare_exchange(reservation, Self::idle(session), SeqCst, SeqCst);
            return Err(24);
        };
        self.held.fetch_add(1, SeqCst);
        let fd=self.native_open(open);
        if fd<0{
            self.release(slot, reservation);
            let _=self.current.compare_exchange(reservation,Self::idle(session),SeqCst,SeqCst);
            return Err(0); // Preserve native errno.
        }
        // Generation tags keep late stores from replacing a newer opener's data.
        self.options.fetch_max(prefix,SeqCst);
        self.owner.fetch_max(prefix|session,SeqCst);
        slot.store(prefix | fd as u64, SeqCst);
        if self.current.compare_exchange(reservation,prefix|fd as u64,SeqCst,SeqCst).is_err(){
            return match self.close_slot(slot, prefix | fd as u64, close) {
                Ok(rc) if rc < 0 => Err(0), // Keep both the slot and the SDK errno.
                Ok(_) => Err(107),
                Err(errno) => Err(errno),
            };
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
    pub fn held(&self) -> u32 { self.held.load(SeqCst) }
    fn release(&self, slot: &AtomicU64, expected: u64) {
        if slot.compare_exchange(expected, 0, SeqCst, SeqCst).is_ok() {
            self.held.fetch_sub(1, SeqCst);
        }
    }
    fn release_closed(&self, slot: &AtomicU64, id: u64) {
        let session = self.owner.load(SeqCst) as u32;
        let _ = self.current.compare_exchange(id, Self::idle(session.into()), SeqCst, SeqCst);
        self.release(slot, id | (1 << 31));
    }
    /// A returned SDK fd proves its previous descriptor has closed. Detach
    /// that generation before the new caller can issue its first operation.
    pub fn native_open(&self, open: impl FnOnce() -> i32) -> i32 {
        let fd = open();
        if fd >= 0 {
            for slot in &self.descriptors {
                let closing = slot.load(SeqCst);
                if closing as u32 != u32::MAX-1 && closing as u32 == (fd as u32 | (1 << 31)) {
                    self.release_closed(slot, closing & !(1 << 31));
                }
            }
        }
        fd
    }
    fn descriptor(&self, fd: i32) -> Option<(&AtomicU64, u64)> {
        if fd < 0 { return None; }
        // During SDK fd reuse the newer generation wins.
        self.descriptors.iter().filter_map(|slot| {
            let id = slot.load(SeqCst);
            (id != 0 && id as u32 != u32::MAX-1 &&
             (id as u32 & i32::MAX as u32) == fd as u32).then_some((slot, id))
        }).max_by_key(|(_, id)| id >> 32)
    }
    pub fn owns(&self, fd: i32) -> bool { self.descriptor(fd).is_some() }
    pub fn close_with(&self, fd: i32, native: impl FnOnce(i32) -> i32) -> Option<Result<i32, i32>> {
        let (slot, id) = self.descriptor(fd)?;
        Some(self.close_slot(slot, id, native))
    }
    fn close_slot(&self, slot: &AtomicU64, id: u64, native: impl FnOnce(i32) -> i32) -> Result<i32,i32> {
        let closing = id | (1 << 31);
        if id == closing || slot.compare_exchange(id, closing, SeqCst, SeqCst).is_err() {
            return Err(9);
        }
        let rc = native(id as i32);
        if rc < 0 {
            let _ = slot.compare_exchange(closing, id, SeqCst, SeqCst);
        } else {
            self.release_closed(slot, id);
        }
        Ok(rc)
    }
    pub fn retire(&self) { self.current.store(0, SeqCst); }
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
    fn close_and_readmission_keep_attribution() {
        let book = Book::new();
        book.admit(3);
        book.open_with(3, || 7, |_| panic!()).unwrap();
        book.retire();
        book.admit(4);
        book.open_with(4, || 8, |_| panic!()).unwrap();
        assert!(book.owns(7) && book.owns(8));
        let rc = book.close_with(7, |fd| {
            assert!(book.owns(fd)); // concurrent SendTo before SDK Close returns
            assert_eq!(book.close_with(fd, |_| panic!()), Some(Err(9)));
            0
        });
        assert_eq!(rc, Some(Ok(0)));
        assert!(!book.owns(7) && book.owns(8));
        assert_eq!(book.held(), 1);
    }
    #[test]
    fn native_reuse_releases_only_the_closing_generation() {
        let book = Book::new();
        book.admit(1);
        book.open_with(1, || 7, |_| panic!()).unwrap();
        assert_eq!(book.close_with(7, |_| {
            // SDK already freed 7; the old closing hook is still on stack.
            assert_eq!(book.native_open(|| 7), 7);
            assert!(!book.owns(7));
            assert!(book.tag().is_none());
            book.open_with(1, || 8, |_| panic!()).unwrap();
            0
        }), Some(Ok(0)));
        assert!(book.owns(8));
        assert_eq!(book.held(), 1);
    }
    #[test]
    fn failed_cancelled_open_close_keeps_attribution() {
        let book = Book::new();
        book.admit(1);
        let result = book.open_with(1, || { book.retire(); 7 }, |fd| {
            assert!(book.owns(fd));
            assert_eq!(book.close_with(fd, |_| panic!()), Some(Err(9)));
            -1
        });
        assert_eq!(result, Err(0));
        assert!(book.owns(7));
        book.admit(2);
        assert_eq!(book.close_with(7, |_| 0), Some(Ok(0)));
        assert_eq!(book.held(), 0);
    }
    #[test]
    fn native_open_returning_after_retirement_closes_only_its_fd(){
        let book=Book::new();book.admit(1);
        let mut closed=None;
        let old=book.open_with(1,||{
            book.retire();book.admit(2);
            book.open_with(2,||8,|_|panic!()).unwrap();
            7
        },|fd|{closed=Some(fd);0});
        assert_eq!(old,Err(107));assert_eq!(closed,Some(7));
        let next=book.tag().unwrap();assert_eq!((next.fd,next.session),(8,2));
        assert!(book.bind(next,12345));
    }
}
