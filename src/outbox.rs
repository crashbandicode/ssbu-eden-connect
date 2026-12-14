//! Preallocated packet buffers shared by concurrent senders and one room worker.
use crate::{datagram::Tag,proxy::{Route,MAX_UDP}};
use std::{cell::UnsafeCell,sync::{Arc,atomic::{AtomicU64,Ordering}}};
const CLASSES:[(usize,usize);3]=[(128,256),(1472,64),(MAX_UDP,2)];
struct Pool {
    size:usize,
    free:Box<[AtomicU64]>,
    buffers:Box<[UnsafeCell<Box<[u8]>>]>,
    frames:Box<[Ready]>,
}
// Clearing a free bit gives one producer sole access. A sent frame transfers
// that access to the reader, which releases the bit after encoding.
unsafe impl Sync for Pool {}
impl Pool {
    fn new((size,count):(usize,usize))->Self {
        let free=(0..count.div_ceil(64)).map(|i|AtomicU64::new(u64::MAX >> (64-(count-i*64).min(64)))).collect();
        Self{size,free,frames:(0..count).map(|_|Ready{sequence:AtomicU64::new(0),frame:UnsafeCell::new(None)}).collect(),buffers:(0..count).map(|_|UnsafeCell::new(vec![0;size].into_boxed_slice())).collect()}
    }
    fn take(&self)->Option<usize>{
        self.free.iter().enumerate().find_map(|(i,word)|{
            let mut bits=word.load(Ordering::Relaxed);
            while bits!=0{
                let bit=bits.trailing_zeros();let mask=1u64<<bit;
                if word.fetch_and(!mask,Ordering::Acquire)&mask!=0{return Some(i*64+bit as usize);}
                bits&=!mask; // At most 64 candidates, each tested once.
            }
            None
        })
    }
    fn release(&self,index:usize){self.free[index/64].fetch_or(1<<(index%64),Ordering::Release);}
}
#[derive(Clone,Copy)]
struct Frame{len:usize,route:Route,tag:Tag}
struct Ready {sequence:AtomicU64,frame:UnsafeCell<Option<Frame>>}
pub struct Writer{pools:Arc<[Pool;3]>,sequence:AtomicU64,pub refused:AtomicU64}
pub struct Reader{pools:Arc<[Pool;3]>,next:u64}
pub fn channel()->(Writer,Reader){
    let pools=Arc::new(CLASSES.map(Pool::new));
    (Writer{pools:pools.clone(),sequence:AtomicU64::new(1),refused:AtomicU64::new(0)},Reader{pools,next:1})
}
impl Writer {
    pub fn send(&self,tag:Tag,route:Route,data:&[u8])->bool {
        for pool in self.pools.iter(){
            if data.len()>pool.size {continue;}
            let Some(index)=pool.take() else {continue;};
            let slot=&pool.frames[index];
            let seq=self.sequence.fetch_add(1,Ordering::Relaxed);
            unsafe {
                (&mut *pool.buffers[index].get())[..data.len()].copy_from_slice(data);
                *slot.frame.get()=Some(Frame{len:data.len(),route,tag});
            }
            slot.sequence.store(seq,Ordering::Release);
            return true;
        }
        self.refused.fetch_add(1,Ordering::Relaxed);
        false
    }
}
impl Reader{
    pub fn next(&mut self,epoch:u64,generation:u64,profile:crate::proxy::Profile,wire:&mut [u8])->Option<Option<usize>>{
        self.next_with(epoch,generation,|r,p|r.encode_for(profile,p,wire))
    }
    pub fn next_with(&mut self,epoch:u64,generation:u64,encode:impl FnOnce(Route,&[u8])->Option<usize>)->Option<Option<usize>>{
        for pool in self.pools.iter() {
            if let Some(index)=pool.frames.iter().position(|s|s.sequence.load(Ordering::Acquire)==self.next){
                let slot=&pool.frames[index];
                let f=unsafe{(*slot.frame.get()).take().unwrap()};
                let bytes=unsafe{&*pool.buffers[index].get()};
                let result=if (f.tag.session,f.tag.generation)==(epoch,generation){encode(f.route,&bytes[..f.len])}else{None};
                slot.sequence.store(0,Ordering::Relaxed);pool.release(index);self.next+=1;
                return Some(result);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{datagram::Plane, proxy::decode_frame};
    #[test]
    fn receive_lock_cannot_refuse_writes_and_reused_descriptor_drops_old_frames() {
        let (writer, mut reader) = channel();
        let lock = std::sync::Mutex::new(Plane::default());
        let mut plane = lock.lock().unwrap();
        let tag = plane.open(1, 2).unwrap();
        let route = Route {
            from: "192.168.1.2:12345".parse().unwrap(),
            to: "192.168.1.1:12345".parse().unwrap(),
            broadcast: false,
        };
        for i in 0..256 {
            assert!(writer.send(tag, route, &[i as u8; 80]));
        }
        assert!(writer.send(tag, route, &[42; 1456]));
        let mut wire = vec![0; MAX_UDP + 40];
        let mut decoded = vec![0; MAX_UDP];
        for (i, len) in (0..256).map(|i| (i as u8, 80)).chain([(42, 1456)]) {
            let n = reader
                .next(tag.session, tag.generation, crate::proxy::Profile::Eden, &mut wire)
                .unwrap()
                .unwrap();
            let (got, frame) = Route::read(&wire[..n]).unwrap();
            assert_eq!(got, route);
            assert_eq!(decode_frame(frame, &mut decoded), Some(len));
            assert!(decoded[..len].iter().all(|b| *b == i));
        }
        assert!(writer.send(tag, route, b"retired"));
        assert!(plane.close(tag));
        let replacement = plane.open(1, 2).unwrap();
        assert_eq!(
            reader.next(1, replacement.generation, crate::proxy::Profile::Eden, &mut wire),
            Some(None)
        );
        assert_eq!(reader.next(1, replacement.generation, crate::proxy::Profile::Eden, &mut wire), None);
        let big = vec![0; MAX_UDP];
        assert!(writer.send(replacement, route, &big));
        assert!(writer.send(replacement, route, &big));
        assert!(!writer.send(replacement, route, &big));
        assert!(reader
            .next(1, replacement.generation, crate::proxy::Profile::Eden, &mut wire)
            .unwrap()
            .is_some());
        assert!(writer.send(replacement, route, &big));
    }
}
