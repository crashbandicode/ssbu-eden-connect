//! Preallocated packet buffers shared by concurrent senders and one room worker.
use crate::{datagram::Tag,proxy::{Route,MAX_UDP}};
use std::{cell::UnsafeCell,sync::{Arc,atomic::{AtomicU64,Ordering},mpsc::{sync_channel,Receiver,SyncSender}}};
const CLASSES:[(usize,usize);3]=[(128,256),(1472,64),(MAX_UDP,2)];
struct Pool {
    size:usize,
    free:Box<[AtomicU64]>,
    buffers:Box<[UnsafeCell<Box<[u8]>>]>,
}
// Clearing a free bit gives one producer sole access. A sent frame transfers
// that access to the reader, which releases the bit after encoding.
unsafe impl Sync for Pool {}
impl Pool {
    fn new((size,count):(usize,usize))->Self {
        let free=(0..count.div_ceil(64)).map(|i|AtomicU64::new(u64::MAX >> (64-(count-i*64).min(64)))).collect();
        Self{size,free,buffers:(0..count).map(|_|UnsafeCell::new(vec![0;size].into_boxed_slice())).collect()}
    }
    fn take(&self)->Option<usize>{
        self.free.iter().enumerate().find_map(|(i,word)|{
            word.fetch_update(Ordering::Acquire,Ordering::Relaxed,|bits|bits.checked_sub(1).map(|n|n&bits)).ok().map(|bits|i*64+bits.trailing_zeros() as usize)
        })
    }
    fn release(&self,index:usize){self.free[index/64].fetch_or(1<<(index%64),Ordering::Release);}
}
struct Frame{class:usize,index:usize,len:usize,route:Route,tag:Tag}
pub struct Writer{pools:Arc<[Pool;3]>,ready:SyncSender<Frame>}
pub struct Reader{pools:Arc<[Pool;3]>,ready:Receiver<Frame>}
pub fn channel()->(Writer,Reader){
    let pools=Arc::new(CLASSES.map(Pool::new));
    let (tx,rx)=sync_channel(CLASSES.iter().map(|(_,n)|n).sum());
    (Writer{pools:pools.clone(),ready:tx},Reader{pools,ready:rx})
}
impl Writer {
    pub fn send(&self,tag:Tag,route:Route,data:&[u8])->bool {
        for (class,pool) in self.pools.iter().enumerate(){
            if data.len()>pool.size {continue;}
            let Some(index)=pool.take() else {continue;};
            unsafe {(&mut *pool.buffers[index].get())[..data.len()].copy_from_slice(data);}
            let sent=self.ready.try_send(Frame{class,index,len:data.len(),route,tag}).is_ok();
            if !sent {pool.release(index);}
            return sent;
        }
        false
    }
}
impl Reader{
    pub fn next(&mut self,epoch:u64,generation:u64,wire:&mut [u8])->Option<Option<usize>>{
        let f=self.ready.try_recv().ok()?;
        let pool=&self.pools[f.class];
        let bytes=unsafe{&*pool.buffers[f.index].get()};
        let result=if (f.tag.session,f.tag.generation)==(epoch,generation){f.route.encode(&bytes[..f.len],wire)}else{None};
        pool.release(f.index);
        Some(result)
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
                .next(tag.session, tag.generation, &mut wire)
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
            reader.next(1, replacement.generation, &mut wire),
            Some(None)
        );
        assert_eq!(reader.next(1, replacement.generation, &mut wire), None);
        let big = vec![0; MAX_UDP];
        assert!(writer.send(replacement, route, &big));
        assert!(writer.send(replacement, route, &big));
        assert!(!writer.send(replacement, route, &big));
        assert!(reader
            .next(1, replacement.generation, &mut wire)
            .unwrap()
            .is_some());
        assert!(writer.send(replacement, route, &big));
    }
}
