//! Single room worker publishes datagrams into a byte ring. SDK readers may
//! pin the head while copying. The producer reclaims only the contiguous
//! prefix of claimed records whose last reader has released its pin.
use crate::proxy::MAX_UDP;
use std::{net::{Ipv4Addr, SocketAddrV4}, sync::atomic::{AtomicU64, AtomicU32, AtomicU8, Ordering::SeqCst}};
const RECORDS: usize = 512;
const BYTES: usize = 4 * MAX_UDP;
#[derive(Default)]
struct Header {
    readers: AtomicU32,
    generation: AtomicU64,
    endpoint: AtomicU64,
    begin: AtomicU64,
    end: AtomicU64,
}
pub struct Incoming {
    records: Box<[Header]>,
    bytes: Box<[AtomicU8]>,
    head: AtomicU64,
    tail: AtomicU64,
}
#[derive(Default)]
pub struct Producer { offset: u64, generation:u64, reclaimed:u64, pub purged:u64 }
impl Default for Incoming {
    fn default()->Self {
        Self{records:(0..RECORDS).map(|_|Header::default()).collect(),
            bytes:(0..BYTES).map(|_|AtomicU8::new(0)).collect(),
            head:AtomicU64::new(0),tail:AtomicU64::new(0)}
    }
}
impl Producer {
    /// Exactly one Producer is kept by the worker for the life of this ring.
    pub fn deliver(&mut self,q:&Incoming,generation:u64,from:SocketAddrV4,data:&[u8])->bool{
        let tail=q.tail.load(SeqCst);
        if self.generation!=generation{self.generation=generation;self.purged+=tail-q.head.fetch_max(tail,SeqCst);}
        let head=q.head.load(SeqCst);
        while self.reclaimed < head && q.records[self.reclaimed as usize % RECORDS].readers.load(SeqCst)==0 {
            self.reclaimed += 1;
        }
        if tail-self.reclaimed>=RECORDS as u64 || data.len()>MAX_UDP{return false;}
        let start=if self.reclaimed==tail {self.offset}else{q.records[self.reclaimed as usize%RECORDS].begin.load(SeqCst)};
        let end=self.offset+data.len() as u64;
        if end-start>BYTES as u64{return false;}
        for (i,byte) in data.iter().enumerate(){q.bytes[(self.offset as usize+i)%BYTES].store(*byte,std::sync::atomic::Ordering::Relaxed);}
        let h=&q.records[tail as usize%RECORDS];
        h.generation.store(generation,SeqCst);
        h.endpoint.store((u64::from(u32::from(*from.ip()))<<16)|u64::from(from.port()),SeqCst);
        h.begin.store(self.offset,SeqCst);
        h.end.store(end,SeqCst);
        self.offset=end;
        q.tail.store(tail+1,SeqCst);
        true
    }
}
impl Incoming {
    pub fn receive(&self,generation:u64,out:&mut[u8],peek:bool)->Option<(SocketAddrV4,usize)>{
        let limit=self.tail.load(SeqCst);
        let mut head=self.head.load(SeqCst);
        while head<limit {
            let h=&self.records[head as usize%RECORDS];
            // Pin before validating head. If a reader advanced it first, this
            // attempt touches no payload. Otherwise the producer must observe
            // the pin before reclaiming this record (all four operations SC).
            h.readers.fetch_add(1,SeqCst);
            let tag=h.generation.load(SeqCst);
            let current=self.head.load(SeqCst)==head;
            let held=current && tag==generation &&
                (peek || self.head.compare_exchange(head,head+1,SeqCst,SeqCst).is_ok());
            if held {
                let endpoint=h.endpoint.load(SeqCst);
                let begin=h.begin.load(SeqCst);
                let len=(h.end.load(SeqCst)-begin) as usize;
                for (i,byte) in out.iter_mut().take(len).enumerate(){
                    *byte=self.bytes[(begin as usize+i)%BYTES].load(std::sync::atomic::Ordering::Relaxed);
                }
                h.readers.fetch_sub(1,SeqCst);
                return Some((SocketAddrV4::new(Ipv4Addr::from((endpoint>>16) as u32), endpoint as u16),len));
            }
            h.readers.fetch_sub(1,SeqCst);
            if current && tag!=generation{return None;}
            head=self.head.load(SeqCst);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn competing_receivers_only_write_the_claimed_output() {
        let q=Incoming::default();
        let mut producer=Producer::default();
        let from=SocketAddrV4::new(Ipv4Addr::LOCALHOST,12345);
        assert!(producer.deliver(&q,1,from,b"abc"));
        let start=std::sync::Barrier::new(2);
        let read=|| {
            let mut out=[0xff;8];
            start.wait();
            let result=q.receive(1,&mut out,false);
            match result {
                Some((addr,3))=>{assert_eq!(addr,from);assert_eq!(&out,b"abc\xff\xff\xff\xff\xff");true}
                None=>{assert_eq!(out,[0xff;8]);false}
                other=>panic!("unexpected receive {other:?}"),
            }
        };
        std::thread::scope(|scope| {
            let other=scope.spawn(read);
            assert_ne!(read(),other.join().unwrap());
        });
    }

    #[test]
    fn generation_change_counts_unread_and_preserves_new_head() {
        let q=Incoming::default();
        let mut producer=Producer::default();
        let from=SocketAddrV4::new(Ipv4Addr::LOCALHOST,1);
        for data in [b'a',b'b'] {assert!(producer.deliver(&q,1,from,&[data]));}
        assert!(producer.deliver(&q,2,from,b"c"));
        assert_eq!(producer.purged,2);
        let mut out=[0xff;2];
        assert!(q.receive(1,&mut out,false).is_none());
        assert_eq!(out,[0xff;2]);
        for peek in [true,false] {
            assert_eq!(q.receive(2,&mut out,peek),Some((from,1)));
            assert_eq!(out,[b'c',0xff]);
        }
    }
}
