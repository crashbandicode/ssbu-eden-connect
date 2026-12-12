//! Single room worker publishes datagrams into a byte ring. SDK readers may
//! peek or claim the head concurrently. Atomic bytes make an overlapping copy
//! safe when another reader claims the packet and the worker reuses its space.
use crate::proxy::MAX_UDP;
use std::{net::{Ipv4Addr, SocketAddrV4}, sync::atomic::{AtomicU64, AtomicU8, Ordering::SeqCst}};
const RECORDS: usize = 512;
const BYTES: usize = 4 * MAX_UDP;
#[derive(Default)]
struct Header {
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
pub struct Producer { offset: u64, generation:u64 }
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
        if self.generation!=generation{self.generation=generation;q.head.fetch_max(tail,SeqCst);}
        let head=q.head.load(SeqCst);
        if tail-head>=RECORDS as u64 || data.len()>MAX_UDP{return false;}
        let start=if head==tail {self.offset}else{q.records[head as usize%RECORDS].begin.load(SeqCst)};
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
            let tag=h.generation.load(SeqCst);
            // A stale caller cannot drain a newer socket's packets.
            if tag>generation{return None;}
            let endpoint=h.endpoint.load(SeqCst);
            let begin=h.begin.load(SeqCst);
            let len=h.end.load(SeqCst).saturating_sub(begin) as usize;
            if tag==generation {
                for (i,byte) in out.iter_mut().take(len).enumerate(){*byte=self.bytes[(begin as usize+i)%BYTES].load(std::sync::atomic::Ordering::Relaxed);}
            }
            let held=if peek && tag==generation {self.head.load(SeqCst)==head}
                else {self.head.compare_exchange(head,head+1,SeqCst,SeqCst).is_ok()};
            if held && tag==generation {
                return Some((SocketAddrV4::new(Ipv4Addr::from((endpoint>>16) as u32), endpoint as u16),len));
            }
            head=self.head.load(SeqCst);
        }
        None
    }
}
