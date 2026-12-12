//! Double-buffered committed records. Readers never own a bank. The sole writer
//! per record can publish while any reader is paused. Readers repeat a copy
//! only when a complete newer publication overtook it.
use crate::ldn::Network;
use std::sync::atomic::{AtomicU32,AtomicU64,Ordering::SeqCst};
struct Bank<const WORDS:usize>{epoch:AtomicU64,words:[AtomicU32;WORDS]}
impl<const W:usize> Bank<W>{const fn new()->Self{Self{epoch:AtomicU64::new(0),words:[const{AtomicU32::new(0)};W]}}}
pub struct Record<const W:usize>{sequence:AtomicU64,banks:[Bank<W>;2]}
impl<const W:usize> Record<W>{
    pub const fn new()->Self{Self{sequence:AtomicU64::new(0),banks:[const{Bank::new()};2]}}
    /// Called once at a time: either on the worker or by the unique producer
    /// holding the corresponding unpublished FIFO slot.
    pub(crate) fn write(&self,id:u64,bytes:&[u8]){
        assert_eq!(bytes.len(),4*W);
        let seq=self.sequence.load(SeqCst)+1;let bank=&self.banks[seq as usize%2];
        bank.epoch.store(id,SeqCst);
        for (dst,src) in bank.words.iter().zip(bytes.as_chunks::<4>().0){dst.store(u32::from_ne_bytes(*src),SeqCst);}
        self.sequence.store(seq,SeqCst);
    }
    fn copy(&self,id:u64,bytes:&mut[u8])->bool{
        loop{
            let seq=self.sequence.load(SeqCst);let bank=&self.banks[seq as usize%2];
            let matches=seq!=0 && bank.epoch.load(SeqCst)==id;
            if matches{for (dst,src) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(&bank.words){*dst=src.load(SeqCst).to_ne_bytes();}}
            if self.sequence.load(SeqCst)==seq{return matches;}
        }
    }
}
impl<const W:usize> Default for Record<W>{fn default()->Self{Self::new()}}
pub type Snapshot=Record<288>;
impl Snapshot {
    pub fn publish(&self,epoch:u64,net:&Network){self.write(epoch,net);}
    pub fn get(&self,epoch:u64)->Option<Network>{let mut n=[0;0x480];self.copy(epoch,&mut n).then_some(n)}
}
/// Concurrent FIFO producers never share a slot before publication and drain.
/// A second logical record of the same kind supersedes the first by FIFO number.
pub struct Recent<const W:usize>{records:Box<[Record<W>]>,latest:AtomicU64}
impl<const W:usize> Default for Recent<W>{fn default()->Self{Self{records:(0..crate::action_queue::CAPACITY).map(|_|Record::new()).collect(),latest:AtomicU64::new(0)}}}
impl<const W:usize> Recent<W>{
    pub fn publish(&self,seq:u64,epoch:u64,bytes:&[u8]){
        self.records[(seq-1) as usize%self.records.len()].write(epoch,bytes);
        self.latest.fetch_max(seq,SeqCst);
    }
    pub fn copy(&self,epoch:u64,bytes:&mut[u8])->Option<u64>{
        loop{let seq=self.latest.load(SeqCst);if seq==0{return None;}
            let ok=self.records[(seq-1) as usize%self.records.len()].copy(epoch,bytes);
            if seq==self.latest.load(SeqCst){return ok.then_some(seq);}
        }
    }
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn epoch_and_bytes_published_together(){
        let s=Snapshot::new();
        std::thread::scope(|scope|{
            scope.spawn(||{for n in 1..200{s.publish(n,&[n as u8;0x480]);}});
            for _ in 0..100{for n in 1..200{if let Some(v)=s.get(n){assert_eq!(v,[n as u8;0x480]);}}}
        });
        s.publish(500,&[9;0x480]);assert!(s.get(499).is_none());assert_eq!(s.get(500),Some([9;0x480]));
    }
}
