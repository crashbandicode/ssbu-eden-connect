//! Two fixed NetworkInfo buffers. Readers pin the published slot with one
//! atomic update. The writer never overwrites a pinned slot or waits for it.
use crate::ldn::Network;
use std::{cell::UnsafeCell,sync::atomic::{AtomicBool,AtomicU64,Ordering::SeqCst}};

pub struct Snapshot {
    buffers:[UnsafeCell<(u64,Network)>;2],
    // Bit 0 selects the published slot. Two 31-bit counts track readers.
    pins:AtomicU64,
    writing:AtomicBool,
}
// Only the serialized writer accesses the inactive, unpinned slot. A reader
// holds its slot's pin until its last byte has been copied.
unsafe impl Sync for Snapshot {}
impl Default for Snapshot {fn default()->Self{Self::new()}}
impl Snapshot {
    pub const fn new()->Self {
        Self{buffers:[const{UnsafeCell::new((0,[0;0x480]))};2],pins:AtomicU64::new(0),writing:AtomicBool::new(false)}
    }
    fn unit(slot:usize)->u64 {if slot==0{2}else{1<<32}}
    pub fn publish(&self,epoch:u64,net:&Network)->bool{
        if self.writing.swap(true,SeqCst){return false;}
        let previous=self.pins.load(SeqCst);
        let slot=1-(previous&1) as usize;
        let available=(previous/Self::unit(slot))&0x7fff_ffff==0;
        if available {
            unsafe{*self.buffers[slot].get()=(epoch,*net);}
            self.pins.fetch_xor(1,SeqCst);
        }
        self.writing.store(false,SeqCst);
        available
    }
    pub fn get(&self,epoch:u64)->Option<Network>{
        let old=self.pins.fetch_update(SeqCst,SeqCst,|v|{
            let unit=Self::unit((v&1) as usize);
            ((v/unit)&0x7fff_ffff!=0x7fff_ffff).then(||v+unit)
        }).ok()?;
        let slot=(old&1) as usize;
        let (id,net)=unsafe{&*self.buffers[slot].get()};
        let value=(*id==epoch).then_some(*net);
        self.pins.fetch_sub(Self::unit(slot),SeqCst);
        value
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn epoch_and_bytes_published_together(){
        let s=Snapshot::new();
        std::thread::scope(|scope|{
            scope.spawn(||{for n in 1..200{let _=s.publish(n,&[n as u8;0x480]);}});
            for _ in 0..100{for n in 1..200{if let Some(v)=s.get(n){assert_eq!(v,[n as u8;0x480]);}}}
        });
        assert!(s.publish(500,&[9;0x480]));assert!(s.get(499).is_none());assert_eq!(s.get(500),Some([9;0x480]));
    }
}
