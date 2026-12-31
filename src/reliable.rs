//! Charge each outbound payload until ENet releases its last reference.
use rusty_enet::Packet;
use std::sync::{Arc, atomic::{AtomicUsize, Ordering::Relaxed}};

const LIMIT:usize=1024*1024;
#[derive(Default)]
struct Totals { live:AtomicUsize, peak:AtomicUsize, refused:AtomicUsize }
/// Clones observe the very same charges, including packets held by ENet.
#[derive(Clone, Default)]
pub struct Budget(Arc<Totals>);
struct Retained { data:Box<[u8]>, totals:Arc<Totals>, charge:usize }
impl AsRef<[u8]> for Retained {fn as_ref(&self)->&[u8]{&self.data}}
impl Drop for Retained {fn drop(&mut self){self.totals.live.fetch_sub(self.charge,Relaxed);}}
impl Budget {
    // The room worker is the sole producer. Transport releases can only
    // decrease the charge between this preflight and packet construction.
    pub fn fits(&self,len:usize)->bool {
        self.0.live.load(Relaxed).checked_add(len.max(128)).is_some_and(|n| n<=LIMIT)
    }
    pub fn packet(&self,data:&[u8])->Option<Packet>{
        // A minimum charge bounds the number of small reliable packets too.
        let charge=data.len().max(128);
        let old=self.0.live.fetch_update(Relaxed,Relaxed,|n|n.checked_add(charge).filter(|&sum|sum<=LIMIT));
        let Ok(old)=old else{self.0.refused.fetch_add(1,Relaxed);return None;};
        self.0.peak.fetch_max(old+charge,Relaxed);
        Some(Packet::reliable(Box::new(Retained{data:data.into(),totals:self.0.clone(),charge})))
    }
    /// Ruling 1005 B: whether `count` more packets of `len` bytes, charged as `packet`
    /// charges them, keep the live charge at or below half of the limit.
    pub fn half_holds(&self,count:usize,len:usize)->bool {
        count.checked_mul(len.max(128)).and_then(|n| self.0.live.load(Relaxed).checked_add(n)).is_some_and(|n| n<=LIMIT/2)
    }
    /// Nothing sent is unacknowledged, nor queued: ENet released every payload.
    pub fn settled(&self)->bool {self.0.live.load(Relaxed)==0}
    pub fn stats(&self)->(usize,usize){(self.0.peak.load(Relaxed),self.0.refused.load(Relaxed))}
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn last_transport_reference_releases_credit(){
        let b=Budget::default();
        let packet=b.packet(&vec![0;LIMIT]).unwrap();
        let transport=packet.clone();drop(packet);
        assert!(b.packet(&[1]).is_none());drop(transport);
        assert!(b.packet(&[1]).is_some());assert_eq!(b.stats(),(LIMIT,1));
    }
    #[test]
    fn half_holds_counts_each_packet_as_charged_up_to_half_the_limit(){
        let b=Budget::default();
        assert!(b.half_holds(LIMIT/2/128,1) && !b.half_holds(LIMIT/2/128+1,1));
        let held=b.packet(&vec![0;LIMIT/2-1000]).unwrap();
        assert!(b.half_holds(2,500) && !b.half_holds(3,500));
        assert!(!b.half_holds(usize::MAX,2));
        drop(held);
        assert!(b.half_holds(3,500));
    }
}
