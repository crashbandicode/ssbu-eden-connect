//! Preallocated packet buffers shared by concurrent senders and one room worker.
use crate::{datagram::Tag,proxy::{Route,MAX_UDP}};
use std::{cell::UnsafeCell,sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering}}};
const CLASSES:[(usize,usize);3]=[(128,256),(1472,64),(MAX_UDP,2)];
/// The smallest size class a datagram of `len` bytes fits: 0, 1 or 2.
pub fn class(len:usize)->usize{CLASSES.iter().position(|(size,_)|len<=*size).unwrap_or(CLASSES.len()-1)}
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
/// `crowded` is set when a datagram found no free slot. The reader then gives up a head
/// it cannot deliver, oldest first, instead of letting new datagrams be turned away.
pub struct Writer{pools:Arc<[Pool;3]>,sequence:AtomicU64,pub refused:AtomicU64,crowded:Arc<AtomicBool>}
pub struct Reader{pools:Arc<[Pool;3]>,next:u64,crowded:Arc<AtomicBool>}
pub fn channel()->(Writer,Reader){
    let pools=Arc::new(CLASSES.map(Pool::new));
    let crowded=Arc::new(AtomicBool::new(false));
    (Writer{pools:pools.clone(),sequence:AtomicU64::new(1),refused:AtomicU64::new(0),crowded:crowded.clone()},Reader{pools,next:1,crowded})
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
        self.crowded.store(true,Ordering::Relaxed);
        false
    }
}
impl Reader{
    pub fn next(&mut self,epoch:u64,generation:u64,profile:crate::proxy::Profile,wire:&mut [u8])->Option<Option<usize>>{
        self.next_with(epoch,generation,|r,p|r.encode_for(profile,p,wire))
    }
    pub fn next_with(&mut self,epoch:u64,generation:u64,encode:impl FnOnce(Route,&[u8])->Option<usize>)->Option<Option<usize>>{
        self.next_unless(epoch,generation,|_|false,encode)
    }
    /// A planned hand-over can pause a pair without costing its place in
    /// this FIFO. The tag is checked on every pass, including the retry.
    pub fn next_unless(&mut self,epoch:u64,generation:u64,hold:impl FnOnce(Route)->bool,encode:impl FnOnce(Route,&[u8])->Option<usize>)->Option<Option<usize>>{
        let mut encoded = None;
        let outcome = self.offer(epoch, generation, |route, payload| {
            if hold(route) { return Offer::Retry; }
            encoded = encode(route, payload);
            if encoded.is_some() { Offer::Delivered } else { Offer::Refused(Refusal::Pack) }
        })?;
        (outcome != Offer::Retry).then_some(encoded)
    }
    /// Offer the next frame without giving it up on a transient refusal.
    /// The frame is consumed unless `deliver` answers [`Offer::Retry`] or [`Offer::Busy`]; a frame
    /// from another session or generation is consumed as [`Refusal::Stale`].
    pub fn offer(&mut self,epoch:u64,generation:u64,deliver:impl FnOnce(Route,&[u8])->Offer)->Option<Offer>{
        self.offer_tagged(epoch,generation,|_,route,bytes|deliver(route,bytes)).map(|(outcome,_)|outcome)
    }
    fn offer_tagged(&mut self,epoch:u64,generation:u64,deliver:impl FnOnce(Tag,Route,&[u8])->Offer)->Option<(Offer,usize)>{
        for pool in self.pools.iter() {
            if let Some(index)=pool.frames.iter().position(|s|s.sequence.load(Ordering::Acquire)==self.next){
                let slot=&pool.frames[index];
                // The reader owns this slot until it releases the free bit.
                let f=unsafe{(*slot.frame.get()).unwrap()};
                let bytes=unsafe{&*pool.buffers[index].get()};
                let result=if (f.tag.session,f.tag.generation)==(epoch,generation){deliver(f.tag,f.route,&bytes[..f.len])}else{Offer::Refused(Refusal::Stale)};
                if !matches!(result,Offer::Retry|Offer::Busy){
                    unsafe{*slot.frame.get()=None};
                    slot.sequence.store(0,Ordering::Relaxed);pool.release(index);self.next+=1;
                }
                return Some((result,f.len));
            }
        }
        None
    }
    /// Give up the next frame unread. Returns false when the queue is empty.
    pub fn discard_head(&mut self)->bool{
        self.next_with(0,0,|_,_|None).is_some()
    }
    /// Deliver up to `batch` frames in order. A frame is consumed only when
    /// delivered or refused. On Retry or Busy the batch stops with the frame
    /// still at the head; [`HeadRetry`] bounds how long it may stay there: a
    /// blocked write by tries, a busy lock by age. A head that cannot go while
    /// the writer found the queue full is given up first. `ready` is
    /// checked before each try: when it fails between tries the frame stays
    /// queued, and when it fails at delivery the frame is refused as NotReady.
    #[allow(clippy::too_many_arguments)]
    pub fn drain(&mut self,batch:usize,epoch:u64,generation:u64,retry:&mut HeadRetry,counts:&Counts,
        ready:impl Fn()->bool,mut deliver:impl FnMut(Tag,Route,&[u8])->Offer,mut pause:impl FnMut()){
        for _ in 0..batch{
            let mut outcome=None;
            let mut len=0;
            for attempt in 0..HeadRetry::ATTEMPTS{
                if attempt>0{pause();}
                if !ready(){return;}
                let Some((result,size))=self.offer_tagged(epoch,generation,|tag,r,b|{
                    if retry.timed_out(){Offer::Refused(Refusal::Contended)}
                    else if ready(){deliver(tag,r,b)}else{Offer::Refused(Refusal::NotReady)}
                }) else {return};
                len=size;
                outcome=Some(result);
                let given_up=match outcome{
                    Some(Offer::Retry)=>{counts.record(Offer::Retry);retry.exhausted_after_retry().then_some(Refusal::Expired)}
                    Some(Offer::Busy)=>{counts.record(Offer::Busy);retry.busy();None}
                    _=>break,
                };
                if let Some(reason)=given_up{
                    self.crowded.store(false,Ordering::Relaxed);
                    let discarded = self.discard_head();
                    debug_assert!(discarded);
                    counts.record_len(Offer::Refused(reason),len);
                    return;
                }
            }
            match outcome{
                None=>return,
                Some(Offer::Retry|Offer::Busy)=>{
                    // A miss in just the large-packet pool does not mean the queue is full.
                    if self.crowded.swap(false,Ordering::Relaxed)
                        && self.pools.iter().all(|pool|pool.free.iter().all(|bits|bits.load(Ordering::Relaxed)==0)){
                        let discarded = self.discard_head();
                        debug_assert!(discarded);
                        retry.settled();
                        counts.record_len(Offer::Refused(Refusal::Evicted),len);
                    }
                    return;
                }
                Some(done)=>{retry.settled();self.crowded.store(false,Ordering::Relaxed);counts.record_len(done,len);}
            }
        }
    }
}

/// Why a queued datagram was given up. Each reason has its own counter.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Refusal {
    /// The visit stopped accepting data during an offer or before its retry.
    NotReady,
    /// The plugin's socket state is poisoned.
    Poisoned,
    /// No active publication for this visit, or the address is not ours.
    Inactive,
    /// No native socket of this visit is bound to the destination port.
    NoSlot,
    /// The socket has no datagram ticket under the bound service.
    NoTicket,
    /// The park registry refused the ticket for a reason other than Busy.
    Registry,
    /// The payload does not fit the loopback packet.
    Pack,
    /// The loopback write failed with an error other than WouldBlock.
    Write,
    /// The frame belongs to an earlier session or generation.
    Stale,
    /// The frame stayed on Retry past the [`HeadRetry`] bound.
    Expired,
    /// A datagram on the forward socket that no native socket of ours packed.
    Foreign,
    /// The relay refused the route: source, port, broadcast, or a
    /// destination that is neither a native service nor on the roster.
    Denied,
    /// A lock stayed busy for [`HeadRetry::BUSY_MS`] with the frame at the head.
    Contended,
    /// The queue was full and this frame, the oldest, could not be delivered.
    Evicted,
}
/// Number of [`Refusal`] reasons; each has one counter.
pub const REASONS:usize=14;
impl Refusal{
    pub const ALL:[Refusal;REASONS]=[Refusal::NotReady,Refusal::Poisoned,Refusal::Inactive,Refusal::NoSlot,Refusal::NoTicket,
        Refusal::Registry,Refusal::Pack,Refusal::Write,Refusal::Stale,Refusal::Expired,Refusal::Foreign,Refusal::Denied,
        Refusal::Contended,Refusal::Evicted];
}

/// Outcome of offering one queued datagram to its local destination.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Offer {
    /// Written to the destination socket; the frame is consumed.
    Delivered,
    /// Permanently undeliverable; the frame is consumed.
    Refused(Refusal),
    /// The destination socket would block; the frame stays at the head for a
    /// bounded number of tries.
    Retry,
    /// One of our own locks was busy; the frame stays at the head and is not
    /// charged a try. Only its age bounds it.
    Busy,
}

impl Offer {
    /// BoundUdp reports a would-block send as zero. Packed frames are nonempty.
    pub fn from_loopback_write(result: std::io::Result<usize>, expected: usize) -> Self {
        match result {
            Ok(0) => Self::Retry,
            Ok(n) if n == expected => Self::Delivered,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Self::Retry,
            _ => Self::Refused(Refusal::Write),
        }
    }
}

/// Bound on how long one head frame may hold the queue.
/// Each drain pass tries the head at most [`HeadRetry::ATTEMPTS`] times,
/// pausing between tries, and a head that ends [`HeadRetry::PASSES`] passes
/// on [`Offer::Retry`] is dropped and counted as [`Refusal::Expired`].
/// [`Offer::Busy`] is our own lock, held for microseconds: it costs no try,
/// and the head is dropped as [`Refusal::Contended`] only after
/// [`HeadRetry::BUSY_MS`] of it, measured on the clock given to [`HeadRetry::at`].
#[derive(Default)]
pub struct HeadRetry{attempts:usize,now_ms:u64,busy_since:Option<u64>}
impl HeadRetry{
    pub const ATTEMPTS:usize=8;
    pub const PASSES:u8=2;
    /// Four hundred forwarding periods: far above any lock hold, short of a stall.
    pub const BUSY_MS:u64=2_000;
    /// The caller's clock for this pass.
    pub fn at(&mut self,now_ms:u64){self.now_ms=now_ms;}
    fn busy(&mut self){self.busy_since.get_or_insert(self.now_ms);}
    // Check before the next offer, including a pass where the lock finally clears.
    fn timed_out(&self)->bool{
        self.busy_since.is_some_and(|since|self.now_ms.saturating_sub(since)>=Self::BUSY_MS)
    }
    // Charge each attempt even if readiness interrupts the current pass.
    fn exhausted_after_retry(&mut self)->bool{
        self.attempts+=1;
        if self.attempts == Self::ATTEMPTS * usize::from(Self::PASSES) {
            self.settled();
            return true;
        }
        false
    }
    fn settled(&mut self){self.attempts=0;self.busy_since=None;}
}

/// Sleep between passes of the loop that forwards datagrams. A Local Wireless
/// room session and a native visit with a UDP forward both need the short
/// period; the idle loop keeps the long one.
pub const fn forward_period_ms(room_session:bool,native_forward:bool)->u64{
    if room_session||native_forward{5}else{100}
}

/// One datagram already read from a socket, kept while its hand-off is
/// retried. The socket cannot give it back, so a transient refusal must not
/// lose it.
pub struct Held<A>{frame:Option<(A,usize)>,retry:HeadRetry}
impl<A:Copy> Held<A>{
    #[allow(clippy::new_without_default)]
    pub fn new()->Self{Self{frame:None,retry:HeadRetry::default()}}
    /// Hand off up to `batch` datagrams in order: the kept one first, then
    /// what `read` returns. A datagram is given up only when `offer` delivers
    /// or refuses it. On Retry or Busy it is kept and the batch stops, within
    /// the same [`HeadRetry`] bounds as [`Reader::drain`]. The datagrams behind
    /// it wait in the socket, which keeps their order. An error from `read` or
    /// `offer` ends the batch and is returned.
    pub fn pump<E>(&mut self,batch:usize,counts:&Counts,mut read:impl FnMut()->Result<Option<(A,usize)>,E>,
        mut offer:impl FnMut(A,usize)->Result<Offer,E>,mut pause:impl FnMut())->Result<(),E>{
        for _ in 0..batch{
            let frame=match self.frame.take(){
                Some(frame)=>frame,
                None=>match read()?{Some(frame)=>frame,None=>return Ok(())},
            };
            let mut outcome=Offer::Retry;
            for attempt in 0..HeadRetry::ATTEMPTS{
                if attempt>0{pause();}
                if self.retry.timed_out(){outcome=Offer::Refused(Refusal::Contended);break;}
                outcome=offer(frame.0,frame.1)?;
                let given_up=match outcome{
                    Offer::Retry=>{counts.record(Offer::Retry);self.retry.exhausted_after_retry().then_some(Refusal::Expired)}
                    Offer::Busy=>{counts.record(Offer::Busy);self.retry.busy();None}
                    _=>break,
                };
                if let Some(reason)=given_up{
                    outcome=Offer::Refused(reason);
                    break;
                }
            }
            if matches!(outcome,Offer::Retry|Offer::Busy){
                self.frame=Some(frame);
                return Ok(());
            }
            self.retry.settled();
            counts.record_len(outcome,frame.1);
        }
        Ok(())
    }
    /// The visit ended before the next pass. Account for the read without
    /// trying to send on a retired visit.
    pub fn retire(&mut self, counts: &Counts) {
        if let Some(frame)=self.frame.take() {
            self.retry.settled();
            counts.record_len(Offer::Refused(Refusal::NotReady),frame.1);
        }
    }
    pub fn holding(&self)->bool{self.frame.is_some()}
    /// The caller's clock for the next pass ([`HeadRetry::at`]).
    pub fn at(&mut self,now_ms:u64){self.retry.at(now_ms);}
}

/// Delivery counters: delivered, retry attempts, and one per [`Refusal`].
pub struct Counts{delivered:AtomicU64,retried:AtomicU64,refused:[AtomicU64;REASONS],mirror:Option<fn(Offer,usize)>}
impl Counts{
    #[allow(clippy::new_without_default)]
    pub const fn new()->Self{
        Self{delivered:AtomicU64::new(0),retried:AtomicU64::new(0),refused:[const{AtomicU64::new(0)};REASONS],mirror:None}
    }
    /// Counts like [`Counts::new`] and also hands every recorded outcome and the
    /// datagram's length (zero for a try that keeps it) to `mirror`, which must
    /// only do atomic work (it runs wherever `record` runs).
    pub const fn mirrored(mirror:fn(Offer,usize))->Self{
        Self{delivered:AtomicU64::new(0),retried:AtomicU64::new(0),refused:[const{AtomicU64::new(0)};REASONS],mirror:Some(mirror)}
    }
    pub fn record(&self,offer:Offer){self.record_len(offer,0);}
    /// `len` is the datagram's payload length: what a refusal is counted under.
    pub fn record_len(&self,offer:Offer,len:usize){
        let counter=match offer{
            Offer::Delivered=>&self.delivered,
            Offer::Retry|Offer::Busy=>&self.retried,
            Offer::Refused(reason)=>&self.refused[reason as usize],
        };
        counter.fetch_add(1,Ordering::Relaxed);
        if let Some(mirror)=self.mirror{mirror(offer,len);}
    }
    /// Read and reset: (delivered, retried, refused per [`Refusal::ALL`]).
    pub fn take(&self)->(u64,u64,[u64;REASONS]){
        (self.delivered.swap(0,Ordering::Relaxed),self.retried.swap(0,Ordering::Relaxed),
            std::array::from_fn(|i|self.refused[i].swap(0,Ordering::Relaxed)))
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

    #[test]
    fn retry_keeps_the_head_in_order_and_other_outcomes_consume_it() {
        let (writer, mut reader) = channel();
        let mut plane = Plane::default();
        let tag = plane.open(1, 2).unwrap();
        let route = Route {
            from: "192.168.1.2:12345".parse().unwrap(),
            to: "192.168.1.1:12345".parse().unwrap(),
            broadcast: false,
        };
        for i in 0..4u8 {
            assert!(writer.send(tag, route, &[i; 16]));
        }
        let mut seen = Vec::new();
        assert_eq!(reader.offer(tag.session, tag.generation, |_, b| { seen.push(b[0]); Offer::Retry }), Some(Offer::Retry));
        assert_eq!(reader.offer(tag.session, tag.generation, |_, b| { seen.push(b[0]); Offer::Delivered }), Some(Offer::Delivered));
        assert_eq!(
            reader.offer(tag.session, tag.generation, |_, b| { seen.push(b[0]); Offer::Refused(Refusal::NoSlot) }),
            Some(Offer::Refused(Refusal::NoSlot))
        );
        assert!(reader.discard_head());
        assert_eq!(
            reader.offer(tag.session + 1, tag.generation, |_, _| unreachable!()),
            Some(Offer::Refused(Refusal::Stale))
        );
        assert_eq!(seen, [0, 0, 1]);
        assert_eq!(reader.offer(tag.session, tag.generation, |_, _| unreachable!()), None);
        assert!(!reader.discard_head());
        // Every slot came back: the small pool fills again in full.
        for _ in 0..256 {
            assert!(writer.send(tag, route, &[7; 16]));
        }
    }

    #[test]
    fn drain_stops_on_retry_keeps_order_and_expires_a_pinned_head() {
        let (writer, mut reader) = channel();
        let mut plane = Plane::default();
        let tag = plane.open(1, 2).unwrap();
        let route = Route {
            from: "192.168.1.2:12345".parse().unwrap(),
            to: "192.168.1.1:12345".parse().unwrap(),
            broadcast: false,
        };
        for i in 0..4u8 {
            assert!(writer.send(tag, route, &[i; 16]));
        }
        let counts = Counts::new();
        let mut retry = HeadRetry::default();
        let (s, g) = (tag.session, tag.generation);
        // Contention clears on the third try of frame 0: no loss, no reorder.
        let (mut tries, mut pauses, mut got) = (0, 0, Vec::new());
        reader.drain(2, s, g, &mut retry, &counts, || true, |_, _, b| {
            tries += 1;
            if b[0] == 0 && tries < 3 { Offer::Retry } else { got.push(b[0]); Offer::Delivered }
        }, || pauses += 1);
        assert_eq!((got.as_slice(), pauses), (&[0u8, 1][..], 2));
        let (delivered, retried, refused) = counts.take();
        assert_eq!((delivered, retried, refused), (2, 2, [0; REASONS]));
        // Frame 2 stays on Retry: the first pass keeps it, the PASSES-th drops it.
        for pass in 1..=HeadRetry::PASSES {
            let mut offered = 0;
            reader.drain(16, s, g, &mut retry, &counts, || true, |_, _, b| { assert_eq!(b[0], 2); offered += 1; Offer::Retry }, || ());
            assert_eq!(offered, HeadRetry::ATTEMPTS);
            let (_, retried, refused) = counts.take();
            assert_eq!(retried, HeadRetry::ATTEMPTS as u64);
            assert_eq!(refused[Refusal::Expired as usize], u64::from(pass == HeadRetry::PASSES));
        }
        // Not ready before the first try: nothing is consumed or counted.
        reader.drain(16, s, g, &mut retry, &counts, || false, |_, _, _| unreachable!(), || ());
        assert_eq!(counts.take(), (0, 0, [0; REASONS]));
        // Frame 3 is next, and a refusal is counted under its own reason.
        reader.drain(16, s, g, &mut retry, &counts, || true, |_, _, b| { assert_eq!(b[0], 3); Offer::Refused(Refusal::Pack) }, || ());
        let (_, _, refused) = counts.take();
        assert_eq!(refused[Refusal::Pack as usize], 1);
        assert_eq!(refused.iter().sum::<u64>(), 1);
        assert_eq!(Refusal::ALL.iter().enumerate().filter(|(i, r)| **r as usize == *i).count(), REASONS);
    }

    #[test]
    fn a_native_udp_forward_runs_at_the_room_session_period() {
        assert_eq!(forward_period_ms(false, false), 100);
        assert_eq!(forward_period_ms(true, false), 5);
        assert_eq!(forward_period_ms(false, true), 5);
        assert_eq!(forward_period_ms(true, true), 5);
    }

    #[test]
    fn a_read_datagram_is_kept_on_retry_and_sent_first_on_the_next_pass() {
        let counts = Counts::new();
        let mut held = Held::<u8>::new();
        let mut source = vec![(3u8, 30usize), (2, 20), (1, 10)];
        let mut sent = Vec::new();
        // Contention on datagram 1 lasts the whole first pass: nothing else is read.
        let mut reads = 0;
        held.pump(16, &counts, || { reads += 1; Ok::<_, ()>(source.pop()) }, |_, _| Ok(Offer::Retry), || ()).unwrap();
        assert!(held.holding());
        assert_eq!((reads, source.len()), (1, 2));
        // It clears: the kept datagram goes first, then the rest in order.
        held.pump(16, &counts, || Ok::<_, ()>(source.pop()), |from, len| { sent.push((from, len)); Ok(Offer::Delivered) }, || ()).unwrap();
        assert_eq!(sent, [(1, 10), (2, 20), (3, 30)]);
        assert!(!held.holding());
        let (delivered, retried, refused) = counts.take();
        assert_eq!((delivered, retried, refused), (3, HeadRetry::ATTEMPTS as u64, [0; REASONS]));
    }

    #[test]
    fn retiring_a_forward_counts_a_held_datagram_once_without_resending() {
        let counts = Counts::new();
        let mut held = Held::new();
        let mut reads = 0;
        held.pump(16, &counts, || {
            reads += 1;
            Ok::<_, ()>(Some((1u8, 42)))
        }, |_, _| Ok(Offer::Retry), || ()).unwrap();
        assert_eq!(reads, 1);
        assert!(held.holding());

        // The visit was sealed before the next service pass.
        held.retire(&counts);
        assert!(!held.holding());
        let (delivered, retried, refused) = counts.take();
        assert_eq!((delivered, retried), (0, HeadRetry::ATTEMPTS as u64));
        assert_eq!(refused[Refusal::NotReady as usize], 1);
        assert_eq!(refused.iter().sum::<u64>(), 1);
        held.retire(&counts);
        assert_eq!(counts.take(), (0, 0, [0; REASONS]));
    }

    #[test]
    fn a_kept_datagram_expires_at_the_head_bound_and_refusals_are_counted_by_reason() {
        let counts = Counts::new();
        let mut held = Held::<u8>::new();
        let mut source = vec![(2u8, 20usize), (1, 10)];
        let mut pauses = 0;
        for pass in 1..=HeadRetry::PASSES {
            held.pump(1, &counts, || Ok::<_, ()>(source.pop()), |from, _| { assert_eq!(from, 1); Ok(Offer::Retry) }, || pauses += 1).unwrap();
            assert_eq!(held.holding(), pass != HeadRetry::PASSES);
        }
        let (delivered, retried, refused) = counts.take();
        assert_eq!((delivered, retried), (0, (HeadRetry::ATTEMPTS * usize::from(HeadRetry::PASSES)) as u64));
        assert_eq!(refused[Refusal::Expired as usize], 1);
        assert_eq!(pauses, (HeadRetry::ATTEMPTS - 1) * usize::from(HeadRetry::PASSES));
        // The next datagram starts with a fresh budget and its refusal has its own counter.
        held.pump(4, &counts, || Ok::<_, ()>(source.pop()), |from, _| { assert_eq!(from, 2); Ok(Offer::Refused(Refusal::Denied)) }, || ()).unwrap();
        let (_, retried, refused) = counts.take();
        assert_eq!((retried, refused[Refusal::Denied as usize], refused.iter().sum::<u64>()), (0, 1, 1));
        // An error ends the batch and is returned to the caller.
        let mut one = vec![(9u8, 1usize)];
        assert_eq!(held.pump(4, &counts, || Ok(one.pop()), |_, _| Err("closed"), || ()), Err("closed"));
        assert_eq!(held.pump(4, &counts, || Err::<Option<(u8, usize)>, _>("read"), |_, _| unreachable!(), || ()), Err("read"));
        assert_eq!(counts.take(), (0, 0, [0; REASONS]));
    }

    #[test]
    fn partial_passes_cannot_extend_the_head_budget() {
        use std::cell::Cell;
        let (writer, mut reader) = channel();
        let tag = Plane::default().open(1, 2).unwrap();
        let route = Route { from: "127.0.0.1:1".parse().unwrap(), to: "127.0.0.1:2".parse().unwrap(), broadcast: false };
        assert!(writer.send(tag, route, b"frame"));
        let counts = Counts::new();
        let mut head = HeadRetry::default();
        let limit = HeadRetry::ATTEMPTS * usize::from(HeadRetry::PASSES);
        for _ in 0..limit {
            let ready = Cell::new(true);
            reader.drain(1, tag.session, tag.generation, &mut head, &counts, || ready.get(), |_, _, _| {
                ready.set(false);
                Offer::from_loopback_write(Ok(0), 5)
            }, || ());
        }
        assert!(!reader.discard_head());
        let (delivered, attempts, reasons) = counts.take();
        assert_eq!((delivered, attempts, reasons[Refusal::Expired as usize]), (0, limit as u64, 1));
        assert_eq!(Offer::from_loopback_write(Ok(5), 5), Offer::Delivered);
        assert_eq!(Offer::from_loopback_write(Ok(1), 5), Offer::Refused(Refusal::Write));
        assert_eq!(Offer::from_loopback_write(Err(std::io::ErrorKind::WouldBlock.into()), 5), Offer::Retry);
    }

    fn filled(count: u8, len: usize) -> (Writer, Reader, Tag) {
        let (writer, reader) = channel();
        let tag = Plane::default().open(1, 2).unwrap();
        let route = Route { from: "127.0.0.1:1".parse().unwrap(), to: "127.0.0.1:2".parse().unwrap(), broadcast: false };
        for i in 0..count {
            assert!(writer.send(tag, route, &vec![i; len]));
        }
        (writer, reader, tag)
    }

    #[test]
    fn a_busy_lock_keeps_the_head_in_order_and_only_its_age_gives_it_up() {
        static SIZES: AtomicU64 = AtomicU64::new(0);
        fn mirror(offer: Offer, len: usize) {
            if offer == Offer::Refused(Refusal::Contended) { SIZES.fetch_add(len as u64, Ordering::Relaxed); }
        }
        let (_writer, mut reader, tag) = filled(3, 40);
        let (s, g) = (tag.session, tag.generation);
        let counts = Counts::mirrored(mirror);
        let mut retry = HeadRetry::default();
        // Far more busy passes than the old two-pass bound, inside the age bound: nothing is lost.
        let passes = 100u64;
        for pass in 0..passes {
            retry.at(pass * 5);
            reader.drain(16, s, g, &mut retry, &counts, || true, |_, _, b| { assert_eq!(b[0], 0); Offer::Busy }, || ());
        }
        let (delivered, retried, refused) = counts.take();
        assert_eq!((delivered, retried, refused), (0, passes * HeadRetry::ATTEMPTS as u64, [0; REASONS]));
        // The lock clears: everything goes, in order, and the next head starts a new age.
        let mut got = Vec::new();
        retry.at(passes * 5);
        reader.drain(2, s, g, &mut retry, &counts, || true, |_, _, b| { got.push(b[0]); Offer::Delivered }, || ());
        assert_eq!(got, [0, 1]);
        // A lock that never clears: the head is given up at the age bound, once, with its length.
        let start = 10_000;
        for (at, gone) in [(start, false), (start + HeadRetry::BUSY_MS - 1, false), (start + HeadRetry::BUSY_MS, true)] {
            retry.at(at);
            reader.drain(16, s, g, &mut retry, &counts, || true, |_, _, b| { assert_eq!(b[0], 2); Offer::Busy }, || ());
            assert_eq!(counts.take().2[Refusal::Contended as usize], u64::from(gone));
        }
        assert_eq!(SIZES.load(Ordering::Relaxed), 40);
        assert!(!reader.discard_head());
    }

    #[test]
    fn a_blocked_write_between_busy_tries_still_expires_on_its_own_bound() {
        let (_writer, mut reader, tag) = filled(1, 8);
        let counts = Counts::new();
        let mut retry = HeadRetry::default();
        let mut tries = 0;
        for _ in 0..HeadRetry::PASSES {
            reader.drain(1, tag.session, tag.generation, &mut retry, &counts, || true, |_, _, _| {
                tries += 1;
                if tries % 2 == 0 { Offer::Busy } else { Offer::Retry }
            }, || ());
        }
        // Busy tries cost nothing: the frame is still there after the old bound of tries.
        assert_eq!(counts.take().2, [0; REASONS]);
        for _ in 0..HeadRetry::PASSES {
            reader.drain(1, tag.session, tag.generation, &mut retry, &counts, || true, |_, _, _| Offer::Retry, || ());
        }
        assert_eq!(counts.take().2[Refusal::Expired as usize], 1);
    }

    #[test]
    fn a_full_large_pool_does_not_evict_a_small_head() {
        let (writer, mut reader, tag) = filled(1, 4);
        let route = Route { from: std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 1),
            to: std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 2), broadcast: false };
        for fit in [true, true, false] { assert_eq!(writer.send(tag, route, &[1; 1500]), fit); }
        let (counts, mut retry) = (Counts::new(), HeadRetry::default());
        reader.drain(1, tag.session, tag.generation, &mut retry, &counts, || true, |_, _, _| Offer::Busy, || ());
        assert_eq!(counts.take().2[Refusal::Evicted as usize], 0);
        reader.drain(1, tag.session, tag.generation, &mut retry, &counts, || true, |_, _, b| {
            assert_eq!(b.len(), 4);
            Offer::Delivered
        }, || ());
    }

    #[test]
    fn a_head_past_the_busy_bound_cannot_be_sent_when_the_lock_clears() {
        let (_, mut reader, tag) = filled(1, 40);
        let (counts, mut retry) = (Counts::new(), HeadRetry::default());
        reader.drain(1, tag.session, tag.generation, &mut retry, &counts, || true, |_, _, _| Offer::Busy, || ());
        retry.at(HeadRetry::BUSY_MS);
        reader.drain(1, tag.session, tag.generation, &mut retry, &counts, || true, |_, _, _| Offer::Delivered, || ());
        let mut held = Held::new();
        held.pump(1, &counts, || Ok::<_, ()>(Some(((), 40))), |_, _| Ok(Offer::Busy), || ()).unwrap();
        held.at(HeadRetry::BUSY_MS);
        held.pump(1, &counts, || Ok::<_, ()>(None), |_, _| Ok(Offer::Delivered), || ()).unwrap();
        let (sent, _, drops) = counts.take();
        assert_eq!((sent, drops[Refusal::Contended as usize]), (0, 2));
    }

    #[test]
    fn a_full_queue_gives_up_only_a_stuck_oldest_frame_and_counts_it_apart() {
        let (writer, mut reader, tag) = filled(0, 0);
        let route = Route { from: "127.0.0.1:1".parse().unwrap(), to: "127.0.0.1:2".parse().unwrap(), broadcast: false };
        let (s, g) = (tag.session, tag.generation);
        let mut queued = 0u32;
        while writer.send(tag, route, &queued.to_be_bytes()) { queued += 1; }
        assert_eq!(queued, 256 + 64 + 2);
        let counts = Counts::new();
        let mut retry = HeadRetry::default();
        let head = |b: &[u8]| u32::from_be_bytes(b.try_into().unwrap());
        // The oldest cannot go and a newer datagram was turned away: the oldest is given up.
        reader.drain(16, s, g, &mut retry, &counts, || true, |_, _, b| { assert_eq!(head(b), 0); Offer::Busy }, || ());
        let refused = counts.take().2;
        assert_eq!((refused[Refusal::Evicted as usize], refused.iter().sum::<u64>()), (1, 1));
        // One per full queue: the next stuck head stays until its own bound.
        reader.drain(16, s, g, &mut retry, &counts, || true, |_, _, b| { assert_eq!(head(b), 1); Offer::Busy }, || ());
        assert_eq!(counts.take().2, [0; REASONS]);
        // A queue that drains is not evicted from, whatever filled it before.
        assert!(writer.send(tag, route, &queued.to_be_bytes()));
        assert!(!writer.send(tag, route, &[0; 4]));
        let mut got = Vec::new();
        reader.drain(4, s, g, &mut retry, &counts, || true, |_, _, b| { got.push(head(b)); Offer::Delivered }, || ());
        reader.drain(4, s, g, &mut retry, &counts, || true, |_, _, _| Offer::Busy, || ());
        assert_eq!(got, [1, 2, 3, 4]);
        let (delivered, _, refused) = counts.take();
        assert_eq!((delivered, refused), (4, [0; REASONS]));
    }

    #[test]
    fn many_refused_datagrams_ahead_do_not_hold_back_a_real_one_past_its_pass() {
        // 16 per pass: a real datagram behind a second of 60/s unbound ones leaves within 4 passes.
        let (writer, mut reader, tag) = filled(60, 48);
        let route = Route { from: "127.0.0.1:1".parse().unwrap(), to: "127.0.0.1:9".parse().unwrap(), broadcast: false };
        assert!(writer.send(tag, route, &[200; 48]));
        let counts = Counts::new();
        let mut retry = HeadRetry::default();
        let (mut passes, mut real) = (0, false);
        while !real {
            passes += 1;
            reader.drain(16, tag.session, tag.generation, &mut retry, &counts, || true, |_, to, _| {
                if to.to.port() == 9 { real = true; Offer::Delivered } else { Offer::Refused(Refusal::NoSlot) }
            }, || ());
        }
        assert_eq!(passes, 4);
        let (delivered, retried, refused) = counts.take();
        assert_eq!((delivered, retried, refused[Refusal::NoSlot as usize]), (1, 0, 60));
    }

    #[test]
    fn a_kept_datagram_survives_a_busy_lock_and_is_given_up_only_by_age_with_its_length() {
        static SIZES: AtomicU64 = AtomicU64::new(0);
        fn mirror(offer: Offer, len: usize) {
            if matches!(offer, Offer::Refused(_)) { SIZES.fetch_add(len as u64, Ordering::Relaxed); }
        }
        let counts = Counts::mirrored(mirror);
        let mut held = Held::<u8>::new();
        let mut source = vec![(3u8, 30usize), (2, 20), (1, 10)];
        for pass in 0..100u64 {
            held.at(pass * 5);
            held.pump(16, &counts, || Ok::<_, ()>(source.pop()), |from, _| { assert_eq!(from, 1); Ok(Offer::Busy) }, || ()).unwrap();
            assert!(held.holding());
        }
        assert_eq!((source.len(), counts.take().2), (2, [0; REASONS]));
        // Still busy at the age bound: that one goes, the ones behind it follow in order.
        held.at(HeadRetry::BUSY_MS);
        let mut sent = Vec::new();
        held.pump(16, &counts, || Ok::<_, ()>(source.pop()), |from, len| {
            if from == 1 { Ok(Offer::Busy) } else { sent.push((from, len)); Ok(Offer::Delivered) }
        }, || ()).unwrap();
        assert_eq!(sent, [(2, 20), (3, 30)]);
        let (delivered, _, refused) = counts.take();
        assert_eq!((delivered, refused[Refusal::Contended as usize], refused.iter().sum::<u64>()), (2, 1, 1));
        assert_eq!(SIZES.load(Ordering::Relaxed), 10);
    }
}
