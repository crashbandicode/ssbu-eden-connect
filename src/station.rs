//! Shared station visit. A hook borrows the service only to submit an owned
//! request; the private completion and result remain valid across room loss.
use crate::{
    completion::{Completion, Notify, CONNECT_BOUND, SCAN_BOUND, TIMED_OUT},
    discovery::{Filter, Worker},
    ldn::{Ip, Network, BAD_STATE, CONNECTION_FAILED},
};
use std::{
    sync::{Arc, OnceLock},
    time::Instant,
};

pub enum Input<'a> {
    Scan(&'a Filter),
    Connect {
        network: &'a Network,
        user: &'a [u8; 48],
        version: u16,
    },
}
impl<N: Notify> Notify for Arc<N> {
    fn signal(&self) {
        (**self).signal()
    }
    fn wait(&self, d: std::time::Duration) {
        (**self).wait(d)
    }
}
pub struct Ticket<N> {
    event: Arc<N>,
    done: OnceLock<Completion<Arc<N>>>,
    /// The scan's original allocation, shared only through this ticket.
    reply: OnceLock<Vec<Network>>,
}
impl<N: Notify> Ticket<N> {
    pub fn new(event: N) -> Self {
        Self {
            event: Arc::new(event),
            done: OnceLock::new(),
            reply: OnceLock::new(),
        }
    }
    pub fn arm(&self,epoch:u32,id:u64,deadline:Instant)->Result<(),u32>{
        self.done.set(Completion::new((epoch,id),deadline,self.event.clone())).map_err(|_|BAD_STATE)
    }
    pub fn cancel(&self){if let Some(c)=self.done.get(){c.cancel();}}
    pub fn fail(&self,epoch:u32,id:u64,rc:u32){if let Some(c)=self.done.get(){c.publish((epoch,id),Instant::now(),rc);}}
    pub fn wait(&self) -> u32 {
        self.done.get().map_or(CONNECTION_FAILED, Completion::wait)
    }
    /// The game's Scan answer: the records, or the failure the game is given.
    /// Ruling 1062 B2: a search whose time ran out is success with no rooms, as Eden's
    /// LANDiscovery::Scan answers; one ended by the room, the session or a cancel fails.
    pub fn wait_scan(&self) -> Result<&[Network], u32> {
        let Some(done) = self.done.get() else { return Err(CONNECTION_FAILED) };
        match done.settle() {
            0 => self.scan_output().ok_or(CONNECTION_FAILED),
            TIMED_OUT => Ok(&[]),
            rc => Err(rc),
        }
    }
    /// A request whose time ran out before the worker could take it.
    pub fn expire(&self, now: Instant) { if let Some(c) = self.done.get() { c.expire(now); } }
    /// Whether this request's time ran out.
    pub fn ran_out(&self) -> bool { self.done.get().is_some_and(Completion::ran_out) }
    pub fn scan_output(&self) -> Option<&[Network]> {
        // Even if cancellation wins between the worker check and publication,
        // only a successful waiter may borrow the records.
        if self.done.get()?.result() != Some(0) { return None; }
        self.reply.get().map(Vec::as_slice)
    }
}
enum Round {
    Scan,
    Connect,
}
pub struct Service<N: Notify> {
    pub worker: Worker<24>,
    epoch: u32,
    generation: u64,
    ticket: Arc<Ticket<N>>,
    round: Option<Round>,
    pending: Option<([u8; 79], usize)>,
}
impl<N: Notify> Service<N> {
    pub fn new(epoch: u32, ip: Ip, event: N) -> Self {
        Self {
            worker: Worker::new(ip),
            epoch,
            generation: 0,
            ticket: Arc::new(Ticket::new(event)),
            round: None,
            pending: None,
        }
    }
    /// Worker only, after the previous caller has dropped its ticket.
    pub fn replenish(&mut self, event: impl FnOnce() -> N) {
        if self.round.is_none()
            && self.ticket.done.get().is_some()
            && Arc::strong_count(&self.ticket) == 1
        {
            self.ticket = Arc::new(Ticket::new(event()));
        }
    }
    pub fn submit(&mut self, input: Input<'_>, now: Instant) -> Result<Arc<Ticket<N>>, u32> {
        if self.round.is_some() || self.ticket.done.get().is_some() || self.pending.is_some() {
            return Err(CONNECTION_FAILED);
        }
        let gen = self.generation.checked_add(1).ok_or(CONNECTION_FAILED)?;
        let bound=match input{Input::Scan(_)=>SCAN_BOUND,Input::Connect{..}=>CONNECT_BOUND};
        self.start(input,now,gen)?;
        self.ticket.arm(self.epoch,gen,now+bound)?;
        Ok(self.ticket.clone())
    }
    pub fn accept(&mut self,input:Input<'_>,now:Instant,gen:u64,ticket:Arc<Ticket<N>>)->Result<(),u32>{
        if self.round.is_some() || self.pending.is_some(){return Err(CONNECTION_FAILED);}
        self.start(input,now,gen)?;
        self.ticket=ticket;
        Ok(())
    }
    fn start(&mut self,input:Input<'_>,now:Instant,gen:u64)->Result<(),u32>{
        let (msg, round) = match input {
            Input::Scan(f) => (self.worker.begin_scan(now, *f)?, Round::Scan),
            Input::Connect {
                network,
                user,
                version,
            } => (
                self.worker
                    .control
                    .begin_connect(now, network, user, version)?,
                Round::Connect,
            ),
        };
        let mut wire = [0; 79];
        let n = msg.write(&mut wire).ok_or(BAD_STATE)?;
        self.generation = gen;
        self.pending = Some((wire, n));
        self.round = Some(round);
        Ok(())
    }
    pub fn take_wire(&mut self) -> Option<([u8; 79], usize)> {
        self.pending.take()
    }
    /// Commit the network and publish the caller-visible state before waking Connect.
    pub fn receive(&mut self, now: Instant, bytes: &[u8], out: &mut [u8],
        sync: impl FnOnce(Result<(), &'static str>), observe: impl FnOnce(&crate::ldn::Control),
    ) -> (Option<usize>, bool) {
        let reply = self.worker.receive_observed(now, bytes, out, sync);
        observe(&self.worker.control);
        (reply, self.complete(now))
    }
    /// The room itself has closed. A station already told by its AP has no
    /// association. Any station still attached (including to another member's
    /// AP) must see its native network end before the room state is retired.
    pub fn room_closed(&mut self, now: Instant, observe: impl FnOnce(&crate::ldn::Control)) {
        let control = &self.worker.control;
        let Some(source) = control.association_host() else { return };
        let destroy = crate::ldn::Message { source, destination: control.ip(), broadcast: false, body: crate::ldn::Body::Destroy };
        let mut wire = [0; 15];
        if let Some(n) = destroy.write(&mut wire) {
            self.receive(now, &wire[..n], &mut [], |_| (), observe);
        }
    }

    pub fn disconnect(&mut self) -> Result<(), u32> {
        if self.pending.is_some() {
            return Err(BAD_STATE);
        }
        let mut buf = [0; 79];
        let n = self.worker.control.disconnect(&mut buf)?;
        self.pending = Some((buf, n));
        Ok(())
    }
    pub fn close_station(&mut self)->Result<(),u32> {
        if self.worker.control.state()==crate::ldn::State::Connected {self.disconnect()?;}
        self.worker.control.close_station()
    }
    pub fn final_wire(&mut self)->Result<Option<([u8;79],usize)>, &'static str>{
        if self.worker.control.state()==crate::ldn::State::Connected {
            self.disconnect().map_err(|_|"disconnect_failed")?;
        }
        if self.worker.control.state()==crate::ldn::State::Created {
            self.worker.control.destroy().map_err(|_|"destroy_failed")?;
        }
        Ok(self.pending.take().filter(|(wire,_)|wire[..2]==[6,4]))
    }
    /// True only when an unsuccessful public completion scheduled its own disconnect.
    pub fn complete(&mut self, now: Instant) -> bool {
        let rc = match self.round {
            Some(Round::Scan) => {
                // The scan's own records become the reply: nothing is copied or built here.
                if !self.ticket.done.get().is_some_and(|done| done.pending_at(now)) {
                    // Past its deadline the search ran out of time (Ruling 1062 B2);
                    // `cancel` then only ends a request that is still open.
                    self.ticket.expire(now);
                    self.cancel();
                    return false;
                }
                let Some(records) = self.worker.take_scan(now) else {
                    return false;
                };
                if self.ticket.reply.set(records).is_ok() {
                    0
                } else {
                    BAD_STATE
                }
            }
            Some(Round::Connect) => {
                let Some(result) = self.worker.control.connect_result(now) else {
                    return false;
                };
                result.err().unwrap_or(0)
            }
            None => return false,
        };
        let done = self.ticket.done.get().unwrap();
        done.publish((self.epoch, self.generation), now, rc);
        // A timely Sync is not allowed to leave a connected control plane if
        // the public caller already expired before the result was published.
        let cleanup = matches!(self.round, Some(Round::Connect))
            && self.worker.control.network().is_ok()
            && done.result() != Some(0)
            && self.disconnect().is_ok();
        self.round = None;
        cleanup
    }
    pub fn cancel(&mut self) {
        if let Some(c) = self.ticket.done.get() {
            c.cancel();
        }
        self.worker.cancel_scan();
        self.round = None;
        if self.pending.as_ref().is_some_and(|(wire,_)|wire[..2]!=[6,4]) {self.pending=None;}
    }
}
impl<N: Notify> Drop for Service<N> {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    struct Bell;
    impl Notify for Bell {
        fn signal(&self) {}
        fn wait(&self, _: Duration) {
            panic!("completed ticket waited")
        }
    }
    #[test]
    fn finalize_drains_a_disconnect_after_cancel_or_connected_close() {
        use crate::ldn::{Control,Message};
        for direct in [false,true] {
            let now=Instant::now();
            let mut s=Service::new(1,[192,168,1,2],Bell);
            let mut h=Control::new([192,168,1,1]);
            h.initialize();h.open_ap().unwrap();let mut cfg=[0;32];cfg[18]=8;
            h.create_from_config(&cfg,&[0;68],&[0;48],[1;16]).unwrap();
            s.worker.control.initialize();s.worker.control.open_station().unwrap();
            h.host_request(&s.worker.control.begin_connect(now,h.network().unwrap(),&[0;48],1).unwrap());
            h.host_updates(|m|s.worker.control.station_update(now,&m).unwrap());
            if direct{s.close_station().unwrap();}else{s.disconnect().unwrap();}
            s.cancel();
            let (w,n)=s.final_wire().unwrap().unwrap();
            h.host_request(&Message::read(&w[..n]).unwrap());
            assert_eq!(h.network().unwrap()[0x67],1);
            assert!(s.final_wire().unwrap().is_none());
        }
    }
    #[test]
    fn terminal_room_close_ends_the_current_native_association_once() {
        use crate::ldn::{Body, Control, Message, State};
        let now = Instant::now();
        for wire_first in [false, true] {
            let mut station = Service::new(1, [192, 168, 1, 2], Bell);
            let mut ap = Control::new([192, 168, 1, 3]); // A member can host the native AP.
            ap.initialize();
            ap.open_ap().unwrap();
            let mut cfg = [0; 32];
            cfg[18] = crate::model::RoomSeats::BY_CODE.get();
            ap.create_from_config(&cfg, &[0; 68], &[0; 48], [1; 16]).unwrap();
            station.worker.control.initialize();
            station.worker.control.open_station().unwrap();
            ap.host_request(&station.worker.control.begin_connect(now, ap.network().unwrap(), &[0; 48], 1).unwrap());
            ap.host_updates(|m| station.worker.control.station_update(now, &m).unwrap());
            let mut destroyed = 0;
            if wire_first {
                let mut wire = [0; 15];
                Message { source: ap.ip(), destination: station.worker.control.ip(), broadcast: false, body: Body::Destroy }.write(&mut wire).unwrap();
                station.receive(now, &wire, &mut [], |_| (), |c| { assert_eq!(c.state(), State::Station); destroyed += 1; });
            }
            station.room_closed(now, |c| { assert_eq!(c.state(), State::Station); destroyed += 1; });
            station.room_closed(now, |_| panic!("association already ended"));
            assert_eq!(destroyed, 1);
            assert!(station.take_wire().is_none());
        }
    }

    #[test]
    fn connect_waiter_sees_published_sync_before_success() {
        use crate::ldn::{State, Body, Message};
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::{mpsc, Condvar, Mutex};
        struct Gate(mpsc::SyncSender<()>, Mutex<bool>, Condvar);
        impl Notify for Gate {
            fn wait(&self, d: Duration) {
                let ready = self.1.lock().unwrap();
                self.0.send(()).unwrap();
                drop(self.2.wait_timeout_while(ready, d, |v| !*v).unwrap());
            }
            fn signal(&self) { *self.1.lock().unwrap() = true; self.2.notify_one(); }
        }
        let (tx,rx) = mpsc::sync_channel(1);
        let now = Instant::now(); let guest = [192,168,1,2]; let host = [192,168,1,1];
        let mut station = Service::new(1,guest,Gate(tx,Mutex::new(false),Condvar::new()));
        station.worker.control.initialize(); station.worker.control.open_station().unwrap();
        let mut net = [0;0x480]; net[0x66]=8;net[0x73]=1;net[0x67]=1; net[0x68..0x6c].copy_from_slice(&[1,1,168,192]);
        let t = station.submit(Input::Connect{network:&net,user:&[0;48],version:1},now).unwrap();
        let _wire = station.take_wire().unwrap();
        let visible = AtomicU32::new(State::None as u32);
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| (t.wait(), visible.load(Ordering::Acquire)));
            rx.recv_timeout(Duration::from_secs(1)).unwrap();
            assert!(!station.complete(now));
            assert_eq!(t.done.get().unwrap().result(),None);
            net[0x67]=2; net[0xa8..0xb4].copy_from_slice(&[2,1,168,192,2,0,192,168,1,2,1,1]);
            let mut buf=[0;15+0x480];
            Message{source:host,destination:guest,broadcast:false,body:Body::Sync(&net)}.write(&mut buf).unwrap();
            station.receive(Instant::now(), &buf, &mut [], |result| result.unwrap(), |c| {
                assert_eq!(t.done.get().unwrap().result(),None);
                assert_eq!(c.network(),Ok(&net)); visible.store(c.state() as u32, Ordering::Release);
            });
            assert_eq!(waiter.join().unwrap(),(0,State::Connected as u32));
        });
    }
    fn scanning(start: Instant) -> (Service<Bell>, Arc<Ticket<Bell>>) {
        let mut s = Service::new(47, [192, 168, 1, 2], Bell);
        s.worker.control.initialize();
        s.worker.control.open_station().unwrap();
        let t = s.submit(Input::Scan(&[0; 0x60]), start).unwrap();
        (s, t)
    }

    #[test]
    fn cancelling_a_scan_discards_the_round_and_allows_another_scan() {
        let now = Instant::now();
        let (mut s, t) = scanning(now);
        s.cancel();
        assert_eq!(t.wait(), CONNECTION_FAILED);
        assert!(s.worker.take_scan(now + SCAN_BOUND).is_none());
        assert!(s.take_wire().is_none());
        assert!(t.scan_output().is_none());
        drop(t);
        s.replenish(|| Bell);
        let next = s.submit(Input::Scan(&[0; 0x60]), now).unwrap();
        s.complete(now + Duration::from_secs(1));
        assert_eq!(next.wait(), 0);
        assert_eq!(next.scan_output(), Some([].as_slice()));
    }

    #[test]
    fn a_late_scan_or_expired_waiter_gets_no_reply_allocation() {
        let now = Instant::now();
        for waiter_gone in [true, false] {
            let (mut s, t) = scanning(now);
            s.take_wire();
            let elapsed = if waiter_gone {
                t.cancel();
                Duration::from_secs(1)
            } else {
                SCAN_BOUND
            };
            s.complete(now + elapsed);
            assert_eq!(t.wait(), CONNECTION_FAILED);
            assert!(t.reply.get().is_none());
            assert!(s.worker.take_scan(now + elapsed).is_none());
        }
    }

    /// Ruling 1062 B2: a search whose time ran out answers like Eden's LANDiscovery::Scan,
    /// success with no rooms; only the end of the room or session is a failure.
    #[test]
    fn a_scan_the_worker_answers_late_returns_no_rooms_not_a_failure() {
        let now = Instant::now();
        let (mut s, t) = scanning(now);
        s.take_wire();
        s.complete(now + SCAN_BOUND);
        assert_eq!(t.wait_scan(), Ok(&[][..]));
        assert!(t.ran_out());
        // The generic wait, which Connect and Create use, still reads a failure.
        assert_eq!(t.wait(), CONNECTION_FAILED);
        assert!(s.worker.take_scan(now + SCAN_BOUND).is_none());
    }

    #[test]
    fn a_scan_whose_waiter_ran_out_first_returns_no_rooms() {
        let start = Instant::now().checked_sub(SCAN_BOUND * 2).unwrap();
        let (mut s, t) = scanning(start);
        s.take_wire();
        // The deadline has passed: the waiter does not block (Bell panics if it waits).
        assert_eq!(t.wait_scan(), Ok(&[][..]));
        assert!(t.ran_out());
        // The worker coming afterwards changes nothing.
        s.complete(Instant::now());
        assert_eq!(t.wait_scan(), Ok(&[][..]));
    }

    #[test]
    fn a_scan_the_worker_picks_up_too_late_returns_no_rooms() {
        let start = Instant::now().checked_sub(SCAN_BOUND * 2).unwrap();
        let t = Ticket::new(Bell);
        t.arm(47, 1, start + SCAN_BOUND).unwrap();
        t.expire(Instant::now());
        assert_eq!(t.wait_scan(), Ok(&[][..]));
    }

    /// Review N6 end h: a worker that publishes at or after the deadline.
    #[test]
    fn a_scan_published_after_its_deadline_returns_no_rooms() {
        let start = Instant::now().checked_sub(SCAN_BOUND * 2).unwrap();
        let t = Ticket::new(Bell);
        t.arm(47, 1, start + SCAN_BOUND).unwrap();
        t.fail(47, 1, 0);
        assert!(t.ran_out());
        assert_eq!(t.wait_scan(), Ok(&[][..]));
        assert!(t.scan_output().is_none());
    }

    #[test]
    fn a_scan_ended_by_the_room_or_a_changed_epoch_keeps_its_failure() {
        let now = Instant::now();
        // Cancelled (room or session end), before or after its time ran out.
        for after in [false, true] {
            let (mut s, t) = scanning(now);
            s.take_wire();
            t.cancel();
            if after { s.complete(now + SCAN_BOUND); t.expire(now + SCAN_BOUND); }
            assert_eq!(t.wait_scan(), Err(CONNECTION_FAILED));
            assert!(!t.ran_out());
        }
        // A completion for another epoch is ignored; the stale action's cancel fails it.
        let (_s, t) = scanning(now);
        t.fail(48, 1, 0);
        assert_eq!(t.done.get().unwrap().result(), None);
        t.cancel();
        assert_eq!(t.wait_scan(), Err(CONNECTION_FAILED));
        // The station dropped with the session: failure.
        let (s, t) = scanning(now);
        drop(s);
        assert_eq!(t.wait_scan(), Err(CONNECTION_FAILED));
    }

    #[test]
    fn a_connect_whose_time_ran_out_still_fails() {
        let start = Instant::now().checked_sub(CONNECT_BOUND * 2).unwrap();
        let t = Ticket::new(Bell);
        t.arm(47, 1, start + CONNECT_BOUND).unwrap();
        assert_eq!(t.wait(), CONNECTION_FAILED);
        let t = Ticket::new(Bell);
        t.arm(47, 2, start + CONNECT_BOUND).unwrap();
        t.expire(Instant::now());
        assert_eq!(t.wait(), CONNECTION_FAILED);
        t.fail(47, 2, 0);
        assert_eq!(t.wait(), CONNECTION_FAILED);
    }

    #[test]
    fn losing_the_scene_during_or_after_a_scan_keeps_the_ticket_valid() {
        let now = Instant::now();
        for completed in [false, true] {
            let (mut s, t) = scanning(now);
            if completed { s.complete(now + Duration::from_secs(1)); }
            let weak = Arc::downgrade(&t);
            drop(s);
            assert_eq!(t.wait(), if completed { 0 } else { CONNECTION_FAILED });
            assert_eq!(t.scan_output().is_some(), completed);
            drop(t);
            assert!(weak.upgrade().is_none());
        }
    }

    /// Ruling 738 item 1: the 24 scan records (27,648 B) live on the heap, so neither a
    /// station nor a ticket is built on the worker's stack with them and then moved.
    #[test]
    fn the_scan_records_are_on_the_heap_and_given_to_the_reply_once() {
        // Inline, the records alone were 27,648 B; what is left of either is under a page.
        assert!(std::mem::size_of::<Service<Bell>>() < 4096, "{}", std::mem::size_of::<Service<Bell>>());
        assert!(std::mem::size_of::<Ticket<Bell>>() < 4096, "{}", std::mem::size_of::<Ticket<Bell>>());
        let start = Instant::now();
        let (guest, host) = ([192, 168, 1, 2], [192, 168, 1, 1]);
        let mut s = Service::new(47, guest, Bell);
        s.worker.control.initialize();
        s.worker.control.open_station().unwrap();
        let mut network = [0; 0x480];
        network[0x66] = 8; network[0x73] = 1; network[0x67] = 1;
        network[0x68..0x6c].copy_from_slice(&[1, 1, 168, 192]);
        let ticket = s.submit(Input::Scan(&[0; 0x60]), start).unwrap();
        let mut bytes = [0; 15 + 0x480];
        let msg = crate::ldn::Message { source: host, destination: guest, broadcast: false, body: crate::ldn::Body::ScanResponse(&network) };
        msg.write(&mut bytes).unwrap();
        s.worker.receive(start, &bytes, &mut []);
        // Before the second is over nothing completes, and every packet leaves the scan be.
        assert!(!s.complete(start));
        assert!(ticket.scan_output().is_none());
        assert!(!s.complete(start + Duration::from_secs(1)));
        assert_eq!(ticket.wait(), 0);
        assert_eq!(ticket.scan_output(), Some(&[network][..]));
        // Taken once: a later pass completes nothing again.
        assert!(!s.complete(start + Duration::from_secs(2)));
    }

    #[test]
    fn station_scan_connect_and_session_loss_through_owned_tickets() {
        let start = Instant::now();
        let guest = [192, 168, 1, 2];
        let host = [192, 168, 1, 1];
        let mut s = Service::new(47, guest, Bell);
        s.worker.control.initialize();
        s.worker.control.open_station().unwrap();
        let mut network = [0; 0x480];
        network[0x66]=8;network[0x73]=1;network[0x67] = 1;
        network[0x68..0x6c].copy_from_slice(&[1, 1, 168, 192]);
        let ticket = s.submit(Input::Scan(&[0; 0x60]), start).unwrap();
        let (w, n) = s.take_wire().unwrap();
        assert_eq!((w[1], n), (0, 15));
        let mut bytes = [0; 15 + 0x480];
        let msg = crate::ldn::Message {
            source: host,
            destination: guest,
            broadcast: false,
            body: crate::ldn::Body::ScanResponse(&network),
        };
        msg.write(&mut bytes).unwrap();
        s.worker.receive(start, &bytes, &mut []);
        s.complete(start + Duration::from_secs(1));
        assert_eq!(ticket.wait(), 0);
        assert_eq!(ticket.scan_output(), Some(&[network][..]));
        drop(ticket);
        s.replenish(|| Bell);
        let t = s
            .submit(
                Input::Connect {
                    network: &network,
                    user: &[0; 48],
                    version: 1,
                },
                start,
            )
            .unwrap();
        let (w, n) = s.take_wire().unwrap();
        assert_eq!((w[1], n), (2, 79));
        network[0x67] = 2;
        network[0xa8..0xe8].copy_from_slice(&w[15..]);
        network[0xb2] = 1;
        let sync = crate::ldn::Message {
            source: host,
            destination: guest,
            broadcast: false,
            body: crate::ldn::Body::Sync(&network),
        };
        sync.write(&mut bytes).unwrap();
        let mut accepted = None;
        bytes[2] ^= 1;
        s.worker.receive_observed(start, &bytes, &mut [], |v| accepted = Some(v));
        assert_eq!(accepted, Some(Err("sender")));
        bytes[2] ^= 1;
        s.worker.receive_observed(start, &bytes, &mut [], |v| accepted = Some(v));
        assert_eq!(accepted, Some(Ok(())));
        assert!(!s.complete(start));
        assert_eq!(t.wait(), 0);
        assert_eq!(s.worker.control.network().unwrap(), &network);
        drop(t);
        s.disconnect().unwrap();
        assert_eq!(s.take_wire().unwrap().0[1], 4);
        s.replenish(|| Bell);
        let pending = s.submit(Input::Scan(&[0; 0x60]), start).unwrap();
        drop(s);
        assert_eq!(pending.wait(), CONNECTION_FAILED);
    }
}
