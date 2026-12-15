//! Sole regional socket reader. Only the admission and accepted-PONG deadline
//! run here. The editor handles all native/game forwarding and V3 actions.
use super::{heap, https_probe, local_scene, normal_io, BoundUdp};
use crate::{datagram::Tag, https::Visit, outbox, proxy::{Route, MAX_UDP}, relay::official::{Connection, Heartbeat}};
use skyline::nn;
use std::{
    io, net::SocketAddrV4,
    sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex, OnceLock},
    thread::{self, JoinHandle}, time::{Duration, Instant},
};

const STACK_SIZE: usize = 32 * 1024;
const POLL_MS: u64 = 4;
const BATCH: usize = 16;
const ADMISSION_MS: u64 = 10_000;
const PRIORITY: i32 = 7;
const IDEAL_CORE: i32 = 1;
const CORE_MASK: u64 = 0x6;

unsafe extern "C" {
    #[link_name = "_ZN2nn2os26GetThreadAvailableCoreMaskEv"]
    fn available_cores() -> u64;
    #[link_name = "nnosSetThreadCoreMask"]
    fn set_core_mask(thread: *mut nn::os::ThreadType, ideal: i32, mask: u64);
    #[link_name = "nnosGetThreadCoreMask"]
    fn get_core_mask(ideal: *mut i32, mask: *mut u64, thread: *const nn::os::ThreadType);
    #[link_name = "nnosGetThreadCurrentPriority"]
    fn current_priority(thread: *const nn::os::ThreadType) -> i32;
}

fn configure_thread() -> io::Result<()> {
    let current = unsafe { nn::os::GetCurrentThread() };
    let allowed = unsafe { available_cores() };
    if current.is_null() || allowed & CORE_MASK != CORE_MASK {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let mut ideal = -1;
    let mut mask = 0;
    unsafe {
        nn::os::ChangeThreadPriority(current, PRIORITY);
        set_core_mask(current, IDEAL_CORE, CORE_MASK);
        get_core_mask(&mut ideal, &mut mask, current);
    }
    let priority = unsafe { current_priority(current) };
    if ideal != IDEAL_CORE || mask != CORE_MASK || priority != PRIORITY {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(())
}

struct Scope {
    visit: Visit,
    serial: u64,
    stopped: AtomicBool,
    // Single publication. Only the editor takes the value inside, so that
    // editor suspension cannot hold a lock needed by the heartbeat owner.
    admission: OnceLock<Result<Mutex<Option<Connection>>, &'static str>>,
}

impl Scope {
    fn current(&self) -> bool {
        !self.stopped.load(Ordering::Acquire) && normal_io()
            && https_probe::trial_live(self.visit, self.serial)
    }

    fn tag(&self) -> Tag {
        Tag { fd: -1, session: self.visit.admission.get(), generation: self.visit.scene.get() }
    }
}

pub(super) struct Lease {
    scope: Arc<Scope>,
    incoming: outbox::Reader,
    thread: Option<JoinHandle<()>>,
}

impl Lease {
    pub(super) fn start(visit: Visit, serial: u64, start: Instant, socket: Arc<BoundUdp>,
                        local: SocketAddrV4, connection: Connection) -> io::Result<Self> {
        let scope = Arc::new(Scope { visit, serial, stopped: AtomicBool::new(false), admission: OnceLock::new() });
        let (writer, incoming) = outbox::channel();
        let mut owner = Worker { scope: scope.clone(), start, socket, local,
            endpoint: connection.endpoint(), join: Some(connection), pulse: None, terminal: None,
            incoming: writer };
        let thread = thread::Builder::new().name("ssc-lease".into()).stack_size(STACK_SIZE)
            .spawn(move || heap::on_lease_worker(move || {
                if let Err(reason) = owner.run() {
                    let _ = owner.scope.admission.set(Err(reason));
                }
            }))?;
        Ok(Self { scope, incoming, thread: Some(thread) })
    }

    pub(super) fn admission(&self) -> Result<Option<Connection>, &'static str> {
        match self.scope.admission.get() {
            Some(Err(reason)) => Err(reason),
            _ if !self.live() => Err("Official lobby connection ended"),
            Some(Ok(room)) => Ok(room.lock().unwrap().take()),
            None => Ok(None),
        }
    }

    pub(super) fn live(&self) -> bool {
        self.scope.current()
    }

    pub(super) fn read(&mut self, buf: &mut [u8]) -> Result<Option<(SocketAddrV4, usize)>, &'static str> {
        if !self.live() { return Err("room_closed"); }
        let tag = self.scope.tag();
        let mut packet = None;
        self.incoming.next_with(tag.session, tag.generation, |route, bytes| {
            buf.get_mut(..bytes.len())?.copy_from_slice(bytes);
            packet = Some((route.from, bytes.len()));
            Some(bytes.len())
        });
        if !self.live() { return Err("room_closed"); }
        Ok(packet)
    }

    pub(super) fn stop(&mut self) {
        self.scope.stopped.store(true, Ordering::Release);
        if let Some(worker) = self.thread.take() { let _ = worker.join(); }
    }
}

impl Drop for Lease {
    fn drop(&mut self) { self.stop(); }
}

struct Worker {
    scope: Arc<Scope>,
    start: Instant,
    socket: Arc<BoundUdp>,
    local: SocketAddrV4,
    endpoint: SocketAddrV4,
    join: Option<Connection>,
    pulse: Option<Heartbeat>,
    terminal: Option<[u8; 12]>,
    incoming: outbox::Writer,
}

impl Worker {
    fn now(&self) -> u64 { self.start.elapsed().as_millis() as u64 }

    fn deadline(&self, now: u64) -> u64 {
        match &self.pulse {
            Some(pulse) => pulse.next_control_ms(now),
            None => self.join.as_ref().map_or(now, Connection::next_join_ms),
        }
    }

    fn run(&mut self) -> Result<(), &'static str> {
        // restriction: CODED-RELAY
        configure_thread().map_err(|_| "Regional socket unavailable")?;
        let admission_end = self.now().saturating_add(ADMISSION_MS);
        let mut wire = vec![0; MAX_UDP];
        while self.scope.current() {
            let now = self.now();
            if let Some(c) = &mut self.join {
                if now >= admission_end { return Err("Official lobby connection ended"); }
                c.tick(now, self.local, |to, bytes| {
                    if !self.scope.current() { return Err(io::ErrorKind::Interrupted.into()); }
                    self.socket.write_packet(to, bytes)
                }).map_err(|_| "Official lobby connection ended")?;
                self.terminal = c.terminal_packet();
            } else if let Some(pulse) = &mut self.pulse {
                if pulse.expired(now) { return Err("room_closed"); }
                if let Some(ping) = pulse.ping(now, self.local) {
                    if !self.scope.current() { break; }
                    self.socket.write_packet(self.endpoint, ping.bytes()).map_err(|_| "send_failed")?;
                }
            }
            self.receive(&mut wire, now.saturating_add(POLL_MS), admission_end)?;
            let end = self.now();
            let delay = self.deadline(end).saturating_sub(end).clamp(1, POLL_MS);
            thread::sleep(Duration::from_millis(delay));
        }
        Ok(())
    }

    fn receive(&mut self, wire: &mut [u8], batch_end: u64, admission_end: u64) -> Result<(), &'static str> {
        for _ in 0..BATCH {
            let now = self.now();
            if !self.scope.current() || now >= self.deadline(now).min(batch_end) { break; }
            let Some((from, n)) = self.socket.read_unlogged(wire).map_err(|_| "Regional receive failed")? else { break };
            if !self.scope.current() { break; }
            if from != self.endpoint { continue; }
            let at = self.now();
            let packet = &wire[..n];
            if let Some(c) = &mut self.join {
                if at >= admission_end { return Err("Official lobby connection ended"); }
                c.receive(from, packet, at).map_err(|reason| crate::relay::official::refusal_message(reason, "Official lobby refused admission"))?;
                if let Some(pulse) = c.take_heartbeat() {
                    self.pulse = Some(pulse);
                    let admitted = self.join.take().expect("admitted connection");
                    self.scope.admission.set(Ok(Mutex::new(Some(admitted)))).map_err(|_| "Local Wireless ended")?;
                }
            } else if let Some(pulse) = &mut self.pulse {
                if pulse.expired(at) { return Err("room_closed"); }
                if packet.get(3) == Some(&5) {
                    pulse.accept_pong(from, packet, at);
                } else {
                    let route = Route { from, to: self.local, broadcast: false };
                    self.incoming.send(self.scope.tag(), route, packet);
                }
            }
        }
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.scope.stopped.store(true, Ordering::Release);
        // Only type-8 LEAVE may cross the bounded scene-release window.
        if let Some(frame) = &self.terminal {
            if local_scene::MODE.permits(Some(self.scope.visit.scene))
                || local_scene::closing_window(self.scope.visit.scene) {
                let _ = self.socket.write_packet(self.endpoint, frame);
            }
        }
    }
}
