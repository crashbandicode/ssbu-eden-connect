//! Sole regional socket reader. Only the admission and accepted-PONG deadline
//! run here. The editor handles all native/game forwarding and V3 actions.
use super::{https_probe, local_scene, normal_io, outer_lease::{self, Protocol, VisitScope, ADMISSION_MS}, BoundUdp};
use crate::{datagram::Tag, https::Visit, outbox, proxy::Route, relay::official::{Connection, Heartbeat}};
use std::{io, net::SocketAddrV4, sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex, OnceLock}, time::Instant};

pub(super) struct Scope {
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

impl VisitScope for Scope {
    fn stopped(&self) -> &AtomicBool { &self.stopped }
    fn live(&self) -> bool { self.current() }
}

pub(super) type Lease = outer_lease::Lease<Scope>;

impl Lease {
    pub(super) fn start(visit: Visit, serial: u64, start: Instant, socket: Arc<BoundUdp>,
                        local: SocketAddrV4, connection: Connection) -> io::Result<Self> {
        let scope = Arc::new(Scope { visit, serial, stopped: AtomicBool::new(false), admission: OnceLock::new() });
        local_scene::OFFICIAL_DEPARTURE.begin(visit.admission.get());
        Self::spawn(scope, start, |scope, incoming| Worker { scope, socket, local,
            endpoint: connection.endpoint(), join: Some(connection), pulse: None, terminal: None,
            admission_end: 0, incoming })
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

}

struct Worker {
    scope: Arc<Scope>,
    admission_end: u64,
    socket: Arc<BoundUdp>,
    local: SocketAddrV4,
    endpoint: SocketAddrV4,
    join: Option<Connection>,
    pulse: Option<Heartbeat>,
    terminal: Option<[u8; 12]>,
    incoming: outbox::Writer,
}

impl Protocol for Worker {
    fn socket(&self) -> &BoundUdp { &self.socket }
    fn begin(&mut self, now: u64) -> SocketAddrV4 {
        self.admission_end = now.saturating_add(ADMISSION_MS);
        self.local
    }
    fn failed(&self, reason: &'static str) { let _ = self.scope.admission.set(Err(reason)); }
    fn deadline(&mut self, now: u64) -> Result<u64, &'static str> {
        Ok(match &self.pulse {
            Some(pulse) => pulse.next_control_ms(now),
            None => self.join.as_ref().map_or(now, Connection::next_join_ms),
        })
    }
    fn tick(&mut self, now: u64, local: SocketAddrV4) -> Result<(), &'static str> {
        if let Some(c) = &mut self.join {
            if now >= self.admission_end { return Err("Official lobby connection ended"); }
            c.tick(now, local, |to, bytes| {
                if !self.scope.current() { return Err(io::ErrorKind::Interrupted.into()); }
                self.socket.write_packet(to, bytes)
            }).map_err(|_| "Official lobby connection ended")?;
            self.terminal = c.terminal_packet();
        } else if let Some(pulse) = &mut self.pulse {
            if pulse.expired(now) { return Err("room_closed"); }
            if let Some(ping) = pulse.ping(now, self.local) {
                if !self.scope.current() { return Ok(()); }
                self.socket.write_packet(self.endpoint, ping.bytes()).map_err(|_| "send_failed")?;
            }
        }
        Ok(())
    }
    fn packet(&mut self, at: u64, from: SocketAddrV4, packet: &[u8]) -> Result<(), &'static str> {
        if from != self.endpoint { return Ok(()); }
        if let Some(c) = &mut self.join {
            if at >= self.admission_end { return Err("Official lobby connection ended"); }
            c.receive(from, packet, at).map_err(|reason| crate::relay::official::refusal_message(reason, "Official lobby refused admission"))?;
            if let Some(pulse) = c.take_heartbeat() {
                self.pulse = Some(pulse);
                local_scene::OFFICIAL_DEPARTURE.admitted(self.scope.visit.admission.get());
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
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.scope.stopped.store(true, Ordering::Release);
        // Only type-8 LEAVE may cross the bounded scene-release window.
        if let Some(frame) = &self.terminal {
            if local_scene::MODE.permits(Some(self.scope.visit.scene))
                || local_scene::closing_window(self.scope.visit.scene)
                || (self.pulse.is_some() && local_scene::take_official_departure(self.scope.visit.admission.get())) {
                let _ = self.socket.write_packet(self.endpoint, frame);
            }
        }
        local_scene::OFFICIAL_DEPARTURE.forget(self.scope.visit.admission.get());
    }
}
