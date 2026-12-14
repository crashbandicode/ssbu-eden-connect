//! Official admission runs on the existing room worker. Only DNS can block.
use super::{current, trial};
use crate::runtime::{normal_io, public_address, Udp};
use crate::{
    https::{login::Login, Visit},
    relay::official::{Connection, Region, RegionalJoin},
};
use rusty_enet::Socket;
use std::{
    ffi::CString,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    thread::JoinHandle,
    time::{Duration, Instant},
};

struct Pending {
    visit: Visit,
    serial: u64,
    join: RegionalJoin,
    start: Instant,
    lifetime: Duration,
    armed_at: u64,
}

struct Active {
    visit: Visit,
    serial: u64,
    socket: Udp,
    local: SocketAddrV4,
    start: Instant,
    connection: Connection,
}

#[derive(Default)]
pub(super) struct Worker {
    // Keep a cancelled lookup until it finishes. It has no socket, ticket or code.
    dns: Option<JoinHandle<Option<Ipv4Addr>>>,
    pending: Option<Pending>,
    active: Option<Active>,
}

fn owns(visit: Visit, serial: u64) -> bool {
    current() == Some(visit) && trial::valid(serial) && normal_io()
}

impl Worker {
    pub(super) fn start(
        &mut self,
        login: &Login,
        region: Region,
        code: &str,
    ) -> Result<&'static str, &'static str> {
        if self.pending.is_some() || self.dns.is_some() || self.active.is_some() {
            return Err("Official lobby already active");
        }
        let visit = current().ok_or("Sign in first")?;
        if !login.signed_in() {
            return Err("Sign in first");
        }
        let serial = trial::serial();
        if !owns(visit, serial) {
            return Err("Local Wireless ended");
        }
        let mut nonce = [0; 8];
        // restriction: CODED-RELAY
        crate::entropy::fill(&mut nonce).map_err(|_| "Random source unavailable")?;
        let mut time = skyline::nn::time::PosixTime::default();
        if skyline::nn::time::StandardUserSystemClock::GetCurrentTime(&mut time) != 0 {
            // restriction: CODED-RELAY
            return Err("Clock unavailable");
        }
        // restriction: CODED-RELAY
        let unix = i64::try_from(time.time).map_err(|_| "Clock unavailable")?;
        let start = Instant::now();
        let (join, lifetime) = login
            .regional_join(visit, region, code, nonce, unix)
            .map_err(|_| "Valid lobby ticket required")?;
        self.pending = Some(Pending {
            visit,
            serial,
            join,
            start,
            lifetime,
            armed_at: crate::runtime::dashboard::tick(),
        });
        Ok("Joining private official lobby")
    }

    pub(super) fn admitted_room(&mut self) -> Option<Box<crate::runtime::private::Private>> {
        let a = self.active.as_ref()?;
        if !owns(a.visit, a.serial) || !a.connection.admitted() { return None; }
        let a = self.active.take()?;
        let room = crate::relay::room::Room::official(a.connection);
        Some(crate::runtime::private::Private::with_room(a.socket, room, 39421, a.start))
    }
    pub(super) fn busy(&self) -> bool { self.active.is_some() || self.pending.is_some() }
    pub(super) fn leave(&mut self) {
        self.pending = None;
        if let Some(mut active) = self.active.take() {
            let _ = active.connection.leave(|to, bytes| {
                if owns(active.visit, active.serial) {
                    active.socket.send(to, bytes)?;
                } else if crate::runtime::local_scene::closing_window(active.visit.scene) {
                    // The sole post-release write is the regional type-8 LEAVE
                    // to this socket's admitted (or still pending) endpoint.
                    active.socket.write(to, bytes)?;
                }
                Ok(())
            });
            // Scene loss closes the socket even if its WELCOME or LEAVE was lost.
        }
    }

    pub(super) fn service(&mut self, scratch: &mut [u8]) -> Option<&'static str> {
        if self.pending.as_ref().is_some_and(|p| {
            !owns(p.visit, p.serial) || p.start.elapsed() >= Duration::from_secs(10)
        }) {
            self.pending = None;
            return Some("Regional lookup ended");
        }
        if let Some(p) = &self.pending {
            // As for sign-in, wait for a fresh native Rooms List frame from
            // this selection. Transient rescans can finish on their own.
            if self.dns.is_none() && (crate::runtime::editor::awaiting_admission(p.visit.scene) || crate::runtime::dashboard::list_tick() > p.armed_at) {
                let host = CString::new(p.join.region.endpoint().0).unwrap();
                let (visit, serial) = (p.visit, p.serial);
                match std::thread::Builder::new()
                    .name("ssc-regional-dns".into())
                    .stack_size(32 * 1024)
                    .spawn(move || {
                        owns(visit, serial)
                            .then(|| public_address::resolve(&host))
                            .flatten()
                    }) {
                    Ok(job) => self.dns = Some(job),
                    Err(_) => {
                        self.pending = None;
                        return Some("Regional lookup failed");
                    }
                }
            }
        }
        if self.dns.as_ref().is_some_and(|dns| dns.is_finished()) {
            let ip = self.dns.take()?.join().ok().flatten();
            let p = self.pending.take()?;
            let Some(ip) = ip else {
                return Some("Regional lookup failed");
            };
            let endpoint = SocketAddrV4::new(ip, p.join.region.endpoint().1);
            let open = || -> io::Result<Active> {
                let socket = Udp::open(0, p.visit.scene)?;
                let local = socket.local_endpoint();
                let connection = Connection::new(
                    p.join,
                    endpoint,
                    p.lifetime.as_millis().min(u128::from(u64::MAX)) as u64,
                )?;
                Ok(Active {
                    visit: p.visit,
                    serial: p.serial,
                    start: p.start,
                    socket,
                    local,
                    connection,
                })
            };
            match open() {
                Ok(active) => self.active = Some(active),
                // restriction: CODED-RELAY
                Err(_) => return Some("Regional socket unavailable"),
            }
        }
        let a = self.active.as_mut()?;
        if !owns(a.visit, a.serial) {
            self.leave();
            return Some("Left official lobby");
        }
        let now = a.start.elapsed().as_millis() as u64;
        let before = a.connection.admitted();
        let mut io = || -> Result<(), &'static str> {
            // Limit service per tick so the game can retire the visit promptly.
            for _ in 0..16 {
                let Some((from, n)) = a
                    .socket
                    .read(scratch)
                    .map_err(|_| "Regional receive failed")?
                else {
                    break;
                };
                if let Some(packet) = scratch.get(..n) {
                    a.connection
                        .receive(from, packet, now)
                        // restriction: CODED-RELAY
                        .map_err(|_| "Official lobby refused admission")?;
                }
            }
            a.connection
                .tick(now, a.local, |to, bytes| {
                    if !owns(a.visit, a.serial) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    a.socket.send(to, bytes).map(|_| ())
                })
                .map_err(|_| "Official lobby connection ended")
        };
        if let Err(reason) = io() {
            self.active = None;
            return Some(reason);
        }
        let after = a.connection.admitted();
        (before != after).then_some(if after {
            "Admitted to private official lobby"
        } else {
            "Rejoining private official lobby"
        })
    }
}
