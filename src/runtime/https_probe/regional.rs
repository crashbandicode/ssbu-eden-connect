//! Official admission runs on the existing room worker. Only DNS can block.
use super::{current, trial};
use crate::runtime::{normal_io, public_address, Udp};
use crate::{
    https::{login::Login, Visit},
    relay::official::{Choice, Connection, Region, RegionalJoin},
};
use rusty_enet::Socket;
use std::{
    ffi::CString,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    thread::JoinHandle,
    time::{Duration, Instant},
};

struct Selection {
    region: Region,
    ip: Ipv4Addr,
    mods: Vec<u8>,
}
struct Pending {
    visit: Visit,
    serial: u64,
    join: RegionalJoin,
    choice: Choice,
    v3: bool,
    start: Instant,
    lifetime: Duration,
    armed_at: u64,
    inventory: std::sync::Arc<std::sync::atomic::AtomicBool>,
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
    dns: Option<JoinHandle<Result<Selection, &'static str>>>,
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
        choice: Choice,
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
        // The ticket stays on this worker. Region selection receives only a public
        // probe nonce. All three official hosts use the same JOIN body.
        let region = match choice { Choice::Fixed(region) => region, Choice::Auto => Region::Europe };
        let v3 = crate::runtime::v3_lobby::enabled();
        let partition = if v3 && code.is_empty() { None } else { Some(code) };
        let (join, lifetime) = login
            .regional_join(visit, region, partition, nonce, unix)
            .map_err(|_| "Valid lobby ticket required")?;
        self.pending = Some(Pending {
            visit,
            serial,
            join,
            choice,
            v3,
            start,
            lifetime,
            armed_at: crate::runtime::dashboard::tick(),
            inventory: Default::default(),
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
            !owns(p.visit, p.serial) || (!p.inventory.load(std::sync::atomic::Ordering::Acquire) && p.start.elapsed() >= Duration::from_secs(10))
        }) {
            self.pending = None;
            return Some("Regional lookup ended");
        }
        if let Some(p) = &self.pending {
            // As for sign-in, wait for a fresh native Rooms List frame from
            // this selection. Transient rescans can finish on their own.
            if self.dns.is_none() && (crate::runtime::editor::awaiting_admission(p.visit.scene) || crate::runtime::dashboard::list_tick() > p.armed_at) {
                let choice = p.choice;
                let deadline = p.start + Duration::from_secs(9);
                let (visit, serial) = (p.visit, p.serial);
                let inventory=p.inventory.clone();
                match std::thread::Builder::new()
                    .name("ssc-regional-dns".into())
                    .stack_size(32 * 1024)
                    .spawn(move || {
                        let (region,ip) = select(choice, visit, serial, deadline).ok_or("Regional lookup failed")?;
                        if !owns(visit,serial) { return Err("Local Wireless ended"); }
                        inventory.store(true,std::sync::atomic::Ordering::Release);
                        let start = Instant::now();
                        let before = crate::runtime::heap::reading().1;
                        let mods = crate::compatibility::active_mod_vector().map_err(|_| "Mod inventory unavailable")?; // restriction: CODED-RELAY
                        let peak = crate::runtime::heap::reading().1;
                        crate::runtime::event(&format!("mod_inventory rows={} elapsed_ms={} heap_peak_before={} heap_peak_after={}", mods[0],start.elapsed().as_millis(),before,peak));
                        Ok(Selection { region, ip, mods })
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
            let selected = self.dns.take()?.join().unwrap_or(Err("Regional lookup failed"));
            let mut p = self.pending.take()?;
            let Selection {region:chosen, ip, mods} = match selected {
                Ok(value) => value,
                Err(message) => return Some(message),
            };
            if !owns(p.visit,p.serial) {return Some("Local Wireless ended");}
            if p.join.set_mod_vector(&mods).is_err() {return Some("Mod inventory unavailable");} // restriction: CODED-RELAY
            p.join.region = chosen;
            let endpoint = SocketAddrV4::new(ip, chosen.endpoint().1);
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
                    connection: if p.v3 {connection.with_v3()} else {connection},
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
                        .map_err(|reason| crate::relay::official::refusal_message(reason, "Official lobby refused admission"))?;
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

fn select(choice: Choice, visit: Visit, serial: u64, deadline: Instant) -> Option<(Region, Ipv4Addr)> {
    let live = || owns(visit, serial) && Instant::now() < deadline;
    let resolve = |region: Region| {
        if !live() { return None; }
        public_address::resolve(&CString::new(region.endpoint().0).ok()?)
    };
    if let Choice::Fixed(region) = choice { return Some((region, resolve(region)?)); }
    let ips = Region::ALL.map(resolve);
    let mut samples = [[None; 3]; 3];
    let mut nonces = [0; 72];
    crate::entropy::fill(&mut nonces).ok()?;
    if !live() { return None; }
    let mut socket = Udp::open(0, visit.scene).ok()?;
    for round in 0..3 {
        let mut sent = [None; 3];
        for (i, addr) in ips.iter().enumerate() {
            let Some(ip) = addr else { continue };
            if !live() { return None; }
            let offset = 8 * (3 * round + i);
            let nonce = nonces[offset..offset+8].try_into().ok()?;
            let to = SocketAddrV4::new(*ip, Region::ALL[i].endpoint().1);
            let start = Instant::now();
            if socket.send(to, &Region::probe(nonce)).ok() == Some(116) {
                sent[i] = Some((to, nonce, start));
            }
        }
        let now = Instant::now();
        let until = now + deadline.saturating_duration_since(now) / (3-round) as u32;
        while sent.iter().any(Option::is_some) && Instant::now() < until && live() {
            let mut buf = [0; 78];
            if let Some((from, len)) = socket.read(&mut buf).ok()? {
                if let Some(packet) = buf.get(..len) {
                    for (i, sample) in sent.iter_mut().enumerate() {
                        if let Some((to, nonce, at)) = *sample {
                            if Region::probe_reply(to, from, nonce, packet) {
                                samples[i][round] = Some(at.elapsed().as_millis().min(65535) as u16);
                                *sample = None;
                            }
                        }
                    }
                }
            } else { std::thread::sleep(Duration::from_millis(2)); }
        }
    }
    let region = Region::auto(samples, None);
    Region::ALL.iter().position(|r| *r == region).and_then(|i| Some((region, ips[i]?)))
}
