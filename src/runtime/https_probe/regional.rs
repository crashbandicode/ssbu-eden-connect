//! Official admission runs on the existing room worker. Only DNS can block.
use super::{current, trial};
use crate::runtime::{normal_io, public_address, BoundUdp, Udp};
use crate::{
    https::{login::Login, Visit},
    net_state::AutoRegion,
    relay::{
        official::{native_probe_io, Choice, Connection, Region, RegionalJoin},
        quickplay::RegionalInstall,
    },
    runtime::quickplay::tcp_boundary::Relay,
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
    /// With Auto, the region's place in `Region::ALL`.
    auto: Option<AutoRegion>,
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
    native: Option<Native>,
}

struct Native {
    game: Visit,
    identity: RegionalInstall,
    deadline: Instant,
}

struct Active {
    visit: Visit,
    serial: u64,
    socket: Udp,
    start: Instant,
    lease: crate::runtime::regional_lease::Lease,
    admitted: Option<Connection>,
}

#[derive(Default)]
pub(super) struct Worker {
    // Keep a cancelled lookup until it finishes. It has no socket, ticket or code.
    dns: Option<JoinHandle<Result<Selection, &'static str>>>,
    pending: Option<Pending>,
    active: Option<Active>,
    prepared: Option<Relay>,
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
        let v3 = crate::runtime::v3_lobby::enabled();
        self.begin(login, choice, Some(code), v3, None)?;
        Ok("Joining private official lobby")
    }

    pub(super) fn start_native(
        &mut self, login: &Login, choice: Choice, code: Option<&str>, game: Visit, identity: RegionalInstall,
        access_deadline: Instant,
    ) -> Result<(), &'static str> {
        self.begin(login, choice, code, false, Some(Native { game, identity, deadline: access_deadline }))
    }

    fn begin(
        &mut self,
        login: &Login,
        choice: Choice,
        room_code: Option<&str>,
        v3: bool,
        mut native: Option<Native>,
    ) -> Result<(), &'static str> {
        if !self.idle() {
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
        crate::net_state::TAPS.region_setting(choice);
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
        let partition = match room_code {
            Some(code) => crate::relay::official::partition(code, v3)?,
            None => None,
        };
        let (join, lifetime) = login
            .regional_join(visit, region, partition, nonce, unix)
            .map_err(|_| "Valid lobby ticket required")?;
        if let Some(native) = &mut native {
            native.deadline = native.deadline.min(start + lifetime.saturating_sub(Duration::from_secs(1)));
        }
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
            native,
        });
        Ok(())
    }

    pub(super) fn admitted_room(&mut self) -> Option<Box<crate::runtime::private::Private>> {
        let a = self.active.as_ref()?;
        if !owns(a.visit, a.serial) || a.admitted.is_none() || !a.lease.live() { return None; }
        let a = self.active.take()?;
        let room = crate::relay::room::Room::official(a.admitted?);
        let mut room = crate::runtime::private::Private::with_room(a.socket, room, 39421, a.start);
        room.lease = Some(a.lease);
        Some(room)
    }
    pub(super) fn take_native(&mut self) -> Option<Relay> {
        self.prepared.take()
    }

    pub(super) fn busy(&self) -> bool {
        self.active.is_some() || self.pending.is_some() || self.prepared.is_some()
    }

    pub(super) fn idle(&self) -> bool { !self.busy() && self.dns.is_none() }
    pub(super) fn leave(&mut self) {
        self.pending = None;
        self.prepared = None;
        self.active.take(); // Lease::drop revokes, sends the terminal notice and joins.
    }

    pub(super) fn service(&mut self) -> Option<&'static str> {
        if self.pending.as_ref().is_some_and(|p| {
            !owns(p.visit, p.serial)
                || p.native.as_ref().is_some_and(|native| Instant::now() >= native.deadline)
                || (!p.inventory.load(std::sync::atomic::Ordering::Acquire) && p.start.elapsed() >= Duration::from_secs(10))
        }) {
            self.pending = None;
            return Some("Regional lookup ended");
        }
        if let Some(p) = &self.pending {
            // As for sign-in, wait for a fresh native Rooms List frame from
            // this selection. Transient rescans can finish on their own.
            if self.dns.is_none() && (p.native.is_some() || crate::runtime::editor::awaiting_admission(p.visit.scene) || crate::runtime::dashboard::list_tick() > p.armed_at) {
                let choice = p.choice;
                let deadline = p.start + Duration::from_secs(9);
                let deadline = p.native.as_ref().map_or(deadline, |native| deadline.min(native.deadline));
                let game = p.native.as_ref().map(|native| native.game);
                let (visit, serial) = (p.visit, p.serial);
                let inventory=p.inventory.clone();
                match std::thread::Builder::new()
                    .name("ssc-regional-dns".into())
                    .stack_size(32 * 1024)
                    .spawn(move || {
                        let (region,ip,answered) = select(choice, visit, game, serial, deadline).ok_or("Regional lookup failed")?;
                        if !owns(visit,serial) { return Err("Local Wireless ended"); }
                        let auto = answered.and(Region::ALL.iter().position(|r| *r == region)).and_then(AutoRegion::new);
                        if let (Some(auto), Some(answered)) = (auto, answered) {
                            crate::runtime::event(&format!("net region auto={} answered={answered}", auto.class()));
                        }
                        inventory.store(true,std::sync::atomic::Ordering::Release);
                        let start = Instant::now();
                        let before = crate::runtime::heap::reading().1;
                        let mods = crate::compatibility::active_mod_vector().map_err(|_| "Mod inventory unavailable")?; // restriction: CODED-RELAY
                        let peak = crate::runtime::heap::reading().1;
                        crate::runtime::event(&format!("mod_inventory rows={} elapsed_ms={} heap_peak_before={} heap_peak_after={}", mods[0],start.elapsed().as_millis(),before,peak));
                        Ok(Selection { region, ip, auto, mods })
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
            let Selection {region:chosen, ip, auto, mods} = match selected {
                Ok(value) => value,
                Err(message) => return Some(message),
            };
            if !owns(p.visit,p.serial) {return Some("Local Wireless ended");}
            if p.join.set_mod_vector(&mods).is_err() {return Some("Mod inventory unavailable");} // restriction: CODED-RELAY
            p.join.region = chosen;
            // A region picked by hand has no choice to show.
            crate::net_state::TAPS.auto_region(auto);
            let endpoint = SocketAddrV4::new(ip, chosen.endpoint().1);
            if let Some(native) = p.native {
                match Relay::regional(native.game, p.join, endpoint, native.deadline, native.identity) {
                    Ok(relay) => {
                        self.prepared = Some(relay);
                        return Some("OpenSmash ready");
                    }
                    Err(_) => return Some("Regional preparation failed"),
                }
            }
            let open = || -> io::Result<Active> {
                let socket = Udp::open(0, p.visit.scene)?;
                let local = socket.local_endpoint();
                let connection = Connection::new(
                    p.join,
                    endpoint,
                    p.lifetime.as_millis().min(u128::from(u64::MAX)) as u64,
                )?;
                let connection = if p.v3 { connection.with_v3() } else { connection };
                let lease = crate::runtime::regional_lease::Lease::start(p.visit, p.serial,
                    p.start, socket.0.clone(), local, connection)?;
                Ok(Active { visit: p.visit, serial: p.serial, start: p.start, socket,
                    lease, admitted: None })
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
        // A staged WELCOME can expire before prepare_region takes the room.
        match a.lease.admission() {
            Ok(Some(connection)) => {
                a.admitted = Some(connection);
                Some("Admitted to private official lobby")
            }
            Ok(None) => None,
            Err(reason) => { self.active = None; Some(reason) }
        }
    }
}

enum ProbeSocket {
    Rooms(Udp),
    Native(BoundUdp),
}

/// The region, its address and, with Auto, how many of the lobbies answered a ping.
fn select(choice: Choice, visit: Visit, game: Option<Visit>, serial: u64, deadline: Instant) -> Option<(Region, Ipv4Addr, Option<usize>)> {
    let live = || {
        owns(visit, serial)
            && Instant::now() < deadline
            && game.is_none_or(|game| {
                crate::runtime::quickplay::regional_game_visit(game.admission.get() as u32) == Some(game)
            })
    };
    let bound = crate::runtime::quickplay::park::account_owner(visit).ok()?;
    if bound.is_some() != game.is_some() { return None; }
    let probe_owner = || live().then_some(visit);
    let resolve = |region: Region| {
        if !live() { return None; }
        let _permit = bound.map(crate::runtime::quickplay::park::permit).transpose().ok()?;
        public_address::resolve(&CString::new(region.endpoint().0).ok()?)
    };
    if let Choice::Fixed(region) = choice { return Some((region, resolve(region)?, None)); }
    let ips = Region::ALL.map(resolve);
    let mut samples = [[None; 3]; 3];
    let mut nonces = [0; 72];
    crate::entropy::fill(&mut nonces).ok()?;
    if !live() { return None; }
    let mut socket = if let Some(owner) = bound {
        ProbeSocket::Native(native_probe_io(visit, probe_owner(), || BoundUdp::bind_private(0, owner)).ok()?)
    } else {
        ProbeSocket::Rooms(Udp::open(0, visit.scene).ok()?)
    };
    for round in 0..3 {
        let mut sent = [None; 3];
        for (i, addr) in ips.iter().enumerate() {
            let Some(ip) = addr else { continue };
            if !live() { return None; }
            let offset = 8 * (3 * round + i);
            let nonce = nonces[offset..offset+8].try_into().ok()?;
            let to = SocketAddrV4::new(*ip, Region::ALL[i].endpoint().1);
            let start = Instant::now();
            let packet = Region::probe(nonce);
            let sent_bytes = match &mut socket {
                ProbeSocket::Rooms(sock) => sock.send(to, &packet),
                ProbeSocket::Native(sock) => native_probe_io(visit, probe_owner(), || sock.write_unlogged(to, &packet)),
            };
            if sent_bytes.ok() == Some(116) {
                sent[i] = Some((to, nonce, start));
            }
        }
        let now = Instant::now();
        let until = now + deadline.saturating_duration_since(now) / (3-round) as u32;
        while sent.iter().any(Option::is_some) && Instant::now() < until && live() {
            let mut buf = [0; 78];
            let received = match &mut socket {
                ProbeSocket::Rooms(sock) => sock.read(&mut buf),
                ProbeSocket::Native(sock) => native_probe_io(visit, probe_owner(), || sock.read_unlogged(&mut buf)),
            };
            if let Some((from, len)) = received.ok()? {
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
    let answered = samples.iter().filter(|row| row.iter().any(Option::is_some)).count();
    Region::ALL.iter().position(|r| *r == region).and_then(|i| Some((region, ips[i]?, Some(answered))))
}
