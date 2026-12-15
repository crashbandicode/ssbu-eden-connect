//! The developer visit is selected from SSC on Main. Ordinary Online never arms it.
mod account;
mod retail_tcp;
pub(super) mod retail_udp;
mod tcp_boundary;

use super::{editor, local_scene, BoundUdp};
use crate::{
    https::Visit,
    relay::{
        name,
        quickplay::{developer, OnlineMode, GAME_SERVICE},
    },
};
use std::{
    fs::File,
    io,
    net::SocketAddrV4,
    num::{NonZeroU32, NonZeroU64},
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    sync::OnceLock,
    time::{Duration, Instant},
};

static VISIBLE: AtomicBool = AtomicBool::new(false);
static SELECTED: AtomicU32 = AtomicU32::new(0);

// NATIVE is set only by a second, explicit A on the admitted private seat.
// Keep its ownership on transport loss until leaving the native Online sequence.
pub(super) static FIXTURE_BOOT: AtomicBool = AtomicBool::new(false);
static NATIVE: AtomicU32 = AtomicU32::new(0);
static READY: AtomicU32 = AtomicU32::new(0);
static HOOKS: OnceLock<bool> = OnceLock::new();

fn visit(generation: u32) -> Option<Visit> {
    let id = NonZeroU64::new(u64::from(generation))?;
    Some(Visit { scene: id, admission: id })
}

fn native_scope() -> account::Scope {
    let generation = NATIVE.load(Ordering::Acquire);
    let Some(visit) = visit(generation) else {
        return if FIXTURE_BOOT.load(Ordering::Acquire) { account::Scope::Closed } else { account::Scope::Stock };
    };
    if SELECTED.load(Ordering::Acquire) == generation && READY.load(Ordering::Acquire) == generation {
        account::Scope::Internal(visit)
    } else {
        account::Scope::Closed
    }
}

pub(super) fn take_native() -> bool {
    let generation = editor::form_generation();
    generation != 0 && local_scene::main_menu()
        && SELECTED.load(Ordering::Acquire) == generation
        && READY.load(Ordering::Acquire) == generation
        && NATIVE.compare_exchange(0, generation, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

pub(super) fn native_ready() -> bool {
    let generation = editor::form_generation();
    generation != 0 && READY.load(Ordering::Acquire) == generation
}

pub(super) fn main_transition(sequence: u32) {
    if NATIVE.load(Ordering::Acquire) == 0 || sequence >> 24 != 7 {
        NATIVE.store(0, Ordering::Release);
        revoke();
    }
}

pub(super) fn install() {
    if !super::entry_exists(developer::SETTINGS).unwrap_or(false) { return; }
    let exclusive = File::open(developer::SETTINGS.to_str().unwrap()).ok()
        .and_then(|mut file| crate::https::Scratch::read_limited(&mut file, 4097).ok())
        .is_some_and(|config| config.bytes().len() <= 4096 &&
            crate::https::json::field(config.bytes(), "fixture_boot").ok().flatten() == Some("true"));
    FIXTURE_BOOT.store(exclusive, Ordering::Release);
    let ready = *HOOKS.get_or_init(|| {
        account::install() && retail_tcp::install()
            && (!exclusive || (retail_udp::install() && super::game::install().is_ok()))
    });
    if exclusive && !ready {
        // The opted-in isolated profile cannot continue into retail's boot login.
        // restriction: INTERNAL-ONLINE
        super::event("Internal fixture startup stopped: account or socket hooks unavailable");
        std::process::exit(1);
    }
}

pub(super) fn visible() -> bool {
    VISIBLE.load(Ordering::Acquire)
}
pub(super) fn show_if_configured() {
    VISIBLE.store(
        super::entry_exists(developer::SETTINGS).unwrap_or(false),
        Ordering::Release,
    );
}
pub(super) fn select() -> bool {
    let generation = editor::form_generation();
    if generation == 0 || !visible() || !local_scene::main_menu() {
        return false;
    }
    SELECTED.store(generation, Ordering::Release);
    if editor::request(editor::Action::InternalOnline) {
        return true;
    }
    revoke();
    false
}
pub(super) fn revoke() {
    if NATIVE.load(Ordering::Acquire) == 0 {
        SELECTED.store(0, Ordering::Release);
        READY.store(0, Ordering::Release);
    }
}

fn mode(generation: u32) -> OnlineMode {
    let native = NATIVE.load(Ordering::Acquire);
    let on_form = editor::form_generation() == generation && local_scene::main_menu();
    if generation != 0 && SELECTED.load(Ordering::Acquire) == generation
        && (native == generation || (native == 0 && on_form))
    {
        return OnlineMode::Internal(visit(generation).unwrap());
    }
    OnlineMode::Closed
}

pub(super) struct Entry {
    generation: u32,
    start: Instant,
    socket: BoundUdp,
    local: SocketAddrV4,
    forward: Option<tcp_boundary::TcpForward>,
    udp: Option<retail_udp::Forward>,
    relay: tcp_boundary::Relay,
    admitted: bool,
}

impl Entry {
    pub(super) fn open(generation: u32) -> io::Result<Self> {
        let mut nonce = [0; 8];
        crate::entropy::fill(&mut nonce)?;
        let relay = developer::select(
            || mode(generation),
            || File::open(developer::SETTINGS.to_str().unwrap()),
            nonce,
            name("Smash Switch Connect"),
        )?;
        if !matches!(mode(generation), OnlineMode::Internal(_)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let socket = BoundUdp::bind_socket(0)?;
        let local = socket.local_endpoint();
        Ok(Self {
            generation,
            start: Instant::now(),
            socket,
            local,
            relay,
            forward: None,
            udp: None,
            admitted: false,
        })
    }

    pub(super) fn service(&mut self, scratch: &mut [u8]) -> io::Result<Option<&'static str>> {
        let generation = self.generation;
        let current = || mode(generation);
        let elapsed = self.start.elapsed();
        let ms = elapsed.as_millis() as u64;
        if !matches!(current(), OnlineMode::Internal(_)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if !self.admitted && elapsed >= Duration::from_secs(10) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        for _ in 0..16 {
            let Some((source, n)) = self.socket.read(scratch)? else {
                break;
            };
            if let Some(packet) = scratch.get(..n) {
                if let Some(forward) = &mut self.udp {
                    if let Some((route, bytes)) = self.relay.receive_datagram(current(), ms, source, packet) {
                        forward.deliver(route, bytes);
                        continue;
                    }
                }
                self.relay.receive(current(), ms, source, packet)?;
            }
        }
        self.relay.tick(current(), ms, self.local, |to, packet| {
            if !matches!(current(), OnlineMode::Internal(_)) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            match self.socket.write(to, packet)? {
                0 => Ok(()), // Nonblocking UDP; the next normal JOIN or heartbeat retries.
                n if n == packet.len() => Ok(()),
                _ => Err(io::ErrorKind::WriteZero.into()),
            }
        })?;
        let confirmed = self.relay.confirmed(current(), ms)?;
        if confirmed && !self.admitted {
            self.admitted = true;
            // This marker is inside the manufactured title save mounted by the game.
            // Merely copying the developer pointer to a regular profile cannot arm Online.
            if !FIXTURE_BOOT.load(Ordering::Acquire) || !super::entry_exists(c"save:/ssc-internal-fixture")? {
                return Ok(Some("Internal relay admitted; use fixture save"));
            }
            if HOOKS.get() != Some(&true) {
                // restriction: INTERNAL-ONLINE
                return Ok(Some("Internal relay admitted; native hooks unavailable"));
            }
            let OnlineMode::Internal(visit) = current() else { return Err(io::ErrorKind::Interrupted.into()) };
            if account::publish(&mut self.relay, visit, ms).is_err() {
                return Ok(Some("Internal relay admitted; check fixture identity"));
            }
            self.forward = Some(tcp_boundary::TcpForward::bind(NonZeroU32::new(generation).unwrap(), current(), GAME_SERVICE)?);
            let address = self.relay.confirmed_address(current(), ms)?
                .ok_or(io::ErrorKind::NotConnected)?;
            self.udp = Some(retail_udp::Forward::bind(visit, address)?);
            READY.store(generation, Ordering::Release);
            return Ok(Some("Enter internal Online"));
        }
        if let Some(forward) = &mut self.forward {
            forward.service(&mut self.relay, || (current(), self.start.elapsed().as_millis() as u64))?;
        }
        if let Some(forward) = &mut self.udp {
            let now = self.start.elapsed().as_millis() as u64;
            forward.service(&mut self.relay, now, scratch, |to, packet| {
                if !matches!(native_scope(), account::Scope::Internal(visit) if current() == OnlineMode::Internal(visit)) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                match self.socket.write(to, packet)? {
                    0 => Ok(()),
                    n if n == packet.len() => Ok(()),
                    _ => Err(io::ErrorKind::WriteZero.into()),
                }
            })?;
        }
        Ok(None)
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        let _ = READY.compare_exchange(self.generation, 0, Ordering::AcqRel, Ordering::Acquire);
        let _ = SELECTED.compare_exchange(self.generation, 0, Ordering::AcqRel, Ordering::Acquire);
        if let Some(visit) = visit(self.generation) { account::withdraw(visit); }
    }
}
