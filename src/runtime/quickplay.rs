//! The developer visit is selected from SSC on Main. Ordinary Online never arms it.
use super::{editor, local_scene, BoundUdp};
use crate::{
    https::Visit,
    relay::{
        name,
        quickplay::{developer, NativeRelay, OnlineMode},
    },
};
use std::{
    fs::File,
    io,
    net::{SocketAddrV4, TcpStream},
    num::NonZeroU64,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::{Duration, Instant},
};

static VISIBLE: AtomicBool = AtomicBool::new(false);
static SELECTED: AtomicU32 = AtomicU32::new(0);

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
    SELECTED.store(0, Ordering::Release);
}

fn mode(generation: u32) -> OnlineMode {
    if generation != 0
        && SELECTED.load(Ordering::Acquire) == generation
        && editor::form_generation() == generation
        && local_scene::main_menu()
    {
        let scene = NonZeroU64::new(u64::from(generation)).unwrap();
        OnlineMode::Internal(Visit {
            scene,
            admission: scene,
        })
    } else {
        OnlineMode::Closed
    }
}

pub(super) struct Entry {
    generation: u32,
    start: Instant,
    socket: BoundUdp,
    local: SocketAddrV4,
    relay: NativeRelay<TcpStream>,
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
            admitted: false,
        })
    }

    pub(super) fn service(&mut self, scratch: &mut [u8]) -> io::Result<Option<&'static str>> {
        let current = || mode(self.generation);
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
            return Ok(Some("Internal relay admitted"));
        }
        Ok(None)
    }
}
