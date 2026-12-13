//! Only the room worker touches the bound UDP socket. The SDK hostname lookup
//! can block, so at most one resolver job runs across all host visits.
use super::{libc, local_scene, nn, Socket, Udp};
use crate::stun;
use std::ffi::CStr;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const SERVERS: [(&CStr, u16); 2] = [(c"stun.cloudflare.com", 3478), (c"stun.l.google.com", 19302)];

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Address { Pending, Found(Ipv4Addr), Unavailable }

pub(super) struct Probe {
    started: Instant,
    attempted: Option<usize>,
    targets: [Option<SocketAddrV4>; 2],
    ids: [[u8; 12]; 2],
    pub address: Address,
}

impl Probe {
    pub fn new() -> Self {
        let mut ids = [[0; 12]; 2];
        unsafe { nn::os::GenerateRandomBytes(ids.as_mut_ptr().cast(), std::mem::size_of_val(&ids) as u64); }
        Self { started: Instant::now(), attempted: None, targets: [None; 2], ids, address: Address::Pending }
    }

    pub fn receive(&mut self, from: SocketAddrV4, bytes: &[u8]) -> bool {
        let Some(server) = self.targets.iter().position(|target| *target == Some(from)) else { return false };
        if self.address == Address::Pending && self.started.elapsed() < Duration::from_secs(2) {
            if let Some(endpoint) = stun::mapped(bytes, &self.ids[server]) {
                self.address = Address::Found(*endpoint.ip());
            }
        }
        true
    }
}

fn resolve(name: &'static CStr) -> Option<Ipv4Addr> {
    unsafe {
        let mut hints: libc::addrinfo = std::mem::zeroed();
        hints.ai_family = libc::AF_INET;
        hints.ai_socktype = libc::SOCK_DGRAM;
        let mut result = std::ptr::null_mut();
        if libc::getaddrinfo(name.as_ptr().cast(), std::ptr::null(), &hints, &mut result) != 0 || result.is_null() {
            return None;
        }
        let entry = &*result;
        let ip = if entry.ai_family == libc::AF_INET && !entry.ai_addr.is_null()
            && entry.ai_addrlen as usize >= std::mem::size_of::<libc::sockaddr_in>() {
            Some(Ipv4Addr::from((*entry.ai_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr.to_ne_bytes()))
        } else { None };
        libc::freeaddrinfo(result);
        ip
    }
}

#[derive(Default)]
pub(super) struct Resolver(Option<(u32, usize, JoinHandle<Option<Ipv4Addr>>)>);

impl Resolver {
    pub fn service(&mut self, socket: &mut Udp, epoch: u32, alone: bool) {
        let Some(probe) = &mut socket.3 else { return };
        if probe.address != Address::Pending { return; }
        let elapsed = probe.started.elapsed().as_secs();
        if elapsed >= 2 || !alone || !local_scene::MODE.permits(Some(socket.1)) {
            probe.address = Address::Unavailable;
            return;
        }
        let attempt = elapsed as usize;
        if self.0.as_ref().is_some_and(|(_, _, job)| job.is_finished()) {
            let (owner, server, job) = self.0.take().unwrap();
            let ip = job.join().ok().flatten();
            if owner == epoch && server == attempt {
                if let Some(ip) = ip {
                    let target = SocketAddrV4::new(ip, SERVERS[server].1);
                    probe.targets[server] = Some(target);
                    let bytes = stun::request(&probe.ids[server]);
                    let _ = socket.send(target, &bytes);
                    return;
                }
            }
        }
        if self.0.is_none() && probe.attempted != Some(attempt) {
            probe.attempted = Some(attempt);
            let (name, _) = SERVERS[attempt];
            let visit = socket.1;
            let started = probe.started;
            if let Ok(job) = std::thread::Builder::new().name("eden-dns".into()).spawn(move || {
                if local_scene::MODE.permits(Some(visit)) && started.elapsed().as_secs() == attempt as u64 {
                    resolve(name)
                } else { None }
            }) {
                self.0 = Some((epoch, attempt, job));
            }
        }
    }
}
