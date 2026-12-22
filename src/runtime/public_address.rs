//! Only the room worker touches the bound UDP socket. The SDK hostname lookup
//! can block, so at most one resolver job runs across all host visits.
use super::{libc, local_scene, Socket, Udp};
use crate::stun;
use std::ffi::CStr;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::NonZeroU64;
use crate::helper::{Helper, Poll};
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
    pub fn new() -> Option<Self> {
        let mut ids = [[0; 12]; 2];
        crate::entropy::fill(ids.as_flattened_mut()).ok()?;
        Some(Self { started: Instant::now(), attempted: None, targets: [None; 2], ids, address: Address::Pending })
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

pub(super) fn resolve(name: &CStr) -> Option<Ipv4Addr> {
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

type Job = (&'static CStr, NonZeroU64, Instant, usize);

fn lookup((name, visit, started, attempt): Job) -> Option<Ipv4Addr> {
    if local_scene::MODE.permits(Some(visit)) && started.elapsed().as_secs() == attempt as u64 { resolve(name) } else { None }
}

/// The lookup that is out (owner epoch, server) and the one helper thread that runs lookups,
/// kept for good: no thread starts or ends per name.
pub(super) struct Resolver(Option<(u32, usize)>, Helper<Job, Option<Ipv4Addr>>);

impl Default for Resolver {
    fn default() -> Self { Self(None, Helper::new("eden-dns", Some(32 * 1024), lookup)) }
}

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
        if let Some((owner, server)) = self.0 {
            let ip = match self.1.take() {
                Poll::Busy => return,
                Poll::Done(ip) => ip,
                Poll::Idle | Poll::Lost => None,
            };
            self.0 = None;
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
        if probe.attempted != Some(attempt) {
            probe.attempted = Some(attempt);
            let (name, _) = SERVERS[attempt];
            if self.1.post((name, socket.1, probe.started, attempt)) { self.0 = Some((epoch, attempt)); }
        }
    }
}
