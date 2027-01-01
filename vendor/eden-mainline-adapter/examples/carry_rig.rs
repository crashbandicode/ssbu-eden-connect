//! A room by code with somebody who carries: a seated member or a volunteer, each a process with a real UDP socket, for
//! the finding rig (network namespaces). It prints step times as JSON lines, never an address or a code.
//!
//! carry_rig volunteer --seed A:P ...
//! carry_rig host   --code FILE --link PATH --seed A:P ... [--wait MS]
//! carry_rig member --code FILE --link PATH --seed A:P ... [--wait MS]
//! carry_rig guest  --code FILE --seed A:P ... [--member IP] [--volunteer IP] [--wait MS]
//! Every role takes --port N, member and guest --host-first MS,HOPS.
//!
//! The room connection between the host and its member is a pair of Unix sockets at PATH: it loses nothing and takes no
//! time. In a product it is the room's own connection.
#[cfg(unix)]
mod rig {
    use eden_mainline_adapter::secure::member_control::{MemberControl, Roster};
    use eden_mainline_adapter::secure::relay::RelayForwarder;
    use eden_mainline_adapter::secure::{
        Availability, CodeDisplay, RoomCode, SeatId, SecureRendezvous, Side, TransferPolicy, VolunteerActivity, ADMISSION_WIRE_MAX,
    };
    use eden_mainline_adapter::{AsidePorts, DatagramSocket, IngressQueue, Rendezvous};
    use std::io::{self, ErrorKind, Read};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
    use std::os::unix::net::UnixDatagram;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const CHALLENGE: [u8; 16] = [7; 16];
    const FIELDS: &[u8] = b"carry rig";
    const CONTROL: usize = 2_048;

    #[derive(Clone, Debug)]
    struct Udp(Arc<UdpSocket>, Arc<Mutex<AsidePorts>>);

    impl Udp {
        fn open(port: u16) -> io::Result<Self> {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?;
            socket.set_nonblocking(true)?;
            Ok(Self(Arc::new(socket), Arc::default()))
        }
        fn send(&self, to: SocketAddrV4, bytes: &[u8]) -> bool { self.0.send_to(bytes, to).is_ok() }
    }

    impl DatagramSocket for Udp {
        fn local_addr(&self) -> io::Result<SocketAddrV4> {
            match self.0.local_addr()? { SocketAddr::V4(at) => Ok(at), _ => Err(ErrorKind::InvalidInput.into()) }
        }
        fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> { self.0.send_to(bytes, to).map(|_| ()) }
        fn send_short(&mut self, bytes: &[u8], to: SocketAddrV4, hops: u32) -> io::Result<()> {
            self.0.set_ttl(hops)?;
            let sent = self.0.send_to(bytes, to).map(|_| ());
            self.0.set_ttl(64)?;
            sent
        }
        fn can_send_short(&mut self, _: u32) -> bool { true }
        fn send_aside(&mut self, bytes: &[u8], to: SocketAddrV4, hops: Option<u32>) -> io::Result<()> { self.1.lock().unwrap().send(Ipv4Addr::UNSPECIFIED, bytes, to, hops) }
        fn recv_aside(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> { self.1.lock().unwrap().recv(bytes) }
        fn close_aside(&mut self) { self.1.lock().unwrap().close(); }
        fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
            match self.0.recv_from(bytes) {
                Ok((n, SocketAddr::V4(from))) => Ok(Some((from, n))),
                Ok(_) => Ok(None),
                Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(None),
                Err(error) => Err(error),
            }
        }
    }

    fn entropy(out: &mut [u8]) -> io::Result<()> { std::fs::File::open("/dev/urandom")?.read_exact(out) }

    fn utc() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() }

    fn link(own: String) -> io::Result<UnixDatagram> {
        let _ = std::fs::remove_file(&own);
        let socket = UnixDatagram::bind(own)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }

    fn admit(room: &mut SecureRendezvous) {
        room.enable_room_routing();
        room.enable_creator_links(true);
        room.enable_member_admission(true);
        room.enable_volunteer_admission(true);
    }

    /// As a plugin with that setting on does it, until it is killed.
    fn volunteer(args: &Args) -> io::Result<()> {
        let (since, mut fill) = (Instant::now(), entropy);
        let udp = Udp::open(args.port)?;
        let mut worker = SecureRendezvous::new_volunteer(Rendezvous::new(udp, &args.seeds)?, utc(), 0, &mut fill)?;
        worker.enable_member_admission(true);
        worker.enable_volunteer_admission(true);
        loop {
            let now = since.elapsed().as_millis() as u64;
            worker.tick(utc(), now, &mut fill)?;
            let activity = VolunteerActivity { opted_in: true, allow_new: true, reclaim: false, refresh: now % 20_000 < 20 };
            worker.volunteer_service(now, activity, &mut fill)?;
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[derive(Default)]
    struct Args { code: String, link: String, port: u16, seeds: Vec<SocketAddrV4>, wait: u64, member: Option<Ipv4Addr>, volunteer: Option<Ipv4Addr>, first: Option<(u64, u32)> }

    /// The host: shows the code, seats the member, nominates it and answers its flights. Newcomers may be carried or direct.
    fn host(args: &Args) -> io::Result<()> {
        let (since, mut fill, mut code) = (Instant::now(), entropy, [0u8; 8]);
        entropy(&mut code)?;
        for byte in &mut code { *byte = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"[usize::from(*byte & 31)]; }
        let (own, peer) = (link(format!("{}.h", args.link))?, format!("{}.m", args.link));
        let dht = Rendezvous::new(Udp::open(args.port)?, &args.seeds)?;
        let policy = (4, TransferPolicy::PrivateVoluntary);
        let mut room = SecureRendezvous::new_host_with_policy(dht, policy, RoomCode::parse(code)?, None, utc(), 0, &mut fill)?;
        admit(&mut room);
        let (mut shown, mut seat): (bool, Option<(SeatId, Box<MemberControl>)>) = (false, None);
        let (mut waiting, mut proof): (_, Option<[u8; 32]>) = (None, None);
        loop {
            let now = since.elapsed().as_millis() as u64;
            if now >= args.wait { return Ok(()); }
            room.tick(utc(), now, &mut fill)?;
            if let (false, CodeDisplay::Current { code, .. }) = (shown, room.code_display()) {
                std::fs::write(format!("{}.new", args.code), code)?;
                std::fs::rename(format!("{}.new", args.code), &args.code)?;
                shown = true;
                println!("{{\"ev\":\"shown\",\"ms\":{now}}}");
            }
            let _ = room.take_handoff();
            if waiting.is_none() && seat.is_none() { waiting = room.next_attachment(); }
            let mut wire = [0; CONTROL];
            while let Ok(n) = own.recv(&mut wire) {
                let Some((&kind, body)) = wire[..n].split_first() else { continue };
                if kind == b'P' {
                    proof = body.try_into().ok();
                } else if let (b'C', Some((id, control))) = (kind, &mut seat) {
                    room.admission_control((*id, control), body, (utc(), now), &mut fill, |wire| say(&own, &peer, wire))?;
                }
            }
            // The member's proof can be here before the host has finished its side.
            if let (Some(given), Some(at)) = (proof, &waiting) {
                if room.verify_attach(at.seat, at.peer, now, &CHALLENGE, FIELDS, &given) && room.attached(at.seat, now) {
                    let mut control = room.take_seat_control(at.seat, now).expect("the seat's control");
                    let (creator, mut ids) = ([1; 16], [[0; 16]; 8]);
                    (ids[0], ids[1]) = (creator, control.grant().member);
                    ids[..2].sort_unstable();
                    let roster = Roster::new(room.roster_generation().expect("a generation"), creator, ids).expect("a roster");
                    let mut out = [0; CONTROL];
                    let n = control.seal_roster(roster, &mut out[1..]).expect("a sealed roster");
                    out[0] = b'R';
                    own.send_to(&out[..=n], &peer)?;
                    seat = Some((at.seat, control));
                    waiting = None;
                    println!("{{\"ev\":\"seated\",\"ms\":{now}}}");
                }
            }
            if let Some((id, control)) = &mut seat {
                let mut out = [0; CONTROL];
                if let Some(n) = room.admission_nominate(*id, control, (utc(), now), &mut out) { say(&own, &peer, &out[..n]); }
                room.admission_service((*id, control), now, |wire| say(&own, &peer, wire));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn say(own: &UnixDatagram, peer: &str, wire: &[u8]) -> bool {
        own.send_to(&[b"C", wire].concat(), peer).is_ok()
    }

    /// A member: joins, is seated, and carries who finds it by the room's nomination.
    fn member(args: &Args) -> io::Result<()> {
        let (since, mut fill, udp) = (Instant::now(), entropy, Udp::open(args.port)?);
        let (own, peer) = (link(format!("{}.m", args.link))?, format!("{}.h", args.link));
        let (dht, ingress): (_, IngressQueue) = Rendezvous::with_ingress(udp.clone(), &args.seeds, false)?;
        let code = RoomCode::parse(std::fs::read(&args.code)?.try_into().expect("eight characters"))?;
        let mut room = SecureRendezvous::new(dht, Side::Guest, code, None, utc(), 0, &mut fill)?;
        room.require_grant();
        admit(&mut room);
        if let Some((ms, hops)) = args.first { assert!(room.let_host_go_first(ms, Some(hops))); }
        let (mut seat, mut carrier): (_, Option<(Box<MemberControl>, Box<RelayForwarder>)>) = (None, None);
        let (mut published, mut carried) = (false, false);
        loop {
            let now = since.elapsed().as_millis() as u64;
            if now >= args.wait { return Ok(()); }
            let (mut wire, mut out) = ([0; CONTROL], [0; ADMISSION_WIRE_MAX]);
            while let Ok((n, SocketAddr::V4(from))) = udp.0.recv_from(&mut wire) {
                let taken = wire[..n].starts_with(b"EDRA") && carrier.as_mut().is_some_and(|(control, forwarder)| {
                    forwarder.admission_forward(control, now, (from, &wire[..n]), &mut out, |to, bytes| udp.send(to, bytes)).is_some()
                        || forwarder.admission_receive(control, now, (from, &wire[..n]), |to, bytes| udp.send(to, bytes), |bytes| {
                            if !carried { carried = true; println!("{{\"ev\":\"carries\",\"ms\":{now}}}"); }
                            say(&own, &peer, bytes)
                        })
                });
                if !taken { ingress.ingest(from, &wire[..n]); }
            }
            while let Ok(n) = own.recv(&mut wire) {
                let Some((&kind, body)) = wire[..n].split_first() else { continue };
                if let (b'R', Some(authenticated)) = (kind, &mut seat) {
                    let authenticated: &mut eden_mainline_adapter::secure::Authenticated = authenticated;
                    let mut control = authenticated.take_member_control().expect("the member's control");
                    control.open_roster(body).expect("the roster");
                    let forwarder = RelayForwarder::new(control.grant().member);
                    carrier = Some((control, forwarder));
                } else if let (b'C', Some((control, forwarder))) = (kind, &mut carrier) {
                    forwarder.admission_begin(control, now, &mut fill)?;
                    forwarder.admission_control(control, now, body, |to, bytes| udp.send(to, bytes));
                }
            }
            room.tick(utc(), now, &mut fill)?;
            if let Some((control, forwarder)) = &mut carrier {
                forwarder.admission_begin(control, now, &mut fill)?;
                room.sync_admission_publications(forwarder, control, now);
                if !published && room.admission_publishing() {
                    published = true;
                    println!("{{\"ev\":\"nominated\",\"ms\":{now}}}");
                }
            }
            if let Some(handoff) = room.take_handoff() {
                let proof = handoff.authenticated.attach_proof(&CHALLENGE, FIELDS).expect("a proof");
                own.send_to(&[&b"P"[..], &proof].concat(), &peer)?;
                seat = Some(handoff.authenticated);
                println!("{{\"ev\":\"joined\",\"ms\":{now}}}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A newcomer: how it came in, and when.
    fn guest(args: &Args) -> io::Result<()> {
        let (since, mut fill) = (Instant::now(), entropy);
        let dht = Rendezvous::new(Udp::open(args.port)?, &args.seeds)?;
        let code = RoomCode::parse(std::fs::read(&args.code)?.try_into().expect("eight characters"))?;
        let mut room = SecureRendezvous::new(dht, Side::Guest, code, None, utc(), 0, &mut fill)?;
        room.require_grant();
        admit(&mut room);
        if let Some((ms, hops)) = args.first { assert!(room.let_host_go_first(ms, Some(hops))); }
        let mut search = false;
        loop {
            let now = since.elapsed().as_millis() as u64;
            room.tick(utc(), now, &mut fill)?;
            if !search && room.progress().volunteer_search { search = true; println!("{{\"ev\":\"volunteer_search\",\"ms\":{now}}}"); }
            if let Some(mut handoff) = room.take_handoff() {
                let route = if handoff.authenticated.admission_tunneled() {
                    // Who carries: the address the first sealed datagram goes to.
                    let mut wire = [0; ADMISSION_WIRE_MAX];
                    let to = handoff.authenticated.take_admission_endpoint().and_then(|mut endpoint| endpoint.seal(now, b"x", &mut wire));
                    match to.map(|(to, _)| *to.ip()) {
                        at if at.is_some() && at == args.member => "member",
                        at if at.is_some() && at == args.volunteer => "volunteer",
                        _ => "carried",
                    }
                } else { "direct" };
                println!("{{\"ev\":\"joined\",\"route\":\"{route}\",\"ms\":{now}}}");
                return Ok(());
            }
            if now >= args.wait || matches!(room.availability(now), Availability::Closed) {
                println!("{{\"ev\":\"gave_up\",\"ms\":{now}}}");
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn main() -> io::Result<()> {
        let mut given = std::env::args().skip(1);
        let role = given.next().unwrap_or_default();
        let mut args = Args { wait: 60_000, ..Args::default() };
        while let Some(flag) = given.next() {
            let value = given.next().expect("a value");
            match flag.as_str() {
                "--code" => args.code = value,
                "--link" => args.link = value,
                "--seed" => args.seeds.push(value.parse().expect("seed")),
                "--port" => args.port = value.parse().expect("port"),
                "--wait" => args.wait = value.parse().expect("ms"),
                "--host-first" => args.first = value.split_once(',').map(|(ms, hops)| (ms.parse().expect("ms"), hops.parse().expect("hops"))),
                "--member" => args.member = value.parse().ok(),
                "--volunteer" => args.volunteer = value.parse().ok(),
                other => panic!("unknown flag {other}"),
            }
        }
        match role.as_str() { "host" => host(&args), "member" => member(&args), "guest" => guest(&args), "volunteer" => volunteer(&args), _ => Ok(()) }
    }
}

#[cfg(unix)]
fn main() -> std::io::Result<()> { rig::main() }

#[cfg(not(unix))]
fn main() {}
