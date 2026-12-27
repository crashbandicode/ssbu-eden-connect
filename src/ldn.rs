//! Room control messages. The envelope is network-order; the SDK records are opaque bytes.
pub type Network = [u8; 0x480];
pub type Node = [u8; 0x40];
pub type Ip = [u8; 4];
const HEADER: usize = 15;

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum Body<'a> {
    Scan,
    ScanResponse(&'a Network),
    Connect(&'a Node),
    Sync(&'a Network),
    Disconnect(&'a Node),
    Destroy,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub source: Ip,
    pub destination: Ip,
    pub broadcast: bool,
    pub body: Body<'a>,
}

fn valid_node(n:&Node)->bool {
    n[10]<8 && n[11]<=1 && n[12..45].contains(&0)
}
pub(crate) fn valid_network(n:&Network)->bool {
    let ssid=usize::from(n[0x26]);
    let cap=n[0x66];let count=n[0x67];
    if ssid>32 || n[0x27+ssid]!=0 || u16::from_le_bytes([n[0x26a],n[0x26b]])>384
        || !(1..=8).contains(&cap) || count==0 || count>cap || n[0x73]!=1 { return false; }
    let mut active=0;
    for (index,node) in n[0x68..0x268].as_chunks::<64>().0.iter().enumerate(){
        if node[11]>1 {return false;}
        if node[11]==1{
            if !valid_node(node) || usize::from(node[10])!=index {return false;}
            active+=1;
        }
    }
    active==count
}
impl<'a> Message<'a> {
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        let msg=Self::envelope(bytes)?;
        let valid=match msg.body {
            Body::ScanResponse(n)|Body::Sync(n)=>valid_network(n),
            Body::Connect(n)|Body::Disconnect(n)=>valid_node(n),
            _=>true,
        };
        valid.then_some(msg)
    }
    fn envelope(bytes: &'a [u8]) -> Option<Self> {
        let payload = bytes.get(HEADER..)?;
        let declared = u32::from_be_bytes(bytes[11..15].try_into().ok()?);
        if bytes[0] != 6 || bytes[10] > 1 || payload.len() != declared as usize {
            return None;
        }
        let body = match bytes[1] {
            0 if payload.is_empty() => Body::Scan,
            1 => Body::ScanResponse(payload.try_into().ok()?),
            2 => Body::Connect(payload.try_into().ok()?),
            3 => Body::Sync(payload.try_into().ok()?),
            4 => Body::Disconnect(payload.try_into().ok()?),
            5 if payload.is_empty() => Body::Destroy,
            _ => return None,
        };
        Some(Self {
            source: bytes[2..6].try_into().ok()?,
            destination: bytes[6..10].try_into().ok()?,
            broadcast: bytes[10] != 0,
            body,
        })
    }

    pub fn write(&self, output: &mut [u8]) -> Option<usize> {
        let (kind, record): (u8, &[u8]) = match self.body {
            Body::Scan => (0, &[]),
            Body::ScanResponse(n) => (1, n),
            Body::Connect(n) => (2, n),
            Body::Sync(n) => (3, n),
            Body::Disconnect(n) => (4, n),
            Body::Destroy => (5, &[]),
        };
        let dst = output.get_mut(..HEADER + record.len())?;
        dst[..2].copy_from_slice(&[6, kind]);
        dst[2..6].copy_from_slice(&self.source);
        dst[6..10].copy_from_slice(&self.destination);
        dst[10] = u8::from(self.broadcast);
        dst[11..15].copy_from_slice(&(record.len() as u32).to_be_bytes());
        dst[15..].copy_from_slice(record);
        Some(dst.len())
    }
}

/// One backend throughout a Local Wireless visit. Admission changes outside the visit
/// are sampled at its next Initialize, not by individual game calls.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Backend {
    Native,
    Room(Ip),
}

/// The worker publishes the assigned IPv4 for the next Local Wireless visit. A separate
/// presence bit preserves every IPv4 value; one load cannot mix the two sessions' octets.
#[derive(Default)]
pub struct Admission(std::sync::atomic::AtomicU64);
impl Admission {
    pub const fn empty() -> Self {
        Self(std::sync::atomic::AtomicU64::new(0))
    }
    pub fn publish(&self, ip: Option<Ip>) {
        self.publish_session(ip.map(|v| (std::num::NonZeroU32::MIN, v)));
    }
    pub fn publish_session(&self, session: Option<(std::num::NonZeroU32, Ip)>) {
        self.0.store(
            session.map_or(0, |(epoch, v)| {
                (u64::from(epoch.get()) << 32) | u64::from(u32::from_be_bytes(v))
            }),
            std::sync::atomic::Ordering::Release,
        );
    }
    pub fn session(&self) -> Option<(std::num::NonZeroU32, Ip)> {
        let value = self.0.load(std::sync::atomic::Ordering::Acquire);
        Some((
            std::num::NonZeroU32::new((value >> 32) as u32)?,
            (value as u32).to_be_bytes(),
        ))
    }
    pub fn assigned(&self) -> Option<Ip> {
        self.session().map(|(_, ip)| ip)
    }
}

#[derive(Default)]
pub struct Visit(Option<Backend>);
impl Visit {
    pub fn initialize(&mut self, admitted: Option<Ip>) -> Backend {
        *self
            .0
            .get_or_insert(admitted.map_or(Backend::Native, Backend::Room))
    }
    pub fn backend(&self) -> Backend {
        self.0.unwrap_or(Backend::Native)
    }
    pub fn finalize(&mut self) {
        self.0 = None;
    }
}

#[repr(u32)]
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    #[default]
    None = 0,
    Initialized = 1,
    AccessPoint = 2,
    Created = 3,
    Station = 4,
    Connected = 5,
}
pub const BAD_STATE: u32 = 0x40cb;
pub const CONNECTION_FAILED: u32 = 0x3ecb;

struct Association {
    host: Ip,
    identity: [u8; 38], // NetworkId + BSSID
    node: Node,
    until: std::time::Instant,
}

pub struct Control {
    state: State,
    network: Network,
    ip: Ip,
    association: Option<Association>,
    host_sync: bool,
    destroy_to: [Option<Ip>; 7],
}
impl Control {
    /// Build the raw room advertisement from the SDK's public CreateNetwork arguments.
    /// The worker supplies a fresh session ID for each creation; neither passphrase nor
    /// references to caller memory enter the advertised record.
    pub fn create_from_config(
        &mut self,
        config: &[u8; 32],
        security: &[u8; 68],
        user: &[u8; 48],
        session: [u8; 16],
    ) -> Result<(), u32> {
        if self.state != State::AccessPoint {
            return Err(BAD_STATE);
        }
        if !(1..=8).contains(&config[18]) {
            return Err(0x3ccb);
        }
        let mut info = [0; 0x480];
        info[..16].copy_from_slice(&config[..16]);
        info[16..32].copy_from_slice(&session);
        let [a, b, c, d] = self.ip;
        let mac = [2, 0, a, b, c, d];
        info[0x20..0x26].copy_from_slice(&mac);
        const SSID: &[u8] = b"YuzuFakeSsidForLdn";
        info[0x26] = SSID.len() as u8;
        info[0x27..0x27 + SSID.len()].copy_from_slice(SSID);
        let channel = i16::from_le_bytes([config[16], config[17]]);
        info[0x48..0x4a].copy_from_slice(&(if channel == 0 { 6 } else { channel }).to_le_bytes());
        info[0x4a] = 2;
        info[0x4b] = 2;
        info[0x60..0x62].copy_from_slice(&security[..2]);
        info[0x66] = config[18];
        info[0x67] = 1;
        for i in 0..8 {
            info[0x68 + 64 * i + 10] = i as u8;
        }
        info[0x68..0x6c].copy_from_slice(&[d, c, b, a]);
        info[0x6c..0x72].copy_from_slice(&mac);
        info[0x73] = 1;
        info[0x74..0x95].copy_from_slice(&user[..33]);
        info[0x96..0x98].copy_from_slice(&config[20..22]);
        info[0x26a..0x3ec].copy_from_slice(&self.network[0x26a..0x3ec]);
        self.create(&info)
    }
    /// The observed host sets its advertisement before Create and updates it afterwards.
    pub fn set_advertise_data(&mut self, data: &[u8]) -> Result<(), u32> {
        if data.len() > 384 {
            return Err(0x14cb);
        }
        self.host_sync |= self.state == State::Created;
        self.network[0x26a..0x26c].copy_from_slice(&(data.len() as u16).to_le_bytes());
        self.network[0x26c..0x26c + data.len()].copy_from_slice(data);
        Ok(())
    }
    pub fn new(ip: Ip) -> Self {
        Self {
            state: State::None,
            network: [0; 0x480],
            ip,
            association: None,
            host_sync: false,
            destroy_to: [None;7],
        }
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn ip(&self) -> Ip {
        self.ip
    }
    pub fn initialize(&mut self) {
        if self.state == State::None {
            self.state = State::Initialized;
        }
    }
    fn transition(&mut self, next: State) -> Result<(), u32> {
        if self.state == State::None {
            return Err(BAD_STATE);
        }
        self.state = next;
        self.association = None;
        Ok(())
    }
    pub fn open_station(&mut self) -> Result<(), u32> {
        self.transition(State::Station)
    }
    pub fn close_station(&mut self) -> Result<(), u32> {
        self.transition(State::Initialized)
    }
    pub fn close_ap(&mut self)->Result<(),u32>{
        if self.state==State::Created {self.destroy()?;}
        self.transition(State::Initialized)
    }
    pub fn open_ap(&mut self) -> Result<(), u32> {
        self.transition(State::AccessPoint)
    }
    pub fn create_with_advert(&mut self,mut network:Network)->Result<(),u32>{
        network[0x26a..0x3ec].copy_from_slice(&self.network[0x26a..0x3ec]);
        self.create(&network)
    }
    pub fn create(&mut self, network: &Network) -> Result<(), u32> {
        if self.state != State::AccessPoint {
            return Err(BAD_STATE);
        }
        self.network = *network;
        self.state = State::Created;
        Ok(())
    }
    pub fn network(&self) -> Result<&Network, u32> {
        matches!(self.state, State::Created | State::Connected)
            .then_some(&self.network)
            .ok_or(BAD_STATE)
    }
    /// SDK projections of the committed Sync/Create record. The version is
    /// node zero's (host), never the guest's requested communication version.
    pub fn network_config(&self)->Result<[u8;32],u32>{Ok(Self::network_config_from(self.network()?))}
    pub fn network_config_from(n:&Network)->[u8;32]{
        let mut out = [0; 32];
        out[..16].copy_from_slice(&n[..16]);
        out[16..18].copy_from_slice(&n[0x48..0x4a]);
        out[18] = n[0x66];
        out[20..22].copy_from_slice(&n[0x96..0x98]);
        out
    }
    pub fn security_parameter(&self)->Result<[u8;32],u32>{Ok(Self::security_parameter_from(self.network()?))}
    pub fn security_parameter_from(n:&Network)->[u8;32]{
        let mut out = [0; 32];
        out[..16].copy_from_slice(&n[0x50..0x60]);
        out[16..].copy_from_slice(&n[16..32]);
        out
    }
    /// Disconnect sends the selected host the guest's assigned node, including
    /// the node ID from Sync (not the provisional node in Connect).
    pub fn disconnect(&mut self, out: &mut [u8]) -> Result<usize, u32> {
        let n = self.network()?;
        let association = self.association.as_ref().ok_or(BAD_STATE)?;
        let node = n[0x68..0x268]
            .as_chunks::<64>()
            .0
            .iter()
            .skip(1)
            .find(|n| n[11] == 1 && n[..10] == association.node[..10])
            .ok_or(BAD_STATE)?;
        let written = Message {
            source: self.ip,
            destination: association.host,
            broadcast: false,
            body: Body::Disconnect(node),
        }
        .write(out)
        .ok_or(BAD_STATE)?;
        self.transition(State::Station)?;
        Ok(written)
    }
    pub fn scan_request(&self) -> Result<Message<'static>, u32> {
        if self.state != State::Station {
            return Err(BAD_STATE);
        }
        Ok(Message {
            source: self.ip,
            destination: [0; 4],
            broadcast: true,
            body: Body::Scan,
        })
    }
    pub fn answer(&self, request: &Message<'_>) -> Option<Message<'_>> {
        if self.state != State::Created
            || request.body != Body::Scan
            || request.source == self.ip
            || (!request.broadcast && request.destination != self.ip)
        {
            return None;
        }
        Some(Message {
            source: self.ip,
            destination: request.source,
            broadcast: false,
            body: Body::ScanResponse(self.network().ok()?),
        })
    }

    fn guests(&self) -> [Option<Ip>; 7] {
        std::array::from_fn(|i| {
            let n=&self.network[0xa8+i*64..][..64];
            (n[11]==1).then(|| [n[3],n[2],n[1],n[0]])
        })
    }
    pub fn remove_guest(&mut self, ip: Ip) {
        if self.state != State::Created { return; }
        if let Some(i)=self.guests().iter().position(|&v|v==Some(ip)) {
            self.network[0xa8+i*64+11]=0;
            self.network[0x67]-=1;
            self.host_sync=true;
        }
    }
    pub fn host_request(&mut self, m: &Message<'_>) {
        if self.state!=State::Created || m.broadcast || m.destination!=self.ip || m.source==self.ip { return; }
        match m.body {
            Body::Connect(node)=>{
                if node[..4]!=[m.source[3],m.source[2],m.source[1],m.source[0]] {return;}
                let guests=self.guests();
                if !guests.contains(&Some(m.source)) {
                    if self.network[0x67]>=self.network[0x66] {return;}
                    let Some(i)=guests.iter().position(Option::is_none) else{return;};
                    let dst=&mut self.network[0xa8+i*64..][..64];
                    dst.copy_from_slice(node);dst[10]=(i+1) as u8;dst[11]=1;
                    self.network[0x67]+=1;
                }
                self.host_sync=true;
            }
            Body::Disconnect(_)=>self.remove_guest(m.source),
            _=>()
        }
    }
    pub fn destroy(&mut self) -> Result<(),u32> {
        if self.state!=State::Created{return Err(BAD_STATE);}
        self.destroy_to=self.guests();
        self.host_sync=false;
        self.transition(State::AccessPoint)
    }
    pub fn host_updates(&mut self, mut send: impl FnMut(Message<'_>)) {
        for ip in self.destroy_to.iter_mut().filter_map(Option::take) {
            send(Message{source:self.ip,destination:ip,broadcast:false,body:Body::Destroy});
        }
        if std::mem::take(&mut self.host_sync) && self.state==State::Created {
            for ip in self.guests().into_iter().flatten() {
                send(Message{source:self.ip,destination:ip,broadcast:false,body:Body::Sync(&self.network)});
            }
        }
    }

    pub fn begin_connect(
        &mut self,
        now: std::time::Instant,
        network: &Network,
        user: &[u8; 48],
        version: u16,
    ) -> Result<Message<'_>, u32> {
        if self.state != State::Station || self.association.is_some() {
            return Err(BAD_STATE);
        }
        if network[0x67] == 0 {
            return Err(0x3ccb);
        }
        let [d, c, b, a] = network[0x68..0x6c].try_into().unwrap();
        let [i, j, k, l] = self.ip;
        let mut node = [0; 64];
        node[..10].copy_from_slice(&[l, k, j, i, 2, 0, i, j, k, l]);
        node[11] = 1;
        node[12..45].copy_from_slice(&user[..33]);
        node[46..48].copy_from_slice(&version.to_le_bytes());
        let association = self.association.insert(Association {
            host: [a, b, c, d],
            identity: network[..38].try_into().unwrap(),
            node,
            until: now + crate::completion::connect_bound(Some(self.ip)),
        });
        Ok(Message {
            source: self.ip,
            destination: association.host,
            broadcast: false,
            body: Body::Connect(&association.node),
        })
    }
    pub(crate) fn association_host(&self) -> Option<Ip> { self.association.as_ref().map(|peer| peer.host) }

    /// State publication is separate from the game's subsequent challenger approval.
    pub fn station_update(&mut self, now: std::time::Instant, msg: &Message<'_>) -> Result<(), &'static str> {
        let Some(peer) = self.association.as_ref() else {
            return Err("no_association");
        };
        if msg.broadcast { return Err("broadcast"); }
        if msg.destination != self.ip { return Err("destination"); }
        if msg.source != peer.host { return Err("sender"); }
        if msg.body == Body::Destroy {
            self.association = None;
            self.state = State::Station;
            return Ok(());
        }
        let Body::Sync(net) = msg.body else {
            return Err("not_sync");
        };
        if self.state == State::Station && now >= peer.until {
            return Err("expired");
        }
        if net[..38] != peer.identity { return Err("room"); }
        if !(1..=8).contains(&net[0x67]) { return Err("node_count"); }
        if !net[0x68..0x268]
            .as_chunks::<64>()
            .0
            .iter()
            .skip(1)
            .any(|n| n[11] == 1 && n[..10] == peer.node[..10])
        {
            return Err("member");
        }
        self.network = *net;
        self.state = State::Connected;
        Ok(())
    }
    /// A completed Sync remains observable after the caller's scheduling deadline;
    /// an expired outstanding request is retired before a late Sync can complete it.
    pub fn connect_result(&mut self, now: std::time::Instant) -> Option<Result<(), u32>> {
        if self.state == State::Connected {
            return Some(Ok(()));
        }
        if self.association.as_ref().is_some_and(|p| now < p.until) {
            return None;
        }
        self.association = None;
        Some(Err(CONNECTION_FAILED))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const REQUEST: [u8; 15] = [6, 0, 192, 168, 1, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    #[test]
    fn fixed_room_vectors() {
        let scan = Message::read(&REQUEST).unwrap();
        assert_eq!(scan.body, Body::Scan);
        for (kind, length, be) in [
            (1, 0x480, [0, 0, 4, 0x80]),
            (2, 0x40, [0, 0, 0, 0x40]),
            (3, 0x480, [0, 0, 4, 0x80]),
        ] {
            let mut bytes = vec![6, kind, 192, 168, 1, 1, 192, 168, 1, 2, 0];
            bytes.extend(be);
            bytes.resize(15 + length, 0xa5);
            bytes[14 + length] = 0x76;
            let msg = Message::envelope(&bytes).unwrap();
            assert!(matches!(
                (kind, msg.body),
                (1, Body::ScanResponse(_)) | (2, Body::Connect(_)) | (3, Body::Sync(_))
            ));
            let mut out = vec![0; bytes.len()];
            assert_eq!(msg.write(&mut out), Some(bytes.len()));
            assert_eq!(out, bytes);
            bytes.pop();
            assert!(Message::read(&bytes).is_none());
            bytes[11..15].copy_from_slice(&((length - 1) as u32).to_be_bytes());
            assert!(Message::read(&bytes).is_none());
        }
    }
    #[test]
    fn reject_invalid_scan_and_sync_records_before_publication() {
        let mut n=[0;0x480];
        n[0x66]=8;n[0x67]=1;n[0x73]=1;
        for kind in [1,3] {
            let mut w=vec![6,kind,192,168,1,1,192,168,1,2,0,0,0,4,0x80];w.extend(n);
            assert!(Message::read(&w).is_some());
            for (offset,value) in [(0x26,33),(0x26b,2),(0x66,9),(0x67,2),(0x73,2),(0x72,8)]{
                let mut bad=w.clone();bad[15+offset]=value;
                assert!(Message::read(&bad).is_none());
            }
        }
    }
    #[test]
    fn stock_station_and_host() {
        let mut guest = Control::new([192, 168, 1, 2]);
        assert_eq!(guest.open_station(), Err(BAD_STATE));
        guest.initialize();
        guest.open_station().unwrap();
        let request = guest.scan_request().unwrap();
        let mut bytes = [0; 15];
        request.write(&mut bytes).unwrap();
        assert_eq!(bytes, REQUEST);
        let mut host = Control::new([192, 168, 1, 1]);
        host.initialize();
        let mut net = [0; 0x480];
        net[0x20..0x26].copy_from_slice(&[2, 0, 192, 168, 1, 1]);
        assert_eq!(host.create(&net), Err(BAD_STATE));
        host.open_ap().unwrap();
        assert!(host.answer(&request).is_none());
        host.create(&net).unwrap();
        let answer = host.answer(&request).unwrap();
        assert_eq!(answer.destination, request.source);
        assert_eq!(answer.body, Body::ScanResponse(&net));
        assert_eq!(guest.network(), Err(BAD_STATE));
        guest.close_station().unwrap();
        assert_eq!(guest.state(), State::Initialized);
    }
    #[test]
    fn backend_latched_until_finalize() {
        let ip = [192, 168, 1, 2];
        let mut visit = Visit::default();
        assert_eq!(visit.backend(), Backend::Native);
        assert_eq!(visit.initialize(None), Backend::Native);
        assert_eq!(visit.initialize(Some(ip)), Backend::Native);
        visit.finalize();
        assert_eq!(visit.initialize(Some(ip)), Backend::Room(ip));
        assert_eq!(visit.initialize(None), Backend::Room(ip));
    }

    #[test]
    fn admission_changes_only_affect_new_visits() {
        let admission = Admission::empty();
        let mut visit = Visit::default();
        assert_eq!(visit.initialize(admission.assigned()), Backend::Native);
        let ip = [192, 168, 1, 2];
        admission.publish(Some(ip));
        assert_eq!(visit.initialize(admission.assigned()), Backend::Native);
        visit.finalize();
        assert_eq!(visit.initialize(admission.assigned()), Backend::Room(ip));
        admission.publish(None);
        assert_eq!(visit.initialize(admission.assigned()), Backend::Room(ip));
        visit.finalize();
        assert_eq!(visit.initialize(admission.assigned()), Backend::Native);
        admission.publish(Some([0; 4]));
        assert_eq!(admission.assigned(), Some([0; 4]));
    }

    #[test]
    fn host_admits_station_syncs_then_releases_slot() {
        let mut h=Control::new([192,168,1,1]);
        let mut g=Control::new([192,168,1,2]);
        h.initialize();h.open_ap().unwrap();
        let mut config=[0;32];config[18]=8;
        h.create_from_config(&config,&[0;68],&[0;48],[1;16]).unwrap();
        g.initialize();g.open_station().unwrap();
        let now=std::time::Instant::now();
        h.host_request(&g.begin_connect(now,h.network().unwrap(),&[0;48],1).unwrap());
        h.host_updates(|message|g.station_update(now,&message).unwrap());
        assert_eq!(g.state(),State::Connected);
        assert_eq!(h.network().unwrap()[0x67],2);
        let mut out=[0;79];g.disconnect(&mut out).unwrap();
        h.host_request(&Message::read(&out).unwrap());
        assert_eq!(h.network().unwrap()[0x67],1);
        h.destroy().unwrap();
        assert_eq!(h.state(),State::AccessPoint);
    }

    #[test]
    fn create_from_public_arguments() {
        let mut host = Control::new([192, 168, 1, 1]);
        host.initialize();
        host.open_ap().unwrap();
        let mut config = [0; 32];
        config[18] = 8;
        config[20] = 11;
        let mut security = [0xcc; 68];
        security[..2].copy_from_slice(&[1, 0]);
        let mut user = [0; 48];
        user[..4].copy_from_slice(b"Host");
        host.set_advertise_data(b"abc").unwrap();
        host.create_from_config(&config, &security, &user, [0x24; 16])
            .unwrap();
        let net = host.network().unwrap();
        assert_eq!(&net[0x20..0x26], &[2, 0, 192, 168, 1, 1]);
        assert_eq!(&net[0x48..0x4c], &[6, 0, 2, 2]);
        assert_eq!(&net[0x60..0x68], &[1, 0, 0, 0, 0, 0, 8, 1]);
        assert_eq!(
            &net[0x68..0x78],
            &[1, 1, 168, 192, 2, 0, 192, 168, 1, 1, 0, 1, b'H', b'o', b's', b't']
        );
        assert_eq!(&net[0x26a..0x26f], b"\x03\0abc");
        assert!(!net.contains(&0xcc));
        assert_eq!(net[0x96], 11);
        assert_eq!(host.set_advertise_data(&[1; 385]), Err(0x14cb));
    }
}
