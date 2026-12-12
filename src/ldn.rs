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
}

#[derive(Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub source: Ip,
    pub destination: Ip,
    pub broadcast: bool,
    pub body: Body<'a>,
}

impl<'a> Message<'a> {
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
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
}
pub const BAD_STATE: u32 = 0x40cb;

pub struct Control {
    state: State,
    network: Network,
    ip: Ip,
}
impl Control {
    pub fn new(ip: Ip) -> Self {
        Self {
            state: State::None,
            network: [0; 0x480],
            ip,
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
        Ok(())
    }
    pub fn open_station(&mut self) -> Result<(), u32> {
        self.transition(State::Station)
    }
    pub fn close_station(&mut self) -> Result<(), u32> {
        self.transition(State::Initialized)
    }
    pub fn open_ap(&mut self) -> Result<(), u32> {
        self.transition(State::AccessPoint)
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
        (self.state == State::Created)
            .then_some(&self.network)
            .ok_or(BAD_STATE)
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
        if request.body != Body::Scan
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
            let msg = Message::read(&bytes).unwrap();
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
}
