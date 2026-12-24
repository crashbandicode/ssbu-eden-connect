//! Worker-owned collection for the observed synchronous public scan. The caller's output
//! is filled only after the stock one-second discovery interval, never in a packet callback.
use crate::ldn::{Body, Ip, Message, Network};
use std::time::{Duration, Instant};

pub type Filter = [u8; 0x60];

/// Runs on the ENet service thread. Only a matching, timely host Sync may publish membership.
pub struct Worker<const N: usize> {
    pub control: crate::ldn::Control,
    scan: Option<ScanRound<N>>,
    pub preferred_host: Option<std::net::Ipv4Addr>,
    pub invalid_records:u64,
}
impl<const N: usize> Worker<N> {
    pub fn new(ip: Ip) -> Self {
        Self {
            control: crate::ldn::Control::new(ip),
            scan: None,
            preferred_host: None,
            invalid_records:0,
        }
    }
    pub fn begin_scan(&mut self, now: Instant, filter: Filter) -> Result<Message<'static>, u32> {
        let request = self.control.scan_request()?;
        self.scan = Some(ScanRound::begin(now, self.control.ip(), filter)?);
        Ok(request)
    }
    pub fn receive(&mut self, now: Instant, bytes: &[u8], out: &mut [u8]) -> Option<usize> {
        self.receive_observed(now, bytes, out, |_| {})
    }
    pub fn receive_observed(&mut self, now: Instant, bytes: &[u8], out: &mut [u8], sync: impl FnOnce(Result<(), &'static str>)) -> Option<usize> {
        let Some(msg) = Message::read(bytes) else {
            self.invalid_records=self.invalid_records.saturating_add(1);
            if bytes.starts_with(&[6,3]) { sync(Err("encoding")); }
            return None;
        };
        self.control.host_request(&msg);
        let accepted = self.control.station_update(now, &msg);
        if matches!(msg.body, Body::Sync(_)) { sync(accepted); }
        if let Some(scan) = &mut self.scan {
            scan.receive(now, &msg);
        }
        self.control.answer(&msg)?.write(out)
    }
    pub(crate) fn cancel_scan(&mut self) {
        self.scan = None;
    }
    /// A completed scan's own records, the preferred host's first.
    /// The records stay where the scan wrote them on the heap (Ruling 738 item 1).
    pub fn take_scan(&mut self, now: Instant) -> Option<Vec<Network>> {
        self.scan.as_ref()?.completed(now)?;
        let mut scan = self.scan.take()?;
        let records = &mut scan.records;
        if let Some(host) = self.preferred_host {
            if let Some(i) = records.iter().position(|n| n[0x68..0x6c] == u32::from(host).to_le_bytes()) {
                records[..=i].rotate_right(1);
            }
        }
        Some(scan.records)
    }
    #[cfg(test)]
    pub fn finish_scan(&mut self, now: Instant, out: &mut [Network]) -> Option<usize> {
        let records = self.take_scan(now)?;
        let len = out.len().min(records.len());
        out[..len].copy_from_slice(&records[..len]);
        Some(len)
    }
}
fn selected(f: &Filter, n: &Network) -> bool {
    let flags = u32::from_le_bytes(f[0x5c..].try_into().unwrap());
    let len = usize::from(f[0x2a]);
    (flags & 1 == 0 || f[..8] == n[..8])
        && (flags & 2 == 0 || f[16..32] == n[16..32])
        && (flags & 4 == 0
            || u32::from_le_bytes(f[32..36].try_into().unwrap()) == u32::from(n[0x4b]))
        && (flags & 16 == 0
            || (len <= 32 && n[0x26] == f[0x2a] && n[0x27..0x27 + len] == f[0x2b..0x2b + len]))
        && (flags & 32 == 0 || n[10..12] == f[10..12])
}

pub struct ScanRound<const N: usize> {
    until: Instant,
    filter: Filter,
    station: Ip,
    records: Vec<Network>,
}
impl<const N: usize> ScanRound<N> {
    pub fn begin(now: Instant, station: Ip, filter: Filter) -> Result<Self, u32> {
        // Reserve all 24 records (27,648 B) before sending. Each accepted
        // response fills one slot. Moving the Vec to the ticket cannot resize it.
        let mut records = Vec::new();
        records.try_reserve_exact(N).map_err(|_| crate::ldn::CONNECTION_FAILED)?;
        Ok(Self { until: now + Duration::from_secs(1), filter, station, records })
    }
    pub fn receive(&mut self, now: Instant, msg: &Message<'_>) {
        let Body::ScanResponse(net) = msg.body else {
            return;
        };
        if now >= self.until
            || msg.broadcast
            || msg.destination != self.station
            || msg.source == self.station
            || self.records.len() == N
            || !selected(&self.filter, net)
        {
            return;
        }
        // Eden's scan map is keyed by common.bssid and keeps the first response.
        if self.records
            .iter()
            .any(|n| n[0x20..0x26] == net[0x20..0x26])
        {
            return;
        }
        self.records.push(*net);
    }
    pub fn completed(&self, now: Instant) -> Option<&[Network]> {
        (now >= self.until).then_some(self.records.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_scan_reservation_submits_no_request_and_keeps_the_station_open() {
        // Force try_reserve_exact to fail before the allocator sees the request.
        let mut worker = Worker::<{ usize::MAX }>::new([10, 13, 1, 4]);
        worker.control.initialize();
        worker.control.open_station().unwrap();
        assert!(matches!(worker.begin_scan(Instant::now(), [0; 0x60]), Err(crate::ldn::CONNECTION_FAILED)));
        assert!(worker.scan.is_none());
        assert_eq!(worker.control.state(), crate::ldn::State::Station);
    }

    #[test]
    fn preferred_native_host_moves_first_without_changing_membership() {
        let now = Instant::now();
        let host = std::net::Ipv4Addr::new(10, 13, 1, 8);
        let mut worker = Worker::<3>::new([10, 13, 1, 4]);
        let mut scan = ScanRound::begin(now, [10, 13, 1, 4], [0; 0x60]).unwrap();
        scan.records.resize(3, [0; 0x480]);
        scan.records[0][0] = 1;
        scan.records[1][0] = 2;
        scan.records[2][0] = 3;
        scan.records[2][0x68..0x6c].copy_from_slice(&u32::from(host).to_le_bytes());
        worker.preferred_host = Some(host);
        worker.scan = Some(scan);
        let mut out = [[0; 0x480]; 3];
        assert_eq!(worker.finish_scan(now + Duration::from_secs(1), &mut out), Some(3));
        assert_eq!(out.map(|row| row[0]), [3, 1, 2]);
    }

    #[test]
    fn eden_3c9c161a_station_node_and_host_sync_vectors() {
        // lan_discovery.cpp GetNodeInfo, Connect, ReceivePacket(Connect), UpdateNodes;
        // ldn_types.h NodeInfo=64, nodes offset 0x68. Zeroed synthetic user/config.
        // Host uses packet.local_ip for the Sync destination, never the node's reversed IP.
        let now = Instant::now(); let mut g = Worker::<1>::new([192,168,7,31]);
        g.control.initialize(); g.control.open_station().unwrap();
        let mut advertised = [0;0x480]; advertised[16]=0x73; advertised[0x66]=8;advertised[0x67]=1;
        advertised[0x68..0x74].copy_from_slice(&[12,7,168,192,2,0,192,168,7,12,0,1]);
        let mut user=[0;48]; user[..2].copy_from_slice(b"P2");
        let mut expected=[0;79]; expected[..29].copy_from_slice(&[
            6,2,192,168,7,31,192,168,7,12,0,0,0,0,64,
            31,7,168,192,2,0,192,168,7,31,0,1,b'P',b'2']);
        expected[61..63].copy_from_slice(&[0x34,0x12]);
        let mut got=[0;79]; assert_eq!(g.control.begin_connect(now,&advertised,&user,0x1234).unwrap().write(&mut got),Some(79));
        assert_eq!(got,expected);
        let mut synced = advertised; synced[0x67]=2;
        synced[0xa8..0xb6].copy_from_slice(&[31,7,168,192,2,0,192,168,7,31,1,1,b'P',b'2']);
        synced[0xd6..0xd8].copy_from_slice(&[0x34,0x12]);
        let mut wire=[0;15+0x480];wire[..15].copy_from_slice(&[6,3,192,168,7,12,192,168,7,31,0,0,0,4,0x80]);wire[15..].copy_from_slice(&synced);
        wire[15+0xa8..15+0xac].reverse(); let mut decision=None;
        g.receive_observed(now,&wire,&mut [],|r| decision=Some(r));assert_eq!(decision,Some(Err("member")));
        assert!(g.control.network().is_err());
        wire[15+0xa8..15+0xac].reverse();g.receive_observed(now,&wire,&mut [],|r| decision=Some(r));
        assert_eq!(decision,Some(Ok(())));assert_eq!(g.control.network(),Ok(&synced));
    }
    #[test]
    fn connect_requires_timely_sync_for_own_station() {
        use crate::ldn::{State, CONNECTION_FAILED};
        let now = Instant::now();
        let end = now + Duration::from_secs(1);
        let mut guest = Worker::<1>::new([192, 168, 1, 2]);
        guest.control.initialize();
        guest.control.open_station().unwrap();
        let mut net = [0; 0x480];
        net[16] = 0xd3;
        net[0x66]=8;net[0x73]=1;net[0x67] = 1;
        net[0x68..0x6c].copy_from_slice(&[1, 1, 168, 192]);
        let mut user = [0; 48];
        user[..3].copy_from_slice(b"P2\0");
        let mut request = [0; 79];
        guest
            .control
            .begin_connect(now, &net, &user, 0x1234)
            .unwrap()
            .write(&mut request)
            .unwrap();
        assert_eq!(
            &request[..27],
            &[
                6, 2, 192, 168, 1, 2, 192, 168, 1, 1, 0, 0, 0, 0, 64, 2, 1, 168, 192, 2, 0, 192,
                168, 1, 2, 0, 1
            ]
        );
        assert_eq!(&request[27..30], b"P2\0");
        assert_eq!(&request[61..63], &[0x34, 0x12]);
        let mut sync = [0; 15 + 0x480];
        sync[..15].copy_from_slice(&[6, 3, 192, 168, 1, 1, 192, 168, 1, 2, 0, 0, 0, 4, 0x80]);
        sync[15..].copy_from_slice(&net);
        guest.receive(now, &sync, &mut []);
        assert_eq!(guest.control.connect_result(now), None);
        sync[15 + 0x67] = 2;
        sync[15 + 0xa8..15 + 0xe8].copy_from_slice(&request[15..]);
        sync[15 + 0xb2] = 1;
        for i in [5, 9, 15 + 16, 15 + 0xae] {
            sync[i] ^= 1;
            guest.receive(now, &sync, &mut []);
            assert_eq!(guest.control.connect_result(now), None);
            sync[i] ^= 1;
        }
        guest.receive(end, &sync, &mut []);
        assert_eq!(
            guest.control.connect_result(end),
            Some(Err(CONNECTION_FAILED))
        );
        guest.receive(end, &sync, &mut []);
        assert_eq!(guest.control.state(), State::Station);
        guest
            .control
            .begin_connect(end, &net, &user, 0x1234)
            .unwrap();
        guest.receive(end, &sync, &mut []);
        assert_eq!(guest.control.connect_result(end), Some(Ok(())));
        assert_eq!(guest.control.network().unwrap().as_slice(), &sync[15..]);
        assert_eq!(
            &guest.control.security_parameter().unwrap()[16..],
            &net[16..32]
        );
        let mut leave = [0; 79];
        assert_eq!(guest.control.disconnect(&mut leave), Ok(79));
        assert_eq!(leave[1], 4);
        assert_eq!(&leave[15..], &sync[15 + 0xa8..15 + 0xe8]);
        assert_eq!(guest.control.network_config(), Err(crate::ldn::BAD_STATE));
        guest
            .control
            .begin_connect(end, &net, &user, 0x1234)
            .unwrap();
        guest.receive(end, &sync, &mut []);
        guest.receive(
            end,
            &[6, 5, 192, 168, 1, 1, 192, 168, 1, 2, 0, 0, 0, 0, 0],
            &mut [],
        );
        assert_eq!(guest.control.state(), State::Station);
    }
    #[test]
    fn discover_over_room_envelopes() {
        let now = Instant::now();
        let mut host = Worker::<2>::new([192, 168, 1, 1]);
        let mut station = Worker::<2>::new([192, 168, 1, 2]);
        for side in [&mut host, &mut station] {
            side.control.initialize();
        }
        host.control.open_ap().unwrap();
        let mut config=[0;32];config[18]=8;
        host.control.create_from_config(&config,&[0;68],&[0;48],[0x5a;16]).unwrap();
        let expected=*host.control.network().unwrap();
        host.control.initialize();
        station.control.open_station().unwrap();
        let mut query = [0; 15];
        station
            .begin_scan(now, [0; 0x60])
            .unwrap()
            .write(&mut query)
            .unwrap();
        let mut wire = [0; 0x480 + 15];
        let n = host.receive(now, &query, &mut wire).unwrap();
        assert_eq!(n, wire.len());
        assert_eq!(station.receive(now, &wire, &mut query), None);
        let mut records = [[0x45; 0x480]; 2];
        assert_eq!(station.finish_scan(now, &mut records), None);
        assert_eq!(records[0][0], 0x45);
        let end = now + Duration::from_secs(1);
        assert_eq!(station.finish_scan(end, &mut records), Some(1));
        assert_eq!(records, [expected, [0x45; 0x480]]);
        assert_eq!(station.finish_scan(end, &mut records), None);
    }
    #[test]
    fn scan_filters_deduplicates_and_waits_even_when_empty() {
        let now = Instant::now();
        let end = now + Duration::from_secs(1);
        let ip = [192, 168, 1, 2];
        let mut f = [0; 0x60];
        f[0x5c] = 0x37;
        f[0] = 7;
        f[0x10] = 9;
        f[0x20] = 2;
        f[0x2a] = 1;
        f[0x2b] = b'a';
        f[10] = 3;
        let mut net = [0; 0x480];
        net[0] = 7;
        net[16] = 9;
        net[0x4b] = 2;
        net[0x26] = 1;
        net[0x27] = b'a';
        net[10] = 3;
        for off in [0, 16, 0x4b, 0x26, 0x27, 10] {
            let mut wrong = net;
            wrong[off] ^= 1;
            assert!(!selected(&f, &wrong));
        }
        let round = ScanRound::<2>::begin(now, ip, f).unwrap();
        assert!(round.completed(now).is_none());
        assert_eq!(round.completed(end), Some([].as_slice()));
        let mut round = ScanRound::<2>::begin(now, ip, f).unwrap();
        let msg = Message {
            source: [192, 168, 1, 1],
            destination: ip,
            broadcast: false,
            body: Body::ScanResponse(&net),
        };
        round.receive(now, &msg);
        round.receive(now, &msg);
        assert!(round.completed(end - Duration::from_nanos(1)).is_none());
        let mut late = net;
        late[0x20] = 5;
        round.receive(
            end,
            &Message {
                body: Body::ScanResponse(&late),
                ..msg
            },
        );
        assert_eq!(round.completed(end), Some([net].as_slice()));
    }
}
