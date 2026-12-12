//! Worker-owned collection for the observed synchronous public scan. The caller's output
//! is filled only after the stock one-second discovery interval, never in a packet callback.
use crate::ldn::{Body, Ip, Message, Network};
use std::time::{Duration, Instant};

pub type Filter = [u8; 0x60];

/// Runs on the ENet service thread. A decoded association or network sync does not
/// establish a station connection until that native contract is known.
pub struct Worker<const N: usize> {
    pub control: crate::ldn::Control,
    scan: Option<ScanRound<N>>,
}
impl<const N: usize> Worker<N> {
    pub fn new(ip: Ip) -> Self {
        Self {
            control: crate::ldn::Control::new(ip),
            scan: None,
        }
    }
    pub fn begin_scan(&mut self, now: Instant, filter: Filter) -> Result<Message<'static>, u32> {
        let request = self.control.scan_request()?;
        self.scan = Some(ScanRound::begin(now, self.control.ip(), filter));
        Ok(request)
    }
    pub fn receive(&mut self, now: Instant, bytes: &[u8], out: &mut [u8]) -> Option<usize> {
        let msg = Message::read(bytes)?;
        if let Some(scan) = &mut self.scan {
            scan.receive(now, &msg);
        }
        self.control.answer(&msg)?.write(out)
    }
    pub fn finish_scan(&mut self, now: Instant, out: &mut [Network]) -> Option<usize> {
        let records = self.scan.as_ref()?.completed(now)?;
        let len = out.len().min(records.len());
        out[..len].copy_from_slice(&records[..len]);
        self.scan = None;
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
    len: usize,
    records: [Network; N],
}
impl<const N: usize> ScanRound<N> {
    pub fn begin(now: Instant, station: Ip, filter: Filter) -> Self {
        Self {
            until: now + Duration::from_secs(1),
            filter,
            station,
            len: 0,
            records: [[0; 0x480]; N],
        }
    }
    pub fn receive(&mut self, now: Instant, msg: &Message<'_>) {
        let Body::ScanResponse(net) = msg.body else {
            return;
        };
        if now >= self.until
            || msg.broadcast
            || msg.destination != self.station
            || msg.source == self.station
            || self.len == N
            || !selected(&self.filter, net)
        {
            return;
        }
        // Eden's scan map is keyed by common.bssid and keeps the first response.
        if self.records[..self.len]
            .iter()
            .any(|n| n[0x20..0x26] == net[0x20..0x26])
        {
            return;
        }
        self.records[self.len] = *net;
        self.len += 1;
    }
    pub fn completed(&self, now: Instant) -> Option<&[Network]> {
        (now >= self.until).then_some(&self.records[..self.len])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discover_over_room_envelopes() {
        let now = Instant::now();
        let mut host = Worker::<2>::new([192, 168, 1, 1]);
        let mut station = Worker::<2>::new([192, 168, 1, 2]);
        for side in [&mut host, &mut station] {
            side.control.initialize();
        }
        host.control.open_ap().unwrap();
        host.control.create(&[0x5a; 0x480]).unwrap();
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
        assert_eq!(records, [[0x5a; 0x480], [0x45; 0x480]]);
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
        let round = ScanRound::<2>::begin(now, ip, f);
        assert!(round.completed(now).is_none());
        assert_eq!(round.completed(end), Some([].as_slice()));
        let mut round = ScanRound::<2>::begin(now, ip, f);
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
