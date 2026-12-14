//! Console-only synthetic test suite. Remove the entire temporary entry before release.
use super::{event, local_scene::account_visit as current, room_status};
use crate::{
    console_fixture,
    https::{self, Visit},
};
use std::ffi::CStr;
use std::fmt::Write;
use std::io::{Seek, SeekFrom, Write as _};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::{Duration, Instant};
use std::{
    fs, io,
    net::{Ipv4Addr, SocketAddrV4},
};

mod sdk;
mod web;
mod trial;
mod regional;
pub(super) use trial::Trial;
const ORIGIN: &CStr = c"git.syntaxbyexample.com";
const FILE: &str = "sd:/ultimate/smash-switch-connect/console-test.txt";
static BUSY: AtomicBool = AtomicBool::new(false);
static RESULTS: AtomicU16 = AtomicU16::new(0);
pub(super) fn bits() -> u16 {
    RESULTS.load(Ordering::Acquire)
}
pub(super) fn was_run() -> bool {
    bits() != 0
}
pub(super) fn summary_for(bits: u16) -> [u8; 24] {
    let mut line = *b"T1:? T2:? T3:? W1:? W2:?";
    for i in 0..5 {
        line[3 + 5 * i] = match (bits >> (2 * i)) & 3 {
            1 => b'P',
            2 => b'F',
            _ => b'?',
        };
    }
    line
}
pub(super) fn summary() -> [u8; 24] {
    summary_for(bits())
}

struct Attempt {
    visit: Visit,
    trial_serial: Option<u64>,
    deadline: Instant,
    stage: &'static str,
    written: usize,
    connected: bool,
    handshake_ok: bool,
    cert_error: u32,
}
impl Attempt {
    fn new(visit: Visit, seconds: u64) -> Self {
        Self {
            visit,
            trial_serial: None,
            deadline: Instant::now() + Duration::from_secs(seconds),
            stage: "dns",
            written: 0,
            connected: false,
            handshake_ok: false,
            cert_error: 0,
        }
    }
    fn check(&self) -> io::Result<()> {
        if self.trial_serial.is_some_and(|s| !trial::valid(s)) { return Err(io::ErrorKind::Interrupted.into()); }
        self.visit.check(current(), self.deadline)
    }
}

fn publish(row: usize, pass: bool) {
    RESULTS.fetch_or((if pass { 1 } else { 2 }) << (2 * row), Ordering::AcqRel);
}

fn run(visit: Visit) -> io::Result<()> {
    let mut receipt = String::with_capacity(550);
    let mut first = Attempt::new(visit, 8);
    first.check()?;
    let lan = room_status::lan_address().is_some();
    let forgejo = if lan {
        sdk::resolve(&first, ORIGIN)
            .ok()
            .map(|ip| SocketAddrV4::new(ip, 443))
    } else {
        None
    };
    for (row, target, name) in [
        (0, forgejo, ORIGIN),
        (1, forgejo, c"mismatch.invalid"),
        (
            2,
            Some(SocketAddrV4::new(Ipv4Addr::new(192, 168, 0, 222), 18443)),
            c"192.168.0.222",
        ),
    ] {
        if row != 0 {
            first = Attempt::new(visit, 8);
        }
        let a = &mut first;
        let result = if let Some(target) = target.filter(|_| lan) {
            sdk::exchange(a, target, name, |stream| {
                if row != 0 {
                    return Ok(None);
                }
                let req = https::request(ORIGIN.to_str().unwrap(), "/", None)?;
                stream.send(req.bytes())?;
                Ok(Some(https::response(stream)?.status))
            })
        } else {
            Err(io::ErrorKind::AddrNotAvailable.into())
        };
        let http = result.as_ref().ok().copied().flatten();
        let raw = result
            .as_ref()
            .err()
            .and_then(io::Error::raw_os_error)
            .map(|r| r as u32);
        let rejected = a.stage == "handshake"
            && console_fixture::cert_rejected(row, raw.unwrap_or(0), a.cert_error);
        let pass = a.check().is_ok()
            && if row == 0 {
                a.handshake_ok && http.is_some() && a.written > 0
            } else {
                rejected && a.written == 0
            };
        let rc = if result.is_ok() {
            0
        } else if a.connected {
            raw.unwrap_or(u32::MAX)
        } else {
            u32::MAX
        };
        writeln!(receipt,"row=T{} pass={} rc={rc:08x} connected={} handshake_ok={} verify_rejected={} http_status_ok={} write_len={}",
            row+1,pass as u8,a.connected as u8,a.handshake_ok as u8,rejected as u8,http.is_some() as u8,a.written).unwrap();
        event(&format!(
            "console_test row=T{} rc={rc:08x} verify_rc={:08x} http_status={}",
            row + 1,
            a.cert_error,
            http.unwrap_or(0)
        ));
        publish(row, pass);
    }
    // ShowWebPage can abort the title during applet creation or start. Keep
    // the completed TLS rows on SD before handing control to the SDK.
    let web_offset = receipt.len() as u64;
    receipt.push_str("row=W started=1\n");
    {
        let mut file = fs::File::create(FILE)?;
        file.write_all(receipt.as_bytes())?;
        file.sync_all()?;
    }
    receipt.clear();
    let attempt = Attempt::new(visit, 180);
    let web = web::run(&attempt);
    let pass = attempt.check().is_ok() && web.passed();
    let c = web.checked;
    writeln!(
        receipt,
        "row=W1 pass={} rc={:08x} sdk_ok={} page_proven={}",
        pass as u8,
        web.rc,
        (web.rc == 0) as u8,
        pass as u8
    )
    .unwrap();
    writeln!(receipt,"row=W2 pass={} rc={:08x} exit={} url_len={} state_len={} marker_len={} complete={} target_ok={} state_ok={} marker_ok={}",
        pass as u8,web.rc,web.exit,c.url_len,c.state_len,c.marker_len,c.complete as u8,c.target_ok as u8,c.state_ok as u8,c.marker_ok as u8).unwrap();
    // The two complete Web rows are longer than the temporary marker.
    let mut file = fs::OpenOptions::new().write(true).open(FILE)?;
    file.seek(SeekFrom::Start(web_offset))?;
    file.write_all(receipt.as_bytes())?;
    file.sync_all()?;
    publish(3, pass);
    publish(4, pass);
    event(&format!(
        "console_test web_returned rc={:08x} exit={} complete={}",
        web.rc, web.exit, c.complete as u8
    ));
    Ok(())
}

pub(super) fn start() {
    let Some(visit) = current() else {
        return;
    };
    if BUSY.swap(true, Ordering::AcqRel) {
        return;
    }
    RESULTS.store(1 << 15, Ordering::Release);
    // Discard a previous visit's receipt before opening a new attempt.
    if super::entry_exists(c"sd:/ultimate/smash-switch-connect/console-test.txt")
        .and_then(|present| {
            if present {
                fs::remove_file(FILE)
            } else {
                Ok(())
            }
        })
        .is_err()
    {
        BUSY.store(false, Ordering::Release);
        event("console_test file_ready=0");
        return;
    }
    // Like the editor keyboard, this owned job keeps applet buffers valid through return.
    let job = std::thread::Builder::new()
        .name("ssc-console-test".into())
        .stack_size(96 * 1024)
        .spawn(move || {
            if run(visit).is_err() {
                event("console_test receipt_complete=0");
            }
            BUSY.store(false, Ordering::Release);
        });
    if job.is_err() {
        BUSY.store(false, Ordering::Release);
        event("console_test job_started=0");
    }
}

pub(in crate::runtime) use trial::{cancel_and_is_busy, LAN_MESSAGE};
pub(in crate::runtime) fn trial_live(visit: Visit, serial: u64) -> bool {
    trial::valid(serial) && current() == Some(visit)
}
