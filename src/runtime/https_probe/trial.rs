//! Operator-only real account trial. The room worker owns the visit and the
//! authenticated session. Only this applet job may block on the browser/TLS.
use super::{current, sdk, web, Attempt, BUSY};
use crate::https::{
    self,
    login::{Completion, Credential, Login, Provider},
    official, Response, Scratch, Visit,
};
use std::{
    fs::File,
    io::{self, Write},
    net::SocketAddrV4,
    sync::atomic::{AtomicU64, Ordering},
    thread::JoinHandle,
    time::Instant,
};

pub(in crate::runtime) const LAN_MESSAGE: &str = "Opening LAN sign-in";
const FILE: &str = "sd:/ultimate/smash-switch-connect/login-trial.txt";
static SERIAL: AtomicU64 = AtomicU64::new(1);
pub(super) fn valid(serial: u64) -> bool {
    serial == SERIAL.load(Ordering::Acquire)
}

/// The job clears BUSY only after run() drops its listener and peer.
pub(in crate::runtime) fn cancel_and_is_busy() -> bool {
    SERIAL.fetch_add(1, Ordering::AcqRel);
    BUSY.load(Ordering::Acquire)
}

#[derive(Default)]
pub(in crate::runtime) struct Trial {
    login: Login,
    job: Option<JoinHandle<io::Result<(Completion, File)>>>,
    message: Option<&'static str>,
}
impl Trial {
    pub(in crate::runtime) fn message(&self) -> &'static str {
        self.message.unwrap_or("Opening sign-in")
    }
    pub(in crate::runtime) fn sign_out(&mut self) {
        cancel_and_is_busy();
        self.login.sign_out();
        self.message = Some("Signed out");
    }
    pub(in crate::runtime) fn service(&mut self) {
        let was = self.login.signed_in();
        self.login.release_closed_visit(current);
        if was && !self.login.signed_in() {
            self.message = Some("Signed out");
        }
        if self.job.as_ref().is_some_and(|job| job.is_finished()) {
            let outcome = self.job.take().unwrap().join().ok().and_then(Result::ok);
            let ok = outcome.is_some_and(|(grant, log)| {
                let installed = self.login.install(grant, current()).is_ok();
                if row(
                    &log,
                    format_args!("stage=session installed={}", u8::from(installed)),
                )
                .is_err()
                {
                    self.login.sign_out();
                    return false;
                }
                installed
            });
            self.message = Some(if ok {
                "Signed in · trial complete"
            } else {
                "Sign-in trial ended"
            });
        }
    }
    pub(in crate::runtime) fn start(&mut self, provider: Provider) {
        let Some(visit) = current() else { return };
        if self.job.is_some() || BUSY.swap(true, Ordering::AcqRel) {
            self.message = Some("Applet already active");
            return;
        }
        // 24 state bytes, 2 port bytes, and a disjoint 32-byte PKCE verifier seed.
        let mut random = [0u8; 24 + 2 + 32];
        if let Err(error) = crate::entropy::fill(&mut random) {
            BUSY.store(false, Ordering::Release);
            let _ = File::create(FILE).and_then(|log| {
                row(&log, format_args!("stage=entropy ok=0 rc={}", error.raw_os_error().unwrap_or(0)))
            });
            self.message = Some("Sign-in trial ended");
            return;
        }
        let port = 49152 + (u16::from_le_bytes([random[24], random[25]]) & 0x3fff);
        let mut attempt = self.login.begin(visit, port, *random.first_chunk().unwrap());
        if let Ok(a) = &mut attempt {
            a.discord(random.last_chunk().unwrap(), |verifier| {
                let mut digest = [0; 32];
                unsafe {
                    skyline::nn::crypto::GenerateSha256Hash(
                        digest.as_mut_ptr(),
                        32,
                        verifier.as_ptr(),
                        verifier.len() as u64,
                    )
                };
                digest
            });
        }
        https::wipe(&mut random);
        let (_, generation) = self.login.scope(Some(visit)).unwrap();
        let serial = SERIAL.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let job = std::thread::Builder::new()
            .name("ssc-account-trial".into())
            .stack_size(96 * 1024)
            .spawn(move || {
                let result =
                    attempt.and_then(|a| run(a, visit, port, generation, serial, provider));
                BUSY.store(false, Ordering::Release);
                result
            });
        match job {
            Ok(handle) => {
                self.job = Some(handle);
                self.message = Some(if provider == Provider::SecondDevice { LAN_MESSAGE } else { "Signing in…" });
            }
            Err(_) => {
                BUSY.store(false, Ordering::Release);
                self.message = Some("Sign-in job failed");
            }
        }
    }
}

// Only literals and bounded numeric observations reach the trial file. Commit
// each stage before crossing the applet/service boundary in case Smash exits.
fn row(mut file: &File, args: std::fmt::Arguments<'_>) -> io::Result<()> {
    writeln!(file, "{args}")?;
    file.sync_all()
}

fn request(visit: Visit, serial: u64, q: &Scratch, deadline: Option<Instant>) -> io::Result<Response> {
    // Same pinned host for DNS, TLS SNI/verification and the HTTP Host header.
    let host = official::SDK_ORIGIN;
    let mut a = Attempt::new(visit, 12);
    a.trial_serial = Some(serial);
    if let Some(end) = deadline {
        a.deadline = a.deadline.min(end);
    }
    let ip = sdk::resolve(&a, host)?;
    sdk::exchange(&mut a, SocketAddrV4::new(ip, 443), host, |stream| {
        stream.send(q.bytes())?;
        https::response(stream)
    })
}

fn run(
    a: https::login::Attempt,
    visit: Visit,
    port: u16,
    generation: u64,
    serial: u64,
    provider: Provider,
) -> io::Result<(Completion, File)> {
    let log = File::create(FILE)?;
    row(&log, format_args!("stage=visit"))?;
    let mut web_attempt = Attempt::new(visit, 600);
    web_attempt.trial_serial = Some(serial);
    let deadline = Some(a.deadline);
    web_attempt.deadline = a.deadline;
    web_attempt.check()?;
    if provider == Provider::Discord && !sdk::closed_callback_port(port) {
        row(&log, format_args!("stage=port closed=0"))?;
        return Err(io::ErrorKind::AddrInUse.into());
    }
    let scope = || current().filter(|_| valid(serial)).map(|v| (v, generation));
    let started = Instant::now();
    let launch = a.launcher_url();
    let exchange = |stage: &str, q: &Scratch| {
        row(&log, format_args!("stage={stage}"))?;
        let result = request(visit, serial, q, deadline);
        row(
            &log,
            format_args!(
                "stage={} http={}",
                stage,
                result.as_ref().map_or(0, |r| r.status)
            ),
        )?;
        result
    };
    let returned = if provider == Provider::SecondDevice {
        row(&log, format_args!("stage=lan"))?;
        let lan = super::super::room_status::lan_address()
            .filter(|ip| ip.is_private() || ip.is_link_local())
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        let set_line = |text: &str| super::super::room_status::lan_signin_line(visit, serial, text);
        web_attempt.check()?;
        // The outer Local Wireless parent also owns Waiting and gameplay.
        // Wait for a Rooms List frame from this attempt before opening a socket.
        use super::super::dashboard::{list_tick, tick};
        let armed_at = tick();
        while list_tick() <= armed_at {
            web_attempt.check()?;
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // The same list drops input readiness during each native rescan.
        // After entry the visit and attempt own the FD; Create/Connect
        // cancels the attempt before the game can publish a room.
        web_attempt.check()?;
        let authorize = launch.bytes().strip_suffix(&[0]).ok_or(io::ErrorKind::InvalidData)?;
        let email = a.email_url();
        let email = email.bytes().strip_suffix(&[0]).ok_or(io::ErrorKind::InvalidData)?;
        let mut seed = [0; 4];
        crate::entropy::fill(&mut seed)?;
        let mut path = https::lan_page::short_path(&seed);
        https::wipe(&mut seed);
        let addr = SocketAddrV4::new(lan, port);
        let returned = sdk::listen(addr).and_then(|listener| {
            https::lan_page::receive(
                addr, listener, std::str::from_utf8(&path).unwrap(), [authorize, email],
                || web_attempt.check(), set_line, |raw| a.pasted_return(raw),
            )
        });
        https::wipe(&mut path);
        set_line("Finishing sign-in");
        returned
    } else {
        row(&log, format_args!("stage=browser"))?;
        let prefix = format!("{}\0", a.callback_prefix());
        web::page(&web_attempt, launch.bytes(), prefix.as_bytes(), |ret| {
            ret.write_observation(&log)?;
            log.sync_all()?;
            a.discord_return_code(ret.callback()?).map(Credential::Code)
        })?
    };
    row(&log, format_args!("stage=callback valid={} elapsed={}", u8::from(returned.is_ok()), started.elapsed().as_secs()))?;
    let credential = returned?;
    let stage = match &credential {
        Credential::Code(code) => {
            let bytes = code.bytes();
            row(&log, format_args!("stage=code len={} lower={} upper={} digit={} symbol={}", bytes.len(),
                u8::from(bytes.iter().any(u8::is_ascii_lowercase)), u8::from(bytes.iter().any(u8::is_ascii_uppercase)),
                u8::from(bytes.iter().any(u8::is_ascii_digit)), u8::from(bytes.iter().any(u8::is_ascii_punctuation))))?;
            "pkce"
        }
        Credential::Refresh(_) => "refresh",
    };
    let grant = a.redeem(credential, scope, official::PUBLIC_CLIENT_KEY, started.elapsed().as_secs(), |q| exchange(stage, q));
    row(&log, format_args!("stage={stage} ok={}", u8::from(grant.is_ok())))?;
    let mut grant = grant?;
    // Switch std::SystemTime::now discards the SDK result and can return the epoch.
    let mut unix = skyline::nn::time::PosixTime::default();
    let rc = skyline::nn::time::StandardUserSystemClock::GetCurrentTime(&mut unix);
    if rc != 0 {
        row(&log, format_args!("stage=clock rc={rc:08x}"))?;
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    grant.trial_checks(
        official::PUBLIC_CLIENT_KEY,
        started.elapsed().as_secs(),
        i64::try_from(unix.time).map_err(|_| io::ErrorKind::InvalidData)?,
        scope,
        |step, q| exchange(step.name(), q),
        |s, ok| row(&log, format_args!("stage={} ok={}", s.name(), u8::from(ok))),
    )?;
    web_attempt.check()?;
    Ok((grant, log))
}
