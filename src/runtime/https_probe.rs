//! Temporary, branch-only Forgejo smoke. Remove the command entry when Official login is wired.
//! No build with this entry may be released or installed on a card.
use super::{event, local_scene, ADMISSION};
use crate::https::{self, Visit};
use std::ffi::CStr;
use std::io;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

mod sdk;
const ORIGIN: &CStr = c"git.syntaxbyexample.com";
static BUSY: AtomicBool = AtomicBool::new(false);

fn current() -> Option<Visit> {
    let scene = local_scene::room_visit()?;
    if !local_scene::MODE.permits(Some(scene)) {
        return None;
    }
    Some(Visit {
        scene,
        admission: NonZeroU64::new(ADMISSION.epoch().into())?,
    })
}

struct Attempt {
    visit: Visit,
    deadline: Instant,
    stage: &'static str,
    written: usize,
}

impl Attempt {
    fn check(&self) -> io::Result<()> {
        self.visit.check(current(), self.deadline)
    }
}

pub(crate) fn dispatch(command: &[u8]) -> bool {
    let mismatch = match command.trim_ascii() {
        b"probe-https-forgejo" => false,
        b"probe-https-forgejo-mismatch" => true,
        _ => return false,
    };
    let Some(visit) = current() else {
        // restriction: LW-SCOPE
        event("https_probe refused=outside_admitted_visit");
        return true;
    };
    if BUSY.swap(true, Ordering::AcqRel) {
        event("https_probe stage=dispatch status=busy");
        return true;
    }
    let job = std::thread::Builder::new().name("ssc-https".into()).stack_size(64*1024).spawn(move || {
        let mut attempt = Attempt {visit,deadline:Instant::now()+Duration::from_secs(8),stage:"start",written:0};
        let tls_name = if mismatch { c"mismatch.invalid" } else { ORIGIN };
        // Both modes use identical TCP, verification, and handshake options. Never
        // send an HTTP message if the negative case unexpectedly passes verification.
        let result = sdk::exchange(&mut attempt, ORIGIN, tls_name, |stream| {
            if mismatch {return Err(io::ErrorKind::PermissionDenied.into());}
            let req = https::request(ORIGIN.to_str().unwrap(), "/", None)?;
            stream.send(req.bytes())?;
            let response = https::response(stream)?;
            Ok((response.status,response.body.bytes().len()))
        });
        if current() == Some(visit) {
            match result {
                Ok((status,n)) => event(&format!("https_probe mismatch={mismatch} stage=complete status={status} request_bytes={} body_bytes={n}",attempt.written)),
                Err(e) => event(&format!("https_probe mismatch={mismatch} stage={} code={:?} kind={:?} request_bytes={}",attempt.stage,e.raw_os_error(),e.kind(),attempt.written)),
            }
        }
        BUSY.store(false,Ordering::Release);
    });
    if job.is_err() {
        BUSY.store(false, Ordering::Release);
        event("https_probe stage=spawn status=failed");
    }
    true
}
