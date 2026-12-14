use super::{current, Attempt};
use crate::{
    console_fixture::{self, Callback},
    https::wipe,
};
use std::fmt::Write;
use std::time::Instant;

#[repr(C, align(8))]
struct WebData([u8; 0x2000]);
impl Drop for WebData {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}
unsafe extern "C" {
    #[link_name = "_ZN2nn3web14ShowWebPageArgC1EPKc"]
    fn construct(arg: *mut WebData, url: *const u8);
    #[link_name = "_ZN2nn3web14ShowWebPageArg14SetCallbackUrlEPKc"]
    fn callback(arg: *mut WebData, prefix: *const u8);
    #[link_name = "_ZN2nn3web11ShowWebPageEPNS0_18WebPageReturnValueERKNS0_14ShowWebPageArgE"]
    fn show(result: *mut WebData, arg: *const WebData) -> u32;
    #[link_name = "_ZNK2nn3web18WebPageReturnValue16GetWebExitReasonEv"]
    fn reason(result: *const WebData) -> i32;
    #[link_name = "_ZNK2nn3web18WebPageReturnValue14GetLastUrlSizeEv"]
    fn url_size(result: *const WebData) -> usize;
    #[link_name = "_ZNK2nn3web18WebPageReturnValue10GetLastUrlEv"]
    fn url_ptr(result: *const WebData) -> *const u8;
}

pub(super) struct Outcome {
    pub rc: u32,
    pub exit: i32,
    pub checked: Callback,
}
impl Outcome {
    pub fn passed(&self) -> bool {
        self.rc == 0 && self.exit == 3 && self.checked.passed()
    }
}

pub(super) fn run(a: &Attempt) -> Outcome {
    let mut out = Outcome {
        rc: u32::MAX,
        exit: -1,
        checked: Callback::default(),
    };
    if a.check().is_err() {
        return out;
    }
    let mut random = [0u8; 18];
    unsafe {
        skyline::nn::os::GenerateRandomBytes(random.as_mut_ptr().cast(), 18);
    }
    let port = 49152 + (u16::from_le_bytes([random[16], random[17]]) & 0x3fff);
    if !super::sdk::closed_callback_port(port) {
        wipe(&mut random);
        return out;
    }
    let mut state = [0u8; 32];
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, b) in random[..16].iter().copied().enumerate() {
        state[2 * i] = HEX[(b >> 4) as usize];
        state[2 * i + 1] = HEX[(b & 15) as usize];
    }
    wipe(&mut random);
    // These heap buffers and the two SDK 0x2000-byte argument/result blocks
    // belong to the one applet job through its synchronous return.
    let mut launch = String::with_capacity(128);
    write!(
        launch,
        "http://192.168.0.222:18080/launcher?port={port}&state={}&provider=fixture\0",
        std::str::from_utf8(&state).unwrap()
    )
    .unwrap();
    let mut launch = launch.into_bytes();
    let prefix = format!("http://127.0.0.1:{port}/callback\0");
    let mut arg = WebData([0; 0x2000]);
    let mut result = WebData([0; 0x2000]);
    unsafe {
        construct(&mut arg, launch.as_ptr());
        callback(&mut arg, prefix.as_ptr());
    }
    wipe(&mut launch);
    if a.check().is_ok() {
        out.rc = unsafe { show(&mut result, &arg) };
        if out.rc == 0 {
            out.exit = unsafe { reason(&result) };
            if out.exit == 3 && current() == Some(a.visit) && Instant::now() < a.deadline {
                let ptr = unsafe { url_ptr(&result) };
                let len = unsafe { url_size(&result) };
                // Both accessor results are untrusted until the declared span
                // falls inside the actual return object and ends at a NUL.
                if let Some(offset) = (ptr as usize).checked_sub(result.0.as_ptr() as usize) {
                    if let Some(tail) = result.0.get(offset..) {
                        if let Some(data) = tail.get(..len).filter(|_| len > 0) {
                            let raw = data
                                .strip_suffix(&[0])
                                .or_else(|| (tail.get(len) == Some(&0)).then_some(data));
                            if let Some(url) = raw.filter(|u| !u.contains(&0)) {
                                out.checked = console_fixture::check(
                                    url,
                                    &prefix.as_bytes()[..prefix.len() - 1],
                                    &state,
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    wipe(&mut state);
    out
}
