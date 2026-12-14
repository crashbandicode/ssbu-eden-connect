use super::Attempt;
use crate::{
    console_fixture::{self, Callback},
    https::wipe,
};
use std::fmt::Write;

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
    #[link_name = "_ZN2nn3web18WebPageReturnValueC1Ev"]
    fn construct_result(result: *mut WebData);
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

pub(super) fn page<T>(
    a: &Attempt,
    launch: &[u8],
    prefix: &[u8],
    receive: impl FnOnce(crate::https::login::WebReturn<'_>) -> T,
) -> std::io::Result<T> {
    let c_string = |bytes| {
        std::ffi::CStr::from_bytes_with_nul(bytes).map_err(|_| std::io::ErrorKind::InvalidInput)
    };
    let launch = c_string(launch)?;
    let prefix = c_string(prefix)?;
    a.check()?;
    let mut arg = WebData([0; 0x2000]);
    let mut result = WebData([0; 0x2000]);
    unsafe {
        construct(&mut arg, launch.as_ptr().cast());
        callback(&mut arg, prefix.as_ptr().cast());
        construct_result(&mut result);
    }
    a.check()?;
    let rc = unsafe { show(&mut result, &arg) };
    let exit = if rc == 0 {
        unsafe { reason(&result) }
    } else {
        -1
    };
    let (url_offset, url_length) = if exit == 3 {
        let ptr = unsafe { url_ptr(&result) };
        (
            (ptr as usize)
                .checked_sub(result.0.as_ptr() as usize)
                .unwrap_or(usize::MAX),
            unsafe { url_size(&result) },
        )
    } else {
        (usize::MAX, 0)
    };
    Ok(receive(crate::https::login::WebReturn {
        rc,
        reason: exit,
        block: &result.0,
        url_offset,
        url_length,
    }))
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
    let mut state = [0; 32];
    crate::https::login::hex_state(&random[..16], &mut state);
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
    let _ = page(a, &launch, prefix.as_bytes(), |ret| {
        out.rc = ret.rc;
        out.exit = ret.reason;
        if ret.rc == 0 && ret.reason == 3 && a.check().is_ok() {
            if let Some(url) = console_fixture::last_url(ret.block, ret.url_offset, ret.url_length)
            {
                out.checked =
                    console_fixture::check(url, &prefix.as_bytes()[..prefix.len() - 1], &state);
            }
        }
    });
    wipe(&mut launch);
    wipe(&mut state);
    out
}
