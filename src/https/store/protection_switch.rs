use super::{Key, HEADER, NONCE, TAG};
use crate::https::{invalid, same_target, wipe};
use std::io;

// 13.0.5 nnSdk: oe::GetPseudoDeviceId calls GetApplicationFunctions and the
// +0xc0 service slot, then aborts on nonzero Result. Take the same interface
// call and return its failure. No SDK abort wrapper or new service handle.
type GetId = unsafe extern "C" fn(*const usize, *mut u8) -> u32;
unsafe extern "C" {
    #[link_name="_ZN2nn2am23GetApplicationFunctionsEv"]
    fn application_functions() -> *const usize;
    #[link_name="_ZN2nn6crypto16EncryptAes128CcmEPvmS1_mPKvmS3_mS3_mS3_mm"]
    fn encrypt_ccm(out:*mut u8, cap:usize, mac:*mut u8, mac_cap:usize, key:*const u8, key_len:usize,
        nonce:*const u8, nonce_len:usize, src:*const u8, len:usize, aad:*const u8, aad_len:usize, tag_len:usize)->usize;
    #[link_name="_ZN2nn2os20GetThreadNamePointerEPKNS0_10ThreadTypeE"]
    fn thread_name(thread:*const skyline::nn::os::ThreadType)->*const std::ffi::c_char;
    #[link_name="_ZN2nn6crypto16DecryptAes128CcmEPvmS1_mPKvmS3_mS3_mS3_mm"]
    fn decrypt_ccm(out:*mut u8, cap:usize, mac:*mut u8, mac_cap:usize, key:*const u8, key_len:usize,
        nonce:*const u8, nonce_len:usize, src:*const u8, len:usize, aad:*const u8, aad_len:usize, tag_len:usize)->usize;
}

pub(super) fn identity()->Option<[u8;16]> {
    let mut id=[0;16];
    unsafe {
        let service=application_functions();
        let table=*service.as_ref()? as *const usize;
        if table.is_null() {return None;}
        let slot=*table.add(0xc0/size_of::<usize>());
        if slot==0 {return None;}
        let get:GetId=std::mem::transmute(slot);
        if get(service,id.as_mut_ptr())!=0 {wipe(&mut id);return None;}
    }
    Some(id)
}

pub(super) fn hash(input:&[u8], out:&mut [u8;32]) {
    unsafe {skyline::nn::crypto::GenerateSha256Hash(out.as_mut_ptr(),32,input.as_ptr(),input.len() as _);}
}
pub(super) fn nonce(out:&mut [u8;NONCE])->io::Result<()> { crate::entropy::fill(out) }
pub(super) fn random(out:&mut [u8])->io::Result<()> { crate::entropy::fill(out) }

pub(super) fn encrypt(key:&Key, nonce:&[u8;NONCE], input:&[u8], out:&mut [u8], tag:&mut [u8;TAG])->io::Result<()> {
    let count=unsafe {encrypt_ccm(out.as_mut_ptr(),out.len(),tag.as_mut_ptr(),TAG,key.0.bytes().as_ptr(),16,
        nonce.as_ptr(),NONCE,input.as_ptr(),input.len(),HEADER.as_ptr(),HEADER.len(),TAG)};
    if count!=out.len() {return Err(invalid());} Ok(())
}
pub(super) fn decrypt(key:&Key, nonce:&[u8;NONCE], input:&[u8], out:&mut [u8], tag:&[u8;TAG])->Result<(),super::Unopened> {
    let mut computed=[0;TAG];
    let count=unsafe {decrypt_ccm(out.as_mut_ptr(),out.len(),computed.as_mut_ptr(),TAG,key.0.bytes().as_ptr(),16,
        nonce.as_ptr(),NONCE,input.as_ptr(),input.len(),HEADER.as_ptr(),HEADER.len(),TAG)};
    let count_ok=count==out.len();
    let tag_ok=count_ok && same_target(&computed,tag);
    wipe(&mut computed);
    super::decrypted(count_ok, tag_ok)
}

/// The current thread's class. SSC's worker is a native thread named at install; the account
/// helpers are std threads, named through `Runner::start`.
pub(super) fn thread()->&'static str {
    let native=unsafe {
        let current=skyline::nn::os::GetCurrentThread();
        let name=if current.is_null() {std::ptr::null()} else {thread_name(current)};
        if name.is_null() {None} else {Some(std::ffi::CStr::from_ptr(name).to_bytes())}
    };
    match super::thread_class(native) {
        "other" => super::thread_class(std::thread::current().name().map(str::as_bytes)),
        class => class,
    }
}
