//! OpenSSL CCM oracle for the host tests only. No host crypto is in the NRO.
use super::{Key, Unopened, HEADER, NONCE, TAG};
use crate::https::invalid;
use std::{ffi::{c_int, c_void},io::{self,Read},ptr::{null,null_mut}};

#[link(name="crypto")]
unsafe extern "C" {
    fn SHA256(data:*const u8, len:usize, digest:*mut u8)->*mut u8;
    fn EVP_CIPHER_CTX_new()->*mut c_void;
    fn EVP_CIPHER_CTX_free(ctx:*mut c_void);
    fn EVP_aes_128_ccm()->*const c_void;
    fn EVP_CipherInit_ex(ctx:*mut c_void, cipher:*const c_void, engine:*const c_void, key:*const u8, iv:*const u8, encrypt:c_int)->c_int;
    fn EVP_CIPHER_CTX_ctrl(ctx:*mut c_void, cmd:c_int, arg:c_int, ptr:*mut c_void)->c_int;
    fn EVP_CipherUpdate(ctx:*mut c_void, out:*mut u8, len:*mut c_int, input:*const u8, n:c_int)->c_int;
}
thread_local! {
    /// What the title's getter answers on this test thread: a usable id unless a test says otherwise.
    pub(in crate::https::store) static IDENTITY: std::cell::Cell<Option<[u8;16]>> = const { std::cell::Cell::new(Some([1;16])) };
}
pub(super) fn identity()->Option<[u8;16]> { IDENTITY.with(std::cell::Cell::get) }
pub(super) fn random(out:&mut [u8])->io::Result<()> { std::fs::File::open("/dev/urandom")?.read_exact(out) }
pub(super) fn hash(input:&[u8], out:&mut [u8;32]) {unsafe {SHA256(input.as_ptr(),input.len(),out.as_mut_ptr());}}
pub(super) fn nonce(out:&mut [u8;NONCE])->io::Result<()> { std::fs::File::open("/dev/urandom")?.read_exact(out) }
// OpenSSL's CCM decrypt checks the tag inside the ciphertext update, so that step failing is
// `Tag`; every other failure (setup, a short count) is `Count`.
fn crypt(enc:bool,key:&Key,nonce:&[u8;NONCE],input:&[u8],out:&mut [u8],tag:&mut [u8;TAG])->Result<(),Unopened> {
    let mut len=0;
    unsafe {
        let ctx=EVP_CIPHER_CTX_new();
        if ctx.is_null(){return Err(Unopened::Count);}
        let tag_in=if enc {null_mut()} else {tag.as_mut_ptr().cast()};
        let set=EVP_CipherInit_ex(ctx,EVP_aes_128_ccm(),null(),null(),null(),enc.into())==1
            && EVP_CIPHER_CTX_ctrl(ctx,0x9,NONCE as c_int,null_mut())==1
            && EVP_CIPHER_CTX_ctrl(ctx,0x11,TAG as c_int,tag_in)==1
            && EVP_CipherInit_ex(ctx,null(),null(),key.0.bytes().as_ptr(),nonce.as_ptr(),enc.into())==1
            && EVP_CipherUpdate(ctx,null_mut(),&mut len,null(),input.len() as c_int)==1
            && EVP_CipherUpdate(ctx,null_mut(),&mut len,HEADER.as_ptr(),HEADER.len() as c_int)==1;
        let result=if !set {Err(Unopened::Count)}
            else if EVP_CipherUpdate(ctx,out.as_mut_ptr(),&mut len,input.as_ptr(),input.len() as c_int)!=1 {Err(Unopened::Tag)}
            else if usize::try_from(len)!=Ok(input.len())
                || (enc && EVP_CIPHER_CTX_ctrl(ctx,0x10,TAG as c_int,tag.as_mut_ptr().cast())!=1) {Err(Unopened::Count)}
            else {Ok(())};
        EVP_CIPHER_CTX_free(ctx);
        result
    }
}
pub(super) fn encrypt(key:&Key,nonce:&[u8;NONCE],input:&[u8],out:&mut [u8],tag:&mut [u8;TAG])->io::Result<()> {
    crypt(true,key,nonce,input,out,tag).map_err(|_| invalid())
}
pub(super) fn decrypt(key:&Key,nonce:&[u8;NONCE],input:&[u8],out:&mut [u8],tag:&[u8;TAG])->Result<(),Unopened> {
    let mut checked = *tag;
    crypt(false,key,nonce,input,out,&mut checked)
}
pub(super) fn thread()->&'static str { super::thread_class(std::thread::current().name().map(str::as_bytes)) }
