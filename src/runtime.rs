//! Switch transport and command consumer; no game hooks in the admission phase.
use crate::{client::{Client, State}, model::{self, Command}};
use rusty_enet::{PacketReceived, Socket, MTU_MAX};
use skyline::{libc, nn};
use std::{cell::UnsafeCell, fs, io::{self, Write}, mem::{size_of, MaybeUninit}, net::{Ipv4Addr, SocketAddrV4}, path::Path, time::{Duration, Instant}};

const DIR: &str = "sd:/ultimate/eden-connect";
const CMD: &str = "sd:/ultimate/eden-connect/command.txt";
const EVENTS: &str = "sd:/ultimate/eden-connect/events.log";
const LAST: &str = "sd:/ultimate/eden-connect/last-host.txt";
pub(crate) static ADMISSION:crate::ldn::Admission=crate::ldn::Admission::empty();
static SOCKETS:std::sync::OnceLock<std::sync::Mutex<crate::datagram::Plane>>=std::sync::OnceLock::new();
const NONBLOCK: i32 = 0x80; // Horizon MSG_DONTWAIT
struct Udp(i32);
fn native(a: SocketAddrV4) -> libc::sockaddr_in {
    libc::sockaddr_in { sin_len:size_of::<libc::sockaddr_in>() as u8, sin_family:libc::AF_INET as _, sin_port:a.port().to_be(),sin_addr:libc::in_addr{s_addr:u32::from_ne_bytes(a.ip().octets())},sin_zero:[0;8] }
}
fn errno() -> io::Error { unsafe { io::Error::from_raw_os_error(*libc::errno_loc() as i32) } }
fn socket_failure(call:&str,e:io::Error)->io::Error { event(&format!("socket_error call={call} errno={:?}",e.raw_os_error())); e }
impl Drop for Udp { fn drop(&mut self) { unsafe { libc::close(self.0); } } }
impl Udp {
    fn open() -> io::Result<Self> {
        let fd=unsafe { libc::socket(libc::AF_INET,libc::SOCK_DGRAM,0) }; if fd<0 {return Err(socket_failure("socket",errno()));}
        let sock=Self(fd); let a=native(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED,0));
        if unsafe {libc::bind(fd,(&a as *const libc::sockaddr_in).cast(),size_of::<libc::sockaddr_in>() as _)}<0 {return Err(socket_failure("bind",errno()));} Ok(sock)
    }
}
impl Socket for Udp {
    type Address=SocketAddrV4; type Error=io::Error;
    fn send(&mut self,to:SocketAddrV4,bytes:&[u8])->io::Result<usize>{let a=native(to);
        let n=unsafe {libc::sendto(self.0,bytes.as_ptr().cast(),bytes.len(),NONBLOCK,(&a as *const libc::sockaddr_in).cast(),size_of::<libc::sockaddr_in>() as _)};
        if n<0 {let e=errno();if model::would_block(e.raw_os_error()){Ok(0)}else{Err(socket_failure("sendto",e))}}else{Ok(n as usize)}
    }
    fn receive(&mut self,buf:&mut [u8;MTU_MAX])->io::Result<Option<(SocketAddrV4,PacketReceived)>> {
        let mut a=native(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED,0)); let mut len=size_of::<libc::sockaddr_in>() as _;
        let mut wire=[0u8;MTU_MAX+1]; let n=unsafe{libc::recvfrom(self.0,wire.as_mut_ptr().cast(),wire.len(),NONBLOCK,(&mut a as *mut libc::sockaddr_in).cast(),&mut len)};
        if n<0 {let e=errno();return if model::would_block(e.raw_os_error()){Ok(None)}else{Err(socket_failure("recvfrom",e))}}
        let n=n as usize; let kind=if n>buf.len(){PacketReceived::Partial}else{buf[..n].copy_from_slice(&wire[..n]);PacketReceived::Complete(n)};
        Ok(Some((SocketAddrV4::new(Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()),u16::from_be(a.sin_port)),kind)))
    }
}

fn event(msg:&str){skyline::logging::log(msg); if let Ok(mut f)=fs::OpenOptions::new().create(true).append(true).open(EVENTS){let _=writeln!(f,"{msg}");}}
extern "C" fn worker(_: *mut libc::c_void){
    let nick=format!("Switch{:08x}",unsafe{nn::os::GetSystemTick()} as u32);
    let mut session:Option<(Client<Udp>,SocketAddrV4)>=None;
    // Only the room worker owns the discovery records, never a Skyline callback.
    let mut discovery:Option<Box<crate::discovery::Worker<24>>>=None;
    let plane=SOCKETS.get_or_init(||std::sync::Mutex::new(crate::datagram::Plane::default()));
    let mut epoch=0u64;
    let mut scratch=vec![0;crate::proxy::MAX_UDP];
    let mut encoded=vec![0;crate::proxy::MAX_UDP+40];
    let mut next=Instant::now();
    let mut poll_errors=model::PollErrors::default();
    loop {
        if Instant::now()>=next {
            next=Instant::now()+Duration::from_millis(100);
            let mut entry=0; let present=model::entry_present(unsafe {nn::fs::GetEntryType(&mut entry,c"sd:/ultimate/eden-connect/command.txt".as_ptr().cast())} as u32);
            let checked=present.and_then(|found| if !found {Ok(false)} else {model::consume(Path::new(CMD),|cmd|match cmd {
                Command::Join(to,pw)=>{ADMISSION.publish(None);event(&format!("join {to}")); discovery=None; if let Some((mut old,_))=session.take(){old.leave();}
                    match Udp::open().map_err(|_|"socket_open").and_then(|s|Client::new(s,to,&nick,pw)) {Ok(c)=>session=Some((c,to)),Err(msg)=>event(msg)}},
                Command::Leave=>{ADMISSION.publish(None);discovery=None; if let Some((mut c,_))=session.take(){c.leave();} event("leave");},
                Command::Host(port,_)=>event(&format!("host {port} result=not_implemented")),
            })}); if let Some((kind,code))=poll_errors.update(checked){event(&format!("command_error kind={kind:?} code={code:?}"));}
        }
        if let Some((c,to))=&mut session {let prev=c.state;let relay=crate::datagram::Relay{plane,epoch};
            c.tick_room(|wire,out|{let w=discovery.as_mut()?;if wire[0]==5 {
                let net=w.control.network().ok()?;relay.incoming(net,wire,&mut scratch);None
            }else{w.receive(Instant::now(),wire,out)}});
            if matches!(c.state,State::Joined(_)) && discovery.as_ref().is_some_and(|w|w.control.network().is_ok()) {
                for _ in 0..32 {let Some(n)=relay.outgoing(&mut scratch,&mut encoded) else{break;};
                    if !c.send_room(&encoded[..n]) {c.state=State::End("send_failed");break;}}
            }
            if c.state!=prev {match c.state {
            State::Joined(ip)=>{epoch=epoch.checked_add(1).expect("session generation exhausted");discovery=Some(Box::new(crate::discovery::Worker::new(ip.octets())));ADMISSION.publish(Some(ip.octets()));event(&format!("joined host={to} nick={nick} fake_ip={ip} members={}",c.members));let _=fs::write(LAST,to.to_string());},
            State::End(reason)=>event(reason), _=>(),
        }} if matches!(c.state,State::End(_)){ADMISSION.publish(None);discovery=None;c.leave();session=None;} }
        std::thread::sleep(Duration::from_millis(if session.is_some(){5}else{100}));
    }
}

#[repr(align(4096))] struct Stack(UnsafeCell<[u8; 131072]>);
// The static stack and thread object are assigned once at installation.
unsafe impl Sync for Stack {}
static STACK:Stack=Stack(UnsafeCell::new([0;131072]));
static mut THREAD:MaybeUninit<nn::os::ThreadType>=MaybeUninit::uninit();
#[skyline::main(name="ssbu-eden-connect")]
pub fn main(){ install(); }
fn install(){
    let mut v=nn::oe::DisplayVersion{name:[0;16]}; unsafe{nn::oe::GetDisplayVersion(&mut v)};
    let _=fs::create_dir_all(DIR);
    if v.name.split(|&ch|ch==0).next()!=Some(model::SUPPORTED_VERSION.as_bytes()){event("result=unsupported_version");return;}
    match fs::remove_file(CMD){Ok(())=>(),Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(_)=>{event("result=stale_command_not_removed");return;}}
    unsafe {let t=(&raw mut THREAD).cast::<nn::os::ThreadType>(); let p=nn::os::GetThreadPriority(nn::os::GetCurrentThread());
        if nn::os::CreateThread(t,worker,std::ptr::null_mut(),STACK.0.get().cast(),131072,p)!=0{event("result=thread_error");return;}
        nn::os::SetThreadNamePointer(t,c"eden-connect".as_ptr().cast()); nn::os::StartThread(t);
    }
    event(concat!("eden-connect/0.1.0 result=installed rev=", env!("EDEN_CONNECT_REV")));
}
