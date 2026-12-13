//! The frame posts a button decision. The room worker owns the form and calls
//! the same dispatch function as the command file. Only the applet thread waits.
use super::keyboard::{self, Field, KeyboardResult};
use super::{model::Command, room_status, LAST};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread::JoinHandle;

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub(super) enum Action { JoinForm=1, HostForm, Address, Port, Password, Submit, Leave }

static VISIT: AtomicU32 = AtomicU32::new(1);
static REQUEST: AtomicU64 = AtomicU64::new(0);

pub(super) fn close() {
    VISIT.fetch_add(1, Ordering::AcqRel);
}
pub(super) fn request(action: Action) -> bool {
    let visit = VISIT.load(Ordering::Acquire);
    let word = (u64::from(visit) << 32) | action as u64;
    REQUEST.compare_exchange(0, word, Ordering::AcqRel, Ordering::Relaxed).is_ok()
}

#[derive(Clone, Copy, Default)]
pub(super) struct Labels {
    pub address: [u8; 16],
    pub port: [u8; 6],
    pub has_password: bool,
    pub message: &'static str,
}
static LABELS: Mutex<Labels> = Mutex::new(Labels {
    address:[0;16],port:[0;6],has_password:false,message:"",
});
pub(super) fn labels() -> Option<Labels> { LABELS.try_lock().ok().map(|v| *v) }

pub(super) struct Editor {
    visit: u32,
    hosting: bool,
    ip: Option<Ipv4Addr>,
    port: u16,
    password: String,
    pending: Option<(u32, Field, JoinHandle<KeyboardResult>)>,
}
fn erase(text: &mut String) {
    // Writing zero bytes preserves UTF-8 validity.
    for byte in unsafe { text.as_bytes_mut() } { unsafe { std::ptr::write_volatile(byte,0) }; }
    text.clear();
}
fn label<const N:usize>(value: &str) -> [u8; N] {
    let mut output = [0;N];
    if value.len() < N { output[..value.len()].copy_from_slice(value.as_bytes()); }
    output
}
impl Editor {
    pub(super) fn new() -> Self {
        Self {visit:0,hosting:false,ip:None,port:24872,password:String::new(),pending:None}
    }
    fn publish(&self, message: &'static str) {
        let ip=self.ip.map(|ip|ip.to_string()).unwrap_or_default();
        *LABELS.lock().unwrap_or_else(|e|e.into_inner()) = Labels {
            address:label(&ip),port:label(&self.port.to_string()),has_password:!self.password.is_empty(),message,
        };
    }
    fn edit(&mut self, field: Field) {
        let initial=match field {
            Field::Address => self.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            Field::Port => self.port.to_string(),
            Field::Password => String::new(),
        };
        let applet=std::thread::Builder::new().name("eden-keyboard".into())
            .spawn(move || keyboard::show_native(field,&initial));
        match applet {
            Ok(thread)=>self.pending=Some((self.visit,field,thread)),
            Err(_)=>self.publish("Keyboard unavailable"),
        }
    }
    fn complete(&mut self) {
        if !self.pending.as_ref().is_some_and(|p|p.2.is_finished()) { return; }
        let (visit,field,thread)=self.pending.take().unwrap();
        let Ok(result)=thread.join() else {self.publish("Keyboard unavailable");return};
        match result {
            KeyboardResult::Confirmed(mut value) => {
                if visit != VISIT.load(Ordering::Acquire) {erase(&mut value);return;}
                let message=match field {
                    Field::Address => match value.parse() {
                        Ok(ip)=>{self.ip=Some(ip);""},
                        Err(_)=>"Enter an IPv4 address",
                    },
                    Field::Port => match value.parse::<std::num::NonZeroU16>() {
                        Ok(port)=>{self.port=port.get();""},
                        Err(_)=>"Enter a port from 1 to 65535",
                    },
                    Field::Password => {
                        erase(&mut self.password);
                        std::mem::swap(&mut self.password,&mut value);
                        ""
                    },
                };
                erase(&mut value);
                self.publish(message);
            }
            KeyboardResult::Cancelled => (),
            KeyboardResult::Failed(code) => {
                if visit==VISIT.load(Ordering::Acquire) {
                    super::event(&format!("keyboard_error rc={code:#x}"));
                    self.publish("Keyboard unavailable");
                }
            }
        }
    }
    pub(super) fn service(&mut self, dispatch: impl FnOnce(Command<'_>)) {
        let visit=VISIT.load(Ordering::Acquire);
        if self.visit!=visit { erase(&mut self.password); self.visit=visit;self.publish(""); }
        self.complete();
        let request=REQUEST.swap(0,Ordering::AcqRel);
        if request==0 || (request>>32) as u32!=visit || self.pending.is_some() { return; }
        match request as u8 {
            n if n==Action::HostForm as u8 || n==Action::JoinForm as u8 => {
                erase(&mut self.password);
                self.hosting=n==Action::HostForm as u8;
                let last=std::fs::read_to_string(LAST).ok().and_then(|s|s.trim().parse::<SocketAddrV4>().ok());
                self.ip=if self.hosting {room_status::lan_address()} else {last.map(|s|*s.ip())};
                self.port=if self.hosting {24872} else {last.map_or(24872,|s|s.port())};
                self.publish("");
            }
            n if n==Action::Address as u8 && !self.hosting =>self.edit(Field::Address),
            n if n==Action::Port as u8 =>self.edit(Field::Port),
            n if n==Action::Password as u8 =>self.edit(Field::Password),
            n if n==Action::Leave as u8 =>dispatch(Command::Leave),
            n if n==Action::Submit as u8 => {
                if self.hosting { dispatch(Command::Host(self.port,&self.password)); }
                else if let Some(ip)=self.ip {dispatch(Command::Join(SocketAddrV4::new(ip,self.port),&self.password));}
                else {self.publish("Enter an IPv4 address");return;}
                erase(&mut self.password);
                self.publish("");
            }
            _=>(),
        }
    }
}
