//! Native dashboard controller and independently named parts added by our
//! resource callback. No pane pointer survives the controller update.
use super::editor::{self, Action};
use skyline::hooks::{getRegionAddress, Region};
use skyline::nn::{hid,ui2d::{Pane,Parts,TextBox,TextBoxFlag}};
use std::{ffi::CStr,sync::Mutex};

const ICON_NAME:&CStr=c"eden_icon";
const STATUS_NAME:&CStr=c"eden_status";
const FRAME:usize=0x1afd490;
const FIND:usize=0x59970;
const NAMES:[&CStr;6]=[c"eden_btn",c"eden_title",c"eden_field_1",c"eden_field_2",c"eden_field_3",c"eden_field_4"];
const LABELS:[&CStr;6]=[c"eden_label0",c"eden_label1",c"eden_label2",c"eden_label3",c"eden_label4",c"eden_label5"];
const A:u64=1;
const B:u64=2;
const LEFT:u64=(1<<12)|(1<<16);
const UP:u64=(1<<13)|(1<<17);
const RIGHT:u64=(1<<14)|(1<<18);
const DOWN:u64=(1<<15)|(1<<19);

#[derive(Clone,Copy,PartialEq,Eq,Default)]
enum Page { #[default] Native, Button, Menu, Join, Host, Departing }
#[derive(Default)]
struct Navigation {page:Page,index:usize,held:u64,controller:usize}
static NAV:Mutex<Navigation>=Mutex::new(Navigation{page:Page::Native,index:0,held:0,controller:0});

use std::sync::atomic::{AtomicBool,Ordering};
static MAIN_ROW:AtomicBool=AtomicBool::new(false);

pub(super) fn clear_main_row() { MAIN_ROW.store(false,Ordering::Release); }
pub(super) fn main_entry_selected() -> bool {
    super::local_scene::main_menu() && MAIN_ROW.load(Ordering::Acquire)
}

unsafe fn buttons()->u64 {
    for id in [0u32,0x20] {
        let style=hid::GetNpadStyleSet(&id).flags;
        if style==0 {continue;}
        if style & 32 != 0 {
            let mut s=hid::NpadGcState::default();hid::GetNpadGcState(&mut s,&id);return s.Buttons;
        }
        let mut s=hid::NpadHandheldState::default();
        if style&2!=0 {hid::GetNpadHandheldState(&mut s,&id);}
        else if style&4!=0 {hid::GetNpadJoyDualState(&mut s,&id);}
        else if style&8!=0 {hid::GetNpadJoyLeftState(&mut s,&id);}
        else if style&16!=0 {hid::GetNpadJoyRightState(&mut s,&id);}
        else {hid::GetNpadFullKeyState(&mut s,&id);}
        return s.Buttons;
    }
    0
}
unsafe fn ptr(owner:usize,offset:usize)->Option<usize> {
    if owner<0x10000 || !owner.is_multiple_of(8) {return None;}
    let value=((owner+offset) as *const usize).read();
    (value>=0x10000 && value.is_multiple_of(8)).then_some(value)
}
unsafe fn root(ctx:usize, selector:usize)->Option<*mut Pane>{
    let wrapper=ptr(ptr(ctx,0x128)?,0)?;
    let manager=ptr(wrapper,0)?;
    if manager!=ptr(selector,8)? || std::slice::from_raw_parts((manager+0x10) as *const u8,18)!=b"pallet_menu.bflyt\0" {return None;}
    // Stock calls GetPaneByName(wrapper+8) at 1afe0d8. At 3776a6c
    // it follows wrapper+16 -> +8 -> the Layout root at +0x18.
    Some(ptr(ptr(ptr(wrapper,16)?,8)?,0x18)? as *mut Pane)
}
unsafe fn find(root:*mut Pane,name:&CStr)->Option<*mut Pane>{
    if root.is_null(){return None;}
    let base=getRegionAddress(Region::Text) as usize;
    let f:unsafe extern "C" fn(*mut Pane,*const skyline::libc::c_char)->*mut Pane=std::mem::transmute(base+FIND);
    let pane=f(root,name.as_ptr().cast());
    if pane.is_null(){return None;}
    let value=std::slice::from_raw_parts((*pane).name.as_ptr().cast::<u8>(),25);
    value.starts_with(name.to_bytes_with_nul()).then_some(pane)
}
unsafe fn show(p:*mut Pane, visible:bool) {
    (*p).flags=((*p).flags&!1)|u8::from(visible);
}
unsafe fn paint_text(p:*mut Pane,text:&str,focus:bool) {
    let tb=&mut *(p as *mut TextBox);
    let cap=usize::from(tb.text_buf_len);
    if tb.text_buf.is_null() || cap==0 || cap>512 {return;}
    let n=if tb.is_utf8 {text.len()}else{text.encode_utf16().count()};
    if n+1>cap {return;}
    if tb.is_utf8 {
        let dest=std::slice::from_raw_parts_mut(tb.text_buf.cast::<u8>(),cap);
        dest[..n].copy_from_slice(text.as_bytes());dest[n]=0;
    } else {
        let dest=std::slice::from_raw_parts_mut(tb.text_buf.cast::<u16>(),cap);
        for (slot,unit) in dest.iter_mut().zip(text.encode_utf16()){*slot=unit;} dest[n]=0;
    }
    tb.text_len=n as u16;
    tb.bits|=1<<TextBoxFlag::IsPTDirty as u8;
    if focus {tb.set_color(0,238,255,255);}else{tb.set_color(255,255,255,255);}
}

fn field<'a>(buffer:&'a mut [u8;64],prefix:&str,bytes:&[u8])->&'a str {
    let value=bytes.split(|&b|b==0).next().unwrap_or_default();
    let n=prefix.len()+value.len();
    buffer[..prefix.len()].copy_from_slice(prefix.as_bytes());
    buffer[prefix.len()..n].copy_from_slice(value);
    std::str::from_utf8(&buffer[..n]).unwrap_or("")
}

unsafe fn hide_controls(root:*mut Pane) {
    for &name in NAMES.iter().chain(LABELS.iter()).chain([ICON_NAME].iter()) {
        if let Some(pane)=find(root,name){show(pane,false);}
    }
}

unsafe fn draw(root:*mut Pane, nav:&Navigation)->bool {
    let Some(button)=find(root,NAMES[0]) else{return false;};
    let form=matches!(nav.page,Page::Join|Page::Host|Page::Menu);
    show(button,!form);
    if let Some(icon)=find(root,ICON_NAME){
        show(icon,!form);
        let layout=(*(icon as *const Parts)).layout;
        if !layout.is_null() {
            if let Some(caption)=find((*layout).root_pane,c"set_txt_title_00"){show(caption,false);}
        }
    }
    let Some(label)=find(root,LABELS[0]) else{return false;};
    show(label,!form);
    if !form {paint_text(label,"Eden Connect",nav.page==Page::Button);}
    let labels=editor::labels().unwrap_or_default();
    for (i,&name) in NAMES.iter().enumerate().skip(1) {
        let Some(pane)=find(root,name) else{continue;};
        let mut scratch=[0;64];
        let line=match (nav.page,i) {
            (Page::Menu,1)=>"Eden Connect",(Page::Menu,2)=>"Join a room",(Page::Menu,3)=>"Host a room",
            (Page::Join|Page::Host,1) if !labels.message.is_empty()=>labels.message,
            (Page::Join,1)=>"Join a room",(Page::Host,1)=>"Host a room",
            (Page::Join,2)=>field(&mut scratch,"Host IP  ",&labels.address),
            (Page::Host,2)=>field(&mut scratch,"Console IP  ",&labels.address),
            (Page::Join|Page::Host,3)=>field(&mut scratch,"Port  ",&labels.port),
            (Page::Join|Page::Host,4) if labels.has_password=>"Password  ••••",
            (Page::Join|Page::Host,4)=>"Password",
            (Page::Join,5)=>"Join",(Page::Host,5)=>"Host",_=>"",
        };
        show(pane,!line.is_empty());
        if let Some(label)=find(root,LABELS[i]) {
            show(label,!line.is_empty());
            if !line.is_empty(){paint_text(label,line,i==nav.index+2);}
        }
    }
    true
}

#[skyline::hook(offset=FRAME)]
unsafe fn frame(ctx:usize) {
    let base=getRegionAddress(Region::Text) as usize;
    clear_main_row();
    let Some(selector)=ptr(ctx,0x138) else {return original!()(ctx);};
    let Ok(mut nav)=NAV.try_lock() else{return original!()(ctx);};
    if ptr(selector,0)!=Some(base+0x523d7f8) || *((ctx+0x1f3) as *const u8)!=1 {
        if nav.controller==ctx {
            if let Some(p)=root(ctx,selector) {
                hide_controls(p);
            }
        }
        if super::local_scene::main_menu() && editor::command_pending() {
            let held=buttons();
            if nav.controller==ctx && (held & !nav.held) & (A|B)!=0 {editor::close();}
            nav.controller=ctx;nav.held=held;nav.page=Page::Native;
            drop(nav);return original!()(ctx);
        }
        if nav.page!=Page::Departing && nav.page!=Page::Native {editor::close();}
        nav.page=Page::Native;nav.controller=0;drop(nav);return original!()(ctx);
    }
    let Some(root)=root(ctx,selector) else {drop(nav);return original!()(ctx);};
    if nav.controller!=ctx {nav.controller=ctx;nav.held=buttons();nav.index=0;nav.page=Page::Native;}
    let held=buttons(); let edge=held & !nav.held; nav.held=held;
    let selected=(selector+0x254) as *mut i32;
    let decided=(selector+0x25c) as *mut i32;
    let local_row=selected.read()==3 && super::local_scene::main_menu();
    MAIN_ROW.store(local_row && nav.page==Page::Native,Ordering::Release);
    if nav.page==Page::Native && editor::command_pending() {
        if local_row && (edge&A!=0 || decided.read()==3) {editor::deliberate_stock_entry();}
        else if edge&(A|B)!=0 || decided.read()>=0 {editor::close();}
    }
    let mut stock=true;
    if nav.page==Page::Native {
        if selected.read()==3 && edge&LEFT!=0 && find(root,NAMES[0]).is_some(){nav.page=Page::Button;stock=false;decided.write(-1);}
    } else if nav.page==Page::Departing {
        // The native decision was already submitted; wait for the observed scene entry.
    } else if edge&B!=0 || *((selector+0x280) as *const u8)!=0 {
        editor::close();
        nav.page=Page::Native;
    } else if nav.page==Page::Button && edge&RIGHT!=0 {
        nav.page=Page::Native;
    } else {
        stock=false;
        selected.write(3);decided.write(-1);
        let first=usize::from(nav.page==Page::Host);
        let last=if nav.page==Page::Menu{1}else{3};
        if edge&UP!=0 {nav.index=nav.index.saturating_sub(1).max(first);}
        if edge&DOWN!=0 {nav.index=(nav.index+1).min(last);}
        if edge&A!=0 {
            match nav.page {
                Page::Button=>{nav.page=Page::Menu;nav.index=0;}
                Page::Menu=>{
                    let host=nav.index!=0;
                    if editor::request(if host{Action::HostForm}else{Action::JoinForm}) {
                        nav.page=if host{Page::Host}else{Page::Join};nav.index=usize::from(host);
                    }
                }
                Page::Host|Page::Join=>{
                    let action=[Action::Address,Action::Port,Action::Password,Action::Submit][nav.index];
                    editor::request(action);
                }
                _=>(),
            }
        }
        if editor::take_native_entry() {nav.page=Page::Departing;decided.write(3);stock=true;}
    }
    if nav.page==Page::Departing || stock && (decided.read()>=0 || edge&(B|(1<<9))!=0 || *((selector+0x280) as *const u8)!=0) {
        hide_controls(root);
    } else { draw(root,&nav); }
    drop(nav);
    if stock {original!()(ctx);}
}

// The native controller uses this vector to reach the local_top layout at
// 1bd4568..1bd45a0. Resolve again within this call; no stale pane cache.
#[skyline::hook(offset=0x1bd7a64,inline)]
unsafe fn room_frame(context:&skyline::hooks::InlineCtx) {
    if super::local_scene::MODE.visit().is_none() {return;}
    let ctx=context.registers[0].x() as usize;
    let Some(begin)=ptr(ctx,0x10) else{return;};
    let Some(end)=ptr(ctx,0x18) else{return;};
    if end<=begin || end-begin>256 {return;}
    let Some(root)=ptr(begin,0).and_then(|p|ptr(p,0)).and_then(|p|ptr(p,0))
        .and_then(|p|ptr(p,16)).and_then(|p|ptr(p,8)).and_then(|p|ptr(p,0x18)) else{return;};
    let Some(pane)=find(root as *mut Pane,STATUS_NAME) else{return;};
    let line=super::room_status::line().unwrap_or([0;96]);
    let bytes=line.split(|&b|b==0).next().unwrap_or_default();
    let text=std::str::from_utf8(bytes).unwrap_or("");
    show(pane,!text.is_empty());
    if !text.is_empty() {paint_text(pane,text,false);}
}

pub(super) fn install() {
    let base=unsafe{getRegionAddress(Region::Text)} as usize;
    let guard=|offset, expected| {
        let bytes=unsafe{std::slice::from_raw_parts((base+offset) as *const u8,64)};
        bytes.iter().fold(2166136261u32,|a,b|(a^u32::from(*b)).wrapping_mul(16777619))==expected
    };
    if guard(FRAME,0x2b118735) && guard(FIND,0x92399d57) && guard(0x3776a6c,0xf7f826ff) {
        skyline::install_hook!(frame);
        if guard(0x1bd7a24,0x83a0657d) && (unsafe{*((base+0x1bd7a64) as *const u32)})==0xaa0003f3 {
            skyline::install_hook!(room_frame);
        }
    }
}
