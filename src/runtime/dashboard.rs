//! Native dashboard controller and independently named parts added by our
//! resource callback. No pane pointer survives the controller update.
mod main_owner;
use super::editor::{self, Action};
use crate::form_input::main_online::{ServiceButton, TopInput, ONLINE_TILE};
use skyline::hooks::{getRegionAddress, Region};
use skyline::nn::{hid,ui2d::{Layout,Pane,Parts,Picture,TextBox,TextBoxFlag}};
use std::{ffi::CStr,sync::Mutex};

const ICON_NAME:&CStr=c"eden_icon";
const STATUS_NAME:&CStr=c"eden_status";
const FRAME:usize=0x1afd490;
const FIND:usize=0x59970;
const NAMES:[&CStr;7]=[c"eden_btn",c"eden_title",c"eden_field_1",c"eden_field_2",c"eden_field_3",c"eden_field_4",c"eden_field_5"];
const LABELS:[&CStr;7]=[c"eden_label0",c"eden_label1",c"eden_label2",c"eden_label3",c"eden_label4",c"eden_label5",c"eden_label6"];
const A:u64=1;
const B:u64=2;
const LEFT:u64=(1<<12)|(1<<16);
const UP:u64=(1<<13)|(1<<17);
const RIGHT:u64=(1<<14)|(1<<18);
const DOWN:u64=(1<<15)|(1<<19);

use crate::form_input::Page;
#[derive(Clone,Copy,Default)]
struct Navigation {page:Page,index:usize,held:u64,controller:usize,visible:bool}
static NAV:Mutex<Navigation>=Mutex::new(Navigation{page:Page::Native,index:0,held:0,controller:0,visible:false});

use std::sync::atomic::{AtomicBool,AtomicUsize,Ordering};
static CAPTURED_SELECTOR:AtomicUsize=AtomicUsize::new(0);
static MAIN_ROW:AtomicBool=AtomicBool::new(false);
static SERVICE_BUTTON: ServiceButton = ServiceButton::new();

pub(super) fn retire_service_button() { SERVICE_BUTTON.retire(); }

pub(super) fn clear_main_row() { MAIN_ROW.store(false,Ordering::Release); CAPTURED_SELECTOR.store(0,Ordering::Release); }
pub(super) fn main_entry_selected() -> bool {
    super::local_scene::main_menu() && MAIN_ROW.load(Ordering::Acquire)
}

/// B on the first connected pad. Called from the game frame; reads the pad state only.
pub(super) fn b_down()->bool { (unsafe { buttons() }) & B != 0 }

pub(super) unsafe fn buttons()->u64 {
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
// The backing Picture immediately follows the status TextBox. Its native
// children are the black strips, in file order. No game pointer is retained.
unsafe fn qr_backing(status: *mut Pane) -> Option<*mut Pane> {
    let link = (*status).link.next;
    if link.is_null() || (*status).parent.is_null()
        || link == std::ptr::addr_of_mut!((*(*status).parent).children_list) { return None; }
    let backing = link.byte_sub(std::mem::offset_of!(Pane, link)).cast::<Pane>();
    (CStr::from_ptr((*backing).name.as_ptr().cast()) == c"ssc_qr").then_some(backing)
}
/// The page's address: the second line of a sign-in's two-line text.
fn qr_url(text: &str) -> Option<&str> {
    text.split_once('\n').map(|(_, line)| line).filter(|line| line.starts_with("http://"))
}
unsafe fn lan_qr(status: *mut Pane, text: &str) {
    let Some(backing) = qr_backing(status) else { return };
    let url = qr_url(text);
    let signing_in = url.is_some();
    // Use the existing status textbox for both lines. Its center and the QR's
    // center share the root's x=0. Native UI coordinates increase upwards.
    let tb = &mut *status.cast::<TextBox>();
    let y = if signing_in { 310.0 } else { 362.0 };
    if tb.pos_y != y {
        if signing_in {
            tb.user_data[0] = tb.base_position as _;
            tb.user_data[1] = tb.text_position as _;
            tb.user_data[2] = (tb.bits & 3) as _;
            tb.base_position = 0;
            tb.text_position = 0; // ui2d horizontal center, vertical center
            tb.bits &= !3; // align both lines with the text position
            tb.pos_x = 0.0;
            tb.size_x = 1550.0;
            tb.size_y = 96.0;
        } else {
            tb.base_position = tb.user_data[0] as u8;
            tb.text_position = tb.user_data[1] as u8;
            tb.bits = (tb.bits & !3) | tb.user_data[2] as u16;
            tb.pos_x = -480.0;
            tb.size_x = 860.0;
            tb.size_y = 58.0;
        }
        tb.pos_y = y;
        tb.flags |= 1 << 4;
        tb.bits |= 1 << TextBoxFlag::IsPTDirty as u8;
    }
    paint_qr(backing, url);
}

/// The panel status line's own geometry while a main-menu sign-in moves it: position, size,
/// font size (f32 bits) and its two alignment bytes with the alignment bits.
static PANEL_IDLE: [std::sync::atomic::AtomicU32; 7] = [const { std::sync::atomic::AtomicU32::new(0) }; 7];
/// The user-data byte that marks the panel's status line as moved for a sign-in.
const PANEL_MOVED: usize = 3;

// Ruling 1307 B2: a main-menu sign-in on the side panel. While its address is shown, the status
// line becomes two smaller centred lines above the code; when it is gone, the line is as it was.
unsafe fn menu_qr(status: *mut Pane, text: &str) {
    use std::sync::atomic::Ordering::Relaxed;
    let Some(backing) = qr_backing(status) else { return };
    let url = qr_url(text);
    let tb = &mut *status.cast::<TextBox>();
    let moved = tb.user_data[PANEL_MOVED] != 0;
    if url.is_some() && !moved {
        let saved = [tb.pos_x, tb.pos_y, tb.size_x, tb.size_y, tb.font_size_x, tb.font_size_y];
        for (slot, value) in PANEL_IDLE.iter().zip(saved) { slot.store(value.to_bits(), Relaxed); }
        PANEL_IDLE[6].store(u32::from(tb.base_position) | u32::from(tb.text_position) << 8 | u32::from(tb.bits & 3) << 16, Relaxed);
        tb.base_position = 0;
        tb.text_position = 0; // ui2d horizontal center, vertical center
        tb.bits &= !3;
        tb.pos_x = -367.0;
        tb.pos_y = 262.0;
        tb.size_x = 560.0;
        tb.size_y = 96.0;
        tb.font_size_x = 17.0;
        tb.font_size_y = 24.0;
        tb.user_data[PANEL_MOVED] = 1;
    } else if url.is_none() && moved {
        let [x, y, w, h, fx, fy] = std::array::from_fn(|i| f32::from_bits(PANEL_IDLE[i].load(Relaxed)));
        let packed = PANEL_IDLE[6].load(Relaxed);
        tb.pos_x = x; tb.pos_y = y; tb.size_x = w; tb.size_y = h; tb.font_size_x = fx; tb.font_size_y = fy;
        tb.base_position = packed as u8;
        tb.text_position = (packed >> 8) as u8;
        tb.bits = (tb.bits & !3) | ((packed >> 16) & 3) as u16;
        tb.user_data[PANEL_MOVED] = 0;
    } else {
        paint_qr(backing, url);
        return;
    }
    tb.flags |= 1 << 4;
    tb.bits |= 1 << TextBoxFlag::IsPTDirty as u8;
    paint_qr(backing, url);
}

/// The QR code of the address on the backing's strips, or the backing hidden without one.
unsafe fn paint_qr(backing: *mut Pane, url: Option<&str>) {
    let Some(url) = url else { show(backing, false); return; };
    // Cache the last attempt on the pane, so an unchanged frame only checks
    // the displayed URL. A new layout starts with zeroed user data.
    let stamp = url.bytes().fold(0xcbf29ce484222325u64, |n,b| (n ^ u64::from(b)).wrapping_mul(0x100000001b3));
    let cache = (*backing).user_data.as_mut_ptr().cast::<u64>();
    if (*backing).flags & 1 != 0 && cache.read_unaligned() == stamp { return; }
    let Some(rows) = crate::lan_qr::encode(url.as_bytes()) else { show(backing,false); return; };
    let end = std::ptr::addr_of_mut!((*backing).children_list);
    let mut node = (*end).next;
    for (y, mut row) in rows.into_iter().enumerate() {
        while row != 0 {
            if node.is_null() || node == end { show(backing,false); return; }
            let strip = node.byte_sub(std::mem::offset_of!(Pane, link)).cast::<Pane>();
            let start = row.trailing_zeros();
            let width = (row >> start).trailing_ones();
            (*strip).pos_x = (start as f32 + width as f32 * 0.5 - 14.5) * 8.0;
            (*strip).pos_y = (14.0 - y as f32) * 8.0;
            (*strip).size_x = width as f32 * 8.0;
            (*strip).size_y = 8.0;
            (*strip).flags |= 1 | (1 << 4);
            node = (*node).next;
            row &= !((1 << (start+width))-1);
        }
    }
    while !node.is_null() && node != end {
        show(node.byte_sub(std::mem::offset_of!(Pane, link)).cast(),false);
        node = (*node).next;
    }
    cache.write_unaligned(stamp);
    show(backing,true);
}
unsafe fn paint_text(p:*mut Pane,text:&str,focus:bool) -> bool {
    let tb=&mut *(p as *mut TextBox);
    // TrainingRooms ui/pane.rs: let the game's UI job own and resize its
    // TextBox buffer. Only call the native setter when the text has changed.
    let mut units=[0u16;97];
    let n=text.encode_utf16().count();
    if n>=units.len() || tb.is_utf8 {return false;}
    for (slot,unit) in units.iter_mut().zip(text.encode_utf16()){*slot=unit;}
    let current=tb.text_buf.cast::<u16>();
    if current.is_null() || usize::from(tb.text_len)!=n || usize::from(tb.text_buf_len)<n
        || std::slice::from_raw_parts(current,n)!=&units[..n] {
        let base=getRegionAddress(Region::Text) as usize;
        let set:unsafe extern "C" fn(*mut Pane,*const u16,i32,u32)=std::mem::transmute(base+0x37a2270);
        set(p,units.as_ptr(),n as i32,0);
        tb.bits|=1<<TextBoxFlag::IsPTDirty as u8;
    }
    if focus {tb.set_color(0,0,0,255);}else{tb.set_color(255,255,255,255);}
    true
}

fn field<'a>(buffer:&'a mut [u8;64],prefix:&str,bytes:&[u8])->&'a str {
    let value=bytes.split(|&b|b==0).next().unwrap_or_default();
    let n=prefix.len()+value.len();
    buffer[..prefix.len()].copy_from_slice(prefix.as_bytes());
    buffer[prefix.len()..n].copy_from_slice(value);
    std::str::from_utf8(&buffer[..n]).unwrap_or("")
}

unsafe fn hide_controls(root:*mut Pane) {
    for &name in NAMES.iter().chain(LABELS.iter()).chain([ICON_NAME,c"eden_form_status",c"ssc_qr"].iter()) {
        if let Some(pane)=find(root,name){show(pane,false);}
    }
}

// The stock focus fill measures sRGB 0,222,255. UI vertex colors are linear.
unsafe fn row_color(pane:*mut Pane,selected:bool) {
    let color=if selected {[0,186,255,255]} else {[3,3,3,255]};
    (*(pane as *mut Picture)).vertex_colors=[color;4];
}

unsafe fn draw(root:*mut Pane, nav:&Navigation)->bool {
    let Some(button)=find(root,NAMES[0]) else{return false;};
    let form=matches!(nav.page,Page::Join|Page::Host|Page::Menu|Page::Private|Page::PrivateHost|Page::PrivateJoin|Page::Official|Page::SoloSettings|Page::Account|Page::Code);
    show(button,!form);
    row_color(button,nav.page==Page::Button);
    if let Some(icon)=find(root,ICON_NAME){
        show(icon,!form);
        let layout=(*(icon as *const Parts)).layout;
        if !layout.is_null() {
            if let Some(caption)=find((*layout).root_pane,c"set_txt_title_00"){show(caption,false);}
        }
    }
    let Some(label)=find(root,LABELS[0]) else{return false;};
    show(label,!form);
    if !form {let focused=nav.page==Page::Button;paint_text(label,"Smash Switch\nConnect",focused);}
    // Ruling 1307 B2: a sign-in opened on the Account page is drawn here: its two lines and
    // its QR code in place of the rows below the title. Drawing it keeps it open.
    let signing = nav.page == Page::Account && super::https_probe::MENU.is_open();
    if signing { super::https_probe::MENU.shown(tick()); }
    if let Some(status)=find(root,c"eden_form_status"){
        if signing {
            // A frame that finds the line busy keeps its last picture.
            if let Some(line) = super::https_probe::MENU.line() {
                let end = line.iter().position(|b| *b == 0).unwrap_or(line.len());
                let text = std::str::from_utf8(&line[..end]).unwrap_or("");
                menu_qr(status, text);
                show(status, !text.is_empty());
                if !text.is_empty() { paint_text(status, text, false); }
            }
            return draw_rows(root, nav, true);
        }
        menu_qr(status, "");
        let on_form=matches!(nav.page,Page::Host|Page::Join|Page::Private|Page::PrivateHost|Page::PrivateJoin|Page::Official|Page::SoloSettings|Page::Account|Page::Code);
        let active = super::room_status::line();
        let message = active.as_ref().and_then(|line| {
            let end = line.iter().position(|b| *b == 0).unwrap_or(line.len());
            std::str::from_utf8(&line[..end]).ok().filter(|s| !s.is_empty())
        });
        show(status,on_form || message.is_some());
        if let Some(message) = message { paint_text(status,message,false); stamp_code_screen(); }
        else if on_form {
            // On the OpenSmash pages the relay's counts stand in for the idle line while they are known.
            let mut count = [0; crate::dashboard_layout::BANNER_BYTES];
            let mut line = [0; crate::dashboard_layout::MENU_LINE_BYTES];
            let now = super::mode_provider::now_ms();
            let online = crate::net_state::TAPS.online_shown(now)
                .filter(|_| matches!(nav.page, Page::Private | Page::Official));
            // Ruling 987 C: on Pando's page (Account in Pando mode) its counts while they are known.
            let pando = crate::net_state::TAPS.pando_shown(now)
                .filter(|_| nav.page == Page::Account && super::https_probe::pando_page());
            paint_text(status,match (nav.page, online) {
                (Page::Account, _) if pando.is_some() => pando.map_or("", |counts| crate::dashboard_layout::pando_menu_text(counts, &mut line)),
                (Page::Account, _) => "Switch account",
                (_, Some(online)) => crate::dashboard_layout::count_text(online, &mut count),
                _ => "Not connected",
            },false);
        }
    }
    draw_rows(root, nav, signing)
}

/// The rows below the panel's button; with `signing` only the title row.
unsafe fn draw_rows(root:*mut Pane, nav:&Navigation, signing:bool)->bool {
    let labels=editor::labels().unwrap_or_default();
    for (i,&name) in NAMES.iter().enumerate().skip(1) {
        let Some(pane)=find(root,name) else{continue;};
        let mut scratch=[0;64];
        let line=match (nav.page,i) {
            (Page::Private,5) => "Quickplay settings",
            (Page::Menu,1)=>"Smash Switch\nConnect",(Page::Menu,2)=>"Join Eden room",(Page::Menu,3)=>"Host Eden room",
            (Page::Menu,4)=>"OpenSmash",(Page::Menu,5)=>"Account",(Page::Menu,6)=>"Room by code",
            // 0.3.2: on the volunteering row, what volunteering means (Ruling 1283).
            (Page::Code,1) if nav.index==3 => crate::p2p::volunteer::SETTING_TEXT,
            (Page::Code,1)=>if labels.message.is_empty() {"Room by code"} else {labels.message},
            (Page::Code,2)=>"Create room",
            (Page::Code,3)=>if labels.has_password {"Room code  ••••••••"} else {"Room code\nnot set"},
            (Page::Code,4)=>"Join",
            (Page::Code,5)=>if crate::p2p::volunteer::enabled() {"Volunteering: on"} else {"Volunteering: off"},
            (Page::Private,1)=>"OpenSmash",(Page::Private,2)=>"Join private host",(Page::Private,3)=>"Host for OpenSmash",(Page::Private,4)=>"Official rooms",
            (Page::SoloSettings,1)=>if labels.message.is_empty() {"Solo lobby settings"} else {labels.message},
            (Page::SoloSettings,2)=>labels.solo_service.map_or("Select service", |service| service.banner()),
            (Page::SoloSettings,3) if labels.solo_service == Some(crate::relay::quickplay::service::ServiceId::Internal) => "Configured internal endpoint",
            (Page::SoloSettings,3)=>region_row(labels.region),
            (Page::SoloSettings,4)=>if labels.solo_private {"Solo: Private code"} else {"Solo: Public"},
            (Page::SoloSettings,5)=>if labels.has_password {"Private code · set"} else {"Enter private code"},
            (Page::SoloSettings,6)=>"Save Solo settings",
            (Page::Official,1)=>if labels.message.is_empty() {"Official rooms"} else {labels.message},
            (Page::Official,2)=>region_row(labels.region),
            (Page::Official,3)=>if labels.has_password {"Private code · set"} else if super::v3_lobby::enabled() {"Public lobby · add code"} else {"Private code"},
            (Page::Official,4)=>if super::v3_lobby::enabled() {"Lobby browser: on"} else {"Lobby browser: off"},
            (Page::Official,5)=>"Enter rooms",
            (Page::PrivateJoin,1)=>if labels.message.is_empty(){"Join private host"}else{labels.message},
            (Page::PrivateHost,1)=>"Host for OpenSmash",(Page::PrivateJoin,4)=>"Join",(Page::PrivateHost,4)=>"Host",
            (Page::Account,1)=>if labels.message.is_empty() {"Account"} else {labels.message},
            (Page::Account,2)=>"Sign in",(Page::Account,3)=>"Sign out",
            (Page::Account,4)=>if labels.email_set {"Email · set"} else {"Email"},
            (Page::Account,5)=>if labels.account_password_set {"Password · set"} else {"Password"},
            (Page::Join|Page::Host,1) if !labels.message.is_empty()=>labels.message,
            (Page::Join,1)=>"Join Eden room",(Page::Host,1)=>"Host Eden room",
            (Page::Join|Page::PrivateJoin,2) if labels.address[0]==0=>"Host IP\nnot set",
            (Page::Join|Page::PrivateJoin,2)=>field(&mut scratch,"Host IP\n",&labels.address),
            (Page::Host,2)=>field(&mut scratch,"",&labels.address),
            (Page::PrivateHost,2)=>field(&mut scratch,"Console IP\n",&labels.address),
            (Page::Join|Page::Host|Page::PrivateJoin|Page::PrivateHost,3)=>field(&mut scratch,"Port  ",&labels.port),
            (Page::Join|Page::Host,4) if labels.has_password=>"Password  ••••",
            (Page::Join|Page::Host,4)=>"Password",
            (Page::Join|Page::Host,5)=>field(&mut scratch,"Players: ",labels.profile.name().as_bytes()),
            (Page::Join,6)=>"Join",(Page::Host,6)=>"Host",_=>"",
        };
        let line = if signing && i >= 2 { "" } else { line };
        row_color(pane,i==nav.index+2);
        show(pane,!line.is_empty());
        if let Some(label)=find(root,LABELS[i]) {
            show(label,!line.is_empty());
            if !line.is_empty(){paint_text(label,line,i==nav.index+2);}
        }
    }
    true
}

// The selector job runs independently of the dashboard controller. It consumes
// the input context and updates focus (+0x254) and decisions (+0x25c).
#[skyline::hook(offset=0x376bce0)]
unsafe fn eden_connect_selector_input(selector:usize,input:usize) {
    if super::local_scene::main_menu() {
        let base = getRegionAddress(Region::Text) as usize;
        if main_owner::takeover(base) { SERVICE_BUTTON.consume(buttons()); }
    }
    if CAPTURED_SELECTOR.load(Ordering::Acquire)!=selector || !super::local_scene::main_menu() {
        original!()(selector,input);
        // Stock has now built its real decision. Other selectors, buttons and
        // the existing Local Wireless path retain their native behavior.
        if super::local_scene::main_menu() && *((selector+0x25c) as *const i32) == ONLINE_TILE {
            let base = getRegionAddress(Region::Text) as usize;
            if let Some(top) = main_owner::read(base, selector) {
                let owns = top.focus == ONLINE_TILE && top.focused && top.enabled && top.dashboard_clear && top.popup_idle;
                if !super::quickplay::allow_online_decision(owns) {
                    ((selector+0x25c) as *mut i32).write(-1);
                }
            }
        }
    } else {
        // Stock resets the per-frame cancel/close flags before looking at input
        // (376bd10). Without that reset the dashboard consumes the previous
        // close at 1afd670 and discards the new Local Wireless decision.
        ((selector+0x280) as *mut u16).write(0);
        ((selector+0x25c) as *mut i32).write(-1);
        // Mirror the stock LDR Q0 / STP Q0,Q0 using its relocated constant.
        let base=getRegionAddress(Region::Text) as usize;
        let vector=*((base+0x52a8a80) as *const *const [u8;16]);
        ((selector+0x260) as *mut [[u8;16];2]).write([*vector;2]);
    }
}

// The native getter pops its selector argument. Observe it before the pop and
// leave the native Lua result and result count to the original function.
#[skyline::hook(offset=0x3361ee0)]
unsafe fn eden_connect_main_decision(lua: usize) -> i32 {
    main_service_button(lua);
    original!()(lua)
}

/// Read only the live selector argument. Lua calls this binding for other menus too.
unsafe fn main_service_button(lua: usize) {
    if !super::local_scene::main_menu() { return; }
    let base = getRegionAddress(Region::Text) as usize;
    let Some(selector) = main_owner::receiver(lua) else { return; };
    if !main_owner::top_selector(base, selector) { return; }
    let top_input = || main_owner::read(base, selector).map(|top| TopInput {
        focused: top.focused, enabled: top.enabled, tile: top.focus,
        dashboard_closed: top.dashboard_clear, popup_idle: top.popup_idle, decision: top.decision,
    });
    let settled = || main_owner::settled_lua(lua, selector);
    if super::quickplay::needs_stock_reference() && top_input().is_some_and(|top| top.settled_main(settled)) {
        super::quickplay::freeze_stock_reference();
    }
    if SERVICE_BUTTON.pressed(buttons(), crate::relay::quickplay::service::gc_switch(), || top_input().is_some_and(|top| top.accepts_switch(settled))) {
        super::quickplay::switch::request();
    } else if top_input().is_some_and(|top| top.accepts_switch(settled)) {
        // A row passed through for want of a session moves on by itself after its notice.
        super::quickplay::switch::auto_request();
    }
}

unsafe fn move_native_cursor(selector:usize,index:i32) {
    let base=getRegionAddress(Region::Text) as usize;
    let change:unsafe extern "C" fn(usize,i32,u32)=std::mem::transmute(base+0x376d990);
    change(selector,index,0);
}

#[skyline::hook(offset=FRAME)]
unsafe fn eden_connect_dashboard_frame(ctx:usize) {
    let base=getRegionAddress(Region::Text) as usize;
    let captured=CAPTURED_SELECTOR.load(Ordering::Acquire);
    // Returning control to stock must follow restoration of both title buffers.
    if captured != 0 && super::quickplay::save_view::returning() { return; }
    let Some(selector)=ptr(ctx,0x138) else {
        if crate::local_mode::native_input_on_miss(captured,None) {clear_main_row();original!()(ctx);}
        return;
    };
    let Ok(mut nav)=NAV.try_lock() else{
        if crate::local_mode::native_input_on_miss(captured,Some(selector)) {original!()(ctx);}
        return;
    };
    if ptr(selector,0)!=Some(base+0x523d7f8) || *((ctx+0x1f3) as *const u8)!=1 {
        clear_main_row();
        nav.visible=false;
        // Ruling 1322: the panel is no longer active, so a sign-in page open on it is gone.
        super::https_probe::MENU.gone();
        crate::form_state::FORM.nav(Page::Native,0,false);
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
    let Some(root)=root(ctx,selector) else {
        drop(nav);
        if crate::local_mode::native_input_on_miss(captured,Some(selector)) {clear_main_row();original!()(ctx);}
        return;
    };
    if nav.controller!=ctx {nav.controller=ctx;nav.held=buttons();nav.index=0;nav.page=Page::Native;}
    let held=buttons(); let edge=held & !nav.held; nav.held=held;
    if editor::REQUEST.keyboard_owns_input(held) && nav.page.has_keyboard() {
        return;
    }
    let selected=(selector+0x254) as *mut i32;
    let decided=(selector+0x25c) as *mut i32;
    let local_row=selected.read()==3 && super::local_scene::main_menu();
    if nav.page==Page::Native && editor::command_pending() {
        if local_row && (edge&A!=0 || decided.read()==3) {editor::deliberate_stock_entry();}
        else if edge&(A|B)!=0 || decided.read()>=0 {editor::close();}
    }
    let mut stock=true;
    if nav.page==Page::Native {
        if selected.read()==3 && edge&LEFT!=0 && find(root,NAMES[0]).is_some(){CAPTURED_SELECTOR.store(selector,Ordering::Release);move_native_cursor(selector,-1);nav.page=Page::Button;stock=false;decided.write(-1);}
    } else if nav.page==Page::Returning {
        // The native dashboard treats Right as close. Return its input ownership
        // on the release frame so the press that moved focus cannot close it.
        stock=false;
        if held&RIGHT==0 {
            CAPTURED_SELECTOR.store(0,Ordering::Release);
            nav.page=Page::Native;
        }
    } else if nav.page==Page::Departing {
        // The native decision was already submitted; wait for the observed scene entry.
    } else if nav.page==Page::Account && super::https_probe::MENU.is_open() {
        // Ruling 1307 B2: while a sign-in is open on this page, B closes it and the page stays;
        // no other press is taken. Atomics only: the account helper sees its visit end. The
        // shared sign-in serial stays (Ruling 1322): other account jobs are not ended with it.
        stock=false;
        decided.write(-1);
        if edge&B!=0 { super::https_probe::MENU.cancel(); }
    } else if matches!(nav.page,Page::Host|Page::Join|Page::Menu|Page::Private|Page::PrivateHost|Page::PrivateJoin|Page::Official|Page::SoloSettings|Page::Account|Page::Code) && edge&B!=0 {
        editor::close();
        nav.page=match nav.page{Page::Menu=>Page::Button,Page::PrivateJoin|Page::PrivateHost|Page::Official|Page::SoloSettings=>Page::Private,_=>Page::Menu};
        nav.index=0;stock=false;
    } else if edge&B!=0 || *((selector+0x280) as *const u8)!=0 {
        editor::close();
        move_native_cursor(selector,3);CAPTURED_SELECTOR.store(0,Ordering::Release);
        nav.page=Page::Native;
    } else if nav.page==Page::Button && edge&RIGHT!=0 {
        move_native_cursor(selector,3);stock=false;
        nav.page=Page::Returning;
    } else {
        stock=false;
        decided.write(-1);
        let first=usize::from(nav.page==Page::PrivateHost);
        let last=match nav.page {Page::Menu=>4,Page::Code=>crate::form_input::CODE_ACTIONS.len()-1,Page::Host|Page::Join=>4,Page::Account=>crate::form_input::ACCOUNT_ACTIONS.len()-1,Page::SoloSettings=>crate::form_input::SOLO_ACTIONS.len()-1,Page::Private=>crate::form_input::PRIVATE_ACTIONS.len()-1,Page::PrivateHost|Page::PrivateJoin=>2,Page::Official=>3,_=>3};
        if edge&UP!=0 {nav.index=nav.index.saturating_sub(1).max(first);}
        if edge&DOWN!=0 {nav.index=(nav.index+1).min(last);}
        if nav.page==Page::Official && nav.index==0 && edge&(LEFT|RIGHT)!=0 {editor::request(Action::Region);} else if nav.page==Page::Host && nav.index==0 && edge&(LEFT|RIGHT)!=0 {
            editor::request(if edge&RIGHT!=0 {Action::MoreSeats} else {Action::FewerSeats});
        } else if matches!(nav.page,Page::Host|Page::Join) && nav.index==3 && edge&(LEFT|RIGHT)!=0 {
            editor::request(Action::Players);
        } else if edge&A!=0 {
            match nav.page {
                Page::Button=>{nav.page=Page::Menu;nav.index=0;}
                Page::Menu=>{
                    let (page, action) = match nav.index {
                        0 => (Page::Join, Some(Action::JoinForm)),
                        1 => (Page::Host, Some(Action::HostForm)),
                        2 => (Page::Private, Some(Action::OpenSmashMenu)),
                        3 => (Page::Account, Some(Action::AccountForm)),
                        _ => (Page::Code, Some(Action::CodeForm)),
                    };
                    if action.is_none_or(editor::request) {
                        nav.page=page;nav.index=0;
                    }
                }
                Page::Private=>{
                    match crate::form_input::PRIVATE_ACTIONS.get(nav.index).copied() {
                        Some(action) if editor::request(action) => {
                            nav.page = match action {
                                Action::PrivateHost => Page::PrivateHost,
                                Action::OfficialForm => Page::Official,
                                Action::SoloSettings => Page::SoloSettings,
                                _ => Page::PrivateJoin,
                            };
                            nav.index = usize::from(nav.page == Page::PrivateHost);
                        }
                        _ => (),
                    }
                }
                Page::SoloSettings => {
                    editor::request(crate::form_input::SOLO_ACTIONS[nav.index]);
                }
                Page::Official=>{
                    match nav.index {
                        0 => { editor::request(Action::Region); }
                        1 => { editor::request(Action::Password); }
                        2 => super::v3_lobby::toggle(),
                        _ => { editor::request(Action::Submit); }
                    }
                }
                Page::PrivateJoin|Page::PrivateHost=>{
                    editor::request([Action::Address,Action::Port,Action::Submit][nav.index]);
                }
                Page::Host if nav.index==0=>(),
                Page::Host|Page::Join=>{
                    editor::request(crate::form_input::ROOM_FIELDS[nav.index]);
                }
                Page::Account=>{
                    // The painted row is nav.index + 2 (`row_color`); the tests press rows by it.
                    editor::request(crate::form_input::account_action(nav.index + 2));
                }
                Page::Code=>{
                    // 0.3.2: the volunteering row toggles its setting at once (one atomic store).
                    match crate::form_input::CODE_ACTIONS[nav.index] {
                        crate::form_input::Action::Volunteer => { crate::p2p::volunteer::set(!crate::p2p::volunteer::enabled()); }
                        action => { editor::request(action); }
                    }
                }
                _=>(),
            }
        }
        if editor::take_native_entry() {move_native_cursor(selector,3);((selector+0x280) as *mut u16).write(0);CAPTURED_SELECTOR.store(0,Ordering::Release);nav.page=Page::Departing;decided.write(3);stock=true;}
    }
    MAIN_ROW.store(local_row && nav.page==Page::Native,Ordering::Release);
    // Ruling 1322: a sign-in page ends when the panel shows another page, not by elapsed time.
    if nav.page!=Page::Account { super::https_probe::MENU.gone(); }
    if nav.page==Page::Departing || stock && (decided.read()>=0 || edge&(B|(1<<9))!=0 || *((selector+0x280) as *const u8)!=0) {
        nav.visible=false;
        hide_controls(root);
    } else { nav.visible=true; }
    crate::form_state::FORM.nav(nav.page,nav.index,nav.visible);
    drop(nav);
    if stock {original!()(ctx);}
}

/// The list hook's word (`rooms_list::list_word`): the tick of its last frame on the Rooms List,
/// marked during the stock idle scan and its edges (and a rebuild), zero elsewhere. Only the
/// permit (`eden_connect_status_frame`) and the v3 lobby browser (`browser_tick` and its line
/// on that draw) read the marked frames as the Rooms List.
static LIST_TICK:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
pub(super) fn forget_scan() { crate::game_integration::smash::rooms_list::forget_scan(&LIST_TICK); }
/// The stable Rooms List (phase 5) only, zero during the idle scan.
pub(super) fn list_tick()->u64 { crate::game_integration::smash::rooms_list::stable_tick(LIST_TICK.load(Ordering::Acquire)) }
/// The v3 lobby browser's reading (`rooms_list::browser_tick`): the Rooms List with its idle
/// scan, a rebuild only while `held`.
pub(super) fn browser_tick(held:bool)->u64 { crate::game_integration::smash::rooms_list::browser_tick(LIST_TICK.load(Ordering::Acquire),held) }
pub(super) fn tick()->u64 {unsafe{skyline::nn::os::GetSystemTick() as u64}}

/// The system tick of the last frame that drew the room's status line: in the plugin's
/// menu, on the Local Wireless room list or in the waiting room. Those are the screens that
/// show a room's code, and the host of a room by code takes players only while one of them
/// is up (`p2p::admission`). Stored by the frame hook, read by the room worker.
pub(super) static CODE_SCREEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn stamp_code_screen() { CODE_SCREEN.store(tick(), std::sync::atomic::Ordering::Relaxed); }

/// The coordinator's permit to admit (`p2p::admission::Permit`): the last positive
/// observation of a safe waiting room or a stable Rooms List in this visit, zero after an
/// unsafe one. Unlike `CODE_SCREEN` it does not depend on a status line being printed.
pub(super) static WAITING: crate::p2p::admission::Observation<Scene> = crate::p2p::admission::Observation::new();

/// The game's admission scene as the room worker asks it (`p2p::admission::AdmissionScene`):
/// the frame hooks above write, the worker loads. Plain loads, statically dispatched.
pub(super) type Scene = crate::game_integration::smash::Smash;

impl crate::p2p::admission::AdmissionScene for Scene {
    #[inline]
    fn now() -> u64 { tick() }
    #[inline]
    fn observation() -> u64 { WAITING.read() }
    #[inline]
    fn code_screen() -> u64 { CODE_SCREEN.load(std::sync::atomic::Ordering::Relaxed) }
}

// Same phase stack as the native bridge's room_list observer: (current, stack top), none past
// its depth. The rooms list uses phase 2, while Create a Room has phase 3 on this same layout.
unsafe fn phases(ctx:usize,depth:usize,stack:usize,current:usize)->Option<(u32,u32)> {
    let n=((ctx+depth) as *const u32).read();
    (n<19).then(|| (((ctx+current) as *const u32).read(), ((ctx+stack+4*n as usize) as *const u32).read()))
}
#[skyline::hook(offset=0x1859290,inline)]
unsafe fn eden_connect_list_phase(ctx:&skyline::hooks::InlineCtx) {
    use crate::game_integration::smash::rooms_list as rooms;
    if !super::local_scene::active(){forget_scan();return;}
    let owner=ctx.registers[20].x() as usize;
    let base=getRegionAddress(Region::Text) as usize;
    let now=tick();
    // Only a fresh scan or its landing can precede a periodic rebuild.
    let listed=rooms::scan_precedes(LIST_TICK.load(Ordering::Acquire),now);
    // The list phase (5) or the stock idle scan (4) by their own callbacks, then the owner's
    // phases and the list child; read in that order (rooms_list::rooms_list).
    let list=(if ptr(owner,0)==Some(owner) {ptr(owner,8)} else {None})
        .and_then(|callback|callback.checked_sub(base))
        .filter(|&callback|rooms::rooms_list_callback(callback) && ((owner+16) as *const usize).read()==0)
        .and_then(|callback| {
            let top=phases(owner,0x134,0xe8,0x138)?;
            let child=ptr(owner,0x158).and_then(|p|ptr(p,0x80))?;
            let read=|at:usize,offset:usize|((at+offset) as *const u32).read();
            rooms::rooms_list(&rooms::ListFrame{callback,top,depth:read(owner,0x134),previous:read(owner,0x140),
                selections:(read(owner,0x168) as i32,read(child,0x160) as i32),flag:read(child,0x1c4),
                child_depth:read(child,0x124),child:phases(child,0x124,0xd8,0x128)?},listed)
        });
    LIST_TICK.store(rooms::list_word(now,list),Ordering::Release);
}

// Inside the archive consumer, after saving LR but before using the copied archive.
#[skyline::hook(offset=0x42234,inline)]
unsafe fn eden_connect_waiting_archive(ctx:&skyline::hooks::InlineCtx) {
    let base=getRegionAddress(Region::Text) as usize;
    if ctx.registers[30].x() as usize != base+0x3774740 {return;}
    let size=ctx.registers[23].x() as usize;
    // The qualified caller just copied X23 bytes into [X22+0x168] and passed that buffer in X1.
    if u32::try_from(size).is_err(){return;}
    let Some(archive)=ptr(ctx.registers[22].x() as usize,0x168) else{return;};
    if archive != ctx.registers[1].x() as usize {return;}
    let bytes = std::slice::from_raw_parts_mut(archive as *mut u8, size);
    if crate::dashboard_layout::add_mode_banner(bytes) { return; }
    if super::local_scene::active() { crate::dashboard_layout::add_waiting_status(bytes); }
}

/// The region row; with Auto it also names the newest region Auto chose this boot.
fn region_row(choice: crate::relay::official::Choice) -> &'static str {
    match (choice, crate::net_state::TAPS.auto_shown()) {
        (crate::relay::official::Choice::Auto, Some(pick)) => pick.row(),
        _ => choice.label(),
    }
}

unsafe fn draw_mode_banner(root: *mut Pane) {
    let Some(card) = find(root, c"set_parts_btn_online") else { return; };
    let parts = (*card.cast::<Parts>()).layout;
    if parts.is_null() { return; }
    let Some(pane) = find((*parts).root_pane, STATUS_NAME) else { return; };
    let mode = super::quickplay::banner_mode();
    let shown = crate::mode_state::Shown::from_banner(&mode);
    let now = super::mode_provider::now_ms();
    // Only a relay service's own banner gives way to the relay's counts, and on
    // OpenSmash to the region Auto chose, three seconds each: relaxed loads,
    // never on Nintendo or over a cause.
    use crate::net_state::{Turn, TAPS};
    let turn = if matches!(mode, crate::dashboard_layout::BannerMode::Private(_)) && super::quickplay::on_pando() {
        // Ruling 987 C: Pando's counts take turns with its name, as a relay's do.
        crate::net_state::pando_turn(TAPS.pando_shown(now), now)
    } else if matches!(mode, crate::dashboard_layout::BannerMode::Private(_)) {
        let auto = TAPS.auto_shown().filter(|_| super::quickplay::on_opensmash());
        crate::net_state::banner_turn(auto, TAPS.online_shown(now), now)
    } else { Turn::Label };
    let mut buffer = [0; crate::dashboard_layout::BANNER_BYTES];
    // With no text (Nintendo's own Online) the pane is hidden and nothing is drawn.
    let text = match turn {
        Turn::Count(count) => Some(crate::dashboard_layout::count_text(count, &mut buffer)),
        Turn::Region(region) => Some(region.banner()),
        Turn::Pando(counts, split) => Some(crate::dashboard_layout::pando_card_text(counts, split, &mut buffer)),
        Turn::Label => mode.painted(&mut buffer),
    };
    let painted = text.is_none_or(|text| paint_text(pane, text, false));
    show(pane, text.is_some());
    if painted {
        super::mode_provider::PAINTED.record_text(shown, now, turn);
    }
}

#[skyline::hook(offset=0x375ef58,inline)]
unsafe fn eden_connect_status_frame(ctx:&skyline::hooks::InlineCtx) {
    if !super::local_scene::main_menu() && super::local_scene::MODE.visit().is_none(){return;}
    // Same layout the stock pass loads from the holder before calculate.
    let layout=((ctx.registers[23].x() as usize+0x458) as *const *const Layout).read();
    if layout.is_null() || (*layout).layout_name.is_null(){return;}
    let name=CStr::from_ptr((*layout).layout_name).to_bytes();
    if name == b"main_menu" {
        draw_mode_banner((*layout).root_pane);
        return;
    }
    if name==b"pallet_menu" && super::local_scene::main_menu() {
        let snapshot=NAV.try_lock().ok().map(|nav|*nav);
        if let Some(nav)=snapshot.filter(|nav|nav.visible){draw((*layout).root_pane,&nav);}
        return;
    }
    let Some(visit)=super::local_scene::MODE.visit() else{return;};
    let safe=match name {
        b"local_top"=>true,
        b"info_waiting"=>{
            // A safe waiting-room draw can hold WAITING, but cannot continue a scan.
            forget_scan();
            let base=getRegionAddress(Region::Text) as usize;
            ((base+0x53144d8) as *const u8).read()&1!=0 && ((base+0x52c51b0) as *const u8).read()==0x0d
                && ((base+0x53050f0) as *const u32).read()==0x0201_0000
        }
        _=>return,
    };
    // The permit to admit: positive only for the safe waiting room and for the Rooms List in
    // its stable phase, its stock idle scan or the refresh ending it (its phase hook found it
    // within `FRESH`; the refresh only while this visit's observation already holds), whatever
    // the status line holds; any other draw of either takes it away at once.
    let now=tick();
    let positive=if name==b"local_top" {
        crate::game_integration::smash::rooms_list::list_observed(LIST_TICK.load(Ordering::Acquire),now,WAITING.holds(visit.get(),now))
    } else {safe};
    if positive {WAITING.seen(visit.get(),now);} else {WAITING.revoked();}
    // The native waiting room: the creator's hold of the control that hands a room by code
    // over. The pad's state and atomics only; the room worker decides what a hold means.
    if crate::p2p::handover::CREATOR_HANDS_OVER && name==b"info_waiting" {
        crate::game_integration::smash::handover_input::HOLD.sample(safe && buttons() & crate::game_integration::smash::handover_input::BUTTON != 0, super::mode_provider::now_ms());
    }
    let Some(pane)=find((*layout).root_pane,STATUS_NAME) else{return;};
    if name==b"info_waiting" && !safe {show(pane,false);return;}
    // The browser's line on the same reading as the permit, so the idle scan does not swap it
    // for the room's status line.
    let overlay = (name==b"local_top" && positive).then(super::v3_lobby::line).flatten();
    let Some(line)=overlay.or_else(super::room_status::line) else{return;};
    let n=line.iter().position(|b|*b==0).unwrap_or(line.len());
    let text=std::str::from_utf8(&line[..n]).unwrap_or("");
    if name==b"local_top" {lan_qr(pane,text);}
    show(pane,!text.is_empty());
    if !text.is_empty(){paint_text(pane,text,name==b"local_top");stamp_code_screen();}
}

pub(super) fn install() {
    // Switch std mutexes initialize their SDK handle on first lock.
    // Complete initialization for every dashboard reader before publication.
    drop(NAV.lock().unwrap());
    editor::prepare_labels();
    super::v3_lobby::prepare();
    super::room_status::prepare_line();
    let base=unsafe{getRegionAddress(Region::Text)} as usize;
    let guard=|offset, expected| {
        let bytes=unsafe{std::slice::from_raw_parts((base+offset) as *const u8,64)};
        bytes.iter().fold(2166136261u32,|a,b|(a^u32::from(*b)).wrapping_mul(16777619))==expected
    };
    if guard(0x376bce0,0xc61c6866) && guard(0x376d990,0xf9e15f83) && guard(0x37a2270,0xba88e612) && guard(FRAME,0x2b118735) && guard(FIND,0x92399d57) && guard(0x3776a6c,0xf7f826ff) {
        skyline::install_hooks!(eden_connect_selector_input,eden_connect_dashboard_frame);
        // Two branches enter the interior measurement window at 3361f20.
        // Replace only the registered getter's validated, linear function entry.
        if guard(0x3361ee0, 0xccbd0ff9) {
            skyline::install_hooks!(eden_connect_main_decision);
        }
        // The 64-byte status window ends before the CPU pilot HUD guard.
        if guard(0x42234,0x318c150e) && guard(0x375ef44,0x5744339e)
            && guard(0x185928c,0x430716b9) {
            skyline::install_hooks!(eden_connect_waiting_archive,eden_connect_list_phase,eden_connect_status_frame);
        }
    }
}
