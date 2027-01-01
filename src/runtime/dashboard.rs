//! Native dashboard controller and independently named parts added by our
//! resource callback. No pane pointer survives the controller update.
mod main_owner;
use super::editor;
use crate::form_input::main_online::{ServiceButton, TopInput, ONLINE_TILE};
use skyline::hooks::{getRegionAddress, Region};
use skyline::nn::{hid,ui2d::{Layout,Pane,Parts,Picture,TextBox,TextBoxFlag}};
use std::{ffi::CStr,sync::Mutex};

const ICON_NAME:&CStr=c"eden_icon";
const STATUS_NAME:&CStr=c"eden_status";
const FRAME:usize=0x1afd490;
const FIND:usize=0x59970;
const NAMES:[&CStr;10]=[c"eden_btn",c"eden_title",c"eden_field_1",c"eden_field_2",c"eden_field_3",c"eden_field_4",c"eden_field_5",c"eden_field_6",c"eden_field_7",c"eden_field_8"];
const LABELS:[&CStr;10]=[c"eden_label0",c"eden_label1",c"eden_label2",c"eden_label3",c"eden_label4",c"eden_label5",c"eden_label6",c"eden_label7",c"eden_label8",c"eden_label9"];
const PICK_ROWS:[&CStr;10]=[c"ssc_pick_0",c"ssc_pick_1",c"ssc_pick_2",c"ssc_pick_3",c"ssc_pick_4",c"ssc_pick_5",c"ssc_pick_6",c"ssc_pick_7",c"ssc_pick_8",c"ssc_pick_9"];
const PICK_TEXTS:[&CStr;10]=[c"ssc_pick_text0",c"ssc_pick_text1",c"ssc_pick_text2",c"ssc_pick_text3",c"ssc_pick_text4",c"ssc_pick_text5",c"ssc_pick_text6",c"ssc_pick_text7",c"ssc_pick_text8",c"ssc_pick_text9"];
const PICK_MARKS:[&CStr;9]=[c"ssc_pick_mark1",c"ssc_pick_mark2",c"ssc_pick_mark3",c"ssc_pick_mark4",c"ssc_pick_mark5",c"ssc_pick_mark6",c"ssc_pick_mark7",c"ssc_pick_mark8",c"ssc_pick_mark9"];
const PICK_DOTS:[&CStr;9]=[c"ssc_pick_dot1",c"ssc_pick_dot2",c"ssc_pick_dot3",c"ssc_pick_dot4",c"ssc_pick_dot5",c"ssc_pick_dot6",c"ssc_pick_dot7",c"ssc_pick_dot8",c"ssc_pick_dot9"];
const PANEL_DOT:&CStr=c"eden_dot";
const A:u64=1;
const B:u64=2;
const LEFT:u64=(1<<12)|(1<<16);
const UP:u64=(1<<13)|(1<<17);
const RIGHT:u64=(1<<14)|(1<<18);
const DOWN:u64=(1<<15)|(1<<19);

use crate::form_input::Page;
use crate::menu_model::{self as model, Row};
/// The panel: its page, the cursor (index and the row it is on, for `model::follow`), and for
/// the picker over Online Settings the Settings cursor to go back to.
#[derive(Clone,Copy,Default)]
struct Navigation {page:Page,index:usize,row:Option<Row>,under:usize,opener:Option<Row>,asked:Option<Asked>,from:Origin,held:u64,controller:usize,visible:bool}
/// Where the last press for a room came from: the panel opens there again if it came to nothing.
#[derive(Clone,Copy,Default)]
struct Origin {page:Page,index:usize,row:Option<Row>,opener:Option<Row>}
/// A page the player opened and the editor has not answered for yet: the panel stays where it is.
#[derive(Clone,Copy)]
struct Asked {form:u32,action:editor::Action,next:model::Page,row:Row}
static NAV:Mutex<Navigation>=Mutex::new(Navigation{page:Page::Native,index:0,row:None,under:0,opener:None,asked:None,from:Origin{page:Page::Native,index:0,row:None,opener:None},held:0,controller:0,visible:false});

/// The service picker (Ruling 1319): 0 closed, 1 opened by L3 on the main menu's tiles, 2 over
/// Online Settings. Its cursor, and the input it last saw on the tiles. Atomics only: the
/// selector-input hook and the panel's frame hook both drive it.
static PICK: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static PICK_CURSOR: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static PICK_HELD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// The picker's panes are shown and must be hidden once it closes.
static PICK_SHOWN: AtomicBool = AtomicBool::new(false);
const PICK_TILES: u8 = 1;
const PICK_PANEL: u8 = 2;
/// A service's own words in the picker's panes, over the main menu's tiles; A or B closes them.
const PICK_NOTICE: u8 = 3;
/// `NOTICE_OF`: SSC's own words about the kept room.
const ROOM_NOTICE: u8 = u8::MAX;
/// SSC's own words about a simulation number of OpenSmash that it was not tested with.
const UNTESTED_NOTICE: u8 = u8::MAX - 1;
/// Whose words: a `menu_model::Service`, `ROOM_NOTICE` or `UNTESTED_NOTICE`.
static NOTICE_OF: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// The row that closes them.
const NOTICE_CLOSE: &str = "OK";

/// The picker's cursor before a published view placed it (Ruling 1330 B: it waits a frame).
const UNSET: u8 = u8::MAX;
/// A pick not yet taken (a switch running): its entry + 1, tried again every frame; 0 none.
static PICK_PENDING: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Opens the picker; its cursor goes on the selected service on the first frame with a view.
fn open_picker(from: u8) {
    super::parked::ask();
    PICK_CURSOR.store(UNSET, Ordering::Relaxed);
    PICK_PENDING.store(0, Ordering::Relaxed);
    PICK.store(from, Ordering::Release);
}

/// The cursor for `view`: the selected service until one was placed.
fn picker_cursor(view: &model::View) -> usize {
    match PICK_CURSOR.load(Ordering::Relaxed) {
        UNSET => model::start(model::Page::Picker, view),
        raw => usize::from(raw).min(view.entries().len().saturating_sub(1)),
    }
}

/// One picker input edge. True when the picker closed (A chose, B cancelled).
fn picker_input(edge: u64) -> bool {
    // A frame that finds the editor publishing (or nothing published yet) has no list: it keeps
    // the cursor where it is and takes only B. An empty list would put the cursor on entry 1.
    let Some(view) = editor::labels().map(|l| l.view) else {
        if edge & B != 0 { PICK.store(0, Ordering::Release); return true; }
        return false;
    };
    if edge & B != 0 { PICK_PENDING.store(0, Ordering::Relaxed); PICK.store(0, Ordering::Release); return true; }
    // Ruling 1330 B: a pick the switch could not take yet is not lost; it is tried again on every
    // frame and the picker stays open until it is taken (or B gives it up). A pick that waiting
    // cannot help (no switch or teardown runs) ends here: the picker closes with the cause shown.
    let pending = PICK_PENDING.load(Ordering::Relaxed);
    if pending != 0 {
        if super::menu_view::choose(usize::from(pending - 1)) || !super::menu_view::pick_waits() {
            PICK_PENDING.store(0, Ordering::Relaxed); PICK.store(0, Ordering::Release); return true;
        }
        return false;
    }
    let count = view.entries().len();
    let cursor = picker_cursor(&view);
    let mut next = cursor;
    if edge & UP != 0 { next = cursor.saturating_sub(1); }
    if edge & DOWN != 0 { next = (cursor + 1).min(count.saturating_sub(1)); }
    PICK_CURSOR.store(next as u8, Ordering::Relaxed);
    if edge & A != 0 && count > 0 {
        if let model::Act::Choose(i) = model::press(model::Page::Picker, Row::Entry(next as u8), model::Key::A, &view) {
            // ssc-service-select's lock-free call: the choice is at once the selected one.
            if super::menu_view::choose(usize::from(i)) || !super::menu_view::pick_waits() { PICK.store(0, Ordering::Release); return true; }
            PICK_PENDING.store(i + 1, Ordering::Relaxed);
        }
    }
    false
}
use std::sync::atomic::{AtomicBool,AtomicUsize,Ordering};
static CAPTURED_SELECTOR:AtomicUsize=AtomicUsize::new(0);
static MAIN_ROW:AtomicBool=AtomicBool::new(false);
static SERVICE_BUTTON: ServiceButton = ServiceButton::new();

pub(super) fn retire_service_button() {
    SERVICE_BUTTON.retire();
    crate::service_notice::POPUP.left_main();
    let _ = PICK.compare_exchange(PICK_NOTICE, 0, Ordering::AcqRel, Ordering::Acquire);
}

pub(super) fn clear_main_row() { MAIN_ROW.store(false,Ordering::Release); CAPTURED_SELECTOR.store(0,Ordering::Release); }
pub(super) fn main_entry_selected() -> bool {
    super::local_scene::main_menu() && MAIN_ROW.load(Ordering::Acquire)
}

/// B on the first connected pad. Called from the game frame; reads the pad state only.
pub(super) fn b_down()->bool { (unsafe { buttons() }) & B != 0 }

pub(super) unsafe fn buttons()->u64 {
    connected_buttons().unwrap_or(0)
}
unsafe fn connected_buttons() -> Option<u64> { connected_pad().map(|(held, _)| held) }
/// The first connected pad's buttons, and whether it is a GameCube controller.
unsafe fn connected_pad() -> Option<(u64, bool)> {
    let pad = read_pad();
    if let Some((_, gamecube)) = pad { crate::game_integration::smash::new_code_input::NEW_CODE.pad(gamecube); }
    pad
}
unsafe fn read_pad() -> Option<(u64, bool)> {
    for id in [0u32,0x20] {
        let style=hid::GetNpadStyleSet(&id).flags;
        if style==0 {continue;}
        if style & 32 != 0 {
            let mut s=hid::NpadGcState::default();hid::GetNpadGcState(&mut s,&id);return Some((s.Buttons,true));
        }
        let mut s=hid::NpadHandheldState::default();
        if style&2!=0 {hid::GetNpadHandheldState(&mut s,&id);}
        else if style&4!=0 {hid::GetNpadJoyDualState(&mut s,&id);}
        else if style&8!=0 {hid::GetNpadJoyLeftState(&mut s,&id);}
        else if style&16!=0 {hid::GetNpadJoyRightState(&mut s,&id);}
        else {hid::GetNpadFullKeyState(&mut s,&id);}
        return Some((s.Buttons,false));
    }
    None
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
/// The status pane a sign-in moved and whose idle geometry `PANEL_IDLE` holds; 0 when none. Never the
/// pane's user data: the game copies the layout's user data only up to its first NUL, so its other
/// bytes are stale heap and read as "moved" on some starts (boot ssc032-text-sfB: x, width and font
/// width restored to zero, the message line invisible).
static MOVED_PANE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The sign-in text's width per line at 17 x 24 inside the 580-unit box, in hundredths of an em.
const SIGN_IN_EM: u32 = 3_400;
/// A text line at font 24.
const SIGN_IN_LINE: f32 = 24.0;

// Ruling 1307 B2: a main-menu sign-in on the side panel. While its address is shown, the status
// line becomes smaller centred lines above the code, wrapped inside the panel (the coordinator's
// answer to ssc-menu's 13:16Z finding); the QR code moves down by the lines past two. When it is
// gone, the line and the code are as they were.
unsafe fn menu_qr(status: *mut Pane, text: &str, lines: usize) {
    use std::sync::atomic::Ordering::Relaxed;
    use crate::dashboard_layout::{PANEL_QR, ROW_X, STATUS_SIZE};
    let Some(backing) = qr_backing(status) else { return };
    let url = qr_url(text);
    let tb = &mut *status.cast::<TextBox>();
    let moved = MOVED_PANE.load(Relaxed) == status as usize;
    let extra = lines.saturating_sub(2) as f32 * SIGN_IN_LINE;
    if url.is_some() && !moved {
        let saved = [tb.pos_x, tb.pos_y, tb.size_x, tb.size_y, tb.font_size_x, tb.font_size_y];
        for (slot, value) in PANEL_IDLE.iter().zip(saved) { slot.store(value.to_bits(), Relaxed); }
        PANEL_IDLE[6].store(u32::from(tb.base_position) | u32::from(tb.text_position) << 8 | u32::from(tb.bits & 3) << 16, Relaxed);
        tb.base_position = 0;
        tb.text_position = 0; // ui2d horizontal center, vertical center
        tb.bits &= !3;
        tb.pos_x = ROW_X;
        tb.size_x = STATUS_SIZE.0;
        tb.font_size_x = 17.0;
        tb.font_size_y = 24.0;
        MOVED_PANE.store(status as usize, Relaxed);
    } else if url.is_none() && moved {
        let [x, y, w, h, fx, fy] = std::array::from_fn(|i| f32::from_bits(PANEL_IDLE[i].load(Relaxed)));
        let packed = PANEL_IDLE[6].load(Relaxed);
        tb.pos_x = x; tb.pos_y = y; tb.size_x = w; tb.size_y = h; tb.font_size_x = fx; tb.font_size_y = fy;
        tb.base_position = packed as u8;
        tb.text_position = (packed >> 8) as u8;
        tb.bits = (tb.bits & !3) | ((packed >> 16) & 3) as u16;
        MOVED_PANE.store(0, Relaxed);
        (*backing).pos_y = PANEL_QR.1;
        tb.flags |= 1 << 4;
        tb.bits |= 1 << TextBoxFlag::IsPTDirty as u8;
        paint_qr(backing, None);
        return;
    }
    if url.is_some() {
        // The lines' block grows downwards from under the title; the code follows it.
        let height = 96.0 + extra;
        let (y, qr) = (262.0 - extra / 2.0, PANEL_QR.1 - extra);
        if tb.pos_y != y || tb.size_y != height || (*backing).pos_y != qr {
            tb.pos_y = y;
            tb.size_y = height;
            (*backing).pos_y = qr;
            (*backing).flags |= 1 << 4;
            tb.flags |= 1 << 4;
            tb.bits |= 1 << TextBoxFlag::IsPTDirty as u8;
        }
    }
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
unsafe fn paint_text(p:*mut Pane,text:&str,focus:bool) -> bool { paint_units::<97>(p,text,focus) }
unsafe fn paint_units<const N: usize>(p:*mut Pane,text:&str,focus:bool) -> bool {
    let tb=&mut *(p as *mut TextBox);
    // TrainingRooms ui/pane.rs: let the game's UI job own and resize its
    // TextBox buffer. Only call the native setter when the text has changed.
    let mut units=[0u16;N];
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

unsafe fn hide_controls(root:*mut Pane) {
    for &name in NAMES.iter().chain(LABELS.iter()).chain([ICON_NAME,c"eden_form_status",c"ssc_qr",PANEL_DOT,MESSAGE_BG].iter()).chain(MESSAGE_PANES.iter()) {
        if let Some(pane)=find(root,name){show(pane,false);}
    }
}

// The stock focus fill measures sRGB 0,222,255. UI vertex colors are linear.
unsafe fn row_color(pane:*mut Pane,selected:bool) {
    let color=if selected {[0,186,255,255]} else {[3,3,3,255]};
    (*(pane as *mut Picture)).vertex_colors=[color;4];
}

/// A status dot (its own pane: colour is per pane) in green, red or gray, or hidden; the darker
/// shade on the focus bar.
unsafe fn paint_dot(pane:*mut Pane, status:Option<model::Status>, focused:bool) {
    show(pane, status.is_some());
    let Some(status) = status else { return };
    if paint_text(pane, model::DOT, false) {
        let [r,g,b] = status.linear(focused);
        (*pane.cast::<TextBox>()).set_color(r,g,b,255);
    }
}

/// The message box's panes: its backing, then its lines from the top, each a plain pane (the
/// sign-in's status pane carries no message line: smoke boot aa5df7d lost every first line there).
const MESSAGE_BG:&CStr=c"eden_msg_bg";
const MESSAGE_PANES:[&CStr;crate::dashboard_layout::MESSAGE_LINES]=[c"eden_msg_0",c"eden_msg_1",c"eden_msg_2",c"eden_msg_3",c"eden_msg_4",c"eden_msg_5",c"eden_msg_6",c"eden_msg_7"];

/// Hides the message box: its backing and its lines.
unsafe fn hide_message(root:*mut Pane) {
    for &name in [MESSAGE_BG].iter().chain(MESSAGE_PANES.iter()) {
        if let Some(pane)=find(root,name){show(pane,false);}
    }
}

/// Places a pane at `y`, `h` high, only when that changes; `text` for a text box.
unsafe fn place(pane:*mut Pane, y:f32, h:f32, text:bool) {
    if (*pane).pos_y != y || (*pane).size_y != h {
        (*pane).pos_y = y;
        (*pane).size_y = h;
        (*pane).flags |= 1 << 4;
        if text { (*pane.cast::<TextBox>()).bits |= 1 << TextBoxFlag::IsPTDirty as u8; }
    }
}

/// A text box's whole place, only when something of it changes.
unsafe fn place_text(pane:*mut Pane, (x,y):(f32,f32), (w,h):(f32,f32), font:(f32,f32)) {
    let tb = &mut *pane.cast::<TextBox>();
    if (tb.pos_x, tb.size_x, tb.font_size_x, tb.font_size_y) != (x, w, font.0, font.1) {
        tb.pos_x = x; tb.size_x = w; tb.font_size_x = font.0; tb.font_size_y = font.1;
        tb.flags |= 1 << 4;
        tb.bits |= 1 << TextBoxFlag::IsPTDirty as u8;
    }
    place(pane, y, h, true);
}

/// The room's line on one of the game's two screens: with the host's button (`code`) it is two
/// lines in a larger font. On the list only the font changes: the sign-in moves that pane itself.
unsafe fn place_screen_line(pane:*mut Pane, list:bool, code:bool) {
    let (y,font)=crate::dashboard_layout::screen_line(list,code);
    let tb=&mut *pane.cast::<TextBox>();
    if (tb.font_size_x,tb.font_size_y)!=font {
        (tb.font_size_x,tb.font_size_y)=font;
        tb.bits|=1<<TextBoxFlag::IsPTDirty as u8;
    }
    if !list {place(pane,y,(*pane).size_y,true);}
}

/// The message box under the rows (Ruling 1322): the room's line, else why the last join came to
/// nothing (`turn_back`), else the page's message (on
/// the volunteering row what volunteering means), else the page's idle text; wrapped inside the
/// panel, in all the height under the page's last row.
unsafe fn paint_status(root:*mut Pane, nav:&Navigation, view:&model::View) {
    let (page, index) = match nav.page { Page::Picker => (model::Page::Settings, nav.under), page => (page.menu().unwrap_or_default(), nav.index) };
    let rows = model::rows(page, view);
    let active = super::room_status::line();
    let room = active.as_ref().and_then(|line| {
        let end = line.iter().position(|b| *b == 0).unwrap_or(line.len());
        std::str::from_utf8(&line[..end]).ok().filter(|s| !s.is_empty())
    });
    let mut count = [0; crate::dashboard_layout::BANNER_BYTES];
    let mut line = [0; crate::dashboard_layout::MENU_LINE_BYTES];
    let now = super::mode_provider::now_ms();
    let message = model::line(page, rows.get(index), view, &editor::BACK, now);
    let text = if let Some(room) = room { stamp_code_screen(); room }
        else if !message.is_empty() { message }
        else if page == model::Page::Settings && view.service == model::Service::Pando {
            // Ruling 987 C: on Pando's settings its counts while they are known.
            crate::net_state::TAPS.pando_shown(now).map_or("Switch account", |counts| crate::dashboard_layout::pando_menu_text(counts, &mut line))
        } else if page == model::Page::Settings {
            crate::net_state::TAPS.online_shown(now).map_or("Switch account", |online| crate::dashboard_layout::count_text(online, &mut count))
        } else { "Not connected" };
    // The box under the page's last row, sized to its lines; one 96-unit pane per line, over a
    // backing in the rows' colour (boot ssc032-int-sf1, finding D).
    let mut wrapped = [0; 2 * model::MESSAGE_UNITS];
    let (text, _) = crate::signin_page::wrap(text, model::STATUS_EM, &mut wrapped);
    let lines = model::message_lines(text);
    let count = lines.iter().take_while(|line| line.is_some()).count();
    let layout = crate::dashboard_layout::message_layout(rows.len(), count);
    // The player has the service's words before them here: they need not come up once more.
    if let Some(service) = model::words_of(message, view).filter(|_| layout.is_some()) { crate::service_notice::POPUP.read(service); }
    if let Some(bg) = find(root, MESSAGE_BG) {
        if let Some((y, h, _)) = layout {
            (*(bg as *mut Picture)).vertex_colors = [[3,3,3,255];4];
            place(bg, y, h, false);
        }
        show(bg, layout.is_some());
    }
    for (i, &name) in MESSAGE_PANES.iter().enumerate() {
        let Some(pane) = find(root, name) else { continue };
        let line = layout.and(lines[i]);
        if let (Some((_, _, at)), Some(line)) = (layout, line) {
            place(pane, at[i], crate::dashboard_layout::STATUS_FONT.1 + 2.0, true);
            show(pane, paint_text(pane, line, false));
        } else {
            show(pane, false);
        }
    }
}
unsafe fn draw(root:*mut Pane, nav:&Navigation)->bool {
    let Some(button)=find(root,NAMES[0]) else{return false;};
    let form=nav.page.menu().is_some();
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
    let Some(labels) = editor::labels() else { return true };
    let view = labels.view;
    // Ruling 1307 B2: a sign-in opened on Online Settings is drawn here: its lines and its QR
    // code in place of the rows below the title. Drawing it keeps it open.
    let signing = nav.page == Page::Settings && super::https_probe::MENU.is_open();
    if signing { super::https_probe::MENU.shown(tick()); }
    if let Some(status)=find(root,c"eden_form_status"){
        if signing {
            // A frame that finds the line busy keeps its last picture.
            let mut backed = None;
            if let Some(line) = super::https_probe::MENU.line() {
                let end = line.iter().position(|b| *b == 0).unwrap_or(line.len());
                let raw = std::str::from_utf8(&line[..end]).unwrap_or("");
                let mut wrapped = [0; 2 * crate::signin_page::LINE_BYTES];
                let (text, lines) = crate::signin_page::wrap(raw, SIGN_IN_EM, &mut wrapped);
                // The address for the code comes from the unwrapped text.
                menu_qr(status, raw, lines);
                let shown = !text.is_empty() && paint_text(status, text, false);
                show(status, shown);
                if shown { backed = Some(((*status).pos_y, (*status).size_y)); }
            }
            hide_message(root);
            // The sign-in's lines on the message box's dark backing (drawn before the status pane
            // in the layout, so behind it), placed over the lines' own block.
            // A busy frame keeps the backing with the picture it keeps.
            let busy = backed.is_none() && (*status).flags & 1 != 0;
            if busy { backed = Some(((*status).pos_y, (*status).size_y)); }
            if let (Some((y, h)), Some(bg)) = (backed, find(root, MESSAGE_BG)) {
                (*(bg as *mut Picture)).vertex_colors = [[3,3,3,255];4];
                place(bg, y, h, false);
                show(bg, true);
            }
            return draw_rows(root, nav, &labels, true);
        }
        menu_qr(status, "", 0);
        show(status, false);
        if form { paint_status(root, nav, &view); } else { hide_message(root); }
    }
    if !form {
        // The closed button: only the button, never the rows behind it (boot ssc032-int-sf1,
        // picture 2: Main's rows and the cut label between them).
        for &name in NAMES[1..].iter().chain(LABELS[1..].iter()).chain([PANEL_DOT].iter()) {
            if let Some(pane)=find(root,name){show(pane,false);}
        }
        return true;
    }
    draw_rows(root, nav, &labels, signing)
}

/// The rows below the panel's button, from the menu model; with `signing` only the title row.
unsafe fn draw_rows(root:*mut Pane, nav:&Navigation, labels:&editor::Labels, signing:bool)->bool {
    let view = &labels.view;
    // Under the picker the panel keeps Online Settings, its cursor on Selected Service.
    let (page, index) = match nav.page { Page::Picker => (model::Page::Settings, nav.under), page => (page.menu().unwrap_or_default(), nav.index) };
    let rows = model::rows(page, view);
    for (i,&name) in NAMES.iter().enumerate().skip(1) {
        let Some(pane)=find(root,name) else{continue;};
        let mut scratch=[0;192];
        let line = if i == 1 { model::title(page, view) }
            else { rows.get(i - 2).map_or("", |row| model::text(row, view, labels.glyphs, &mut scratch)) };
        let line = if signing && i >= 2 { "" } else { line };
        let selected = i >= 2 && i - 2 == index && nav.page != Page::Picker;
        row_color(pane,selected);
        show(pane,!line.is_empty());
        if let Some(label)=find(root,LABELS[i]) {
            show(label,!line.is_empty());
            if !line.is_empty(){paint_text(label,line,selected);}
        }
    }
    if let Some(dot) = find(root, PANEL_DOT) {
        let status = rows.get(0).filter(|_| !signing).and_then(|row| model::dot(row, view));
        paint_dot(dot, status, index == 0 && nav.page != Page::Picker);
    }
    true
}

/// The service picker over the main menu (Ruling 1319), drawn from the same model; its panes
/// hidden once it closes.
unsafe fn draw_picker(root:*mut Pane) {
    let open = PICK.load(Ordering::Acquire) != 0;
    if !open {
        if PICK_SHOWN.swap(false, Ordering::AcqRel) {
            for &name in PICK_ROWS.iter().chain(PICK_TEXTS.iter()).chain(PICK_MARKS.iter()).chain(PICK_DOTS.iter()).chain([c"ssc_pick_bg"].iter()) {
                if let Some(pane) = find(root, name) { show(pane, false); }
            }
        }
        return;
    }
    if PICK.load(Ordering::Acquire) == PICK_NOTICE { draw_notice(root); return; }
    let Some(labels) = editor::labels() else { return };
    let view = &labels.view;
    PICK_SHOWN.store(true, Ordering::Release);
    let rows = model::rows(model::Page::Picker, view);
    let cursor = picker_cursor(view);
    // Up to eight entries, scrolled with the cursor; the frame ends under the last one shown
    // (boot ssc032-int-sf1, picture 4).
    let (first, shown) = model::pick_window(rows.len(), cursor);
    if let Some(bg) = find(root, c"ssc_pick_bg") {
        use crate::dashboard_layout::{pick_y, ROW_HEIGHT};
        let top = pick_y(0) + ROW_HEIGHT / 2.0 + 6.0;
        let bottom = pick_y(shown.max(1)) - ROW_HEIGHT / 2.0 - 6.0;
        (*(bg as *mut Picture)).vertex_colors = [[24,24,24,255];4];
        place(bg, (top + bottom) / 2.0, top - bottom, false);
        show(bg, true);
    }
    for i in 0..PICK_ROWS.len() {
        let row = if i == 0 || i > shown { None } else { rows.get(first + i - 1) };
        let mut scratch = [0; 192];
        let line = match (i, row) { (0, _) => model::PICKER_TITLE, (_, Some(row)) => model::text(row, view, labels.glyphs, &mut scratch), _ => "" };
        let selected = i >= 1 && first + i - 1 == cursor;
        // Each pane at the picker's own place: a notice may have moved it.
        use crate::dashboard_layout::{pick_y, PICK_TEXT, ROW_FONT, ROW_HEIGHT, ROW_TEXT_WIDTH};
        if let Some(pane) = find(root, PICK_ROWS[i]) { place(pane, pick_y(i), ROW_HEIGHT, false); row_color(pane, selected); show(pane, !line.is_empty()); }
        if let Some(text) = find(root, PICK_TEXTS[i]) {
            let (x, w) = if i == 0 { (0.0, ROW_TEXT_WIDTH) } else { PICK_TEXT };
            place_text(text, (x, pick_y(i)), (w, ROW_HEIGHT - 2.0), ROW_FONT);
            show(text, !line.is_empty()); if !line.is_empty() { paint_text(text, line, selected); }
        }
        if i == 0 { continue; }
        if let Some(mark) = find(root, PICK_MARKS[i - 1]) {
            let marked = row.is_some_and(|row| model::marked(row, view));
            show(mark, marked);
            if marked { paint_text(mark, model::MARK, selected); }
        }
        if let Some(dot) = find(root, PICK_DOTS[i - 1]) { paint_dot(dot, row.and_then(|row| model::dot(row, view)), selected); }
    }
}

/// Why the service turned the player away, in its own words, in the picker's panes: the service's
/// name, the lines, and the row that closes it.
unsafe fn draw_notice(root:*mut Pane) {
    use crate::dashboard_layout::{notice_layout, NOTICE_FONT, NOTICE_LINE, ROW_FONT, ROW_HEIGHT, ROW_TEXT_WIDTH};
    use crate::relay::quickplay::service::ServiceId;
    let of = NOTICE_OF.load(Ordering::Relaxed);
    let room = of == ROOM_NOTICE;
    let (service, title) = if room { (model::Service::OpenSmash, "Smash Switch Connect") } else if of == model::Service::Pando as u8 { (model::Service::Pando, ServiceId::Pando.banner()) }
        else { (model::Service::OpenSmash, ServiceId::OpenSmash.banner()) };
    // A frame that finds a plugin thread writing it keeps its last picture.
    let own = if room { Some(crate::kept_room::TEXT) } else if of == UNTESTED_NOTICE { Some(crate::service_notice::UNTESTED_TEXT) } else { None };
    let notice = if let Some(text) = own { Some(crate::service_notice::Notice::own(text)) } else { crate::service_notice::peek(service) };
    let Some(notice) = notice else { return };
    PICK_SHOWN.store(true, Ordering::Release);
    let mut wrapped = [0; 2 * model::MESSAGE_UNITS];
    let (text, _) = crate::signin_page::wrap(notice.as_str(), crate::service_notice::PANEL_EM, &mut wrapped);
    let lines = model::message_lines(text);
    let at = notice_layout(lines.iter().take_while(|line| line.is_some()).count());
    if let Some(bg) = find(root, c"ssc_pick_bg") {
        (*(bg as *mut Picture)).vertex_colors = [[24,24,24,255];4];
        place(bg, 0.0, at.height, false);
        show(bg, true);
    }
    let last = PICK_ROWS.len() - 1;
    for i in 0..=last {
        // The words lie on the backing: only the title and the closing row have a row of their own.
        let row = match i { 0 => Some(at.title), i if i == last => Some(at.close), _ => None };
        if let Some(pane) = find(root, PICK_ROWS[i]) {
            if let Some(y) = row { place(pane, y, ROW_HEIGHT, false); row_color(pane, i == last); }
            show(pane, row.is_some());
        }
        let Some(pane) = find(root, PICK_TEXTS[i]) else { continue };
        let line = match i { 0 => title, i if i == last => NOTICE_CLOSE, _ => lines.get(i - 1).copied().flatten().unwrap_or("") };
        // The entries' panes start at their left edge: the closing word's box is as wide as the word.
        let (y, size, font) = match i {
            0 => (at.title, (ROW_TEXT_WIDTH, ROW_HEIGHT - 2.0), ROW_FONT),
            i if i == last => (at.close, (42.0, ROW_HEIGHT - 2.0), ROW_FONT),
            _ => (at.lines.get(i - 1).copied().unwrap_or(0.0), (ROW_TEXT_WIDTH, NOTICE_LINE), NOTICE_FONT),
        };
        place_text(pane, (0.0, y), size, font);
        show(pane, !line.is_empty());
        if !line.is_empty() { paint_text(pane, line, i == last); }
    }
    for &name in PICK_MARKS.iter().chain(PICK_DOTS.iter()) { if let Some(pane) = find(root, name) { show(pane, false); } }
}

// The selector job runs independently of the dashboard controller. It consumes
// the input context and updates focus (+0x254) and decisions (+0x25c).
#[skyline::hook(offset=0x376bce0)]
unsafe fn eden_connect_selector_input(selector:usize,input:usize) {
    if super::local_scene::main_menu() {
        // Online shares Main's selector and layout. Its decisions are not Main tiles.
        if super::quickplay::save_view::private_online_menu() {
            return original!()(selector,input);
        }
        let base = getRegionAddress(Region::Text) as usize;
        let takeover = main_owner::takeover(base);
        if takeover { SERVICE_BUTTON.consume(buttons()); }
        // Ruling 1319: the service picker L3 opened owns the main menu's input while it is
        // up. The tiles keep their focus and take no decision; pad state and atomics only.
        // A service's words over the tiles own it the same way until A or B.
        let pick = PICK.load(Ordering::Acquire);
        if super::quickplay::save_view::entry_pending() && main_owner::top_selector(base, selector) {
            let pad = connected_buttons();
            SERVICE_BUTTON.consume(pad.unwrap_or(0));
            let owns = pick == 0 && !takeover && pad.is_some_and(|held| held & B == 0)
                && main_owner::read(base, selector).is_some_and(|top|
                    top.focus == ONLINE_TILE && top.focused && top.enabled && top.dashboard_clear && top.popup_idle);
            let enter = super::quickplay::resume_online_decision(owns);
            ((selector+0x280) as *mut u16).write(0);
            ((selector+0x25c) as *mut i32).write(if enter { ONLINE_TILE } else { -1 });
            return;
        }
        if matches!(pick, PICK_TILES | PICK_NOTICE) && main_owner::top_selector(base, selector) {
            let pad = connected_buttons();
            let held = pad.unwrap_or(0);
            SERVICE_BUTTON.consume(held);
            let closed = if pick == PICK_NOTICE {
                let close = crate::service_notice::Popup::close_pressed(&PICK_HELD, pad, takeover)
                    || NOTICE_OF.load(Ordering::Relaxed) == ROOM_NOTICE && !super::parked::held();
                if close { PICK.store(0, Ordering::Release); }
                close
            } else { picker_input(held & !PICK_HELD.swap(held, Ordering::Relaxed)) };
            let focus = Some(PICK_CURSOR.load(Ordering::Relaxed)).filter(|c| !closed && pick == PICK_TILES && *c != UNSET).map(Row::Entry);
            crate::form_state::FORM.nav(if closed { Page::Native } else { Page::Picker }, focus, !closed);
            ((selector+0x280) as *mut u16).write(0);
            ((selector+0x25c) as *mut i32).write(-1);
            let vector=*((base+0x52a8a80) as *const *const [u8;16]);
            ((selector+0x260) as *mut [[u8;16];2]).write([*vector;2]);
            return;
        }
    }
    if CAPTURED_SELECTOR.load(Ordering::Acquire)!=selector || !super::local_scene::main_menu() {
        original!()(selector,input);
        // No other tile opens while the title still has a service's save.
        let decision = *((selector+0x25c) as *const i32);
        #[cfg(feature = "diag")]
        if decision >= 0 && super::local_scene::main_menu() {
            let top = main_owner::top_selector(getRegionAddress(Region::Text) as usize, selector);
            super::parked::step(if top { b'T' } else { b't' }, decision as u32);
        }
        // Online waits for the end of a hand-over this creator left: 20 s at most.
        if decision == ONLINE_TILE && super::local_scene::main_menu() && super::parked::handing()
            && main_owner::top_selector(getRegionAddress(Region::Text) as usize, selector) { ((selector+0x25c) as *mut i32).write(-1); }
        // Any tile ends a kept room; its members are still told.
        if decision >= 0 && super::local_scene::main_menu() && super::parked::held()
            && main_owner::top_selector(getRegionAddress(Region::Text) as usize, selector) { super::parked::ask(); }
        if super::local_scene::main_menu() && decision != ONLINE_TILE {
            let base = getRegionAddress(Region::Text) as usize;
            if decision >= 0 && super::quickplay::save_view::owns_image() && main_owner::top_selector(base, selector) {
                ((selector+0x25c) as *mut i32).write(-1);
            }
        }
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
    if super::quickplay::save_view::private_online_menu() {
        SERVICE_BUTTON.consume(buttons());
        return;
    }
    let top_input = || main_owner::read(base, selector).map(|top| TopInput {
        focused: top.focused, enabled: top.enabled, tile: top.focus,
        dashboard_closed: top.dashboard_clear, popup_idle: top.popup_idle, decision: top.decision,
    });
    let settled = || main_owner::settled_lua(lua, selector);
    super::quickplay::save_view::at_top(|| top_input().is_some_and(|top| top.settled_main(settled)));
    if super::quickplay::needs_stock_reference() && top_input().is_some_and(|top| top.settled_main(settled)) {
        super::quickplay::freeze_stock_reference();
    }
    if PICK.load(Ordering::Acquire) != 0 || super::quickplay::save_view::entry_pending() {
        // The picker is up: its own input path takes the pad.
    } else if SERVICE_BUTTON.pressed(buttons(), crate::relay::quickplay::service::gc_switch(), || top_input().is_some_and(|top| top.accepts_switch(settled))) {
        // Ruling 1319: L3 (and the GameCube X+Y hold) opens the service picker; nothing cycles.
        PICK_HELD.store(buttons(), Ordering::Relaxed);
        open_picker(PICK_TILES);
    } else if let Some(top) = top_input().filter(|top| top.settled_main(settled)) {
        if super::parked::news() {
            PICK_HELD.store(connected_buttons().unwrap_or(A | B), Ordering::Relaxed);
            NOTICE_OF.store(ROOM_NOTICE, Ordering::Relaxed);
            PICK.store(PICK_NOTICE, Ordering::Release);
        } else if super::quickplay::untested_waits() && crate::service_notice::UNTESTED.take() {
            PICK_HELD.store(connected_buttons().unwrap_or(A | B), Ordering::Relaxed);
            NOTICE_OF.store(UNTESTED_NOTICE, Ordering::Relaxed);
            PICK.store(PICK_NOTICE, Ordering::Release);
        } else if let Some(service) = notice_due() {
            // The service said why the player cannot go online: on any tile.
            PICK_HELD.store(connected_buttons().unwrap_or(A | B), Ordering::Relaxed);
            NOTICE_OF.store(service as u8, Ordering::Relaxed);
            PICK.store(PICK_NOTICE, Ordering::Release);
        } else if top.tile == ONLINE_TILE {
            // A row passed through for want of a session moves on by itself after its notice.
            super::quickplay::switch::auto_request();
        }
    }
}

/// The service whose words come up over the free main menu now: the one the player asked for, or
/// Pando's refusal that is news. Atomics and one try_lock.
fn notice_due() -> Option<model::Service> {
    use crate::service_notice::{peek, service_of, POPUP};
    let service = POPUP.take().filter(|service| super::menu_view::selected().and_then(service_of) == Some(*service))
        .or_else(|| POPUP.take_new(|service| peek(service).is_some_and(|notice| !notice.is_empty())))?;
    (!peek(service).is_some_and(|notice| notice.is_empty())).then_some(service)
}

unsafe fn move_native_cursor(selector:usize,index:i32) {
    let base=getRegionAddress(Region::Text) as usize;
    let change:unsafe extern "C" fn(usize,i32,u32)=std::mem::transmute(base+0x376d990);
    change(selector,index,0);
}

static PANEL_KNOWN: AtomicBool = AtomicBool::new(true);
/// The closed panel's own frame function, with the panel opened by itself when a room it asked
/// for came to nothing (`turn_back`). The function reads "ZR pressed" from its layout's input
/// (0x1afd868) and puts the open command in the panel's queue; the bit is set for this call only.
unsafe fn open_by_itself(ctx:usize, selector:usize, native:impl FnOnce()) {
    let byte=|at:usize| (at as *const u8).read();
    let half=|at:usize| (at as *const u32).read();
    let input=ptr(ctx,0x128).and_then(|at|ptr(at,0)).and_then(|at|ptr(at,0)).and_then(|at|ptr(at,0x600));
    // Closed, the game lets the player open it, nothing chosen or queued, no window of SSC's.
    let may=PANEL_KNOWN.load(Ordering::Acquire) && half(ctx+0xe8)==2 && byte(ctx+0x1f1)==1 && byte(ctx+0x1f3)==0 && ((ctx+0x120) as *const usize).read()==0
        && byte(selector+0x280)==0 && half(selector+0x25c)==u32::MAX && PICK.load(Ordering::Acquire)==0
        && input.is_some_and(|input|byte(input+0x4aa)!=0);
    let now=super::mode_provider::now_ms();
    let Some(input)=input.filter(|_|editor::BACK.wants_open(may,now)) else { return native(); };
    let zr=(input+0x1b0) as *mut u8;
    let was=zr.read()&2;
    zr.write(zr.read()|2);
    native();
    zr.write(zr.read()&!2|was);
    if ((ctx+0x120) as *const usize).read()!=0 { editor::BACK.opening(now); }
}

#[skyline::hook(offset=FRAME)]
unsafe fn eden_connect_dashboard_frame(ctx:usize) {
    let base=getRegionAddress(Region::Text) as usize;
    let captured=CAPTURED_SELECTOR.load(Ordering::Acquire);
    // The side panel opens and takes input only with the title's own save (ZR leads to offline
    // options and to Local Wireless).
    if super::local_scene::main_menu() {
        if super::quickplay::save_view::private_online_menu() { return; }
        if *((ctx+0x1f3) as *const u8)==1 { super::quickplay::save_view::panel_up(); }
        if super::quickplay::save_view::stuck() || super::quickplay::save_view::holds_main() { return; }
    }
    // A park may time out with the panel still captured. Once both images are back, let the
    // player back out to Main for L3, without queuing a request the retiring editor cannot take.
    let back_only = captured != 0 && super::quickplay::save_view::returning();
    if back_only && !super::quickplay::save_view::releasing() { return; }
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
        if !matches!(PICK.load(Ordering::Acquire), PICK_TILES | PICK_NOTICE) { crate::form_state::FORM.nav(Page::Native,None,false); }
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
        if nav.page!=Page::Departing && nav.page!=Page::Native {editor::leave_page();}
        nav.asked=None;nav.page=Page::Native;nav.controller=0;drop(nav);
        if super::local_scene::main_menu() && ptr(selector,0)==Some(base+0x523d7f8) { return open_by_itself(ctx,selector,||original!()(ctx)); }
        return original!()(ctx);
    }
    let Some(root)=root(ctx,selector) else {
        drop(nav);
        if crate::local_mode::native_input_on_miss(captured,Some(selector)) {clear_main_row();original!()(ctx);}
        return;
    };
    if nav.controller!=ctx {nav.controller=ctx;nav.held=buttons();nav.index=0;nav.asked=None;nav.page=Page::Native;}
    let held=buttons(); let edge=held & !nav.held; nav.held=held;
    if edge&(A|B|UP|DOWN|LEFT|RIGHT)!=0 {editor::BACK.pressed();}
    if back_only && edge&B==0 { return; }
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
    // Back from a room that came to nothing: the page the player came from, as if he had gone there.
    if nav.page==Page::Native && super::local_scene::main_menu() && editor::BACK.land() {
        let from=std::mem::take(&mut nav.from);
        if from.page.menu().is_some() && find(root,NAMES[0]).is_some() {
            CAPTURED_SELECTOR.store(selector,Ordering::Release);move_native_cursor(selector,-1);decided.write(-1);
            nav.page=from.page;nav.index=from.index;nav.row=from.row;nav.opener=from.opener;
        }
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
    } else if nav.page==Page::Settings && super::https_probe::MENU.is_open() {
        // Ruling 1307 B2: while a sign-in is open on this page, B closes it and the page stays;
        // no other press is taken. Atomics only: the account helper sees its visit end. The
        // shared sign-in serial stays (Ruling 1322): other account jobs are not ended with it.
        stock=false;
        decided.write(-1);
        if edge&B!=0 { super::https_probe::MENU.cancel(); }
    } else if nav.page==Page::Picker {
        // The picker over Online Settings: A selects and closes, B cancels; back on Settings.
        stock=false;
        decided.write(-1);
        if PICK.load(Ordering::Acquire) != PICK_PANEL || picker_input(edge) {
            PICK.store(0, Ordering::Release);
            nav.page=Page::Settings; nav.index=nav.under; nav.row=Some(Row::SelectedService);
        }
    } else if nav.page.menu().is_some() && edge&B!=0 {
        // B: one screen back (`menu_model::back`); Main goes back to the button.
        editor::leave_page(); nav.asked=None;
        let back = nav.page.menu().and_then(|page| model::back(page, None));
        nav.page = back.map_or(Page::Button, Page::of);
        // "Preserve cursor position": back on the row that opened the page (`follow` finds it).
        nav.index=0; nav.row=nav.page.menu().and_then(|_| model::back_row(nav.opener.take())); stock=false;
    } else if edge&B!=0 || *((selector+0x280) as *const u8)!=0 {
        editor::leave_page();
        move_native_cursor(selector,3);CAPTURED_SELECTOR.store(0,Ordering::Release);
        nav.page=Page::Native;
    } else if nav.page==Page::Button && edge&RIGHT!=0 {
        move_native_cursor(selector,3);stock=false;
        nav.page=Page::Returning;
    } else if nav.page==Page::Button {
        stock=false;
        decided.write(-1);
        if edge&A!=0 { nav.page=Page::Main; nav.index=0; nav.row=None; }
    } else if let (Some(page), Some(labels)) = (nav.page.menu(), editor::labels()) {
        stock=false;
        decided.write(-1);
        if let Some(asked) = nav.asked {
            // The page turns on the editor's answer, so it is never one the editor does not serve.
            use crate::form_input::Answer;
            match editor::page_answer(asked.form) {
                Answer::Waiting => (),
                Answer::Opened => { nav.asked = None; nav.opener = Some(asked.row); nav.page = Page::of(asked.next); nav.index = 0; nav.row = None; },
                // The editor says why under the rows.
                Answer::Refused => nav.asked = None,
                // A switch renewed the form: ask again.
                Answer::Stale => if let Some(form) = editor::ask_page(asked.action) { nav.asked = Some(Asked { form, ..asked }); },
            }
        } else {
            // The model's rows for what the editor last published; the cursor follows its row.
            let rows = model::rows(page, &labels.view);
            nav.index = model::follow(rows.as_slice(), nav.row, nav.index);
            if edge&UP!=0 { nav.index=nav.index.saturating_sub(1); }
            if edge&DOWN!=0 { nav.index=(nav.index+1).min(rows.len().saturating_sub(1)); }
            nav.row = rows.get(nav.index);
            let key = if edge&A!=0 { Some(model::Key::A) } else if edge&LEFT!=0 { Some(model::Key::Left) } else if edge&RIGHT!=0 { Some(model::Key::Right) } else { None };
            if let (Some(key), Some(row)) = (key, nav.row) {
                match model::press(page, row, key, &labels.view) {
                    model::Act::None | model::Act::Choose(_) => (),
                    model::Act::Post(action) => { editor::request(action); }
                    model::Act::Open(next, action) => nav.asked = editor::ask_page(action).map(|form| Asked { form, action, next, row }),
                    model::Act::Picker => { nav.under = nav.index; open_picker(PICK_PANEL); nav.page = Page::Picker; }
                }
            }
        }
    } else {
        // The editor has not published yet: hold the page.
        stock=false;
        decided.write(-1);
    }
    if nav.page.menu().is_some() && nav.page != Page::Picker {
        if editor::take_native_entry() {move_native_cursor(selector,3);((selector+0x280) as *mut u16).write(0);CAPTURED_SELECTOR.store(0,Ordering::Release);nav.asked=None;nav.from=Origin{page:nav.page,index:nav.index,row:nav.row,opener:nav.opener};nav.page=Page::Departing;decided.write(3);stock=true;}
    }
    MAIN_ROW.store(local_row && nav.page==Page::Native,Ordering::Release);
    // Ruling 1322: a sign-in page ends when the panel shows another page, not by elapsed time.
    if nav.page!=Page::Settings { super::https_probe::MENU.gone(); }
    if nav.page==Page::Departing || stock && (decided.read()>=0 || edge&(B|(1<<9))!=0 || *((selector+0x280) as *const u8)!=0) {
        nav.visible=false;
        hide_controls(root);
    } else { nav.visible=true; }
    let focus = if nav.page == Page::Picker { Some(PICK_CURSOR.load(Ordering::Relaxed)).filter(|c| *c != UNSET).map(Row::Entry) } else { nav.row };
    crate::form_state::FORM.nav(nav.page,focus,nav.visible);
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
    // Drawn once (its shadow is off, `dashboard_layout::clear_shadow`), in black on the orange
    // tile so that it stays readable without that shadow (boot ssc032-int-sf1, picture 1).
    let painted = text.is_none_or(|text| paint_text(pane, text, true));
    show(pane, text.is_some());
    if painted {
        super::mode_provider::PAINTED.record_text(shown, now, turn);
    }
}

/// The words of a black screen that SSC holds, by their group in the layout.
const WORDS: [&CStr; 3] = [c"ssc_search", c"ssc_host", c"ssc_rooms"];
/// "Searching for room", or the way straight back from a lost lobby: "Becoming host" for the
/// room's host, "Loading Rooms List" for everybody else and while that is not decided.
fn black_words() -> Option<usize> {
    use super::local_scene::{DIRECT, MODE};
    if super::editor::searching(MODE.visit()) { return Some(0); }
    DIRECT.words().then(|| if super::parked::hosts() { 1 } else { 2 })
}
/// Words were up on the last frame that drew the game's black screen.
static SEARCH_SHOWN: AtomicBool = AtomicBool::new(false);
const SEARCH_DOTS: [&CStr; crate::dashboard_layout::search::DOTS] = [c"ssc_search_dot0", c"ssc_search_dot1", c"ssc_search_dot2"];

/// The words on the game's black screen, one line of them or none. Atomics and pane
/// flags only. Without SSC's panes in the layout nothing is drawn.
unsafe fn draw_search(root: *mut Pane, words: Option<usize>) {
    // The pictures do not take the alpha of the game's fade: they wait for the full black.
    let black = find(root, c"fade").is_some_and(|fade| crate::dashboard_layout::search::black((*fade).alpha));
    let words = words.filter(|_| black);
    let mut up_now = None;
    for (i, name) in WORDS.into_iter().enumerate() {
        let Some(group) = find(root, name) else { return; };
        let up = words == Some(i);
        if up && (*group).flags & 1 == 0 { (*group).flags |= 1 << 4; }
        show(group, up);
        if up { up_now = Some(group); }
    }
    SEARCH_SHOWN.store(words.is_some(), Ordering::Relaxed);
    let Some(group) = up_now else { return; };
    let up = crate::dashboard_layout::search::dots(super::mode_provider::now_ms());
    for (i, name) in SEARCH_DOTS.into_iter().enumerate() {
        if let Some(dot) = find(group, name) { show(dot, i < up); }
    }
}

#[skyline::hook(offset=0x375ef58,inline)]
unsafe fn eden_connect_status_frame(ctx:&skyline::hooks::InlineCtx) {
    // The black screen outlives the main menu and comes before the visit: asked first.
    let words=black_words();
    if words.is_some() || SEARCH_SHOWN.load(Ordering::Relaxed) {
        let layout=((ctx.registers[23].x() as usize+0x458) as *const *const Layout).read();
        if !layout.is_null() && !(*layout).layout_name.is_null() && CStr::from_ptr((*layout).layout_name).to_bytes()==b"fade" {
            draw_search((*layout).root_pane,words);
            return;
        }
    }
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
        // The picker's panes are the RootPane's: drawn whether the side panel is open or not.
        draw_picker((*layout).root_pane);
        return;
    }
    let Some(visit)=super::local_scene::MODE.visit() else{return;};
    let safe=match name {
        b"local_top"=>{super::local_scene::DIRECT.landed();true},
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
    if crate::p2p::handover::HOLD_HANDS_OVER && name==b"info_waiting" {
        crate::game_integration::smash::handover_input::HOLD.sample(safe && buttons() & crate::game_integration::smash::handover_input::BUTTON != 0, super::mode_provider::now_ms());
    }
    // The host's button for a new code, on every frame of the two screens so that a button held
    // from another moment is no press. No pad counts as every button held.
    let press=|offered| {
        let (held,gamecube)=connected_pad().unwrap_or((u64::MAX,false));
        crate::game_integration::smash::new_code_input::NEW_CODE.sample(held,gamecube,offered,super::mode_provider::now_ms());
    };
    let Some(pane)=find((*layout).root_pane,STATUS_NAME) else{return;};
    if name==b"info_waiting" && !safe {press(false);show(pane,false);return;}
    // The browser's line on the same reading as the permit, so the idle scan does not swap it
    // for the room's status line.
    let overlay = (name==b"local_top" && positive).then(super::v3_lobby::line).flatten();
    let shown=overlay.map(|line|(line,false,false)).or_else(super::room_status::screen_line);
    // A frame that could not read the line keeps the last one on screen: no press is lost to it.
    let Some((line,offered,black))=shown else{return;};
    press(offered && positive);
    let n=line.iter().position(|b|*b==0).unwrap_or(line.len());
    let text=std::str::from_utf8(&line[..n]).unwrap_or("");
    if name==b"local_top" {lan_qr(pane,text);}
    show(pane,!text.is_empty());
    // The host's code in black in the waiting room too: the other lines' green is faint there.
    let list=name==b"local_top";
    if !text.is_empty(){place_screen_line(pane,list,offered);paint_text(pane,text,list || black);stamp_code_screen();}
}

pub(super) fn install() {
    // Switch std mutexes initialize their SDK handle on first lock.
    // Complete initialization for every dashboard reader before publication.
    drop(NAV.lock().unwrap());
    editor::prepare_labels();
    crate::service_notice::prepare();
    super::v3_lobby::prepare();
    super::room_status::prepare_line();
    let base=unsafe{getRegionAddress(Region::Text)} as usize;
    let guard=|offset, expected| {
        let bytes=unsafe{std::slice::from_raw_parts((base+offset) as *const u8,64)};
        bytes.iter().fold(2166136261u32,|a,b|(a^u32::from(*b)).wrapping_mul(16777619))==expected
    };
    if guard(0x376bce0,0xc61c6866) && guard(0x376d990,0xf9e15f83) && guard(0x37a2270,0xba88e612) && guard(FRAME,0x2b118735) && guard(FIND,0x92399d57) && guard(0x3776a6c,0xf7f826ff) {
        // The panel opens by itself only where its answer to ZR and its open command are the known ones.
        if !(guard(0x1afd868,0x7f0620ca) && guard(0x1afd8a8,0x4604757e) && guard(0x1afdbc4,0x39438cfe) && guard(0x1af9978,0x9279aeed)) {
            PANEL_KNOWN.store(false,Ordering::Release);
        }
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
