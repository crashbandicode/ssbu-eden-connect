//! Adapted from TrainingRooms runtime/mii/native_keyboard.rs (MIT, copyright 2026 intpa).
//! Normal system applet. Only the editor thread may call this blocking function.
use std::ffi::CString;
use crate::form_state::Typed;
use std::mem::MaybeUninit;
use skyline::nn::swkbd::{
    get_required_work_buffer_size, make_preset_default, set_header_text, set_initial_text_utf8,
    ShowKeyboardArg, ShowKeyboardString,
};

const PREPARATION_FAILURE:u32=u32::MAX;
const MAX_HEADER_UTF16_UNITS:usize=64;
const OUTPUT_UTF16_UNITS:usize=1002;
const MAX_WORK_BUFFER_BYTES:usize=0x100000;
const WORK_BUFFER_ALIGN:usize=0x1000;
const SDK_SUCCESS:u32=0;
const SDK_CANCEL:u32=0x29f;
pub(super) enum KeyboardResult{Confirmed(String),Cancelled,Failed(u32)}
#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum Field { Address, Port, Password, Email, AccountPassword, Code }

impl Field {
    fn title(self) -> &'static str {
        match self {
            Self::Address => "Host IP",
            Self::Port => "Port",
            Self::Email => "Email",
            Self::Code => "Room code",
            Self::Password | Self::AccountPassword => "Password",
        }
    }

    pub(super) fn typed(self) -> Typed {
        match self {
            Self::Address => Typed::Host,
            Self::Port => Typed::Port,
            Self::Password => Typed::Password,
            Self::Email => Typed::Email,
            Self::AccountPassword => Typed::AccountPassword,
            Self::Code => Typed::Code,
        }
    }

    fn layout(self) -> crate::form_state::Layout {
        self.typed().layout(crate::account::MAX_PASSWORD_UNITS as u32)
    }

    fn limit(self) -> u32 {
        self.layout().limit
    }
}

unsafe extern "C" {
    #[link_name="_ZN2nn5swkbd18MakePresetPasswordEPNS0_14KeyboardConfigE"]
    fn make_preset_password(config:*mut [u8;0x4d0]);
    #[link_name="_ZN2nn5swkbd24SetLeftOptionalSymbolKeyEPNS0_14KeyboardConfigEDs"]
    fn set_left_symbol(config:*mut [u8;0x4d0], symbol:u16);
}
pub(super) fn show_native(field:Field, initial: &str) -> KeyboardResult {
    let title=field.title();
    let password = matches!(field, Field::Password | Field::AccountPassword);
    let sensitive = password || matches!(field, Field::Email | Field::Code);
    // A room code comes back only to the player who typed it, after a join that came to nothing.
    let initial = if sensitive && field != Field::Code { "" } else { initial };
    let Ok(header) = utf16_z(title) else {
        return KeyboardResult::Failed(PREPARATION_FAILURE);
    };
    let Ok(initial) = CString::new(initial) else {
        return KeyboardResult::Failed(PREPARATION_FAILURE);
    };
    // False: no custom dictionary, matching the null dictionary fields below.
    let size = unsafe { get_required_work_buffer_size(false) };
    if size == 0 || size > MAX_WORK_BUFFER_BYTES {
        return KeyboardResult::Failed(PREPARATION_FAILURE);
    }

    // All-zero is a valid argument: Drop frees `work_buffer` only when it is
    // non-null, and the other pointers start null.
    let mut arg: ShowKeyboardArg = unsafe { MaybeUninit::zeroed().assume_init() };
    match allocate_work_buffer(size) {
        Ok(buffer) => {
            arg.work_buffer = buffer;
            arg.work_buffer_size = size;
        }
        Err(()) => return KeyboardResult::Failed(PREPARATION_FAILURE),
    }

    unsafe {
        if password {
            make_preset_password(&mut arg.keyboard_config);
        } else {
            make_preset_default(&mut arg.keyboard_config);
            // Host IP and Port are number pads (Host adds '.'); Email is ASCII,
            // which keeps @ and period. form_state::Typed::layout pins these.
            let layout = field.layout();
            arg.keyboard_config[..4].copy_from_slice(&layout.mode.to_le_bytes());
            if let Some(symbol) = layout.left_symbol {
                set_left_symbol(&mut arg.keyboard_config, symbol);
            }
        }
        // Keep `header` and `initial` alive until ShowKeyboard returns. The
        // setters take raw pointers and the binding does not say they copy.
        set_header_text(std::ptr::addr_of!(arg.keyboard_config), header.as_ptr());
        set_initial_text_utf8(&mut arg, initial.as_ptr().cast());
    }
    // Preset and the text setters run first so a default max cannot remain in
    // the high bytes of the u32 at 0x3ac.
    arg.keyboard_config[0x3ac..0x3b0].copy_from_slice(&field.limit().to_le_bytes());
    arg.keyboard_config[0x3b0..0x3b4].copy_from_slice(&u32::from(!password).to_le_bytes());
    // The stock password preset sets password_mode=1 and prediction=0.
    // No custom dictionary, initial password or user dictionary is provided.
    arg.keyboard_config[0x1a]=0;

    let mut output = vec![0u16; OUTPUT_UTF16_UNITS];
    // Give the SDK a plain descriptor, never a mutable Rust Box/Vec header.
    // The pinned wrapper passes this same pointer + UTF-16-unit-count layout.
    let mut descriptor = ShowKeyboardString {
        string_buffer: output.as_mut_ptr().cast(), buffer_len: OUTPUT_UTF16_UNITS,
    };
    let code = unsafe { show_keyboard(&mut descriptor, &arg) };
    let result=if descriptor.string_buffer==output.as_ptr().cast(){
        classify(code,&output,field.limit() as usize)
    } else {KeyboardResult::Failed(PREPARATION_FAILURE)};
    if sensitive {
        for unit in &mut output {unsafe{std::ptr::write_volatile(unit,0)}}
        for i in 0..size {unsafe{std::ptr::write_volatile(arg.work_buffer.cast::<u8>().add(i),0)}}
    }
    result
}

fn utf16_z(text: &str) -> Result<Vec<u16>, ()> {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    if units.len() > MAX_HEADER_UTF16_UNITS {
        return Err(());
    }
    units.push(0);
    Ok(units)
}

fn allocate_work_buffer(size: usize) -> Result<*mut skyline::libc::c_void, ()> {
    let mut raw = std::ptr::null_mut();
    // `ShowKeyboardArg`'s Drop frees this pointer with `libc::free`.
    // `posix_memalign` is the matching allocator in libc-nnsdk and is what
    // skyline uses for over-aligned layouts. Alignment 0x1000 is stricter
    // than the binding's align-1 array; the SDK does not state the requirement.
    let rc = unsafe { skyline::libc::posix_memalign(&mut raw, WORK_BUFFER_ALIGN, size) };
    if rc != 0 || raw.is_null() {
        return Err(());
    }
    unsafe { std::ptr::write_bytes(raw as *mut u8, 0, size) };
    Ok(raw)
}

fn classify(code: u32, output: &[u16], max_units: usize) -> KeyboardResult {
    match code {
        SDK_SUCCESS => crate::account::keyboard_text(output, max_units)
            .map_or(KeyboardResult::Failed(PREPARATION_FAILURE), KeyboardResult::Confirmed),
        SDK_CANCEL => KeyboardResult::Cancelled,
        other => KeyboardResult::Failed(other),
    }
}

extern "C" {
    #[link_name = "_ZN2nn5swkbd12ShowKeyboardEPNS0_6StringERKNS0_15ShowKeyboardArgE"]
    fn show_keyboard(output: *mut ShowKeyboardString, arg: *const ShowKeyboardArg) -> u32;
}

