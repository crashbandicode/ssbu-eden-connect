//! Ruling 1016 A (V1): SSC's version as a line of its own under ARCropolis's on the title
//! screen, from one inline hook INSIDE the game's set-text function (Main+0x37a28a0).
//!
//! The function (13.0.5 text):
//! ```text
//! 37a28a0  str  x28, [sp, #-0x30]!      entry: what an entry hook overwrites starts here;
//! 37a28a4  stp  x20, x19, [sp, #0x10]   skyline's A64HookFunctionV writes 1 word (near
//! 37a28a8  stp  x29, x30, [sp, #0x20]   target) or, for a far one, 4 words, 5 when
//! 37a28ac  add  x29, sp, #0x20          (address + 8) is not 8-aligned: at most
//! 37a28b0  sub  sp, sp, #0x1000         0x37a28a0..0x37a28b3 (ARCropolis's entry hook)
//! 37a28b4  mov  x20, x1                 the string pointer, kept in x20
//! 37a28b8  mov  x19, x0
//! 37a28bc  mov  x0, sp                  <- SITE: x20 holds what the entry hook passed on
//! 37a28c0  orr  w2, wzr, #0x1000
//! 37a28c4  mov  w1, wzr
//! 37a28c8  bl   memset
//! 37a28cc  cbz  x20, ...                then x20 is read to its NUL, converted to UTF-16
//! ```
//! No branch of the function lands in 0x37a28bc..0x37a28cf, so this hook's own overwrite (one
//! word, or at most five with its relocated `bl` and `cbz`) is safe, and it starts past
//! Deluxe's 28-byte entry check (0x37a28a0..0x37a28bb). Every text of the game passes here:
//! one load of the first byte and back, unless it can begin "Ver." or "Smash Ver.".
use std::sync::atomic::{AtomicPtr, AtomicU64, AtomicU8, Ordering};

use skyline::hooks::{getRegionAddress, InlineCtx, Region};
use skyline::nn::ui2d::TextBox;

use crate::title_version::{compose, is_version_pane, lines, may_be_version, moved_y, original_y, read, CAPACITY};

/// The hook site, inside the function after its prologue copied the pointer to x20.
const SITE: usize = 0x37a28bc;
/// The 64 bytes from `mov x20, x1` on (beyond any entry hook's relocated bytes), FNV-1a as
/// SSC's other site guards: the instructions the site and the pointer depend on.
const WINDOW: (usize, u32) = (0x37a28b4, 0x387a_06b5);

/// The string handed on: made once at install on the heap and never freed, so it outlives
/// the function's reading of it (no .bss beyond this pointer). Written with relaxed byte
/// stores, so two title texts at once are no data race, only a mixed line.
static TEXT: AtomicPtr<[AtomicU8; CAPACITY]> = AtomicPtr::new(std::ptr::null_mut());

#[skyline::hook(offset = 0x37a28bc, inline)]
unsafe fn ssc_title_version(ctx: &mut InlineCtx) {
    // The ordinary path: a null pointer, or a first byte no version string starts with.
    let string = ctx.registers[20].x() as *const u8;
    if string.is_null() || !may_be_version(unsafe { *string }) { return; }
    let mut text = [0u8; CAPACITY];
    let Some(n) = (unsafe { read(string, &mut text) }) else { return };
    let mut line = [0u8; CAPACITY];
    let Some(length) = compose(&text[..n], &mut line) else { return };
    let Some(out) = (unsafe { TEXT.load(Ordering::Acquire).as_ref() }) else { return };
    for (slot, byte) in out.iter().zip(&line[..length]) { slot.store(*byte, Ordering::Relaxed); }
    ctx.registers[20].set_x(out.as_ptr() as u64);
    unsafe { place(ctx.registers[19].x() as *mut TextBox, lines(&line[..length - 1])) };
}

/// Ruling 1025 A: the pane the function was given (x0, kept in x19) moves down for lines beyond
/// two, from its original y (see `original_y`), so the first line stays below the top bar. The
/// title layout animates this pane and its parts only by vertex colour (FLVC in
/// `title_lct_bg_00_in/out.bflan` and `title+*_in/out/insert_01.bflan`, both regions; no FLPA),
/// so nothing writes its position per frame. Only the pane named `set_txt_vernum`; anything
/// else unexpected leaves the text where the layout put it and is noted for the worker's log.
unsafe fn place(pane: *mut TextBox, lines: usize) {
    if lines <= 2 { return; }
    let Some(tb) = (unsafe { pane.as_mut() }) else { NOTED.store(1, Ordering::Relaxed); return };
    let name = unsafe { &*(&raw const tb.pane.name).cast::<[u8; 25]>() };
    if !is_version_pane(name) { NOTED.store(2, Ordering::Relaxed); return; }
    let last = (MOVED.load(Ordering::Acquire) == pane as u64).then(|| {
        let y = Y.load(Ordering::Relaxed);
        (f32::from_bits((y >> 32) as u32), f32::from_bits(y as u32))
    });
    let original = original_y(tb.pane.pos_y, last);
    let Some(y) = moved_y(original, lines, tb.font_size_y + tb.line_space) else { NOTED.store(3, Ordering::Relaxed); return };
    tb.pane.pos_y = y;
    tb.pane.flags |= 1 << 4; // the global matrix is recomputed (as `dashboard::lan_qr`)
    Y.store(u64::from(original.to_bits()) << 32 | u64::from(y.to_bits()), Ordering::Relaxed);
    MOVED.store(pane as u64, Ordering::Release);
}

/// The pane this hook last moved and (original, written) y, for `original_y`.
static MOVED: AtomicU64 = AtomicU64::new(0);
static Y: AtomicU64 = AtomicU64::new(0);
/// Why the last version text could not be moved (1 no pane, 2 another pane, 3 its line height),
/// for one log line on the worker; 0 for nothing to say.
static NOTED: AtomicU8 = AtomicU8::new(0);

/// The worker's line for a version text that could not be moved, once.
pub(super) fn noted() -> Option<&'static str> {
    match NOTED.swap(0, Ordering::Relaxed) {
        1 => Some("title version line: no pane to move"),
        2 => Some("title version line: not the title pane, not moved"),
        3 => Some("title version line: line height out of range, not moved"),
        _ => None,
    }
}

/// Installs the hook when the window still holds the 13.0.5 instructions. False, and no line,
/// otherwise.
pub(super) fn install() -> bool {
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    let window = unsafe { std::slice::from_raw_parts((base + WINDOW.0) as *const u8, 64) };
    if crate::site_guard::first_window_mismatch(window, &[(0, WINDOW.1)]).is_some() { return false; }
    const _: () = assert!(SITE >= WINDOW.0 + 8 && SITE < WINDOW.0 + 64);
    let out: &'static [AtomicU8; CAPACITY] = Box::leak(Box::new([const { AtomicU8::new(0) }; CAPACITY]));
    TEXT.store((out as *const [AtomicU8; CAPACITY]).cast_mut(), Ordering::Release);
    skyline::install_hooks!(ssc_title_version);
    true
}
