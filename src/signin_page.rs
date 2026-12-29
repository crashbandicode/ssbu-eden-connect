//! A sign-in opened from the main menu's Account page (Ruling 1307 B2): the QR code and its text
//! are drawn on the side panel where the player pressed Sign in, and B closes it there.
//!
//! The account jobs check that their visit is still live at every step. A main-menu sign-in has
//! its own visit: open until the player closes it or the page is really gone (Ruling 1322):
//! the panel shows another page, the panel is no longer active, or the game left the main
//! menu, as leaving Local Wireless ends an account visit there. Elapsed time alone never ends
//! it: back from the HOME menu the same visit and the same code are still there (the
//! sign-in's own 600 s keeps counting). The frame hook only loads and stores atomics and reads
//! the line with `try_lock`; the account helper writes the line.
use crate::https::Visit;
use std::num::NonZeroU64;
use std::sync::{atomic::{AtomicU64, Ordering::{AcqRel, Acquire, Release}}, Mutex};

/// The scene of a main-menu sign-in's visit. Local Wireless visits count up from 1.
pub(crate) const SCENE: NonZeroU64 = NonZeroU64::MAX;
/// The status line's bytes, as the Local Wireless line's.
pub(crate) const LINE_BYTES: usize = 96;

/// Whether `visit` is a main-menu sign-in's.
pub(crate) fn is_menu(visit: Visit) -> bool { visit.scene == SCENE }

pub(crate) struct MenuSignIn {
    /// The open sign-in's number, 0 when none.
    open: AtomicU64,
    next: AtomicU64,
    /// The tick of the last frame that drew the open sign-in.
    shown: AtomicU64,
    /// The open sign-in's number and its two-line text (message, then the page's address).
    line: Mutex<(u64, [u8; LINE_BYTES])>,
}

impl Default for MenuSignIn {
    fn default() -> Self { Self::new() }
}

impl MenuSignIn {
    pub(crate) const fn new() -> Self {
        Self { open: AtomicU64::new(0), next: AtomicU64::new(1), shown: AtomicU64::new(0), line: Mutex::new((0, [0; LINE_BYTES])) }
    }

    /// A new sign-in, shown from `now`. Its number never reaches the top bit, so it is never
    /// taken for a selected service's account visit (`park::account_owner`).
    pub(crate) fn open(&self, now: u64) -> Visit {
        let id = (self.next.fetch_add(1, AcqRel) & (u64::MAX >> 1)).max(1);
        if let Ok(mut line) = self.line.lock() { *line = (id, [0; LINE_BYTES]); }
        self.shown.store(now, Release);
        self.open.store(id, Release);
        Visit { scene: SCENE, admission: NonZeroU64::new(id).unwrap_or(NonZeroU64::MIN) }
    }

    /// The page drew the open sign-in at `now` (frame hook: one load, one store).
    pub(crate) fn shown(&self, now: u64) {
        if self.open.load(Acquire) != 0 { self.shown.store(now, Release); }
    }

    /// The tick of the last frame that drew it.
    pub(crate) fn shown_tick(&self) -> u64 { self.shown.load(Acquire) }

    /// A sign-in is open (it may already have gone stale).
    pub(crate) fn is_open(&self) -> bool { self.open.load(Acquire) != 0 }

    /// Whether `visit` is the open one.
    pub(crate) fn holds(&self, visit: Visit) -> bool { is_menu(visit) && self.open.load(Acquire) == visit.admission.get() }

    /// B on the page: close whatever is open. True if one was (frame hook: one swap).
    pub(crate) fn cancel(&self) -> bool { self.open.swap(0, AcqRel) != 0 }

    /// The editor collected `visit`'s end: close it if it is still the open one.
    pub(crate) fn close(&self, visit: Visit) {
        if is_menu(visit) { let _ = self.open.compare_exchange(visit.admission.get(), 0, AcqRel, Acquire); }
    }

    /// The frame hook saw the page gone (another page, or the panel no longer active): close
    /// whatever is open (one load, and one store only when one is open).
    pub(crate) fn gone(&self) {
        if self.open.load(Acquire) != 0 { self.open.store(0, Release); }
    }

    /// The live visit: open, at the main menu. How long ago it was last drawn does not count.
    pub(crate) fn visit(&self, main_menu: bool) -> Option<Visit> {
        let id = self.open.load(Acquire);
        if id == 0 || !main_menu { return None; }
        Some(Visit { scene: SCENE, admission: NonZeroU64::new(id)? })
    }

    /// The account helper's line for `visit` (message and address). Dropped once it is not
    /// the open sign-in, or when it does not fit.
    pub(crate) fn set_line(&self, visit: Visit, text: &str) {
        let mut line = self.line.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.holds(visit) || text.len() >= LINE_BYTES || line.0 != visit.admission.get() { return; }
        line.1 = [0; LINE_BYTES];
        line.1[..text.len()].copy_from_slice(text.as_bytes());
    }

    /// The open sign-in's line for the frame (try_lock: a busy frame keeps its last picture).
    pub(crate) fn line(&self) -> Option<[u8; LINE_BYTES]> {
        let open = self.open.load(Acquire);
        if open == 0 { return None; }
        self.line.try_lock().ok().filter(|line| line.0 == open).map(|line| line.1)
    }
}

/// An estimate of a character's width in hundredths of an em, never below the panel font's own
/// (Rodin NTLG EB in the 13.0.5 data: space 0.35, digits 0.69, lowercase up to 0.68 but m 0.93
/// and w 0.84, capitals up to 0.82 but M 0.95 and W 0.97, punctuation up to 0.76 but @ 0.90 and
/// % 1.0). Anything else counts a full em.
pub(crate) const fn em_hundredths(c: char) -> u32 {
    match c {
        ' ' => 35,
        '0'..='9' => 69,
        'm' | 'w' => 94,
        'a'..='z' => 68,
        'M' | 'W' => 98,
        'A'..='Z' => 82,
        '%' | '@' => 100,
        '!'..='~' => 76,
        _ => 100,
    }
}

pub(crate) fn width(text: &str) -> u32 { text.chars().map(em_hundredths).sum() }

/// The sign-in's text wrapped to `max` hundredths of an em per line (ssc-menu's 13:16Z finding,
/// the coordinator's answer): a message breaks at spaces; the page's address stays whole on its
/// own line when it fits, otherwise it breaks after a "/". Returns the text and its line count;
/// the text is unchanged when nothing needs to break or the result would not fit `out`. Breaks
/// replace spaces or add one byte each, so `out` of twice the pane's units is always enough.
pub(crate) fn wrap<'a, const N: usize>(text: &'a str, max: u32, out: &'a mut [u8; N]) -> (&'a str, usize) {
    fn push(out: &mut [u8], len: &mut usize, part: &str) -> bool {
        let Some(room) = out.get_mut(*len..*len + part.len()) else { return false };
        room.copy_from_slice(part.as_bytes());
        *len += part.len();
        true
    }
    let mut len = 0;
    let mut lines = 0;
    let mut fits = true;
    for (n, source) in text.split('\n').enumerate() {
        if n > 0 { fits &= push(out, &mut len, "\n"); }
        let address = source.starts_with("http://");
        let mut line_width = 0;
        let mut first = true;
        // Words: a message's at its spaces, an address's after each "/".
        let mut rest = source;
        while !rest.is_empty() {
            let cut = rest.find(if address { '/' } else { ' ' }).map_or(rest.len(), |i| i + 1);
            let (word, tail) = rest.split_at(cut);
            rest = tail;
            let shown = word.trim_end_matches(' ');
            if !first && line_width + width(shown) > max {
                // The space before this word becomes the break; an address gets one after its "/".
                if !address && len > 0 && out[len - 1] == b' ' { out[len - 1] = b'\n'; } else { fits &= push(out, &mut len, "\n"); }
                lines += 1;
                line_width = 0;
            }
            fits &= push(out, &mut len, word);
            line_width += width(word);
            first = false;
        }
        lines += 1;
    }
    // A result that does not fit `out` is not used.
    if !fits || len >= N { return (text, text.split('\n').count()); }
    (core::str::from_utf8(&out[..len]).unwrap_or(text), lines)
}
#[cfg(test)]
mod tests {
    use super::*;

    /// The approved first line and the longest address within the panel's width at 17 x 24:
    /// the message breaks at a space, the address stays whole when it fits, else after a "/".
    #[test]
    fn the_sign_in_text_wraps_inside_the_panel() {
        const LINE: &str = "Trusted Wi-Fi only. Others can swap the link or account.";
        let text = format!("{LINE}\nhttp://255.255.255.255:65535/abcdefghi");
        let mut out = [0; 2 * LINE_BYTES];
        // Wide enough for both: unchanged.
        let (same, lines) = wrap(&text, 10_000, &mut out);
        assert_eq!((same, lines), (text.as_str(), 2));
        // 27 em per line: the message on two lines, the address whole.
        let mut out = [0; 2 * LINE_BYTES];
        let (wrapped, lines) = wrap(&text, 2_700, &mut out);
        assert_eq!(wrapped, "Trusted Wi-Fi only. Others can swap the\nlink or account.\nhttp://255.255.255.255:65535/abcdefghi");
        assert_eq!(lines, 3);
        for line in wrapped.lines() { assert!(width(line.trim_end()) <= 2_700, "{line}"); }
        // Narrower than the address: it breaks after a "/".
        let mut out = [0; 2 * LINE_BYTES];
        let (wrapped, _) = wrap(&text, 1_800, &mut out);
        assert!(wrapped.ends_with("http://\n255.255.255.255:65535/\nabcdefghi") || wrapped.contains("65535/\nabcdefghi"), "{wrapped}");
        assert_eq!(wrapped.replace('\n', " ").replace("/ ", "/"), text.replace('\n', " "));
        // The estimate never undercounts the font: every class at or above its widest glyph.
        for (c, font) in [(' ', 35), ('9', 69), ('q', 68), ('m', 94), ('O', 82), ('W', 98), ('&', 76), ('%', 100), ('é', 100)] {
            assert!(em_hundredths(c) >= font, "{c}");
        }
    }
    #[test]
    fn a_menu_sign_in_lives_until_its_page_is_really_gone() {
        let page = MenuSignIn::new();
        assert_eq!(page.visit(true), None);
        let visit = page.open(100);
        assert!(is_menu(visit) && page.holds(visit) && page.is_open());
        assert_eq!(visit.admission.get() >> 63, 0, "never a selected service's account visit");
        assert_eq!(page.visit(true), Some(visit));
        assert_eq!(page.visit(false), None, "not at the main menu");
        // Ruling 1322: the HOME menu stops every frame for as long as the player stays there.
        // No frame draws the page meanwhile, and afterwards it is the same visit with the same
        // line (the code on screen); the last drawn tick is only what a starting job waits for.
        page.set_line(visit, "Message\nhttp://10.0.0.2:50000/abcd");
        let line = page.line();
        assert_eq!(page.shown_tick(), 100, "no frame since it opened");
        assert_eq!(page.visit(true), Some(visit), "however long ago it was drawn");
        page.shown(100 + 3_600 * 19_200_000);
        assert_eq!(page.visit(true), Some(visit));
        assert_eq!(page.line(), line);
        // The frame hook sees another page, or the panel no longer active: gone for good.
        page.gone();
        assert!(!page.is_open() && !page.holds(visit));
        assert_eq!(page.visit(true), None);
        page.gone();
        assert_eq!(page.line(), None);
    }

    /// Ruling 1322, point 3: nothing in the page's lifetime reads a clock, and the frame hook
    /// ends the visit where it sees the page gone.
    #[test]
    fn the_page_ends_where_the_frame_hook_sees_it_gone_not_by_elapsed_time() {
        let own = include_str!("signin_page.rs");
        let own = &own[..own.find("#[cfg(test)]").unwrap()];
        let visit = &own[own.find("pub(crate) fn visit(").unwrap()..];
        let visit = &visit[..visit.find("\n    }\n").unwrap()];
        assert!(!visit.contains("now") && !visit.contains("shown"), "{visit}");
        let probe = include_str!("runtime/https_probe.rs");
        assert!(probe.contains("MENU.visit(super::local_scene::main_menu())"));
        let frame = include_str!("runtime/dashboard.rs");
        let hook = &frame[frame.find("unsafe fn eden_connect_dashboard_frame(").unwrap()..];
        let hook = &hook[..hook.find("\n}\n").unwrap()];
        // The dashboard is not the active one: the panel is gone.
        let inactive = &hook[hook.find("*((ctx+0x1f3) as *const u8)!=1 {").unwrap()..];
        let inactive = &inactive[..inactive.find("let Some(root)=root(ctx,selector)").unwrap()];
        assert!(inactive.contains("super::https_probe::MENU.gone();"));
        assert!(inactive.find("MENU.gone();").unwrap() < inactive.find("return original!()(ctx)").unwrap(), "before either return");
        // Any frame that ends on another page.
        let end = &hook[hook.find("MAIN_ROW.store(").unwrap()..];
        assert!(end.contains("if nav.page!=Page::Settings { super::https_probe::MENU.gone(); }"));
    }

    #[test]
    fn b_closes_it_and_a_late_close_of_an_old_one_leaves_the_new_one() {
        let page = MenuSignIn::new();
        let first = page.open(1);
        assert!(page.cancel());
        assert!(!page.cancel(), "nothing left to close");
        assert_eq!(page.visit(true), None);
        page.shown(2);
        assert_eq!(page.shown_tick(), 1, "a closed sign-in is not drawn");
        let second = page.open(3);
        assert_ne!(first, second);
        page.close(first);
        assert_eq!(page.visit(true), Some(second));
        page.close(second);
        assert!(!page.is_open());
    }

    #[test]
    fn the_line_belongs_to_the_open_sign_in_only() {
        let page = MenuSignIn::new();
        assert_eq!(page.line(), None);
        let first = page.open(1);
        assert_eq!(page.line(), Some([0; LINE_BYTES]), "a new sign-in starts with an empty line");
        page.set_line(first, "Message\nhttp://10.0.0.2:50000/abcd");
        let line = page.line().unwrap();
        assert!(line.starts_with(b"Message\nhttp://10.0.0.2:50000/abcd\0"));
        page.set_line(first, &"x".repeat(LINE_BYTES));
        assert_eq!(page.line(), Some(line), "too long: kept as it was");
        let second = page.open(2);
        page.set_line(first, "late");
        assert_eq!(page.line(), Some([0; LINE_BYTES]), "an old sign-in's helper writes nothing");
        page.set_line(second, "Second");
        assert!(page.line().unwrap().starts_with(b"Second\0"));
        assert!(page.cancel());
        assert_eq!(page.line(), None);
    }

    /// Ruling 1322, point 4: B on the page ends only the page's own sign-in job (its visit is
    /// no longer open). The shared sign-in serial stays, so a selected service's account jobs
    /// in flight are not ended with it.
    #[test]
    fn closing_the_page_leaves_the_shared_sign_in_serial() {
        let frame = include_str!("runtime/dashboard.rs");
        let hook = &frame[frame.find("unsafe fn eden_connect_dashboard_frame(").unwrap()..];
        let branch = &hook[hook.find("nav.page==Page::Settings && super::https_probe::MENU.is_open()").unwrap()..];
        let branch = &branch[..branch.find("} else if").unwrap()];
        assert!(branch.contains("if edge&B!=0 { super::https_probe::MENU.cancel(); }"));
        assert!(!branch.contains("cancel_and_is_busy"));
        // The job ends through its own visit: a closed page has no live visit.
        let page = MenuSignIn::new();
        let visit = page.open(1);
        assert!(page.cancel());
        assert!(!page.holds(visit));
    }

    #[test]
    fn a_menu_visit_is_never_a_local_wireless_one() {
        let local = Visit { scene: NonZeroU64::new(7).unwrap(), admission: NonZeroU64::new(1).unwrap() };
        assert!(!is_menu(local));
        let page = MenuSignIn::new();
        page.open(1);
        assert!(!page.holds(local));
    }
}
