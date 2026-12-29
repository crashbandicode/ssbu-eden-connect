//! The existing Rooms List renders one worker-owned line. Controls only sample
//! the pad on a fresh, qualified list frame for this official visit.
use super::dashboard;
use crate::form_input::lobby_keys::{self, DOWN, FIND, PAGE, REFRESH, SELECT, UP};
use crate::https::Scratch;
use crate::relay::{
    official::Connection,
    v3::{BrowserStatus, MatchStatus, NativeAction, RoomRow, PAGE_SIZE},
};
use std::{
    num::NonZeroU64,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

static ENABLED: AtomicBool = AtomicBool::new(false);
static LINE: Mutex<(u64, [u8; 96])> = Mutex::new((0, [0; 96]));

pub(super) fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}
/// Browse Rooms: the public list (the browser) for a public room, the code's lobby otherwise.
pub(super) fn set(public: bool) {
    ENABLED.store(public, Ordering::Relaxed);
}
pub(super) fn prepare() {
    drop(LINE.lock().unwrap());
}

pub(super) fn line() -> Option<[u8; 96]> {
    let visit = super::local_scene::MODE.visit()?;
    LINE.try_lock()
        .ok()
        .filter(|g| g.0 == visit.get())
        .map(|g| g.1)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct View {
    browser: Option<BrowserStatus>,
    pairing: Option<MatchStatus>,
    page: usize,
    index: usize,
    row: Option<RoomRow>,
    pinned: bool,
    version: u8,
}

impl View {
    fn label(&self, budget: usize) -> String {
        use MatchStatus::*;
        match self.pairing {
            Some(Searching) => return "Finding player · R3/RS-R cancel".into(),
            Some(Cancelling) => return "Cancelling search".into(),
            Some(Matched {
                role: NativeAction::Create,
                ..
            }) => return "Matched · Create a Room · R3/RS-R cancel".into(),
            Some(Matched { open, .. }) => {
                return if open {
                    "Matched · Request your host's room · R3/RS-R cancel"
                } else {
                    "Matched · Waiting for host · R3/RS-R cancel"
                }
                .into()
            }
            _ => {}
        }
        match self.browser {
            Some(BrowserStatus::Loading) => return "Loading lobby rooms…".into(),
            Some(BrowserStatus::Unanswered) => return "Lobby did not answer · L3/RS-L refresh".into(),
            Some(BrowserStatus::Ready) => {
                let Some(row) = self.row else {
                    return "No lobby rooms · L3/RS-L refresh".into();
                };
                let end = row
                    .name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(row.name.len());
                let action = if !row.compatible {
                    "Incompatible"
                } else if row.flags & 2 != 0 {
                    "Own room"
                } else if row.preferred_host().is_none() {
                    "Closed"
                } else {
                    "ZR select"
                };
                let mut label = format!("{}·{} ", self.page + 1, self.index + 1);
                let suffix = format!(" {}/{} · {action} · L/R/RS", row.players, row.capacity);
                for ch in String::from_utf8_lossy(&row.name[..end]).chars().filter(|c| !c.is_control()).take(15) {
                    if label.len() + ch.len_utf8() + suffix.len() > budget { break; }
                    label.push(ch);
                }
                label.push_str(&suffix);
                return label;
            }
            _ => {}
        }
        if self.pinned {
            return "Selected · Request the preferred native room".into();
        }
        if self.version == 2 {
            return "Regional lobby uses v2 · Native Rooms List".into();
        }
        let browse = if self.browser.is_some() {
            "L3/RS-L browse"
        } else {
            ""
        };
        let find = match self.pairing {
            Some(TimedOut) => "Timed out · R3/RS-R find",
            Some(PeerLeft) => "Player left · R3/RS-R find",
            Some(Expired) => "Match expired · R3/RS-R find",
            Some(Together) => "Paired room",
            Some(_) => "R3/RS-R find",
            None => "",
        };
        match (browse.is_empty(), find.is_empty()) {
            (true, true) => "Regional lobby · Native rooms only".into(),
            (true, false) => find.into(),
            (false, true) => browse.into(),
            _ => format!("{browse} · {find}"),
        }
    }
}

#[derive(Default)]
pub(super) struct Controls {
    frame: u64,
    held: Option<u64>,
    index: usize,
    view: Option<View>,
    pinned: bool,
}

impl Controls {
    pub(super) fn service(
        &mut self,
        c: &mut Connection,
        visit: NonZeroU64,
        now: u64,
    ) -> Option<Scratch> {
        // The Rooms List including the game's idle scan: the browser stays open across it.
        let frame = dashboard::browser_tick(self.frame != 0);
        if frame == 0 || !c.admitted() {
            self.held = None;
            self.frame = 0;
            c.close_browser();
            self.pinned = false;
            self.clear();
            return None;
        }
        if self.frame == frame {
            return None;
        }
        self.frame = frame;
        let held = unsafe { dashboard::buttons() };
        let edge = lobby_keys::edges(&mut self.held, held);
        let mut request = None;
        if edge & REFRESH != 0 {
            self.index = 0;
            self.pinned = false;
            request = c.refresh_browser(now);
        } else if edge & FIND != 0 {
            if let Some(p) = c.pairing() {
                if matches!(
                    p.status(),
                    MatchStatus::Searching | MatchStatus::Matched { .. }
                ) {
                    p.cancel(now);
                } else {
                    let mut id = [0; 4];
                    if crate::entropy::fill(&mut id).is_ok() {
                        p.start(u32::from_be_bytes(id) | 1, now);
                    }
                }
                self.pinned = false;
                c.close_browser();
            }
        } else if let Some(b) = c.browser() {
            let step = if held & PAGE != 0 { PAGE_SIZE } else { 1 };
            if edge & UP != 0 {
                self.index = self.index.saturating_sub(step);
            }
            if edge & DOWN != 0 && b.room_count() > 0 {
                self.index = (self.index + step).min(b.room_count() - 1);
            }
            if edge & SELECT != 0
                && c.prefer_row(self.index / PAGE_SIZE, self.index % PAGE_SIZE)
                    .is_some()
            {
                self.pinned = true;
            }
        }
        let page = self.index / PAGE_SIZE;
        let index = self.index % PAGE_SIZE;
        let view = View {
            browser: c.browser().map(|b| b.status()),
            pairing: c.pairing().map(|p| p.status()),
            row: c.browser().and_then(|b| b.page(page).get(index)).copied(),
            version: c.version(),
            pinned: self.pinned,
            page,
            index,
        };
        if self.view != Some(view) {
            let mut line = [0; 96];
            let service = if view.pairing.is_some() {
                "v3 pairing"
            } else if view.browser.is_some() {
                "v3 browser"
            } else {
                "Local Wireless"
            };
            let mut text = format!("{} · {service} · ", c.server_name());
            let budget = (line.len() - 1).saturating_sub(text.len());
            text.push_str(&view.label(budget));
            if text.len() < line.len() {
                line[..text.len()].copy_from_slice(text.as_bytes());
            }
            *LINE.lock().unwrap() = (if text.is_empty() { 0 } else { visit.get() }, line);
            self.view = Some(view);
        }
        request
    }

    fn clear(&mut self) {
        if self.view.take().is_some() {
            LINE.lock().unwrap().0 = 0;
        }
    }
}

impl Drop for Controls {
    fn drop(&mut self) {
        self.clear();
    }
}
