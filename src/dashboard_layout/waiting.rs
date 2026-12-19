//! Validate the complete edit before changing the copied SARC. All member offsets are relative to its data area.
use super::LOCAL_TEXT;
use std::ops::Range;

fn u16le(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?) as usize)
}
fn u32le(b: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize)
}
fn once<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    slot.replace(value).is_none().then_some(())
}
fn overlaps(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

fn walk_sections_as(layout: &[u8], magic: &[u8; 4], mut visit: impl FnMut(usize, &[u8]) -> Option<()>) -> Option<()> {
    if layout.get(..4)? != magic || layout.get(4..12)? != b"\xff\xfe\x14\0\0\0\0\x09" || u32le(layout, 12)? != layout.len() { return None; }
    let sections = u16le(layout, 16)?;
    let mut at = 20;
    for _ in 0..sections {
        let len = u32le(layout, at + 4)?;
        let section = layout.get(at..at + len)?;
        if len < 8 || !len.is_multiple_of(4) { return None; }
        visit(at, section)?;
        at += len;
    }
    (at == layout.len()).then_some(())
}

fn walk_sections(layout: &[u8], visit: impl FnMut(usize, &[u8]) -> Option<()>) -> Option<()> {
    walk_sections_as(layout, b"FLYT", visit)
}

fn pane_positions(layout: &[u8], template: &[u8]) -> Option<(usize, usize)> {
    if u16le(layout, 16)? == u16::MAX as usize { return None; }
    let (mut depth, mut root, mut insert, mut source) = (0usize, None, None, None);
    walk_sections(layout, |at, section| {
        let len = section.len();
        let tag = &section[..4];
        let name = section.get(12..36).and_then(|field| field.split(|c| *c == 0).next());
        if name == Some(b"eden_status")
            || (name == Some(b"RootPane") && tag != b"pan1")
            || (name == Some(template) && tag != b"txt1") { return None; }
        if root == Some(at) && tag != b"pas1" { return None; }
        match tag {
            b"pan1" if name == Some(b"RootPane") => {
                if depth != 0 || len < 84 { return None; }
                once(&mut root, at + len)?;
            }
            b"pas1" if len == 8 => depth += 1,
            b"pae1" if len == 8 => {
                depth = depth.checked_sub(1)?;
                if depth == 0 && root.is_some() { once(&mut insert, at)?; }
            }
            b"pas1" | b"pae1" => return None,
            b"txt1" if name == Some(template) => {
                let capacity = u16le(section, 84)?;
                let used = u16le(section, 86)?;
                if root.is_none() || insert.is_some() || depth == 0 || u32le(section, 100)? != 168
                    || capacity < 2 || used > capacity || (used | capacity) & 1 != 0
                    || section.get(168..168 + capacity).is_none() { return None; }
                once(&mut source, at)?;
            }
            _ => {}
        }
        Some(())
    })?;
    let source = source?;
    let insert = if template == b"txt_off" { source } else { insert? };
    (depth == 0).then_some((insert, source))
}

pub(super) struct Edit {
    pub(super) data: usize, pub(super) node: usize, pub(super) layout: Range<usize>,
    pub(super) source: usize, pub(super) insert: usize,
    pub(super) move_help: Option<(usize, Range<usize>, usize)>,
}
pub(super) fn plan(archive: &[u8]) -> Option<Edit> {
    plan_for(archive, b"blyt/info_waiting.bflyt", b"set_txt_status",
        b"blyt/com_btn_keyhelp_00.bflyt\0", b"FLYT")
}

pub(super) fn main_button(archive: &[u8]) -> Option<Edit> {
    plan_for(archive, b"blyt/main_menu_btn3_00.bflyt", b"txt_off",
        b"anim/p2_online_top_btn3_06_BlinkOff.bflan\0", b"FLAN")
}

fn plan_for(archive: &[u8], member: &[u8], template: &[u8], neighbor: &[u8], magic: &[u8; 4]) -> Option<Edit> {
    if archive.get(..8)? != b"SARC\x14\0\xff\xfe" || u32le(archive, 8)? != archive.len()
        || archive.get(16..26)? != b"\0\x01\0\0SFAT\x0c\0" { return None; }
    let data = u32le(archive, 12)?;
    let end = 32 + 16 * u16le(archive, 26)?;
    let nodes = archive.get(32..end)?.as_chunks::<16>().0.iter();
    if archive.get(end..end + 8)? != b"SFNT\x08\0\0\0" { return None; }
    let names = archive.get(end + 8..data)?;
    let key = u32le(archive, 28)? as u32;
    let target_hash = member.iter().fold(0u32, |h, c| h.wrapping_mul(key).wrapping_add(u32::from(*c)));
    if nodes.clone().filter(|n| n[..4] == target_hash.to_le_bytes()).take(2).count() != 1 { return None; }
    let capacity = archive.get(data..)?.len();
    let range = |n: &[u8]| -> Option<Range<usize>> {
        let r = u32le(n, 8)?..u32le(n, 12)?;
        (r.start <= r.end && r.end <= capacity).then_some(r)
    };
    let last_nul = names.iter().rposition(|&b| b == 0)?;
    let (mut target, mut help, mut shader) = (None, None, None);
    for (i, n) in nodes.clone().enumerate() {
        let r = range(n)?;
        let flags = u32le(n, 4)?;
        if flags == 0 { continue; }
        if flags >> 24 != 1 { return None; }
        let offset = 4 * (flags & 0xffffff);
        if offset > last_nul { return None; }
        let name = &names[offset..=last_nul];
        if name.strip_prefix(member).is_some_and(|rest| rest.first() == Some(&0)) {
            if u32le(n, 0)? != target_hash as usize { return None; }
            once(&mut target, (i, r))?;
        } else if name.starts_with(neighbor) {
            once(&mut help, (i, r))?;
        } else if name.starts_with(b"bgsh/__ArchiveShader.bnsh\0") {
            once(&mut shader, r.start)?;
        }
    }
    let (i, layout) = target?;
    let (insert, source) = pane_positions(&archive[data + layout.start..data + layout.end], template)?;
    let enlarged = layout.start..layout.end + LOCAL_TEXT;
    if enlarged.end > capacity { return None; }
    let mut move_help = None;
    let mut before_shader = 0;
    for (j, n) in nodes.clone().enumerate() {
        let r = range(n)?;
        if j != i && overlaps(&layout, &r) { return None; }
        if shader.is_some_and(|s| r.end <= s) { before_shader = before_shader.max(r.end); }
        if j != i && overlaps(&enlarged, &r) {
            let (h, hr) = help.as_ref()?;
            if *h != j { return None; }
            walk_sections_as(&archive[data + hr.start..data + hr.end], magic, |_, _| Some(()))?;
            once(&mut move_help, (32 + 16 * j, r, 0))?;
        }
    }
    if let Some((node, old, dest)) = &mut move_help {
        *dest = before_shader.next_multiple_of(16);
        let new = *dest..*dest + old.len();
        if new.end > shader? || overlaps(&new, &enlarged) { return None; }
        for (j, n) in nodes.enumerate() {
            let r = range(n)?;
            if overlaps(&r, &new) || (32 + 16 * j != *node && overlaps(&r, old)) { return None; }
        }
    }
    Some(Edit { data, node: 32 + 16 * i, layout, source, insert, move_help })
}

#[cfg(test)]
mod tests;
