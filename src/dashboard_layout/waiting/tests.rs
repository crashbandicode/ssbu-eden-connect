use super::super::{add_waiting_status, LOCAL_TEXT};
use super::{plan, u32le};

fn set32(buf: &mut [u8], at: usize, value: usize) {
    buf[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

fn section(bytes: &mut Vec<u8>, tag: &[u8; 4], name: &[u8], len: usize) -> usize {
    let at = bytes.len();
    bytes.resize(at + len, 0);
    bytes[at..at + 4].copy_from_slice(tag);
    set32(bytes, at + 4, len);
    if !name.is_empty() { bytes[at + 12..at + 12 + name.len()].copy_from_slice(name); }
    at
}

// Synthetic little-endian FLYT/SARC, with the layout beyond the shader and an adjacent help layout.
fn fixture() -> Vec<u8> { fixture_for(false) }

fn fixture_for(main: bool) -> Vec<u8> {
    let mut l = b"FLYT\xff\xfe\x14\0\0\0\0\x09\0\0\0\0\x04\0\0\0".to_vec();
    section(&mut l, b"pan1", b"RootPane", 84);
    section(&mut l, b"pas1", b"", 8);
    let text = section(&mut l, b"txt1", if main { b"txt_off" } else { b"set_txt_status" }, 176);
    set32(&mut l, text + 100, 168);
    l[text + 84] = 2;
    l[text + 86] = 2;
    if main {
        l[text + 44..text + 48].copy_from_slice(&15.0f32.to_le_bytes());
        l[text + 48..text + 52].copy_from_slice(&(-50.0f32).to_le_bytes());
    }
    section(&mut l, b"pae1", b"", 8);
    let len = l.len();
    set32(&mut l, 12, len);
    let mut a = vec![0; 3072];
    a[..32].copy_from_slice(b"SARC\x14\0\xff\xfe\0\0\0\0\0\x02\0\0\0\x01\0\0SFAT\x0c\0\x03\0\x65\0\0\0");
    set32(&mut a, 8, 3072);
    a[80..88].copy_from_slice(b"SFNT\x08\0\0\0");
    let mut string = 88;
    // Hash-directory order is independent of data order.
    let mut members = [
        (if main { "blyt/main_menu_btn3_00.bflyt" } else { "blyt/info_waiting.bflyt" }, 832, 832 + len),
        ("bgsh/__ArchiveShader.bnsh", 736, 800),
        (if main { "anim/p2_online_top_btn3_06_BlinkOff.bflan" } else { "blyt/com_btn_keyhelp_00.bflyt" }, 832 + len, 832 + len + 20),
    ];
    let hash = |s: &str| s.bytes().fold(0u32, |a, b| a.wrapping_mul(101).wrapping_add(b.into()));
    members.sort_by_key(|(n, _, _)| hash(n));
    for (i, (name, start, end)) in members.into_iter().enumerate() {
        let at = 32 + i * 16;
        set32(&mut a, at, hash(name) as usize);
        set32(&mut a, at + 4, (1 << 24) + (string - 88) / 4);
        set32(&mut a, at + 8, start);
        set32(&mut a, at + 12, end);
        a[string..string + name.len()].copy_from_slice(name.as_bytes());
        string = (string + name.len() + 1).next_multiple_of(4);
    }
    a[512 + 832..512 + 832 + len].copy_from_slice(&l);
    let help = 512 + 832 + len;
    a[help..help + 20].copy_from_slice(b"FLYT\xff\xfe\x14\0\0\0\0\x09\x14\0\0\0\0\0\0\0");
    if main { a[help..help + 4].copy_from_slice(b"FLAN"); }
    a
}

#[test]
fn relocates_intact_member_and_inserts_at_root_close_once() {
    let mut a = fixture();
    let e = plan(&a).unwrap();
    let (node, old, dest) = e.move_help.unwrap();
    let help = a[e.data + old.start..e.data + old.end].to_vec();
    assert!(add_waiting_status(&mut a));
    assert_eq!(u32le(&a, node + 8), Some(dest));
    assert_eq!(&a[e.data + dest..e.data + dest + help.len()], help);
    let start = e.data + e.layout.start;
    assert_eq!(u32le(&a, start + 12), Some(e.layout.len() + LOCAL_TEXT));
    assert_eq!(&a[start + e.insert + 12..start + e.insert + 24], b"eden_status\0");
    assert_eq!(&a[start + e.insert + LOCAL_TEXT..start + e.insert + LOCAL_TEXT + 4], b"pae1");
    let after = a.clone();
    assert!(!add_waiting_status(&mut a));
    assert_eq!(a, after);
}

#[test]
fn malformed_names_lengths_anchors_and_space_leave_every_byte_intact() {
    let a = fixture();
    let e = plan(&a).unwrap();
    let start = e.data + e.layout.start;
    let (help_node, help, _) = e.move_help.unwrap();
    let shader = (32..80).step_by(16).find(|at| u32le(&a, at + 8) == Some(736)).unwrap();
    for (offset, val) in [
        (0, 0), (8, 99), (12, 64), (80, 0), (e.node + 4, 0x01ffffff),
        (e.node + 8, u32::MAX as usize), (help_node + 12, help.start),
        (start, 0), (start + 12, 2), (start + 24, 6), (start + e.source + 12, 0),
        (start + e.source + 100, 4), (start + e.insert, 0), (shader + 8, 0),
    ] {
        let mut bad = a.clone();
        set32(&mut bad, offset, val);
        let original = bad.clone();
        assert!(!add_waiting_status(&mut bad), "offset {offset}");
        assert_eq!(bad, original);
    }
}

fn must_decline(original: Vec<u8>) {
    let mut archive = original.clone();
    assert!(!add_waiting_status(&mut archive));
    assert_eq!(archive, original);
}

#[test]
fn text_lengths_and_relocated_layout_sections_are_bounded() {
    let archive = fixture();
    let e = plan(&archive).unwrap();
    let text = e.data + e.layout.start + e.source;
    let (_, help, _) = e.move_help.unwrap();
    for (at, value) in [(text + 86, 65534u16), (text + 84, 3), (e.data + help.start + 16, 1)] {
        let mut bad = archive.clone();
        bad[at..at + 2].copy_from_slice(&value.to_le_bytes());
        must_decline(bad);
    }
}

#[test]
fn anonymous_target_hash_collision_is_ambiguous() {
    let mut a = fixture();
    let e = plan(&a).unwrap();
    let (help_node, help, _) = e.move_help.unwrap();
    // Leave enough free space for the edit without relying on a named shader.
    a.copy_within(e.data + help.start..e.data + help.end, e.data + 2208);
    set32(&mut a, help_node + 8, 2208);
    set32(&mut a, help_node + 12, 2208 + help.len());
    let old_shader = (32..80).step_by(16).find(|at| u32le(&a, at + 8) == Some(736)).unwrap();
    let hash = u32le(&a, e.node).unwrap();
    set32(&mut a, old_shader, hash);
    set32(&mut a, old_shader + 4, 0);
    let mut nodes: [[u8; 16]; 3] = std::array::from_fn(|i| a[32+i*16..48+i*16].try_into().unwrap());
    nodes.sort_by_key(|n| u32le(n, 0).unwrap());
    a[32..80].copy_from_slice(nodes.as_flattened());
    must_decline(a);
}

#[test]
fn template_name_must_be_unique_across_pane_classes() {
    let mut a = fixture();
    let e = plan(&a).unwrap();
    let (help_node, help, _) = e.move_help.unwrap();
    let base = e.data + e.layout.start;
    let at = base + e.insert;
    // Insert a pan1 sibling with the name of the surviving txt1 template.
    let mut sibling = Vec::new();
    section(&mut sibling, b"pan1", b"set_txt_status", 84);
    let n = sibling.len();
    a.copy_within(at..e.data + help.end, at + n);
    a[at..at + n].copy_from_slice(&sibling);
    a[base + 16..base + 18].copy_from_slice(&5u16.to_le_bytes());
    set32(&mut a, base + 12, e.layout.len() + n);
    set32(&mut a, e.node + 12, e.layout.end + n);
    set32(&mut a, help_node + 8, help.start + n);
    set32(&mut a, help_node + 12, help.end + n);
    must_decline(a);
}

#[test]
fn main_card_gets_one_hidden_label_without_changing_its_original_caption_or_animation() {
    use super::super::add_mode_banner;
    let mut archive = fixture_for(true);
    let edit = super::main_button(&archive).unwrap();
    let at = edit.data + edit.layout.start;
    let caption = archive[at + edit.source..at + edit.source + 176].to_vec();
    let (node, old, dest) = edit.move_help.unwrap();
    let animation = archive[edit.data + old.start..edit.data + old.end].to_vec();
    assert!(add_mode_banner(&mut archive));
    assert_eq!(edit.source, edit.insert);
    let caption_start = at + edit.source + super::LOCAL_TEXT;
    assert_eq!(&archive[caption_start..caption_start + caption.len()], caption);
    assert_eq!(&archive[edit.data + dest..edit.data + dest + animation.len()], animation);
    assert_eq!(u32le(&archive, node + 8), Some(dest));
    assert_eq!(archive[at + edit.insert + 8] & 1, 0);
    assert_eq!(archive[at + edit.insert + 10], 255);
    let property = |relative| {
        let start = at + edit.insert + relative;
        f32::from_le_bytes(archive[start..start + 4].try_into().unwrap())
    };
    assert_eq!((property(44), property(48)), (249.0, 70.0));
    assert_eq!((property(76), property(80)), (300.0, 42.0));
    assert_eq!((property(112), property(116)), (21.0, 26.0));
    let start = at + edit.insert + 84;
    let text_bytes = usize::from(u16::from_le_bytes(archive[start..start + 2].try_into().unwrap()));
    for service in &crate::relay::quickplay::service::SERVICES {
        assert!((service.id.banner().encode_utf16().count() + 1) * 2 <= text_bytes);
    }
    assert_eq!(&archive[at + edit.insert + 12..at + edit.insert + 24], b"eden_status\0");
    assert!(!add_mode_banner(&mut archive));
    assert!(!add_mode_banner(&mut fixture()));
}

#[test]
fn online_banner_describes_the_published_mode() {
    use crate::dashboard_layout::BannerMode::*;
    assert_eq!(Nintendo.label(), "");
    assert_eq!(Private("OpenSmash Online").label(), "OpenSmash Online");
    assert_eq!(Private("Private fixture").label(), "Private fixture");
    assert_eq!(Pending.label(), "Parking and switching...");
    assert_eq!(Refused.label(), "Switch failed");
    assert_eq!(RestartForSwitch.label(), "Restart: L3 / GC X+Y");
    for (enabled, expected) in [(true, "Restart: L3 / GC X+Y"), (false, "Restart Smash then L3")] {
        let label = crate::dashboard_layout::BannerMode::restart_prompt(enabled);
        assert_eq!(label, expected);
        assert!(label.len() <= crate::dashboard_layout::BANNER_BYTES);
    }
    assert_eq!(Cause("Login failed").label(), "Login failed");
}

#[test]
fn nintendo_hides_the_banner_pane_and_every_other_mode_paints_its_text() {
    use crate::dashboard_layout::{BannerMode::{self, *}, BANNER_BYTES};
    use crate::relay::quickplay::service::{switching, SERVICES};
    let mut buffer = [0; BANNER_BYTES];
    assert_eq!(Nintendo.painted(&mut buffer), None);
    assert_eq!(Nintendo.text(&mut buffer), "");
    let shown: [(BannerMode, &str); 6] = [
        (Private("Mock OpenSmash Online"), "Mock OpenSmash Online"),
        (Private("Eden NSO"), "Eden NSO"),
        (Pending, "Parking and switching..."),
        (Refused, "Switch failed"),
        (RestartForSwitch, "Restart: L3 / GC X+Y"),
        (RecoveryClosed, "Save recovery failed"),
    ];
    for (mode, text) in shown {
        assert_eq!(mode.painted(&mut buffer), Some(text));
    }
    // Every private built-in row is painted by its own banner.
    for service in SERVICES.iter().filter(|service| service.private && !service.id.is_file_row()) {
        assert_eq!(Private(service.id.banner()).painted(&mut buffer), Some(service.id.banner()));
    }
    // Every cause, on a built-in row and on a file row, is painted.
    for cause in switching::Cause::ALL {
        assert_eq!(cause.banner(None).painted(&mut buffer), Some(cause.label()));
        assert!(cause.banner(Some("lab")).painted(&mut buffer).is_some_and(|text| !text.is_empty()), "{cause:?}");
    }
    // A latched refusal keeps its text for as long as it is latched.
    assert_eq!(switching::Cause::refused_banner(Some(switching::Cause::Busy), None, false).painted(&mut buffer),
               Some("Switch busy, retry"));
    assert_eq!(switching::Cause::refused_banner(None, None, false).painted(&mut buffer), Some("Switch failed"));
}
