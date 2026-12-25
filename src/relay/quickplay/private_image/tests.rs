use super::*;
use crate::https::Scratch;
use crate::relay::{
    name,
    quickplay::{identity::Install, InternalService},
};
use std::{
    cell::Cell,
    net::Ipv4Addr,
    sync::atomic::{AtomicU64, Ordering},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "ssc-private-image-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn service(id: ServiceId, generation: u32) -> BoundService {
    BoundService { service: id, generation: std::num::NonZeroU32::new(generation).unwrap() }
}

fn relay(account: u64, generation: u32, port: u16, nonce: u8, label: &str) -> NativeRelay<()> {
    let visit = NativeProfile::visit(NativeProfile::OpenSmash.key(generation)).unwrap();
    let nick = name(label);
    let service = InternalService {
        endpoint: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        code: Scratch::concat(&[b"x"]),
    };
    let mut relay = service.admit(visit, [nonce; 8], nick, &[0]).unwrap();
    let quoted = format!("\"{account:016x}\"");
    relay.identity = Some(Install::from_config(quoted.as_bytes(), &nick).unwrap());
    relay
}
fn key(account: u64, generation: u32, port: u16, nonce: u8, label: &str) -> Binding {
    let r = relay(account, generation, port, nonce, label);
    r.private_image_binding(service(ServiceId::Internal, generation), OnlineMode::Internal(r.visit))
        .unwrap()
}
fn fresh(byte: u8) -> Vec<u8> {
    let mut b = vec![byte; IMAGE_SIZE];
    b[..4].copy_from_slice(&(IMAGE_SIZE as u32).to_le_bytes());
    b[4..8].copy_from_slice(&0x1b_u32.to_le_bytes());
    b
}
fn opened(base: &Path, b: Binding, staging: &mut [u8]) -> io::Result<Opened> {
    Opened::open_at(base, b, staging, || Some(b))
}
fn disk(root: &Path, leaf: &str) -> Vec<u8> {
    fs::read(root.join(leaf)).unwrap()
}
fn denied<T>(r: io::Result<T>, expected: io::ErrorKind) {
    assert_eq!(r.err().map(|e| e.kind()), Some(expected));
}

#[test]
fn binding_comes_from_the_parsed_install_and_real_join_only() {
    let mut r = relay(1, 3, 4, 5, "Alpha");
    let internal = OnlineMode::Internal(r.visit);
    let owner = service(ServiceId::Internal, 3);
    denied(
        r.private_image_binding(owner, OnlineMode::Nintendo),
        io::ErrorKind::PermissionDenied,
    );
    denied(
        r.private_image_binding(owner, OnlineMode::OfficialRooms(r.visit)),
        io::ErrorKind::PermissionDenied,
    );
    let b = r.private_image_binding(owner, internal).unwrap();
    assert!(b == key(1, 3, 4, 5, "Renamed"));
    assert!(b != key(1, 3, 4, 6, "Alpha"));
    assert!(b != key(1, 3, 7, 5, "Alpha"));
    assert!(b != key(1, 2, 4, 5, "Alpha"));
    assert!(b.scope != key(2, 3, 4, 5, "Alpha").scope);
    denied(
        Opened::open(b, &mut [], || None),
        io::ErrorKind::PermissionDenied,
    );
    let _outer = r.split_outer().unwrap();
    denied(
        r.private_image_binding(owner, internal),
        io::ErrorKind::NotConnected,
    );
    let mut r = relay(1, 3, 4, 5, "Alpha");
    r.identity = None;
    denied(
        r.private_image_binding(owner, internal),
        io::ErrorKind::PermissionDenied,
    );
}

#[test]
fn a_fixture_service_without_the_save_marker_opens_its_private_image_and_arena_is_still_refused() {
    let temp = Temp::new();
    assert!(ServiceId::Internal.descriptor().fixture_settings);
    let b = key(1, 3, 4, 5, "Mock");
    let selected = OnlineMode::Internal(NativeProfile::visit(NativeProfile::OpenSmash.key(3)).unwrap());
    let mut buffer = vec![0x40; IMAGE_SIZE];
    let fixture = ServiceId::Internal.descriptor().fixture_settings;
    let unmarked = |path: &std::ffi::CStr| {
        assert_eq!(path, NativeProfile::Arena.save_marker());
        Ok(false)
    };
    let mut file = NativeProfile::OpenSmash
        .prepare_visit(selected, fixture, unmarked, || opened(&temp.0, b, &mut buffer))
        .unwrap();
    assert!(!file.has_image());
    file.commit(b, &fresh(9), || Some(b)).unwrap();
    assert!(disk(&b.directory(&temp.0), "image.bin")[72..] == fresh(9)[..]);
    let reopened = NativeProfile::OpenSmash
        .prepare_visit(selected, fixture, unmarked, || opened(&temp.0, b, &mut buffer))
        .unwrap();
    assert!(reopened.has_image());
    assert!(buffer == fresh(9));

    // A profile that plays on the mounted save still needs its own marker, and only its own.
    let arena = OnlineMode::Internal(NativeProfile::visit(NativeProfile::Arena.key(3)).unwrap());
    for (own, other) in [(false, false), (false, true), (true, true)] {
        denied(
            NativeProfile::Arena.prepare_visit::<()>(
                arena, false,
                |path| Ok(if path == NativeProfile::Arena.save_marker() { own } else { other }),
                || panic!("opened on a save that is not the Arena fixture's"),
            ),
            io::ErrorKind::PermissionDenied,
        );
    }
    assert!(NativeProfile::Arena
        .prepare_visit(arena, false, |path| Ok(path == NativeProfile::Arena.save_marker()), || Ok(()))
        .is_ok());
}

#[test]
fn account_namespace_survives_listener_change_but_never_loads_another_accounts_image() {
    let temp = Temp::new();
    let a = key(1, 1, 2, 3, "P");
    let other_listener = key(1, 2, 7, 8, "P");
    let other_account = key(2, 1, 2, 3, "P");
    let mut buffer = vec![0x40; IMAGE_SIZE];
    let mut file = opened(&temp.0, a, &mut buffer).unwrap();
    assert!(!file.has_image());
    assert!(buffer.iter().all(|&x| x == 0));
    file.commit(a, &fresh(12), || Some(a)).unwrap();
    assert!(opened(&temp.0, other_listener, &mut buffer)
        .unwrap()
        .has_image());
    assert!(buffer == fresh(12));
    assert!(!opened(&temp.0, other_account, &mut buffer)
        .unwrap()
        .has_image());
    assert!(buffer.iter().all(|&x| x == 0));
    let bdir = other_account.directory(&temp.0);
    fs::create_dir(&bdir).unwrap();
    fs::copy(
        a.directory(&temp.0).join("image.bin"),
        bdir.join("image.bin"),
    )
    .unwrap();
    denied(
        opened(&temp.0, other_account, &mut buffer),
        io::ErrorKind::InvalidData,
    );
    assert!(buffer.iter().all(|&x| x == 0));
}

#[test]
fn wrong_origin_or_recycled_visit_never_starts_a_disk_operation() {
    let temp = Temp::new();
    let a = key(1, 1, 2, 3, "P");
    let mut data = fresh(9);
    let mut file = opened(&temp.0, a, &mut data).unwrap();
    for bad in [
        key(2, 1, 2, 3, "P"),
        key(1, 1, 4, 3, "P"),
        key(1, 1, 2, 5, "P"),
        key(1, 6, 2, 3, "P"),
    ] {
        denied(
            file.commit(bad, &fresh(1), || Some(a)),
            io::ErrorKind::PermissionDenied,
        );
        denied(
            file.commit(a, &fresh(1), || Some(bad)),
            io::ErrorKind::PermissionDenied,
        );
    }
    assert!(!a.directory(&temp.0).exists());
    denied(
        file.commit(a, &data, || Some(a)),
        io::ErrorKind::InvalidData,
    );
}

#[test]
fn withdrawal_during_publication_keeps_old_bytes_and_requires_explicit_recovery() {
    for cut in [2, 3, 4] {
        let temp = Temp::new();
        let a = key(1, 1, 2, 3, "P");
        let root = a.directory(&temp.0);
        let mut staging = vec![0; IMAGE_SIZE];
        let mut f = opened(&temp.0, a, &mut staging).unwrap();
        f.commit(a, &fresh(11), || Some(a)).unwrap();
        f.commit(a, &fresh(22), || Some(a)).unwrap();
        let old = disk(&root, "image.bin");
        let calls = Cell::new(0);
        denied(
            f.commit(a, &fresh(33), || {
                calls.set(calls.get() + 1);
                (calls.get() != cut).then_some(a)
            }),
            io::ErrorKind::PermissionDenied,
        );
        assert!([root.join("image.bin"), root.join("image.prev")]
            .iter()
            .any(|p| fs::read(p).ok().as_ref() == Some(&old)));
        denied(
            f.commit(a, &fresh(33), || Some(a)),
            io::ErrorKind::Interrupted,
        );
        denied(opened(&temp.0, a, &mut staging), io::ErrorKind::Interrupted);
    }
}

#[test]
fn corrupted_or_orphaned_files_and_real_write_errors_do_not_publish() {
    let temp = Temp::new();
    let a = key(1, 1, 2, 3, "P");
    let root = a.directory(&temp.0);
    let mut buf = vec![0; IMAGE_SIZE];
    let mut f = opened(&temp.0, a, &mut buf).unwrap();
    f.commit(a, &fresh(8), || Some(a)).unwrap();
    let live = root.join("image.bin");
    let prev = root.join("image.prev");
    let mut bytes = fs::read(&live).unwrap();
    fs::create_dir(&prev).unwrap();
    let original = fs::remove_file(&prev).unwrap_err().kind();
    denied(f.commit(a, &fresh(9), || Some(a)), original);
    assert!(fs::read(&live).unwrap() == bytes);
    denied(opened(&temp.0, a, &mut buf), io::ErrorKind::Interrupted);
    fs::remove_file(root.join("intent")).unwrap();
    fs::remove_file(root.join("image.tmp")).unwrap();
    fs::remove_dir(&prev).unwrap();
    let end = bytes.len() - 1;
    bytes[end] ^= 1;
    fs::write(&live, &bytes).unwrap();
    denied(opened(&temp.0, a, &mut buf), io::ErrorKind::InvalidData);
    assert!(buf.iter().all(|&x| x == 0));
    fs::rename(live, prev).unwrap();
    denied(opened(&temp.0, a, &mut buf), io::ErrorKind::InvalidData);
}

#[test]
fn stale_predecessor_and_missing_or_partial_first_intent_fail_closed() {
    let temp = Temp::new();
    let a = key(1, 1, 2, 3, "P");
    let root = a.directory(&temp.0);
    let mut buf = vec![0; IMAGE_SIZE];
    let mut stale = opened(&temp.0, a, &mut buf).unwrap();
    let mut f = opened(&temp.0, a, &mut buf).unwrap();
    f.commit(a, &fresh(8), || Some(a)).unwrap();
    denied(
        stale.commit(a, &fresh(9), || Some(a)),
        io::ErrorKind::InvalidData,
    );
    let b = key(2, 2, 3, 4, "Q");
    let dir = b.directory(&temp.0);
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("intent"), [0]).unwrap();
    denied(opened(&temp.0, b, &mut buf), io::ErrorKind::Interrupted);
    fs::remove_file(dir.join("intent")).unwrap();
    fs::write(dir.join("image.tmp"), [0]).unwrap();
    denied(opened(&temp.0, b, &mut buf), io::ErrorKind::Interrupted);
    assert!(root.join("image.bin").exists());
}

#[test]
fn abrupt_worker_exit_leaves_a_visible_intent_and_the_verified_predecessor() {
    const NAME: &str = "relay::quickplay::private_image::tests::abrupt_worker_exit_leaves_a_visible_intent_and_the_verified_predecessor";
    const FIXTURE: &str = "SSC_PRIVATE_IMAGE_TEST_DIR";
    const CUT: &str = "SSC_PRIVATE_IMAGE_TEST_CUT";
    let a = key(1, 1, 2, 3, "P");
    let mut staging = vec![0; IMAGE_SIZE];
    if let (Some(root), Ok(cut)) = (std::env::var_os(FIXTURE), std::env::var(CUT)) {
        let cut: u32 = cut.parse().unwrap();
        let mut image = opened(Path::new(&root), a, &mut staging).unwrap();
        let calls = Cell::new(0);
        image
            .commit(a, &fresh(33), || {
                calls.set(calls.get() + 1);
                if calls.get() == cut {
                    std::process::exit(75);
                }
                Some(a)
            })
            .unwrap();
        panic!("expected the child to exit at its commit boundary");
    }
    for cut in [2, 3, 4] {
        let temp = Temp::new();
        let dir = a.directory(&temp.0);
        let mut image = opened(&temp.0, a, &mut staging).unwrap();
        image.commit(a, &fresh(11), || Some(a)).unwrap();
        let old = disk(&dir, "image.bin");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME])
            .env(FIXTURE, &temp.0)
            .env(CUT, cut.to_string())
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(75));
        assert!(["image.bin", "image.prev"]
            .iter()
            .any(|leaf| fs::read(dir.join(leaf)).ok().as_ref() == Some(&old)));
        denied(opened(&temp.0, a, &mut staging), io::ErrorKind::Interrupted);
    }
}

#[test]
fn cold_recovery_converges_at_every_private_publish_cut() {
    let a = key(1, 1, 2, 3, "P");
    let first = fresh(11);
    let next = fresh(22);
    let target = image_header(&a.scope, &next).unwrap();
    for first_use in [false, true] {
        // 0 neutral temp only, 1 reservation, 2 account directory, 3 partially
        // written job-intent temp, 4 published intent, 5 torn image, 6 flushed
        // image, 7 predecessor moved, 8 successor published, 9 job settled,
        // 10 native restore before neutral removal, 11 neutral removal.
        for cut in 0..=11 {
            let tmp = Temp::new();
            let base = tmp.0.join("private");
            let pending = tmp.0.join("visit.pending");
            let root = a.directory(&base);
            let live = root.join("image.bin");
            let stage = root.join("image.tmp");
            let intent = root.join("intent");
            let prev = root.join("image.prev");
            let mut buf = vec![0; IMAGE_SIZE];
            if !first_use {
                opened(&base, a, &mut buf)
                    .unwrap()
                    .commit(a, &first, || Some(a))
                    .unwrap();
            }
            let entry = recovery::record(&a.scope, &[9; 32], first_use);
            if cut == 0 {
                fs::write(pending.with_extension("preparing"), &entry[..17]).unwrap();
            } else {
                recovery::publish_record(&pending, &entry).unwrap();
            }
            if cut >= 2 {
                fs::create_dir_all(&root).unwrap();
            }
            if cut == 3 {
                fs::write(intent.with_extension("preparing"), &target[..12]).unwrap();
            }
            if cut >= 4 {
                recovery::publish_record(&intent, &target).unwrap();
            }
            if cut == 5 {
                fs::write(&stage, &target[..19]).unwrap();
            }
            if cut >= 6 {
                write_record(&stage, &target, &next).unwrap();
            }
            if cut >= 7 && !first_use {
                fs::rename(&live, &prev).unwrap();
            }
            if cut >= 8 {
                fs::rename(&stage, &live).unwrap();
            }
            if cut >= 9 {
                fs::remove_file(&intent).unwrap();
            }
            if cut == 11 {
                fs::remove_file(&pending).unwrap();
            }
            for _ in 0..2 {
                recovery::on_boot(&pending, |_| Ok(&base)).unwrap();
                let image = opened(&base, a, &mut buf).unwrap();
                if cut >= 8 || (first_use && cut >= 6) {
                    assert!(image.has_image() && buf == next);
                } else if first_use {
                    assert!(!image.has_image() && !root.exists());
                } else {
                    assert!(image.has_image() && buf == first);
                }
                assert!(!pending.exists() && !pending.with_extension("preparing").exists());
            }
        }
    }
}

#[test]
fn legacy_recovery_preserves_the_opaque_record_and_checks_scopes() {
    let tmp = Temp::new();
    let base = tmp.0.join("private");
    let pending = tmp.0.join("visit.pending");
    let mut buf = vec![0; IMAGE_SIZE];
    let a = key(1, 1, 2, 3, "P");
    let b = key(2, 2, 4, 5, "Q");
    let mut old = [19u8; 40];
    old[..8].copy_from_slice(b"SSCVIS01");
    for (binding, byte) in [(a, 1), (b, 2)] {
        opened(&base, binding, &mut buf)
            .unwrap()
            .commit(binding, &fresh(byte), || Some(binding))
            .unwrap();
    }
    let other = b.directory(&base).join("image.bin");
    let original = fs::read(&other).unwrap();
    fs::copy(a.directory(&base).join("image.bin"), &other).unwrap();
    fs::write(&pending, old).unwrap();
    assert!(recovery::on_boot(&pending, |_| Ok(&base)).is_err());
    assert_eq!(fs::read(&pending).unwrap(), old);
    fs::write(&other, &original).unwrap();
    // This second account has an explainable, unfinished replacement. The opaque
    // neutral marker identifies neither account; cold migration must repair neither.
    let root_b = b.directory(&base);
    let staged_b = fresh(77);
    let target_b = image_header(&b.scope, &staged_b).unwrap();
    write_record(&root_b.join("intent"), &target_b, &[]).unwrap();
    write_record(&root_b.join("image.tmp"), &target_b, &staged_b).unwrap();
    let pending_b = disk(&root_b, "image.tmp");
    recovery::on_boot(&pending, |_| Ok(&base)).unwrap();
    assert!(!pending.exists() && fs::read(&other).unwrap() == original);
    let mut selected_a = visit::ReservedVisit::begin_at(
        a,
        &pending,
        &base,
        || Some(a),
        || Opened::open_reserved(&base, a, &mut buf, || Some(a)),
    )
    .unwrap();
    selected_a.finish(a, a).unwrap();
    assert_eq!(disk(&root_b, "intent"), target_b);
    assert!(disk(&root_b, "image.tmp") == pending_b);
    let mut selected_b = visit::ReservedVisit::begin_at(
        b,
        &pending,
        &base,
        || Some(b),
        || Opened::open_reserved(&base, b, &mut buf, || Some(b)),
    )
    .unwrap();
    assert!(!root_b.join("intent").exists() && !root_b.join("image.tmp").exists());
    assert!(fs::read(&other).unwrap() == original);
    selected_b.finish(b, b).unwrap();
    let archive = tmp
        .0
        .read_dir()
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| e.file_name().to_string_lossy().contains(".recovered-"))
        .unwrap();
    assert_eq!(fs::read(archive.path()).unwrap(), old);
    // The identical legacy marker can be recovered again even if the evidence already exists.
    fs::write(&pending, old).unwrap();
    recovery::on_boot(&pending, |_| Ok(&base)).unwrap();
    assert_eq!(fs::read(archive.path()).unwrap(), old);
}

#[test]
fn cold_recovery_refuses_unexplained_and_damaged_state() {
    let tmp = Temp::new();
    let base = tmp.0.join("private");
    let pending = tmp.0.join("visit.pending");
    let a = key(1, 1, 2, 3, "P");
    let b = key(2, 1, 2, 3, "Q");
    let mut buf = vec![0; IMAGE_SIZE];
    opened(&base, a, &mut buf)
        .unwrap()
        .commit(a, &fresh(1), || Some(a))
        .unwrap();
    let good = recovery::record(&a.scope, &[3; 32], false);
    let mut bad = good;
    bad[40] ^= 1;
    fs::write(&pending, bad).unwrap();
    assert!(recovery::on_boot(&pending, |_| Ok(&base)).is_err());
    assert_eq!(fs::read(&pending).unwrap(), bad);
    let dir = a.directory(&base);
    let live = dir.join("image.bin");
    fs::write(&pending, good).unwrap();
    fs::write(dir.join("image.tmp"), b"orphan").unwrap();
    assert!(recovery::on_boot(&pending, |_| Ok(&base)).is_err());
    assert!(dir.join("image.tmp").exists());
    fs::remove_file(dir.join("image.tmp")).unwrap();
    fs::write(
        dir.join("intent"),
        image_header(&b.scope, &fresh(1)).unwrap(),
    )
    .unwrap();
    assert!(recovery::on_boot(&pending, |_| Ok(&base)).is_err());
    assert!(dir.join("intent").exists());
    fs::remove_file(dir.join("intent")).unwrap();
    fs::remove_file(&live).unwrap();
    assert!(recovery::on_boot(&pending, |_| Ok(&base)).is_err());
    assert!(pending.exists() && dir.is_dir() && !live.exists());
    fs::remove_file(&pending).unwrap();
    // A missing neutral record cannot probe even a bad private store.
    fs::write(dir.join("image.tmp"), b"still orphaned").unwrap();
    recovery::on_boot(&pending, |_| Ok(&base)).unwrap();
    assert!(dir.join("image.tmp").exists());
}

#[test]
fn interrupted_recovery_resumes_from_the_published_predecessor_or_empty_first_use() {
    let a = key(1, 1, 2, 3, "P");
    let dest = fresh(8);
    let header = image_header(&a.scope, &dest).unwrap();
    for first_use in [false, true] {
        for step in 0..=3 {
            let tmp = Temp::new();
            let base = tmp.0.join("private");
            let root = a.directory(&base);
            let pending = tmp.0.join("visit.pending");
            recovery::publish_record(&pending, &recovery::record(&a.scope, &[7; 32], first_use))
                .unwrap();
            fs::create_dir_all(&root).unwrap();
            let prior = fresh(1);
            if !first_use {
                // Recovery has consumed the rename of image.prev back to live.
                write_record(
                    &root.join("image.bin"),
                    &image_header(&a.scope, &prior).unwrap(),
                    &prior,
                )
                .unwrap();
            }
            if step < 2 {
                recovery::publish_record(&root.join("intent"), &header).unwrap();
            }
            if step == 0 {
                fs::write(root.join("image.tmp"), b"partial").unwrap();
            }
            if step == 3 && first_use {
                fs::remove_dir(&root).unwrap();
            }
            recovery::on_boot(&pending, |_| Ok(&base)).unwrap();
            let mut bytes = vec![0; IMAGE_SIZE];
            let restored = opened(&base, a, &mut bytes).unwrap();
            assert_eq!(restored.has_image(), !first_use);
            assert!(first_use || bytes == prior);
            assert!(!pending.exists());
        }
    }
}


#[test]
fn identical_installations_on_independent_services_cannot_share_image_or_save_job() {
    let temp = Temp::new();
    let primary = temp.0.join("primary");
    let secondary = temp.0.join("secondary");
    let pending = temp.0.join("online-visit.pending");
    let a = key(7, 3, 9, 1, "Same");
    // Persistence-only fixture. No protocol or credential format for EdenNso
    // is assumed. Even identical account scope bytes must use the other root.
    let peer = service(ServiceId::EdenNso, 3);
    let b = Binding { service: peer, ..a };
    let relay = relay(7, 3, 9, 1, "Same");
    denied(
        relay.private_image_binding(peer, OnlineMode::Internal(relay.visit)),
        io::ErrorKind::PermissionDenied,
    );
    assert_ne!(image_root(a.service.service).unwrap(), image_root(b.service.service).unwrap());

    let mut scratch = vec![0; IMAGE_SIZE];
    let mut first = visit::ReservedVisit::begin_at(a, &pending, &primary, || Some(a), || {
        opened(&primary, a, &mut scratch)
    }).unwrap();
    let first_job = first.job_destination().to_owned();
    assert!(first.finish(a, b).is_err());
    assert!(visit::ReservedVisit::begin_at(b, &pending, &secondary, || Some(b), || {
        panic!("a different service cannot open its image before neutral retirement")
    }).is_err());
    first.finish(a, a).unwrap();
    opened(&primary, a, &mut scratch).unwrap()
        .commit(a, &fresh(17), || Some(a)).unwrap();
    let own = opened(&secondary, b, &mut scratch).unwrap();
    assert!(!own.has_image());

    let second = visit::ReservedVisit::begin_at(b, &pending, &secondary, || Some(b), || {
        opened(&secondary, b, &mut scratch)
    }).unwrap();
    assert_ne!(first_job.as_c_str(), second.job_destination());
    // Simulate a stopped process without clearing its neutral reservation.
    drop(second);
    let reads = Cell::new(0);
    recovery::on_boot(&pending, |id| {
        reads.set(reads.get() + 1);
        assert_eq!(id, ServiceId::EdenNso);
        Ok(&secondary)
    }).unwrap();
    assert_eq!(reads.get(), 1);
    assert!(opened(&primary, a, &mut scratch).unwrap().has_image());
    assert_eq!(scratch, fresh(17));

    let mut raw = [0; recovery::MAX_RECORD_SIZE];
    recovery::bound_record(b.service.service, &b.scope, &[1; 32], true, &mut raw).unwrap();
    raw[73] = 5;
    let checksum = digest(&raw[..74]);
    raw[74..].copy_from_slice(&checksum);
    fs::write(&pending, raw).unwrap();
    assert!(recovery::on_boot(&pending, |_| panic!("unknown service inspected a store")).is_err());
    assert!(pending.exists());
}

#[test]
fn verified_companion_scopes_the_existing_journal_by_seat() {
    use crate::relay::quickplay::eden_nso::tests::admitted_fixture;
    use std::num::NonZeroU32;
    let verified = admitted_fixture(service(ServiceId::EdenNso, 3));
    let a = Binding::companion(&verified, NonZeroU32::MIN, [1; 8]).unwrap();
    let retry = Binding::companion(&verified, NonZeroU32::MIN, [2; 8]).unwrap();
    let b = Binding::companion(&verified, NonZeroU32::new(2).unwrap(), [1; 8]).unwrap();
    assert_eq!(a.scope, retry.scope);
    assert_ne!(a.scope, b.scope);
    assert!(a.check(Some(retry)).is_err());
}

#[test]
fn binding_pando_scope_differs_by_pid_and_from_companion() {
    use crate::relay::quickplay::eden_nso::tests::admitted_fixture;
    use std::num::NonZeroU32;
    let auth = Ipv4Addr::new(203, 0, 113, 10);
    let bound = service(ServiceId::Pando, 3);
    let a = Binding::pando(bound, 77, auth, [1; 8]).unwrap();
    let retry = Binding::pando(bound, 77, auth, [2; 8]).unwrap();
    let other = Binding::pando(bound, 78, auth, [1; 8]).unwrap();
    assert_eq!(a.scope, retry.scope, "the same account keeps its image across attempts");
    assert_ne!(a.scope, other.scope);
    assert!(a.check(Some(retry)).is_err(), "an attempt is its own");
    assert_eq!(a.endpoint, std::net::SocketAddrV4::new(auth, 443));
    let companion = Binding::companion(&admitted_fixture(service(ServiceId::EdenNso, 3)), NonZeroU32::MIN, [1; 8]).unwrap();
    assert_ne!(a.scope, companion.scope);
    for refused in [
        Binding::pando(service(ServiceId::EdenNso, 3), 77, auth, [1; 8]),
        Binding::pando(bound, 0, auth, [1; 8]),
        Binding::pando(bound, 77, Ipv4Addr::UNSPECIFIED, [1; 8]),
    ] {
        assert!(refused.is_err());
    }
}


#[test]
fn builtin_services_keep_their_image_roots_and_journal_forms() {
    let base = "sd:/ultimate/smash-switch-connect/";
    for (id, root) in [
        (ServiceId::OpenSmash, "opensmash/title"),
        (ServiceId::Internal, "opensmash-internal/title"),
        (ServiceId::EdenNso, "eden-nso/title"),
    ] {
        assert_eq!(image_root(id).unwrap(), Path::new(&format!("{base}{root}")));
    }
    denied(image_root(ServiceId::Nintendo), io::ErrorKind::PermissionDenied);

    let mut raw = [0xAA; recovery::MAX_RECORD_SIZE];
    let (scope, fingerprint) = ([4; 32], [5; 32]);
    let made = recovery::bound_record(ServiceId::OpenSmash, &scope, &fingerprint, true, &mut raw).unwrap();
    assert_eq!(made.len(), recovery::RECORD_SIZE);
    assert_eq!(&made[..8], b"SSCVIS02");
    assert_eq!(&made[8..40], &scope);
    assert_eq!(&made[40..72], &fingerprint);
    assert_eq!(made[72], 1);
    assert_eq!(&made[73..], &digest(&made[..73]));
    for (id, byte) in [(ServiceId::Internal, 1), (ServiceId::EdenNso, 2)] {
        let mut raw = [0xAA; recovery::MAX_RECORD_SIZE];
        let made = recovery::bound_record(id, &scope, &fingerprint, false, &mut raw).unwrap();
        assert_eq!(made.len(), recovery::MAX_RECORD_SIZE);
        assert_eq!(&made[..8], b"SSCVIS03");
        assert_eq!(&made[8..40], &scope);
        assert_eq!(&made[40..72], &fingerprint);
        assert_eq!((made[72], made[73]), (0, byte));
        assert_eq!(&made[74..], &digest(&made[..74]));
    }
    let mut raw = [0; recovery::MAX_RECORD_SIZE];
    assert!(recovery::bound_record(ServiceId::Nintendo, &scope, &fingerprint, true, &mut raw).is_err());
}

#[test]
fn recovery_maps_each_journal_form_back_to_its_service() {
    let temp = Temp::new();
    let pending = temp.0.join("online-visit.pending");
    let (scope, fingerprint) = ([4; 32], [5; 32]);
    let mut legacy = [0u8; 40];
    legacy[..8].copy_from_slice(b"SSCVIS01");
    legacy[8..].copy_from_slice(&scope);
    for (id, old) in [
        (ServiceId::OpenSmash, true),
        (ServiceId::OpenSmash, false),
        (ServiceId::Internal, false),
        (ServiceId::EdenNso, false),
    ] {
        let mut raw = [0; recovery::MAX_RECORD_SIZE];
        let bytes: Vec<u8> = if old {
            legacy.to_vec()
        } else {
            recovery::bound_record(id, &scope, &fingerprint, true, &mut raw).unwrap().to_vec()
        };
        fs::write(&pending, bytes).unwrap();
        let seen = Cell::new(None);
        // The store is empty, so recovery itself may fail after the service is chosen.
        let _ = recovery::on_boot(&pending, |found| {
            seen.set(Some(found));
            Ok(&temp.0)
        });
        assert_eq!(seen.get(), Some(id));
        let _ = fs::remove_file(&pending);
        let _ = fs::remove_file(pending.with_extension("preparing"));
    }
}

#[test]
fn a_token_record_has_its_own_length_magic_and_layout() {
    let (scope, fingerprint) = ([4; 32], [5; 32]);
    let mut raw = [0xAA; recovery::TOKEN_RECORD_SIZE];
    let made = recovery::token_record("lab-one", &scope, &fingerprint, true, &mut raw).unwrap();
    assert_eq!(made.len(), 130);
    // No other form on a card has this length, so length alone separates it.
    for other in [40, recovery::RECORD_SIZE, recovery::MAX_RECORD_SIZE] { assert_ne!(made.len(), other); }
    assert_eq!(&made[..8], b"SSCVIS04");
    assert_eq!(&made[8..40], &scope);
    assert_eq!(&made[40..72], &fingerprint);
    assert_eq!((made[72], made[73]), (1, 7));
    assert_eq!(&made[74..81], b"lab-one");
    assert!(made[81..98].iter().all(|byte| *byte == 0));
    assert_eq!(&made[98..], &digest(&made[..98]));
    // The longest token fills its field; an empty one or one byte too long is not written.
    let longest = "a".repeat(crate::relay::quickplay::service::MAX_TOKEN_BYTES);
    assert!(recovery::token_record(&longest, &scope, &fingerprint, false, &mut raw).is_ok());
    assert!(recovery::token_record("", &scope, &fingerprint, false, &mut raw).is_err());
    assert!(recovery::token_record(&format!("{longest}a"), &scope, &fingerprint, false, &mut raw).is_err());
    // A token-journal descriptor never goes through the untokened writer.
    let mut small = [0; recovery::MAX_RECORD_SIZE];
    assert!(recovery::bound_record(ServiceId::File1, &scope, &fingerprint, true, &mut small).is_err());
}

#[test]
fn recovery_maps_a_token_record_to_the_row_the_boot_table_names_and_closes_otherwise() {
    let temp = Temp::new();
    let pending = temp.0.join("online-visit.pending");
    let (scope, fingerprint) = ([4; 32], [5; 32]);
    let attempt = |bytes: &[u8], table: &dyn Fn(&str) -> Option<ServiceId>| {
        fs::write(&pending, bytes).unwrap();
        let (seen, asked) = (Cell::new(None), Cell::new(false));
        let result = recovery::on_boot_with(
            &pending,
            |found| { seen.set(Some(found)); Ok(&temp.0) },
            |token| { asked.set(true); table(token) },
        );
        let _ = fs::remove_file(&pending);
        let _ = fs::remove_file(pending.with_extension("preparing"));
        (seen.get(), asked.get(), result)
    };
    let first = |token: &str| (token == "aa").then_some(ServiceId::File1);
    let swapped = |token: &str| (token == "aa").then_some(ServiceId::File2);
    let mut raw = [0; recovery::TOKEN_RECORD_SIZE];
    let good = recovery::token_record("aa", &scope, &fingerprint, true, &mut raw).unwrap().to_vec();

    // Token present at boot: its row's root is used, and the record is cleared.
    let (seen, _, result) = attempt(&good, &first);
    assert_eq!(seen, Some(ServiceId::File1));
    assert!(result.is_ok());
    // Reordered file: the same token names whichever row holds it now.
    assert_eq!(attempt(&good, &swapped).0, Some(ServiceId::File2));
    // Token kept, host changed: the fingerprint differs, the recovery does not.
    let moved = recovery::token_record("aa", &scope, &[9; 32], true, &mut raw).unwrap().to_vec();
    assert_eq!(attempt(&moved, &first).0, Some(ServiceId::File1));
    // Token absent: the record is not cleared, no root is chosen, and recovery reports the damage.
    fs::write(&pending, &good).unwrap();
    let absent = recovery::on_boot_with(&pending, |_| panic!("no root"), |_| None);
    assert_eq!(absent.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert!(pending.exists());
    fs::remove_file(&pending).unwrap();

    // Damaged records never reach the lookup: digest, padding, length byte, fresh byte, magic.
    let seal = |mut bytes: Vec<u8>| {
        let sum = digest(&bytes[..98]);
        bytes[98..].copy_from_slice(&sum);
        bytes
    };
    let mut flipped = good.clone();
    flipped[10] ^= 1;
    let mut padded = good.clone();
    padded[76] = 1;
    let mut empty = good.clone();
    empty[73] = 0;
    let mut long = good.clone();
    long[73] = 25;
    let mut fresh = good.clone();
    fresh[72] = 2;
    let mut older = good.clone();
    older[..8].copy_from_slice(b"SSCVIS03");
    for (name, bytes) in [
        ("digest", flipped),
        ("padding", seal(padded)),
        ("empty token", seal(empty)),
        ("long token", seal(long)),
        ("fresh byte", seal(fresh)),
        ("magic", seal(older)),
    ] {
        let (seen, asked, result) = attempt(&bytes, &first);
        assert!((seen, asked) == (None, false) && result.is_err(), "{name}");
    }
    // A token that is not text is damage too, not a lookup.
    let mut binary = good.clone();
    binary[74] = 0xff;
    let (seen, _, result) = attempt(&seal(binary), &first);
    assert!(seen.is_none() && result.is_err());
}

#[test]
fn the_visit_writer_keeps_built_in_forms_byte_for_byte_and_writes_a_token_record_for_file_rows() {
    let (scope, fingerprint) = ([4; 32], [5; 32]);
    for id in [ServiceId::OpenSmash, ServiceId::Internal, ServiceId::EdenNso] {
        for fresh in [true, false] {
            let mut old = [0; recovery::MAX_RECORD_SIZE];
            let want = recovery::bound_record(id, &scope, &fingerprint, fresh, &mut old).unwrap().to_vec();
            let mut raw = [0; recovery::TOKEN_RECORD_SIZE];
            let made = recovery::record_for(id, "ignored", &scope, &fingerprint, fresh, &mut raw).unwrap();
            assert_eq!(made, &want[..], "{id:?} {fresh}");
        }
    }
    let mut raw = [0; recovery::TOKEN_RECORD_SIZE];
    assert!(recovery::record_for(ServiceId::Nintendo, "aa", &scope, &fingerprint, true, &mut raw).is_err());
    let made = recovery::record_for(ServiceId::File2, "aa", &scope, &fingerprint, true, &mut raw).unwrap();
    assert_eq!(made.len(), recovery::TOKEN_RECORD_SIZE);
    assert_eq!(&made[..8], b"SSCVIS04");
    // A file row without a token, which the file did not define, writes nothing.
    let mut raw = [0; recovery::TOKEN_RECORD_SIZE];
    assert!(recovery::record_for(ServiceId::File2, "", &scope, &fingerprint, true, &mut raw).is_err());
}

#[test]
fn a_written_token_record_recovers_its_own_row_and_folder_and_a_crash_before_attach_is_handled() {
    let temp = Temp::new();
    let pending = temp.0.join("online-visit.pending");
    let (base_a, base_b) = (temp.0.join("file-aa-title"), temp.0.join("file-bb-title"));
    fs::create_dir(&base_a).unwrap();
    fs::create_dir(&base_b).unwrap();
    let (scope, fingerprint) = ([4; 32], [5; 32]);
    let table = |token: &str| match token {
        "aa" => Some(ServiceId::File1),
        "bb" => Some(ServiceId::File2),
        _ => None,
    };
    let root = |id: ServiceId| Ok(if id == ServiceId::File1 { base_a.as_path() } else { base_b.as_path() });
    let write = |id: ServiceId, token: &str, fresh: bool| {
        let mut raw = [0; recovery::TOKEN_RECORD_SIZE];
        let bytes = recovery::record_for(id, token, &scope, &fingerprint, fresh, &mut raw).unwrap();
        fs::write(&pending, bytes).unwrap();
    };
    // Two rows, each with an empty first-use folder for the same scope: a record clears only its own.
    let (dir_a, dir_b) = (scope_directory(&scope, &base_a), scope_directory(&scope, &base_b));
    fs::create_dir(&dir_a).unwrap();
    fs::create_dir(&dir_b).unwrap();
    write(ServiceId::File1, "aa", true);
    recovery::on_boot_with(&pending, root, table).unwrap();
    assert!(!pending.exists() && !dir_a.exists() && dir_b.exists());
    write(ServiceId::File2, "bb", true);
    recovery::on_boot_with(&pending, root, table).unwrap();
    assert!(!pending.exists() && !dir_b.exists());
    // Crash after the journal write and before the attach, with no folder yet: a first visit
    // recovers and clears the record. A returning visit has lost its folder, so the record stays.
    write(ServiceId::File1, "aa", true);
    recovery::on_boot_with(&pending, root, table).unwrap();
    assert!(!pending.exists());
    write(ServiceId::File1, "aa", false);
    let kept = recovery::on_boot_with(&pending, root, table);
    assert_eq!(kept.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert!(pending.exists());
}