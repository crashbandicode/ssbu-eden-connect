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

fn relay(account: u64, generation: u32, port: u16, nonce: u8, label: &str) -> NativeRelay<()> {
    let visit = NativeProfile::visit(NativeProfile::OpenSmash.key(generation)).unwrap();
    let nick = name(label);
    let service = InternalService {
        endpoint: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        code: Scratch::concat(&[]),
    };
    let mut relay = service.admit(visit, [nonce; 8], nick, &[0]);
    let quoted = format!("\"{account:016x}\"");
    relay.identity = Some(Install::from_config(quoted.as_bytes(), &nick).unwrap());
    relay
}
fn key(account: u64, generation: u32, port: u16, nonce: u8, label: &str) -> Binding {
    let r = relay(account, generation, port, nonce, label);
    r.private_image_binding(OnlineMode::Internal(r.visit))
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
    denied(
        r.private_image_binding(OnlineMode::Nintendo),
        io::ErrorKind::PermissionDenied,
    );
    denied(
        r.private_image_binding(OnlineMode::OfficialRooms(r.visit)),
        io::ErrorKind::PermissionDenied,
    );
    let b = r.private_image_binding(internal).unwrap();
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
        r.private_image_binding(internal),
        io::ErrorKind::NotConnected,
    );
    let mut r = relay(1, 3, 4, 5, "Alpha");
    r.identity = None;
    denied(
        r.private_image_binding(internal),
        io::ErrorKind::PermissionDenied,
    );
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
