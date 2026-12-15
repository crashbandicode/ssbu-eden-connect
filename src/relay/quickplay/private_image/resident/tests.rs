use super::super::{visit::ReservedVisit, Opened};
use super::*;
use crate::relay::quickplay::profile::NativeProfile;
use std::{
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "ssc-resident-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn binding(&self) -> Binding {
        Binding {
            scope: [8; 32],
            visit: NativeProfile::visit(9).unwrap(),
            endpoint: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5),
            attempt: [2; 8],
        }
    }
    fn put_seed(&self, seed: &[u8]) {
        let b = self.binding();
        let mut scratch = vec![0; IMAGE_SIZE];
        Opened::open_at(&self.0, b, &mut scratch, || Some(b))
            .unwrap()
            .commit(b, seed, || Some(b))
            .unwrap();
    }
    fn prepare<'a>(&self, intent: &'a Path) -> io::Result<Preparation<'a>> {
        let b = self.binding();
        Resident::prepare_with(
            b,
            || Some(b),
            |seed| {
                ReservedVisit::begin_at(
                    b,
                    intent,
                    || Some(b),
                    || Opened::open_at(&self.0, b, seed, || Some(b)),
                )
            },
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn image(fill: u8, tail: usize) -> Vec<u8> {
    let mut bytes = vec![fill; IMAGE_SIZE + tail];
    bytes[..4].copy_from_slice(&(IMAGE_SIZE as u32).to_le_bytes());
    bytes[4..8].copy_from_slice(&0x1bu32.to_le_bytes());
    bytes[8..12].copy_from_slice(&0xd005u32.to_le_bytes());
    bytes
}

#[test]
fn real_private_reservation_round_trips_two_distinct_native_images_and_preserves_tails() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    let seed = image(11, 0);
    f.put_seed(&seed);
    let Preparation::Ready(mut resident) = f.prepare(&intent).unwrap() else {
        panic!("missing seeded image");
    };
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x5c0000 - IMAGE_SIZE);
    let original_work = work.clone();
    let original_stage = stage.clone();
    let receipt = resident
        .round_trip(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE],
        )
        .unwrap();
    assert!(receipt.working_changed && receipt.staging_changed);
    assert!(work == original_work);
    assert!(stage == original_stage);
    assert!(resident
        .round_trip(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE]
        )
        .is_err());
    assert!(intent.is_file());
    resident.retire(b).unwrap();
    assert!(!intent.exists());
    let mut loaded = vec![0; IMAGE_SIZE];
    assert!(Opened::open_at(&f.0, b, &mut loaded, || Some(b))
        .unwrap()
        .has_image());
    assert!(loaded == seed);
}

#[test]
fn every_prewrite_refusal_preserves_both_inputs_and_reservation() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    assert!(Resident::prepare(b, || None).is_err());
    let Preparation::Missing(mut missing) = f.prepare(&intent).unwrap() else {
        panic!("unexpected private seed");
    };
    assert!(intent.is_file());
    missing.finish(b, b).unwrap();
    f.put_seed(&image(1, 0));
    let Preparation::Ready(mut resident) = f.prepare(&intent).unwrap() else {
        panic!("missing seed");
    };
    let work = image(22, 0x300);
    let stage = image(33, 0x300);
    for reason in 0..5 {
        let mut w = work.clone();
        let mut s = stage.clone();
        if reason == 2 {
            w[0] ^= 1;
        }
        if reason == 3 {
            s[8] ^= 1;
        }
        let a = if reason == 0 { None } else { Some(b) };
        let wn = if reason == 4 {
            IMAGE_SIZE - 1
        } else {
            IMAGE_SIZE
        };
        let before_w = w.clone();
        let before_s = s.clone();
        assert!(resident
            .round_trip(a, reason != 1, &mut w[..wn], &mut s[..IMAGE_SIZE])
            .is_err());
        assert!(w == before_w);
        assert!(s == before_s);
    }
    let other = Binding {
        attempt: [3; 8],
        ..b
    };
    assert!(resident.retire(other).is_err());
    assert!(intent.is_file());
}

#[test]
fn identical_native_bytes_are_reported_and_private_store_corruption_cannot_attach() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    f.put_seed(&image(22, 0));
    let Preparation::Ready(mut resident) = f.prepare(&intent).unwrap() else {
        panic!("missing seed");
    };
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0);
    let result = resident
        .round_trip(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage)
        .unwrap();
    assert!(!result.working_changed && result.staging_changed);
    resident.retire(b).unwrap();
    let file = b.directory(&f.0).join("image.bin");
    fs::write(file, [0; 72]).unwrap();
    assert!(f.prepare(&intent).is_err());
    assert!(intent.is_file());
}
