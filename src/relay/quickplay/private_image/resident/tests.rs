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
            service: crate::relay::quickplay::service::BoundService {
                service: crate::relay::quickplay::service::ServiceId::OpenSmash,
                generation: std::num::NonZeroU32::new(9).unwrap(),
            },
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
    fn prepare<'a>(&self, intent: &'a Path) -> io::Result<Resident<'a>> {
        let b = self.binding();
        Resident::prepare_with(
            b,
            || Some(b),
            |seed| {
                ReservedVisit::begin_at(
                    b,
                    intent,
                    &self.0,
                    || Some(b),
                    || Opened::open_at(&self.0, b, seed, || Some(b)),
                )
            },
            |_| Err(io::ErrorKind::NotFound.into()),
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
    let mut resident = f.prepare(&intent).unwrap();
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x5c0000 - IMAGE_SIZE);
    let original_work = work.clone();
    let original_stage = stage.clone();
    resident
        .attach(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE],
        )
        .unwrap();
    assert_eq!(&work[..IMAGE_SIZE], seed);
    assert_eq!(&stage[..IMAGE_SIZE], seed);
    resident
        .restore(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE],
        )
        .unwrap();
    assert!(work == original_work);
    assert!(stage == original_stage);
    assert!(resident
        .attach(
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
    assert!(Resident::prepare(b, || None, |_| panic!("unowned initialization")).is_err());
    assert!(matches!(f.prepare(&intent), Err(ref e) if e.kind() == io::ErrorKind::NotFound));
    assert!(!intent.exists());
    f.put_seed(&image(1, 0));
    let mut resident = f.prepare(&intent).unwrap();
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
            .attach(a, reason != 1, &mut w[..wn], &mut s[..IMAGE_SIZE])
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
    let mut resident = f.prepare(&intent).unwrap();
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0);
    resident
        .attach(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage)
        .unwrap();
    assert_eq!(work[..IMAGE_SIZE], stage);
    resident
        .restore(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage)
        .unwrap();
    assert_eq!(stage, image(33, 0));
    resident.retire(b).unwrap();
    let file = b.directory(&f.0).join("image.bin");
    fs::write(file, [0; 72]).unwrap();
    assert!(f.prepare(&intent).is_err());
    assert!(intent.is_file());
}

#[test]
fn attached_resident_commits_only_the_exact_jobs_private_bytes_then_restores_both_originals() {
    use super::super::visit::{NativeWrite, RESULT_OFFSET};

    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    let seed = image(11, 0);
    f.put_seed(&seed);
    let mut resident = f.prepare(&intent).unwrap();
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x5c0000 - IMAGE_SIZE);
    let original_work = work.clone();
    let original_stage = stage.clone();

    resident
        .attach(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE],
        )
        .unwrap();
    assert!(work[..IMAGE_SIZE] == seed);
    assert!(stage[..IMAGE_SIZE] == seed);
    assert!(work[IMAGE_SIZE..] == original_work[IMAGE_SIZE..]);
    assert!(stage[IMAGE_SIZE..] == original_stage[IMAGE_SIZE..]);

    work[143] = 77;
    stage[80] = 91;
    let expected_private = stage[..IMAGE_SIZE].to_vec();
    let working = work.as_ptr() as usize;
    let staging = stage.as_ptr() as usize;
    let buffers = ImageBuffers::new(working, staging).unwrap();
    let writer = resident.writer(Some(b), buffers).unwrap();
    let path = writer.job_destination().to_owned();
    let request = NativeWrite {
        buffer: staging + 80,
        offset: 80,
        size: 1,
        result: working + RESULT_OFFSET,
    };
    writer.submit_write(buffers, request).unwrap();

    let restore = |resident: &mut Resident<'_>, work: &mut [u8], stage: &mut [u8]| {
        resident.restore(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE],
        )
    };
    assert_eq!(
        restore(&mut resident, &mut work, &mut stage)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    let writer = resident.writer(Some(b), buffers).unwrap();
    writer
        .write_dispatched(&path, request, &stage[..IMAGE_SIZE], || Some(b))
        .unwrap();
    assert_eq!(
        restore(&mut resident, &mut work, &mut stage)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(work[143], 77);
    assert!(stage[..IMAGE_SIZE] == expected_private);
    let writer = resident.writer(Some(b), buffers).unwrap();
    assert!(!writer.write_retired(request.result, b, true, false));
    assert!(writer.write_retired(request.result, b, true, true));

    restore(&mut resident, &mut work, &mut stage).unwrap();
    assert!(work == original_work);
    assert!(stage == original_stage);
    assert!(resident.writer(Some(b), buffers).is_err());
    assert!(intent.is_file());
    resident.retire(b).unwrap();
    assert!(!intent.exists());

    let mut loaded = vec![0; IMAGE_SIZE];
    assert!(Opened::open_at(&f.0, b, &mut loaded, || Some(b))
        .unwrap()
        .has_image());
    assert!(loaded == expected_private);
}

#[test]
fn attached_resident_rejects_stale_owner_or_nonquiescent_restore_without_mutation() {
    let f = Fixture::new();
    let b = f.binding();
    let other = Binding {
        attempt: [3; 8],
        ..b
    };
    let intent = f.0.join("pending");
    let seed = image(11, 0);
    f.put_seed(&seed);
    let mut resident = f.prepare(&intent).unwrap();
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x300);
    let mut foreign_stage = image(44, 0x300);
    let original_foreign = foreign_stage.clone();
    resident
        .attach(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE],
        )
        .unwrap();
    let own_views = ImageBuffers::new(work.as_ptr() as usize, stage.as_ptr() as usize).unwrap();
    let foreign_views =
        ImageBuffers::new(work.as_ptr() as usize, foreign_stage.as_ptr() as usize).unwrap();
    assert!(resident.writer(Some(other), own_views).is_err());
    assert!(resident.writer(Some(b), foreign_views).is_err());
    assert!(resident
        .restore(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut foreign_stage[..IMAGE_SIZE]
        )
        .is_err());
    for (current, native_idle) in [(Some(other), true), (None, true), (Some(b), false)] {
        assert!(resident
            .restore(
                current,
                native_idle,
                &mut work[..IMAGE_SIZE],
                &mut stage[..IMAGE_SIZE]
            )
            .is_err());
    }
    assert!(work[..IMAGE_SIZE] == seed);
    assert!(stage[..IMAGE_SIZE] == seed);
    assert!(foreign_stage == original_foreign);
    assert!(resident.retire(b).is_err());
    assert!(intent.is_file());
}

#[test]
fn attached_resident_never_retires_a_failed_private_write() {
    use super::super::visit::{NativeWrite, RESULT_OFFSET};
    use std::cell::Cell;

    let f = Fixture::new();
    let b = f.binding();
    let neutral = f.0.join("pending");
    f.put_seed(&image(11, 0));
    let mut resident = f.prepare(&neutral).unwrap();
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x300);
    resident
        .attach(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE],
        )
        .unwrap();
    stage[80] = 91;
    let working = work.as_ptr() as usize;
    let staging = stage.as_ptr() as usize;
    let buffers = ImageBuffers::new(working, staging).unwrap();
    let writer = resident.writer(Some(b), buffers).unwrap();
    let path = writer.job_destination().to_owned();
    let request = NativeWrite {
        buffer: staging + 80,
        offset: 80,
        size: 1,
        result: working + RESULT_OFFSET,
    };
    writer.submit_write(buffers, request).unwrap();

    let reads = Cell::new(0);
    assert!(writer
        .write_dispatched(&path, request, &stage[..IMAGE_SIZE], || {
            let n = reads.get();
            reads.set(n + 1);
            (n == 0).then_some(b)
        })
        .is_err());
    assert!(b.directory(&f.0).join("intent").is_file());
    assert!(!writer.write_retired(request.result, b, true, true));
    assert!(!writer.write_idle());
    assert!(resident
        .restore(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE]
        )
        .is_err());
    assert_eq!(stage[80], 91);
    assert!(resident.retire(b).is_err());
    assert!(neutral.is_file());
}

#[test]
fn first_selection_seals_and_rereads_only_the_independent_default() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("visit");
    let mut bytes = vec![0; IMAGE_SIZE];
    let initial = image(17, 0);
    {
        let mut reservation = ReservedVisit::begin_at(
            b,
            &intent,
            &f.0,
            || Some(b),
            || Opened::open_at(&f.0, b, &mut bytes, || Some(b)),
        )
        .unwrap();
        Resident::first_use(
            &mut reservation,
            b,
            &mut bytes,
            || Some(b),
            |out| {
                out.copy_from_slice(&initial);
                Ok(())
            },
        )
        .unwrap();
        assert!(bytes == initial);
        reservation.finish(b, b).unwrap();
    }
    let mut existing = ReservedVisit::begin_at(
        b,
        &intent,
        &f.0,
        || Some(b),
        || Opened::open_at(&f.0, b, &mut bytes, || Some(b)),
    )
    .unwrap();
    Resident::first_use(
        &mut existing,
        b,
        &mut bytes,
        || Some(b),
        |_| panic!("returning account was reseeded"),
    )
    .unwrap();
    assert!(bytes == initial);
    existing.finish(b, b).unwrap();
}

#[test]
fn refused_default_does_not_create_a_private_image_or_leave_clean_reservation_pending() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("visit");
    let mut bytes = vec![0; IMAGE_SIZE];
    for missing in [true, false] {
        let mut visit = ReservedVisit::begin_at(
            b,
            &intent,
            &f.0,
            || Some(b),
            || Opened::open_at(&f.0, b, &mut bytes, || Some(b)),
        )
        .unwrap();
        let refused = Resident::first_use(
            &mut visit,
            b,
            &mut bytes,
            || Some(b),
            |_| {
                if missing {
                    Err(io::ErrorKind::NotFound.into())
                } else {
                    Ok(())
                }
            },
        );
        assert!(refused.is_err());
        assert!(!intent.exists());
        assert!(!b.directory(&f.0).join("image.bin").exists());
    }
}

#[test]
fn missing_live_image_in_an_existing_account_is_never_reinitialized() {
    let fixture = Fixture::new();
    let b = fixture.binding();
    fixture.put_seed(&image(5, 0));
    let live = b.directory(&fixture.0).join("image.bin");
    fs::remove_file(&live).unwrap();
    let intent = fixture.0.join("pending");
    let result = Resident::prepare_with(
        b,
        || Some(b),
        |seed| {
            ReservedVisit::begin_at(
                b,
                &intent,
                &fixture.0,
                || Some(b),
                || Opened::open_at(&fixture.0, b, seed, || Some(b)),
            )
        },
        |_| panic!("a returning account must not be reset"),
    );
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
    assert!(intent.exists());
    assert!(!live.exists());
}
