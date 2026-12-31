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
            |_| Err(io::ErrorKind::InvalidData.into()),
        )
    }
    /// A key without an image on a service that has no default file.
    fn prepare_absent<'a>(&self, intent: &'a Path) -> io::Result<Resident<'a>> {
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
    /// A key without an image, whose default is `default`.
    fn prepare_default<'a>(&self, intent: &'a Path, default: &[u8]) -> io::Result<Resident<'a>> {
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
            |out| {
                out.copy_from_slice(default);
                Ok(())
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
fn offline_save_admission_does_not_lend_the_players_image() {
    use crate::{save_phase, save_writer_abi};
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    let seed = image(11, 0);
    f.put_seed(&seed);
    let mut resident = f.prepare(&intent).unwrap();
    let mut working = image(22, 0x300);
    let work = &mut working[..IMAGE_SIZE];
    let mut stage = image(33, 0);
    let mut phase = save_phase::PREPARED;
    let system = c"save:/save_data/system_data.bin".to_bytes_with_nul();
    let owner = b.service.key();
    for decision in [0, owner + 1, owner] {
        if save_phase::wants_attach(phase, owner, decision) {
            resident.attach(Some(b), true, work, &mut stage).unwrap();
            phase = save_phase::ATTACHED;
        }
        if decision == owner { break; }
        assert_eq!((work[80], stage[80]), (22, 33), "only service admission, no Online entry");
        assert!(save_writer_abi::route(8, system, save_phase::owns_image_in(phase), false)
            == save_writer_abi::Route::Ordinary);
        work[143] = 77;
        stage[143] = 77;
    }
    assert_eq!(phase, save_phase::ATTACHED);
    assert_eq!((work[143], stage[143]), (11, 11));
    assert!(save_writer_abi::route(8, system, save_phase::owns_image_in(phase), false)
        == save_writer_abi::Route::Refuse);
    resident.restore(Some(b), true, work, &mut stage).unwrap();
    assert_eq!((work[143], stage[143]), (77, 77));
    resident.retire(b).unwrap();
}

/// Online, Back, offline, Online again, twice over: what is done offline is in the own save, what
/// was won online stays in the service's, and neither ever holds the other's.
#[test]
fn back_from_online_returns_the_own_image_and_lends_the_services_again() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    f.put_seed(&image(11, 0));
    let mut resident = f.prepare(&intent).unwrap();
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x300);
    let (won, offline, common) = (143, 5000, 80);
    for round in 1..=2u8 {
        resident.attach(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage[..IMAGE_SIZE]).unwrap();
        assert_eq!((work[won], work[offline], work[common]), (if round == 1 { 11 } else { 101 }, 11, 11), "the service's own image");
        assert!(work[..IMAGE_SIZE] == stage[..IMAGE_SIZE]);
        // Won online; the title has it in memory and on its way to the service's file.
        work[won] = 100 + round;
        stage[won] = 100 + round;
        resident.suspend(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage[..IMAGE_SIZE]).unwrap();
        let before = if round == 1 { (22, 33) } else { (201, 201) };
        assert_eq!((work[offline], stage[offline]), before, "the own image");
        assert_eq!((work[won], stage[won], work[common], stage[common]), (22, 33, 22, 33));
        assert!(work[IMAGE_SIZE..].iter().chain(&stage[IMAGE_SIZE..]).all(|byte| matches!(byte, 22 | 33)), "the tails");
        // Twice is refused and changes nothing.
        assert!(resident.suspend(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage[..IMAGE_SIZE]).is_err());
        work[offline] = 200 + round;
        stage[offline] = 200 + round;
    }
    assert_eq!((work[won], stage[won], work[offline], stage[offline]), (22, 33, 202, 202));
    // The visit can end from here as before it was ever lent.
    resident.retire(b).unwrap();
    assert!(!intent.exists());
}

/// Not while the service's own write is out, not for another owner, not on a busy frame, and not
/// over an image that is none: the title keeps what it has.
#[test]
fn the_own_image_waits_for_the_services_last_write() {
    use super::super::visit::{NativeWrite, RESULT_OFFSET};
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    f.put_seed(&image(11, 0));
    let mut resident = f.prepare(&intent).unwrap();
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x300);
    assert!(resident.suspend(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage[..IMAGE_SIZE]).is_err(), "not lent yet");
    resident.attach(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage[..IMAGE_SIZE]).unwrap();
    for (current, idle) in [(None, true), (Some(Binding { attempt: [3; 8], ..b }), true), (Some(b), false)] {
        assert!(resident.suspend(current, idle, &mut work[..IMAGE_SIZE], &mut stage[..IMAGE_SIZE]).is_err());
        assert_eq!((work[80], stage[80]), (11, 11));
    }
    let (working, staging) = (work.as_ptr() as usize, stage.as_ptr() as usize);
    let buffers = ImageBuffers::new(working, staging).unwrap();
    let request = NativeWrite { buffer: staging + 80, offset: 80, size: 1, result: working + RESULT_OFFSET };
    resident.writer(Some(b), buffers).unwrap().submit_write(buffers, request).unwrap();
    let error = resident.suspend(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage[..IMAGE_SIZE]).unwrap_err();
    assert_eq!((error.kind(), work[80], stage[80]), (io::ErrorKind::WouldBlock, 11, 11));
    let path = resident.writer(Some(b), buffers).unwrap().job_destination().to_owned();
    resident.writer(Some(b), buffers).unwrap().write_dispatched(&path, request, &stage[..IMAGE_SIZE], || Some(b)).unwrap();
    assert!(resident.writer(Some(b), buffers).unwrap().write_retired(working + RESULT_OFFSET, b, true, true));
    resident.suspend(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage[..IMAGE_SIZE]).unwrap();
    assert_eq!((work[80], stage[80]), (22, 33));
    // Nothing of the title's reaches the service's file meanwhile.
    assert!(resident.writer(Some(b), buffers).is_err());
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
    // A damaged default refuses before anything is reserved for good.
    assert!(matches!(f.prepare(&intent), Err(ref e) if e.kind() == io::ErrorKind::InvalidData));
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
        let staged = Resident::stage_default(&mut reservation, b, &mut bytes, |out| {
            out.copy_from_slice(&initial);
            Ok(())
        })
        .unwrap();
        assert_eq!(staged, Staged::Default);
        assert!(bytes == initial);
        // Staging commits nothing.
        assert!(!reservation.has_image());
        assert!(!b.directory(&f.0).join("image.bin").exists());
        reservation
            .initialize_missing(b, &mut bytes, || Some(b))
            .unwrap();
        assert!(reservation.has_image());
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
    let staged = Resident::stage_default(&mut existing, b, &mut bytes, |_| {
        panic!("returning account was reseeded")
    })
    .unwrap();
    assert_eq!(staged, Staged::Existing);
    assert!(bytes == initial);
    existing.finish(b, b).unwrap();
}

#[test]
fn refused_default_does_not_create_a_private_image_or_leave_clean_reservation_pending() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("visit");
    let mut bytes = vec![0; IMAGE_SIZE];
    // A damaged or unreadable default, then one that decodes to something else.
    for failed in [Some(io::ErrorKind::InvalidData), Some(io::ErrorKind::Other), None] {
        let mut visit = ReservedVisit::begin_at(
            b,
            &intent,
            &f.0,
            || Some(b),
            || Opened::open_at(&f.0, b, &mut bytes, || Some(b)),
        )
        .unwrap();
        let refused = Resident::stage_default(&mut visit, b, &mut bytes, |_| match failed {
            Some(kind) => Err(kind.into()),
            None => Ok(()),
        });
        assert!(refused.is_err());
        assert!(!intent.exists());
        assert!(!b.directory(&f.0).join("image.bin").exists());
    }
}

#[test]
fn a_service_without_a_default_file_starts_its_first_image_from_the_ordinary_one() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    let ordinary = ordinary();
    let before = ordinary.clone();
    let uuid = [0x42; 16];
    let mut resident = f.prepare_absent(&intent).unwrap();
    assert!(resident.awaiting_seed());
    let file = b.directory(&f.0).join("image.bin");
    // Nothing is committed, and nothing can attach or commit, before the Main frame copy.
    assert!(!file.exists());
    assert!(resident.commit_seed(|| uuid, || Some(b)).is_err());
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x5c0000 - IMAGE_SIZE);
    let (original_work, original_stage) = (work.clone(), stage.clone());
    assert!(resident
        .attach(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage[..IMAGE_SIZE])
        .is_err());
    assert!(work == original_work && stage == original_stage);

    assert!(resident.take_seed(&ordinary).unwrap());
    // The ordinary image is only read.
    assert!(ordinary == before);
    assert!(resident.commit_seed(|| uuid, || Some(b)).unwrap());
    assert!(!resident.awaiting_seed());
    resident.retire(b).unwrap();
    let mut expected = ordinary.clone();
    apply_fresh_uuid(&mut expected, uuid);
    let mut loaded = vec![0; IMAGE_SIZE];
    assert!(Opened::open_at(&f.0, b, &mut loaded, || Some(b))
        .unwrap()
        .has_image());
    assert!(loaded == expected);
}

#[test]
fn without_a_default_file_an_unusable_ordinary_image_refuses_and_commits_nothing() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    let mut broken = ordinary();
    broken[4] ^= 1;
    let mut resident = f.prepare_absent(&intent).unwrap();
    let refused = resident.take_seed(&broken);
    assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::NotFound);
    // Still awaiting: neither a commit nor an attach can follow.
    assert!(resident.awaiting_seed());
    assert!(resident.commit_seed(|| panic!("no seed to name"), || Some(b)).is_err());
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x5c0000 - IMAGE_SIZE);
    assert!(resident
        .attach(Some(b), true, &mut work[..IMAGE_SIZE], &mut stage[..IMAGE_SIZE])
        .is_err());
    resident.retire(b).unwrap();
    assert!(!intent.exists());
    assert!(!b.directory(&f.0).join("image.bin").exists());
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

/// A native image with distinctive, position-dependent contents.
fn ordinary() -> Vec<u8> {
    let mut bytes = image(0, 0);
    for (i, byte) in bytes[12..].iter_mut().enumerate() {
        *byte = (i % 251) as u8 ^ 0x5a;
    }
    bytes
}

#[test]
fn the_seed_is_the_ordinary_image_except_for_the_fresh_uuid_and_still_a_native_image() {
    let ordinary = ordinary();
    let uuid = [0xc3; 16];
    assert!(ordinary[SAVE_UUID..SAVE_UUID + 16] != uuid);
    let mut seed = image(0x11, 0);
    assert!(seed_from_ordinary(&mut seed, &ordinary));
    assert!(seed == ordinary);
    apply_fresh_uuid(&mut seed, uuid);
    assert!(native_header(&seed));
    assert_eq!(&seed[SAVE_UUID..SAVE_UUID + 16], &uuid);
    assert!(seed[..SAVE_UUID] == ordinary[..SAVE_UUID]);
    assert!(seed[SAVE_UUID + 16..] == ordinary[SAVE_UUID + 16..]);
}

#[test]
fn an_unreadable_ordinary_image_leaves_the_default_seed_untouched() {
    let good = ordinary();
    let default = image(0x11, 0);
    for reason in 0..4 {
        let mut bad = good.clone();
        match reason {
            0 => bad[0] ^= 1,
            1 => bad[4] ^= 1,
            2 => bad[8] ^= 1,
            _ => bad.truncate(IMAGE_SIZE - 1),
        }
        let mut seed = default.clone();
        assert!(!seed_from_ordinary(&mut seed, &bad));
        assert!(seed == default);
    }
}

#[test]
fn a_new_key_commits_nothing_until_the_seed_step_and_then_reopens_as_the_seeded_bytes() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    let default = image(0x11, 0);
    let ordinary = ordinary();
    let uuid = [0x42; 16];
    let mut resident = f.prepare_default(&intent, &default).unwrap();
    assert!(resident.awaiting_seed());
    let file = b.directory(&f.0).join("image.bin");
    assert!(!file.exists());

    // Neither a commit nor an attach may precede the Main frame copy.
    assert!(resident.commit_seed(|| uuid, || Some(b)).is_err());
    // The native working object spans 0x5b4df8 bytes; ImageBuffers refuses an overlapping staging.
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x5c0000 - IMAGE_SIZE);
    let (original_work, original_stage) = (work.clone(), stage.clone());
    assert!(resident
        .attach(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE]
        )
        .is_err());
    assert!(work == original_work && stage == original_stage);

    assert!(resident.take_seed(&ordinary).unwrap());
    assert!(resident.take_seed(&ordinary).is_err());
    assert!(!file.exists());
    assert!(resident
        .attach(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE]
        )
        .is_err());
    assert!(resident.commit_seed(|| uuid, || Some(b)).unwrap());
    assert!(!resident.awaiting_seed());
    assert!(file.exists());

    let mut expected = ordinary.clone();
    apply_fresh_uuid(&mut expected, uuid);
    resident
        .attach(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE],
        )
        .unwrap();
    assert!(work[..IMAGE_SIZE] == expected[..]);
    resident
        .restore(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE],
        )
        .unwrap();
    assert!(work == original_work && stage == original_stage);
    resident.retire(b).unwrap();
    let mut loaded = vec![0; IMAGE_SIZE];
    assert!(Opened::open_at(&f.0, b, &mut loaded, || Some(b))
        .unwrap()
        .has_image());
    assert!(loaded == expected);
}

#[test]
fn an_unreadable_ordinary_image_commits_the_default_with_its_own_uuid() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    let mut default = image(0x11, 0);
    default[SAVE_UUID..SAVE_UUID + 16].copy_from_slice(&[0x77; 16]);
    let mut broken = ordinary();
    broken[4] ^= 1;
    let mut resident = f.prepare_default(&intent, &default).unwrap();
    assert!(!resident.take_seed(&broken).unwrap());
    assert!(!resident
        .commit_seed(|| panic!("the default keeps its own UUID"), || Some(b))
        .unwrap());
    resident.retire(b).unwrap();
    let mut loaded = vec![0; IMAGE_SIZE];
    assert!(Opened::open_at(&f.0, b, &mut loaded, || Some(b))
        .unwrap()
        .has_image());
    assert!(loaded == default);
}

#[cfg(not(target_os = "switch"))]
#[test]
fn an_interrupted_first_commit_preserves_the_journal_and_ordinary_writer() {
    use crate::{save_phase, save_writer_abi};
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    let root = b.directory(&f.0);
    let work = ordinary();
    let before = work.clone();
    let mut resident = f.prepare_default(&intent, &image(11, 0)).unwrap();
    assert!(resident.take_seed(&work).unwrap());
    // Withdraw ownership after the private write, before publication.
    let result = resident.commit_seed(|| [42; 16], || (!root.join("image.tmp").exists()).then_some(b));
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(root.join("image.tmp").exists() && !root.join("image.bin").exists());
    let awaiting = resident.awaiting_seed();
    assert!(awaiting);
    let retired = resident.retire(b);
    assert_eq!(retired.as_ref().unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert!(intent.exists() && root.join("intent").exists());
    assert!(work == before);
    let phase = save_phase::settlement_phase(awaiting, retired.is_ok());
    assert_eq!(phase, save_phase::IDLE);
    let system = c"save:/save_data/system_data.bin".to_bytes_with_nul();
    assert!(save_writer_abi::route(8, system, save_phase::owns_image_in(phase), false)
        == save_writer_abi::Route::Ordinary);
}

#[test]
fn a_committed_fallback_cannot_claim_an_invalid_ordinary_pair() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    let mut resident = f.prepare_default(&intent, &image(11, 0)).unwrap();
    let mut work = ordinary();
    let stage = ordinary();
    work[8] ^= 1; // The native frame has checked size and type, but not this word.
    assert!(!resident.take_seed(&work).unwrap());
    assert!(!resident.commit_seed(|| panic!("fallback UUID"), || Some(b)).unwrap());
    assert!(!Resident::native_pair_valid(&work, &stage));
    work[8] ^= 1;
    assert!(Resident::native_pair_valid(&work, &stage));
    resident.retire(b).unwrap();
}

#[test]
fn an_existing_image_is_never_seeded() {
    let f = Fixture::new();
    let b = f.binding();
    let intent = f.0.join("pending");
    let existing = image(11, 0);
    f.put_seed(&existing);
    let mut resident = Resident::prepare_with(
        b,
        || Some(b),
        |seed| {
            ReservedVisit::begin_at(
                b,
                &intent,
                &f.0,
                || Some(b),
                || Opened::open_at(&f.0, b, seed, || Some(b)),
            )
        },
        |_| panic!("an existing image was reinitialized"),
    )
    .unwrap();
    assert!(!resident.awaiting_seed());
    assert!(resident.take_seed(&ordinary()).is_err());
    assert!(resident.commit_seed(|| [1; 16], || Some(b)).is_err());
    let mut work = image(22, 0x300);
    let mut stage = image(33, 0x5c0000 - IMAGE_SIZE);
    resident
        .attach(
            Some(b),
            true,
            &mut work[..IMAGE_SIZE],
            &mut stage[..IMAGE_SIZE],
        )
        .unwrap();
    assert!(work[..IMAGE_SIZE] == existing[..]);
}
