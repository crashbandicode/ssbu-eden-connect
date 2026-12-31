//! Own both ordinary snapshots while an isolated visit is resident in the title.
use super::{
    visit::{ImageBuffers, ReservedVisit},
    Binding, IMAGE_SIZE,
};
use std::io;

#[derive(PartialEq, Eq)]
enum State {
    Prepared,
    Writing,
    Attached(ImageBuffers),
    Restored,
}

/// The first image of a key is seeded in three steps: the default is staged at prepare, the
/// ordinary working image is copied on an idle Main frame, and the commit follows on the editor.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Seeding {
    Done,
    /// `fallback` is false when the service has no default file: the ordinary image is the only seed.
    Awaiting { fallback: bool },
    Taken { from_ordinary: bool },
}

/// What `stage_default` found for a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Staged {
    /// The key has an image. Nothing is staged or seeded.
    Existing,
    /// The validated default is in the seed buffer.
    Default,
    /// The service has no default file. The seed buffer is zeroed.
    Absent,
}

pub(crate) struct Resident<'a> {
    reservation: ReservedVisit<'a>,
    binding: Binding,
    private_then_original_staging: Vec<u8>,
    original_working: Vec<u8>,
    state: State,
    seeding: Seeding,
}

const SAVE_UUID: usize = 0x424070;

fn buffer() -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(IMAGE_SIZE)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    buf.resize(IMAGE_SIZE, 0);
    Ok(buf)
}

fn native_header(image: &[u8]) -> bool {
    image.len() == IMAGE_SIZE
        && image[..4] == (IMAGE_SIZE as u32).to_le_bytes()
        && image[4..8] == 0x1b_u32.to_le_bytes()
        && image[8..12] == 0xd005_u32.to_le_bytes()
}

/// Copy the ordinary image into the seed when it is a native image. Otherwise the seed keeps the default.
fn seed_from_ordinary(seed: &mut [u8], ordinary: &[u8]) -> bool {
    if seed.len() != IMAGE_SIZE || !native_header(ordinary) {
        return false;
    }
    seed.copy_from_slice(ordinary);
    true
}

/// The private image gets its own save UUID, never the ordinary one. Kept apart so a ruling can drop it.
fn apply_fresh_uuid(seed: &mut [u8], uuid: [u8; 16]) {
    seed[SAVE_UUID..SAVE_UUID + 16].copy_from_slice(&uuid);
}

impl Resident<'static> {
    /// On the file worker only. Reserve and read from this binding's verified private file.
    pub(crate) fn prepare(
        binding: Binding,
        current: impl Fn() -> Option<Binding>,
        initialize: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        Self::prepare_with(
            binding,
            &current,
            |seed| ReservedVisit::begin(binding, seed, &current),
            initialize,
        )
    }
}

impl<'a> Resident<'a> {
    /// Stage the validated default for a key without an image.
    /// Nothing is committed here. An existing image is never staged or seeded.
    /// The default is only the fallback for an unusable ordinary image, so a service
    /// without the file (`NotFound`) still prepares; a damaged file refuses.
    fn stage_default(
        reservation: &mut ReservedVisit<'_>,
        binding: Binding,
        image: &mut [u8],
        initialize: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Staged> {
        if reservation.has_image() {
            return Ok(Staged::Existing);
        }
        let generated = initialize(image).and_then(|()| {
            if native_header(image) {
                Ok(())
            } else {
                Err(io::ErrorKind::InvalidData.into())
            }
        });
        match generated {
            Ok(()) => Ok(Staged::Default),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // Never a native image: only the ordinary copy can make this seed committable.
                image.fill(0);
                Ok(Staged::Absent)
            }
            Err(error) => {
                // No transport, native bytes or private image file have been touched.
                reservation.finish(binding, binding)?;
                Err(error)
            }
        }
    }

    fn prepare_with(
        binding: Binding,
        current: impl Fn() -> Option<Binding>,
        reserve: impl FnOnce(&mut [u8]) -> io::Result<ReservedVisit<'a>>,
        initialize: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        binding.check(current())?;
        let mut seed = buffer()?;
        let original_working = buffer()?;
        let mut reservation = reserve(&mut seed)?;
        binding.check(current())?;
        let staged = Self::stage_default(&mut reservation, binding, &mut seed, initialize)?;
        if staged != Staged::Absent && !native_header(&seed) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            reservation,
            binding,
            private_then_original_staging: seed,
            original_working,
            state: State::Prepared,
            seeding: match staged {
                Staged::Existing => Seeding::Done,
                Staged::Default => Seeding::Awaiting { fallback: true },
                Staged::Absent => Seeding::Awaiting { fallback: false },
            },
        })
    }

    /// True until the first image of this key has been committed.
    pub(crate) fn awaiting_seed(&self) -> bool {
        self.seeding != Seeding::Done
    }

    /// On an idle settled Main frame under the native queue lock. One copy of the ordinary working
    /// image into the seed; the working and staging images are never written. Returns whether the
    /// ordinary image was usable. Otherwise the staged default stays. With no default
    /// staged there is nothing to fall back to: the seed is refused and nothing is committed.
    pub(crate) fn take_seed(&mut self, working: &[u8]) -> io::Result<bool> {
        let Seeding::Awaiting { fallback } = self.seeding else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        let from_ordinary = seed_from_ordinary(&mut self.private_then_original_staging, working);
        if !from_ordinary && !fallback {
            return Err(io::ErrorKind::NotFound.into());
        }
        self.seeding = Seeding::Taken { from_ordinary };
        Ok(from_ordinary)
    }

    /// On the editor after `take_seed`. Give a seeded image its own UUID, then commit and verify it.
    /// A fallback keeps the default's own UUID. Returns whether the image was seeded.
    pub(crate) fn commit_seed(
        &mut self,
        uuid: impl FnOnce() -> [u8; 16],
        current: impl Fn() -> Option<Binding>,
    ) -> io::Result<bool> {
        let Seeding::Taken { from_ordinary } = self.seeding else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        let image = &mut self.private_then_original_staging;
        if from_ordinary {
            apply_fresh_uuid(image, uuid());
        }
        if !native_header(image) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.reservation.initialize_missing(self.binding, image, current)?;
        self.seeding = Seeding::Done;
        Ok(from_ordinary)
    }

    /// Check both ordinary headers before lending the rating table. A fallback can have a
    /// valid private file while the ordinary source is still unsuitable for a swap.
    pub(crate) fn native_pair_valid(working: &[u8], staging: &[u8]) -> bool {
        native_header(working) && native_header(staging)
    }

    /// The callback owns the native views exclusively and has checked that the
    /// save queue, outstanding work, and dirty state are idle.
    pub(crate) fn attach(
        &mut self,
        current: Option<Binding>,
        native_idle: bool,
        working: &mut [u8],
        staging: &mut [u8],
    ) -> io::Result<()> {
        self.binding.check(current)?;
        if self.state != State::Prepared || !native_idle || self.seeding != Seeding::Done {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if !Self::native_pair_valid(working, staging) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let buffers = ImageBuffers::new(working.as_ptr() as usize, staging.as_ptr() as usize)?;
        let private = &mut self.private_then_original_staging;
        self.state = State::Writing;
        self.original_working.copy_from_slice(working);
        working.copy_from_slice(private);
        let private_working = working[..] == private[..];
        private.copy_from_slice(staging);
        staging.copy_from_slice(working);
        if !private_working || staging != working {
            working.copy_from_slice(&self.original_working);
            staging.copy_from_slice(private);
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.state = State::Attached(buffers);
        Ok(())
    }

    fn check_attachment(&self, current: Option<Binding>, buffers: ImageBuffers) -> io::Result<()> {
        self.binding.check(current)?;
        match self.state {
            State::Attached(original) if original == buffers => Ok(()),
            State::Attached(_) => Err(io::ErrorKind::PermissionDenied.into()),
            _ => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    /// Access for producer, dispatch, and retirement of the attached visit's
    /// native write. The validated addresses are identity values only.
    pub(crate) fn writer(
        &mut self,
        current: Option<Binding>,
        buffers: ImageBuffers,
    ) -> io::Result<&mut ReservedVisit<'a>> {
        self.check_attachment(current, buffers)?;
        Ok(&mut self.reservation)
    }

    /// Reacquire the same native views after the last private job has retired.
    /// Never restore through an outstanding job or unverified storage outcome.
    pub(crate) fn restore(
        &mut self,
        current: Option<Binding>,
        native_idle: bool,
        working: &mut [u8],
        staging: &mut [u8],
    ) -> io::Result<()> {
        let buffers = ImageBuffers::new(working.as_ptr() as usize, staging.as_ptr() as usize)?;
        self.check_attachment(current, buffers)?;
        if !native_idle || !self.reservation.write_idle() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if !native_header(working) || !native_header(staging) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.state = State::Writing;
        let original_staging = &self.private_then_original_staging;
        working.copy_from_slice(&self.original_working);
        staging.copy_from_slice(original_staging);
        if working[..] != self.original_working[..] || staging[..] != original_staging[..] {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.state = State::Restored;
        Ok(())
    }

    /// The title has its own two images back while the visit lives on: the service's image waits
    /// here, with all that was changed in it, and can be lent again (`attach`). The same idle Main
    /// frame and the same conditions as `restore`.
    pub(crate) fn suspend(
        &mut self,
        current: Option<Binding>,
        native_idle: bool,
        working: &mut [u8],
        staging: &mut [u8],
    ) -> io::Result<()> {
        let buffers = ImageBuffers::new(working.as_ptr() as usize, staging.as_ptr() as usize)?;
        self.check_attachment(current, buffers)?;
        if !native_idle || !self.reservation.write_idle() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if !native_header(working) || !native_header(staging) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.state = State::Writing;
        let kept = &mut self.private_then_original_staging;
        staging.copy_from_slice(kept);
        let own_staging = staging[..] == kept[..];
        kept.copy_from_slice(working);
        working.copy_from_slice(&self.original_working);
        if !own_staging || working[..] != self.original_working[..] {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.state = State::Prepared;
        Ok(())
    }

    /// On the file worker after exclusive callback ownership and the transport retire.
    pub(crate) fn retire(mut self, retired_transport: Binding) -> io::Result<()> {
        if !matches!(self.state, State::Prepared | State::Restored) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.reservation.finish(self.binding, retired_transport)
    }
}

#[cfg(test)]
mod tests;
