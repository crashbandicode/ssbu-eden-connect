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

pub(crate) struct Resident<'a> {
    reservation: ReservedVisit<'a>,
    binding: Binding,
    private_then_original_staging: Vec<u8>,
    original_working: Vec<u8>,
    state: State,
}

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
    fn first_use(
        reservation: &mut ReservedVisit<'_>,
        binding: Binding,
        image: &mut [u8],
        current: impl Fn() -> Option<Binding>,
        initialize: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if reservation.has_image() {
            return Ok(());
        }
        let generated = initialize(image).and_then(|()| {
            if native_header(image) {
                Ok(())
            } else {
                Err(io::ErrorKind::InvalidData.into())
            }
        });
        if let Err(error) = generated {
            // No transport, native bytes or private image file have been touched.
            reservation.finish(binding, binding)?;
            return Err(error);
        }
        reservation.initialize_missing(binding, image, current)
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
        Self::first_use(&mut reservation, binding, &mut seed, &current, initialize)?;
        if !native_header(&seed) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            reservation,
            binding,
            private_then_original_staging: seed,
            original_working,
            state: State::Prepared,
        })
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
        if self.state != State::Prepared || !native_idle {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if !native_header(working) || !native_header(staging) {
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
