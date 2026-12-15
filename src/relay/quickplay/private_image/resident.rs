//! One offline native callback installs and restores a reserved private image.
use super::{
    visit::{ImageBuffers, ReservedVisit},
    Binding, IMAGE_SIZE,
};
use std::io;

pub(crate) enum Preparation<'a> {
    Ready(Resident<'a>),
    /// No native bytes were touched. The owner can retire this actual reservation.
    Missing(ReservedVisit<'a>),
}

#[derive(PartialEq, Eq)]
enum State {
    Prepared,
    Writing,
    Restored,
}

pub(crate) struct Resident<'a> {
    reservation: ReservedVisit<'a>,
    binding: Binding,
    private_then_original_staging: Vec<u8>,
    original_working: Vec<u8>,
    state: State,
}

pub(crate) struct Receipt {
    pub(crate) working_changed: bool,
    pub(crate) staging_changed: bool,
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

// The worker/renderer is quiescent for the entire call. Materialize the comparison
// of the resident memory at each boundary, including an immediately restored view.
#[inline(never)]
fn same_image(resident: &[u8], expected: &[u8]) -> bool {
    std::hint::black_box(resident) == std::hint::black_box(expected)
}

impl Resident<'static> {
    /// On the file worker only. Reserve and read from this binding's verified private file.
    pub(crate) fn prepare(
        binding: Binding,
        current: impl Fn() -> Option<Binding>,
    ) -> io::Result<Preparation<'static>> {
        Self::prepare_with(binding, &current, |seed| {
            ReservedVisit::begin(binding, seed, &current)
        })
    }
}

impl<'a> Resident<'a> {
    fn prepare_with(
        binding: Binding,
        current: impl Fn() -> Option<Binding>,
        reserve: impl FnOnce(&mut [u8]) -> io::Result<ReservedVisit<'a>>,
    ) -> io::Result<Preparation<'a>> {
        binding.check(current())?;
        let mut seed = buffer()?;
        let original_working = buffer()?;
        let reservation = reserve(&mut seed)?;
        binding.check(current())?;
        if !reservation.has_image() {
            return Ok(Preparation::Missing(reservation));
        }
        if !native_header(&seed) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Preparation::Ready(Self {
            reservation,
            binding,
            private_then_original_staging: seed,
            original_working,
            state: State::Prepared,
        }))
    }

    /// Safe slices must already denote the exclusively held retail owners; native_idle
    /// is the callback's validated save-state, dirty-list and outstanding-job check.
    #[inline(never)]
    pub(crate) fn round_trip(
        &mut self,
        current: Option<Binding>,
        native_idle: bool,
        working: &mut [u8],
        staging: &mut [u8],
    ) -> io::Result<Receipt> {
        self.binding.check(current)?;
        if self.state != State::Prepared || !native_idle {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if !native_header(working) || !native_header(staging) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        ImageBuffers::new(working.as_ptr() as usize, staging.as_ptr() as usize)?;
        let private = &mut self.private_then_original_staging;
        let receipt = Receipt {
            working_changed: !same_image(working, private),
            staging_changed: !same_image(staging, private),
        };
        self.state = State::Writing;
        self.original_working.copy_from_slice(working);
        working.copy_from_slice(private);
        let private_working = same_image(working, private);
        private.copy_from_slice(staging);
        staging.copy_from_slice(working);
        let private_staging = same_image(staging, working);

        working.copy_from_slice(&self.original_working);
        staging.copy_from_slice(private);
        let original_working = same_image(working, &self.original_working);
        let original_staging = same_image(staging, private);
        if !(private_working && private_staging && original_working && original_staging) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.state = State::Restored;
        Ok(receipt)
    }

    /// On the file worker after exclusive callback ownership and the transport retire.
    pub(crate) fn retire(mut self, retired_transport: Binding) -> io::Result<()> {
        if self.state == State::Writing {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.reservation.finish(self.binding, retired_transport)
    }
}

#[cfg(test)]
mod tests;
