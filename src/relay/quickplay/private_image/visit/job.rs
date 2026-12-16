//! Retail system-image operation 8 copies its path but borrows staging and the result word.
use super::super::IMAGE_SIZE;
use super::{Binding, ReservedVisit};
use std::{ffi::CStr, io};

pub(crate) const RESULT_OFFSET: usize = 0x5b4b18;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ImageBuffers {
    working: usize,
    staging: usize,
}

impl ImageBuffers {
    pub(crate) fn new(working: usize, staging: usize) -> io::Result<Self> {
        let end_work = working
            .checked_add(0x5b4df8)
            .ok_or(io::ErrorKind::InvalidData)?;
        let end_staging = staging
            .checked_add(IMAGE_SIZE)
            .ok_or(io::ErrorKind::InvalidData)?;
        if working == 0 || staging == 0 || (staging < end_work && working < end_staging) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self { working, staging })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct NativeWrite {
    pub(crate) buffer: usize,
    pub(crate) offset: usize,
    pub(crate) size: usize,
    pub(crate) result: usize,
}

#[derive(Clone, Copy)]
pub(super) struct QueuedWrite {
    binding: Binding,
    buffers: ImageBuffers,
    offset: usize,
    size: usize,
    published: bool,
}

impl QueuedWrite {
    fn matches(&self, request: NativeWrite) -> bool {
        request.size == self.size
            && request.offset == self.offset
            && self.size != 0
            && self
                .offset
                .checked_add(self.size)
                .is_some_and(|n| n <= IMAGE_SIZE)
            && self.buffers.staging.checked_add(self.offset) == Some(request.buffer)
            && self.buffers.working.checked_add(RESULT_OFFSET) == Some(request.result)
    }
}

impl ReservedVisit<'_> {
    pub(crate) fn write_idle(&self) -> bool {
        self.pending_write.is_none() && self.image.as_ref().is_some_and(|image| !image.uncertain)
    }

    /// Capture at the original native producer, before its descriptor is copied into the queue.
    pub(crate) fn submit_write(
        &mut self,
        buffers: ImageBuffers,
        request: NativeWrite,
    ) -> io::Result<&CStr> {
        if self.pending_write.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let binding = self
            .image
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .binding;
        let job = QueuedWrite {
            binding,
            buffers,
            offset: request.offset,
            size: request.size,
            published: false,
        };
        if !job.matches(request) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.pending_write = Some(job);
        Ok(self.job_destination())
    }

    /// The native worker owns the staging bytes through the operation result. A different
    /// node must never execute or consume the accepted node, even at a reused address.
    pub(crate) fn write_dispatched(
        &mut self,
        destination: &CStr,
        descriptor: NativeWrite,
        staging: &[u8],
        current: impl Fn() -> Option<Binding>,
    ) -> io::Result<()> {
        let job = self.pending_write.ok_or(io::ErrorKind::NotConnected)?;
        if job.published
            || destination != self.job_destination()
            || !job.matches(descriptor)
            || staging.as_ptr() as usize != job.buffers.staging
            || staging.len() != IMAGE_SIZE
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.commit(job.binding, staging, current)?;
        self.pending_write.as_mut().unwrap().published = true;
        // The native result word and queue node are still owned by the originating job.
        Ok(())
    }

    /// After the native worker publishes the result and unlinks the original job, its
    /// staging can be reused. A failed actual disk commit remains closed in Opened.
    pub(crate) fn write_retired(
        &mut self,
        result: usize,
        origin: Binding,
        native_success: bool,
        queue_empty: bool,
    ) -> bool {
        if native_success
            && queue_empty
            && self.pending_write.is_some_and(|job| {
                job.published
                    && job.binding == origin
                    && job.buffers.working.checked_add(RESULT_OFFSET) == Some(result)
            })
        {
            self.pending_write.take();
            return true;
        }
        false
    }
}
