use crate::relay::quickplay::eden_nso::{Admitted, Routes};
use std::{io, time::Instant};

impl Routes {
    /// The pairing editor calls this before publishing READY. All SDK objects
    /// stay on this worker and are disposed on success, error or cancellation.
    pub fn verify_switch(self, ca_pem: &[u8], deadline: Instant) -> io::Result<Admitted> {
        let bound = self.owner();
        let current = || super::preparing_service(u64::from(bound.generation.get()));
        let check = || {
            if current() != Some(bound) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(())
        };
        self.verify_roles(current, |endpoint| {
            let server = endpoint
                .tls_name
                .as_ref()
                .ok_or(io::ErrorKind::InvalidData)?;
            super::super::https_probe::sdk::verify_companion(
                endpoint.listener,
                server,
                ca_pem,
                check,
            )
        })
    }
}
