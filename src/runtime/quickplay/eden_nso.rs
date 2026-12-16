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
        check()?;
        if !super::retail_tcp::fixed_names::install() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.verify_roles(std::sync::Arc::from(ca_pem), current, |endpoint, ca| {
            let server = endpoint
                .tls_name
                .as_ref()
                .ok_or(io::ErrorKind::InvalidData)?;
            super::super::https_probe::sdk::verify_companion(
                endpoint.listener,
                server,
                ca,
                check,
            )
        })
    }
}

impl Admitted {
    /// Invoked by the editor after the two verified handshakes and the common
    /// save-view attachment. The existing account owner withdraws by binding.
    pub fn publish_fixture_seat(
        self,
        seat: crate::relay::quickplay::eden_nso::seat::Seat,
    ) -> io::Result<()> {
        super::account::publish_companion(self, seat)
    }
}
