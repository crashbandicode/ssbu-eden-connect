//! Draft owned by one settings form. The keyboard never publishes its contents.
use crate::{
    account::erase,
    relay::{official::Choice, quickplay::{service::ServiceId, solo::{Destination, Preferences}}},
};
use std::io;

pub(super) struct Draft {
    pub service: ServiceId,
    region: Destination,
    pub private: bool,
    code: String,
}

impl Draft {
    pub fn open(service: ServiceId) -> io::Result<(Self, &'static str)> {
        let region = Destination::initial(service)?;
        let mut draft = Self { service, region, private: false, code: String::new() };
        let status = match Preferences::remembered(service) {
            Ok(Some(mut saved)) => {
                draft.region = saved.fields().0;
                if let Some(code) = saved.take_code() {
                    draft.private = true;
                    draft.code = code;
                }
                ""
            }
            Ok(None) => "",
            Err(_) => {
                draft.private = true;
                // Proposed text without "Solo" (coordinator 13:3xZ, for the operator).
                "Check saved OpenSmash settings"
            }
        };
        Ok((draft, status))
    }

    pub fn region_choice(&self) -> Option<Choice> {
        match self.region {
            Destination::Regional(choice) => Some(choice),
            Destination::InternalEndpoint => None,
        }
    }

    /// The next region, or with `forward` false the one before (the cycle has four).
    pub fn step_region(&mut self, forward: bool) {
        if let Destination::Regional(choice) = &mut self.region {
            for _ in 0..if forward { 1 } else { 3 } { *choice = choice.next(); }
        }
    }

    /// The code for Browse Rooms: the room's code while it is private, else none (the public list).
    pub fn lobby_code(&self) -> Option<&str> { (self.private && !self.code.is_empty()).then_some(self.code.as_str()) }

    pub fn has_code(&self) -> bool { !self.code.is_empty() }

    pub fn replace_code(&mut self, mut value: String) {
        std::mem::swap(&mut value, &mut self.code);
        erase(&mut value);
        self.private = true;
    }

    /// Saves region and room at once (Ruling 1315). A private room without a code yet is saved
    /// as public until its code is typed: the file keeps only a room with its code.
    pub fn save_quiet(&mut self) -> Result<(), &'static str> {
        let code = (self.private && !self.code.is_empty()).then(|| std::mem::take(&mut self.code));
        let mut settings = Preferences::new(self.region, code)?;
        let result: io::Result<()> = settings.save(self.service);
        // A public room keeps a typed code for this boot, so Private shows it again.
        if let Some(code) = settings.take_code() { self.code = code; }
        // Proposed text without "Solo" (coordinator 13:3xZ, for the operator).
        result.map_err(|_| "Could not save OpenSmash settings")
    }
}

impl Drop for Draft {
    fn drop(&mut self) { erase(&mut self.code); }
}
