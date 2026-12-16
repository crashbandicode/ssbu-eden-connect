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
            Ok(None) => "Using service default",
            Err(_) => {
                draft.private = true;
                "Check saved Solo settings"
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

    pub fn next_region(&mut self) {
        if let Destination::Regional(choice) = &mut self.region { *choice = choice.next(); }
    }

    pub fn has_code(&self) -> bool { !self.code.is_empty() }

    pub fn replace_code(&mut self, mut value: String) {
        std::mem::swap(&mut value, &mut self.code);
        erase(&mut value);
        self.private = true;
    }

    pub fn save(&mut self) -> Result<(), &'static str> {
        let code = self.private.then(|| std::mem::take(&mut self.code));
        let mut settings = Preferences::new(self.region, code)?;
        let result: io::Result<()> = settings.save(self.service);
        if let Some(code) = settings.take_code() {
            self.code = code;
        } else {
            erase(&mut self.code);
        }
        result.map_err(|_| "Could not save Solo settings")
    }
}

impl Drop for Draft {
    fn drop(&mut self) { erase(&mut self.code); }
}
