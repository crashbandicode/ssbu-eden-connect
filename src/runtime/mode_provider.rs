//! Optional `ssc.mode/1` provider on the ssbu-hw-bridge registry. Without the
//! bridge this does nothing after its 30-second discovery window.
use crate::mode_state::{encode, Api, Cadence, Discovery, Recorder, Registered, MAX_PAYLOAD};

pub(super) static PAINTED: Recorder = Recorder::new();

/// The system tick runs at 19.2 MHz.
pub(super) fn now_ms() -> u64 {
    super::dashboard::tick() / 19_200
}

#[derive(Default)]
pub(super) struct Provider {
    discovery: Discovery,
    registered: Option<Registered>,
    cadence: Cadence,
    rev: u64,
}

impl Provider {
    /// Called from the worker loop; never blocks and never allocates.
    pub(super) fn service(&mut self) {
        let now = now_ms();
        let Some(registered) = self.registered.or_else(|| self.discover(now)) else { return };
        let Ok(painted) = PAINTED.read() else { return };
        if !self.cadence.due(painted, now) {
            return;
        }
        let mut payload = [0u8; MAX_PAYLOAD];
        let rev = self.rev + 1;
        let Some(len) = encode(&mut payload, rev, painted, now) else { return };
        if registered.send(&payload[..len]) {
            self.rev = rev;
            self.cadence.published(painted, now);
        }
    }

    fn discover(&mut self, now: u64) -> Option<Registered> {
        if !self.discovery.due(now) {
            return None;
        }
        let address = super::dashboard_asset::symbol(c"ssbu_hw_bridge_state_api_v1")?;
        // The export is a getter for a table the bridge keeps for the whole boot.
        let getter = unsafe { core::mem::transmute::<usize, extern "C" fn() -> *const Api>(address) };
        let table = getter();
        // Read the ABI prefix before forming a reference to the whole table.
        // A transient registry refusal retries on the bounded discovery cadence.
        if table.is_null() { return None; }
        let prefix = table.cast::<u32>();
        if unsafe { prefix.read() } != u32::from_le_bytes(*b"BRST")
            || unsafe { prefix.add(1).read() } != 1
            || (unsafe { prefix.add(2).read() } as usize) < core::mem::size_of::<Api>()
        {
            self.discovery.finish();
            return None;
        }
        self.registered = Registered::register(unsafe { &*table });
        if self.registered.is_some() {
            self.discovery.finish();
            super::event("ssc.mode provider=registered schema_id=16 version=1");
        }
        self.registered
    }
}
