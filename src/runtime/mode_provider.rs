//! Optional `ssc.mode/1` and `ssc.net/1` providers on the ssbu-hw-bridge
//! registry. Without the bridge this does nothing after its 30-second
//! discovery window. One lookup of the bridge's table serves both blocks.
use crate::{
    mode_state::{self, encode, Api, Cadence, Discovery, Recorder, Registered, MAX_PAYLOAD},
    net_state::{self, Live, OnlineAge, Publisher, Route, MAX_PAYLOAD as NET_PAYLOAD, TAPS},
};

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
    net: Option<Registered>,
    net_publisher: Publisher,
    online_age: OnlineAge,
}

/// What the worker reads itself for `ssc.net/1`: the route's service and the park.
fn live(online_age_s: Option<u8>) -> Live {
    use super::quickplay::{route_service, teardown::park_state, ServiceId};
    let service = route_service();
    Live {
        service: service.map_or("none", ServiceId::token),
        route: match service {
            None => Route::None,
            Some(ServiceId::Nintendo) => Route::Native,
            Some(_) => Route::Relay,
        },
        park: park_state(),
        online_age_s,
    }
}

impl Provider {
    /// Called from the worker loop; never blocks and never allocates.
    pub(super) fn service(&mut self) {
        let now = now_ms();
        // Also without the bridge: this withdraws stale counts from the banner.
        let online_age_s = self.online_age.service(&TAPS, now);
        if self.registered.is_none() || self.net.is_none() {
            self.discover(now);
        }
        if let Some(registered) = self.registered {
            self.publish_mode(registered, now);
        }
        if let Some(registered) = self.net {
            self.publish_net(registered, now, online_age_s);
        }
    }

    fn publish_mode(&mut self, registered: Registered, now: u64) {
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

    fn publish_net(&mut self, registered: Registered, now: u64, online_age_s: Option<u8>) {
        let snapshot = TAPS.snapshot(live(online_age_s));
        let mut payload = [0u8; NET_PAYLOAD];
        let counted = self.net_publisher.service(snapshot, now, &mut payload, |bytes| registered.send(bytes));
        // The first block that did not fit is logged once; every one is counted.
        if counted == Some(1) {
            super::event("ssc.net block exceeds its cap; not published");
        }
    }

    fn discover(&mut self, now: u64) {
        if !self.discovery.due(now) {
            return;
        }
        let Some(address) = super::dashboard_asset::symbol(c"ssbu_hw_bridge_state_api_v1") else { return };
        // The export is a getter for a table the bridge keeps for the whole boot.
        let getter = unsafe { core::mem::transmute::<usize, extern "C" fn() -> *const Api>(address) };
        let table = getter();
        // Read the ABI prefix before forming a reference to the whole table.
        // A transient registry refusal retries on the bounded discovery cadence.
        if table.is_null() { return; }
        let prefix = table.cast::<u32>();
        if unsafe { prefix.read() } != u32::from_le_bytes(*b"BRST")
            || unsafe { prefix.add(1).read() } != 1
            || (unsafe { prefix.add(2).read() } as usize) < core::mem::size_of::<Api>()
        {
            self.discovery.finish();
            return;
        }
        let api = unsafe { &*table };
        if self.registered.is_none() {
            self.registered = Registered::register(api, mode_state::NAME, mode_state::SCHEMA_ID, mode_state::VERSION);
            if self.registered.is_some() {
                super::event("ssc.mode provider=registered schema_id=16 version=1");
            }
        }
        if self.net.is_none() {
            self.net = Registered::register(api, net_state::NAME, net_state::SCHEMA_ID, net_state::VERSION);
            if self.net.is_some() {
                super::event("ssc.net provider=registered schema_id=17 version=1");
            }
        }
        if self.registered.is_some() && self.net.is_some() {
            self.discovery.finish();
        }
    }
}
