//! Optional `ssc.mode/1`, `ssc.net/1`, `ssc.form/1` and `ssc.p2p/1` providers on the ssbu-hw-bridge
//! registry. Without the bridge this does nothing after its 30-second
//! discovery window. One lookup of the bridge's table serves every block.
use crate::{
    form_state::{self, Publisher as FormPublisher, FORM, MAX_PAYLOAD as FORM_PAYLOAD},
    mode_state::{self, encode, Api, Cadence, Discovery, Recorder, Registered, MAX_PAYLOAD},
    net_state::{self, Live, Publisher, Route, MAX_PAYLOAD as NET_PAYLOAD, TAPS},
    p2p::state::{self as p2p_state, Publisher as P2pPublisher, MAX_PAYLOAD as P2P_PAYLOAD, P2P},
};

pub(super) static PAINTED: Recorder = Recorder::new();

/// The system tick runs at 19.2 MHz.
pub(crate) fn now_ms() -> u64 {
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
    journal: net_state::Journal,
    /// When the salt for peer tags is next asked for, until it is had.
    salt_next_ms: u64,
    form: Option<Registered>,
    form_publisher: FormPublisher,
    form_over_cap: bool,
    p2p: Option<Registered>,
    p2p_publisher: P2pPublisher,
}

/// What the worker reads itself for `ssc.net/1`: the route's service and the park.
fn live(now_ms: u64) -> Live {
    use super::quickplay::{route_service, teardown::park_state, ServiceId};
    let service = route_service();
    Live {
        service: service.map_or("none", ServiceId::token),
        // Rulings 1319, 1321: the chosen service beside the one in charge.
        // An unnamed private choice held at start (Ruling 1330 C) is no row: `none`, never `nintendo`.
        selected: if super::quickplay::selection::unnamed() { "none" } else { super::quickplay::selection::selected().token() },
        route: match service {
            None => Route::None,
            // A Pando visit (P2) is routed and private, as the companion is.
            Some(ServiceId::Nintendo) => Route::Native,
            Some(_) => Route::Relay,
        },
        park: park_state(),
        now_ms,
    }
}

/// The random source is asked again this long after it failed.
const SALT_RETRY_MS: u64 = 5_000;

impl Provider {
    /// Called from the worker loop; never allocates. A changed networking decision is one
    /// `events.log` line, with or without the bridge (coordinator Ruling 501).
    pub(super) fn service(&mut self) {
        let now = now_ms();
        if self.registered.is_none() || self.net.is_none() || self.form.is_none() || self.p2p.is_none() {
            self.discover(now);
        }
        if let Some(registered) = self.registered {
            self.publish_mode(registered, now);
        }
        let live = live(now);
        // Peer tags need eight random bytes once a boot; without them no tag is written.
        if live.route == Route::Relay && !self.journal.salted() && now >= self.salt_next_ms {
            self.salt_next_ms = now + SALT_RETRY_MS;
            let mut salt = [0; 8];
            if crate::entropy::fill(&mut salt).is_ok() {
                self.journal.salt(u64::from_ne_bytes(salt));
            }
        }
        let snapshot = TAPS.snapshot(live);
        self.journal.service(&snapshot, now, super::event);
        if let Some(registered) = self.net {
            self.publish_net(registered, snapshot, now);
        }
        if let Some(registered) = self.form {
            self.publish_form(registered, now);
        }
        if let Some(registered) = self.p2p {
            self.publish_p2p(registered, now);
        }
    }

    #[inline(never)]
    fn publish_p2p(&mut self, registered: Registered, now: u64) {
        let mut payload = [0u8; P2P_PAYLOAD];
        self.p2p_publisher.service(P2P.snapshot(), now, &mut payload, |bytes| registered.send(bytes));
    }

    fn publish_form(&mut self, registered: Registered, now: u64) {
        let mut payload = [0u8; FORM_PAYLOAD];
        let fits = self.form_publisher.service(FORM.snapshot(), now, &mut payload, |bytes| registered.send(bytes));
        if !fits && !self.form_over_cap {
            self.form_over_cap = true;
            super::event("ssc.form block exceeds its cap; not published");
        }
    }

    fn publish_mode(&mut self, registered: Registered, now: u64) {
        let Ok(painted) = PAINTED.read() else { return };
        let pick = TAPS.auto_shown().filter(|_| super::quickplay::on_opensmash());
        if !self.cadence.due(painted, now, pick) {
            return;
        }
        let mut payload = [0u8; MAX_PAYLOAD];
        let rev = self.rev + 1;
        let Some(len) = encode(&mut payload, rev, painted, now, pick) else { return };
        if registered.send(&payload[..len]) {
            self.rev = rev;
            self.cadence.published(painted, now, pick);
        }
    }

    fn publish_net(&mut self, registered: Registered, snapshot: net_state::Snapshot, now: u64) {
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
        if self.form.is_none() {
            self.form = Registered::register(api, form_state::NAME, form_state::SCHEMA_ID, form_state::VERSION);
            if self.form.is_some() {
                super::event("ssc.form provider=registered schema_id=18 version=1");
            }
        }
        if self.p2p.is_none() {
            self.p2p = Registered::register(api, p2p_state::NAME, p2p_state::SCHEMA_ID, p2p_state::VERSION);
            if self.p2p.is_some() {
                super::event("ssc.p2p provider=registered schema_id=19 version=1");
            }
        }
        if self.registered.is_some() && self.net.is_some() && self.form.is_some() && self.p2p.is_some() {
            self.discovery.finish();
        }
    }
}
