use mainline::{EdenPacket, EdenReply, EdenRpc, Id};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

pub const MAX_CONTACTS: usize = 64;
const MAX_TARGETS: usize = 16;

/// Ruling 1407 (operator, 12-30): one scheduler for the sixteen places. A target that finds no place waits and gets
/// the next free one; a higher class takes a lower one's place, which then waits. Highest first.
pub(crate) const CLASS_ROOM: u8 = 3;
pub(crate) const CLASS_RECOVERY: u8 = 2;
pub(crate) const CLASS_ADMISSION: u8 = 1;
/// Ruling 1409: a player's volunteer directory read before its volunteer stage, and its member knock: below every
/// room lookup, above the LAN words' tries, so the one early read takes at most one of their places and never the
/// member knock's.
pub(crate) const CLASS_DISCOVERY: u8 = 2;
pub(crate) const CLASS_BACKGROUND: u8 = 0;
/// Every fourth place that becomes free goes to the longest waiting target of any class (no starvation).
const FAIR_EVERY: u32 = 4;

/// A wanted target without a place.
#[derive(Clone, Copy)]
struct Wanted {
    id: Id,
    generation: u64,
    publish: Option<Option<u16>>,
    lan_word: bool,
    outside: bool,
    class: u8,
    sustain: bool,
    /// Places filled by others while this one waited.
    skipped: u32,
}
const MAX_CANDIDATES: usize = 64;
const MAX_EVENTS: usize = 64;
pub(crate) const MAX_RAW_EVENTS: usize = 8;
const RX_DATAGRAMS_PER_TICK: usize = 32;
const ADVISORY_SLOTS: usize = 2;
// One GetPeers reply can produce OBSERVED, PEERS and TOKEN.
const EVENTS_PER_DATAGRAM: usize = 3;
const MAX_INFLIGHT: usize = 8;
const REPLICAS: usize = 8;
const TIMEOUT: Duration = Duration::from_secs(2);
const TOKEN_AGE: Duration = Duration::from_secs(30);
pub(crate) const PUBLICATION_REFRESH: Duration = Duration::from_secs(TOKEN_AGE.as_secs() - TIMEOUT.as_secs());
const LOOKUP_RECOVERY: Duration = Duration::from_secs(2);
/// A host asks for new players at its own record this often, all nodes once around. It runs only while the room takes
/// players; the player's record lands within a second of the join, so this is most of the wait behind a filtering router.
const HOST_LOOKUP: Duration = Duration::from_secs(1);
/// After this long with nobody new it goes back to LOOKUP_RECOVERY. Public nodes drop who asks too often.
const HOST_EAGER: Duration = Duration::from_secs(180);
/// A search for a player on the home network that found nobody for LAN_EAGER is repeated this often. That player finds
/// the host's own words in its first search, so the host's search only helps it.
const LAN_EAGER: Duration = Duration::from_secs(30);
const LAN_RECOVERY: Duration = Duration::from_secs(8);
/// How long the other side's address at home goes before every other search.
const HOME_SEARCH: Duration = Duration::from_millis(1_500);
/// A record is found within a quarter of a second in nine searches of ten (find rig).
const ALONE: Duration = Duration::from_millis(300);
/// Two nodes early and three of the closest for each word of a new host's address at home: a joiner there finds it with
/// its first search.
const HOME_ANNOUNCES: u8 = 15;
/// And it searches again this soon, for a host that opened its room a moment ago.
const HOME_RECOVERY: Duration = Duration::from_secs(1);
const HOME_RECOVERY_FOR: Duration = Duration::from_secs(8);
/// A search for the nodes that hold our record when all we knew went silent, but others answer: not sooner than this.
const LOST_HOLDERS: Duration = Duration::from_secs(5);
/// The same for a host's search for volunteers once HOST_EAGER is over; before that LOOKUP_RECOVERY.
const OUTSIDE_RECOVERY: Duration = Duration::from_secs(4);
const PEER_LOOKUP_COUNT: usize = 2;
const ORDINARY_QUERIES_PER_SECOND: usize = 12;
const FAST_LOOKUP_START: Duration = Duration::from_millis(500);
const FAST_LOOKUP_BACKOFF_MAX: Duration = Duration::from_secs(2);
const FAST_LOOKUP_WINDOW: Duration = Duration::from_secs(6);
const MAX_FAST_LOOKUPS: usize = 3;
const FAST_LOOKUP_ROUNDS: u8 = 4;
const FAST_LOOKUP_MISSES: u8 = 2;
const FAST_QUERIES_PER_SECOND: usize = 24;
const FAST_QUERIES_PER_SESSION: usize = 96;
const RETRY_AFTER: Duration = Duration::from_secs(30);
const CREDIT: Duration = Duration::from_secs(1);
const CAPACITY: Duration = Duration::from_secs(12);
const EARLY_PUBLISH_CREDITS: u8 = 4;
const SETTLED_PUBLISH_RESERVE: Duration = Duration::from_secs(8);
/// So many announces of each of the three words that name the address at home go before the renewals of other keys.
const HOME_FIRST: u32 = 2;
const RETRY_RESERVE: Duration = Duration::from_secs(4);

pub const OBSERVED: u32 = 1;
pub const PEERS: u32 = 2;
pub const RAW: u32 = 3;
pub const TOKEN: u32 = 4;
pub const ANNOUNCE_SENT: u32 = 5;
pub const ANNOUNCE_ACK: u32 = 6;
pub const ANNOUNCE_ERROR: u32 = 7;

#[derive(Default)]
pub struct Event {
    pub kind: u32,
    pub generation: u64,
    pub transaction: u32,
    pub detail: u32,
    pub issuer: Option<Id>,
    pub address: Option<SocketAddrV4>,
    pub observed: Option<SocketAddrV4>,
    pub target: Option<Id>,
    pub values: Vec<SocketAddrV4>,
    pub bytes: Vec<u8>,
    pub time_ms: u64,
    pub sequence: u64,
}

/// Acknowledged publications for one target and generation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PublicationStats {
    /// Matched successful announce replies, including refreshes.
    pub acks: u32,
    /// Currently tracked issuers with a fresh acknowledged publication.
    pub published: u32,
}

struct Candidate {
    address: SocketAddrV4,
    id: Id,
    token: Vec<u8>,
    token_at: Option<Instant>,
    responded_at: Instant,
    ack: Option<Instant>,
    attempts: u8,
    reacquired: bool,
    cooldown: Option<Instant>,
    lookup_misses: u8,
    peer_token: Option<Instant>,
    written: bool,
    /// The port this node saw us at in its last answer.
    reported: Option<u16>,
}

struct Target {
    id: Id,
    generation: u64,
    since: Instant,
    queried: Instant,
    fast: Option<FastLookup>,
    ordinary: Option<OrdinaryLookup>,
    sustain_lookup: bool,
    lan_word: bool,
    outside: bool,
    has_value: bool,
    usable_route: bool,
    requested: bool,
    /// One more search from the nodes known now.
    again: bool,
    traversed: bool,
    publish: Option<Publication>,
    candidates: Vec<Candidate>,
    /// Ruling 1407: its class in the shared scheduler (`CLASS_*`).
    class: u8,
    /// Placed by its fair turn: no higher class takes its place before its first traversal has finished.
    fair: bool,
}

struct Publication {
    port: Option<u16>,
    token_seen: bool,
    announce_sent: bool,
    token_retried: bool,
    traversal_completed: bool,
    rank_ready: bool,
    close_ack: bool,
    spent: u32,
    early_spent: u8,
    acks: u32,
    sent_once: Vec<(SocketAddrV4, Id)>,
    direct_streak: usize,
}

impl Publication {
    fn new(port: Option<u16>) -> Self {
        Self {
            port,
            token_seen: false,
            announce_sent: false,
            token_retried: false,
            traversal_completed: false,
            rank_ready: false,
            close_ack: false,
            spent: 0,
            early_spent: 0,
            acks: 0,
            sent_once: Vec::new(),
            direct_streak: 0,
        }
    }

    fn settled(&self) -> bool {
        self.traversal_completed || self.rank_ready
    }
}

struct FastLookup {
    started: Instant,
    next_round: Instant,
    interval: Duration,
    rounds: u8,
    paced_acks: Vec<Id>,
}

impl FastLookup {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            next_round: now + FAST_LOOKUP_START,
            interval: FAST_LOOKUP_START,
            rounds: 0,
            paced_acks: Vec::new(),
        }
    }

    fn active(&self, now: Instant) -> bool {
        self.rounds < FAST_LOOKUP_ROUNDS && now.duration_since(self.started) < FAST_LOOKUP_WINDOW
    }

    fn advance(&mut self, now: Instant) {
        self.rounds += 1;
        self.paced_acks.clear();
        self.interval = (self.interval * 2).min(FAST_LOOKUP_BACKOFF_MAX);
        self.next_round = now + self.interval;
    }
}

struct OrdinaryLookup {
    next_send: Instant,
    foreground: bool,
    next_round: Instant,
    waiting: VecDeque<(SocketAddrV4, Id)>,
    ack_cursor: Option<Id>,
    fallback_cursor: Option<Id>,
}

struct FastPending {
    target: Id,
    generation: u64,
    address: SocketAddrV4,
    issuer: Id,
    expires: Instant,
}

struct Pending {
    target: Id,
    generation: u64,
    address: SocketAddrV4,
    issuer: Id,
    expires: Instant,
    refresh: bool,
    /// The port named in an announce; None lets the node take the packet's.
    port: Option<u16>,
}

pub struct Room {
    rpc: EdenRpc,
    targets: Vec<Target>,
    main: Option<(Id, u64)>,
    preview: Option<(Id, u64)>,
    preview_reserve: Duration,
    pending: HashMap<u32, Pending>,
    pub events: VecDeque<Event>,
    /// Ruling 1405: knock announces (id, generation) whose first replica skips the early-credit wait.
    beside: Vec<(Id, u64)>,
    /// Ruling 1407 (operator, 12-30): wanted targets without a place, oldest first; and the places filled so far.
    waiting: Vec<Wanted>,
    pub deferred: u32,
    created: Instant,
    last_credit: Instant,
    fast_pending: HashMap<u32, FastPending>,
    fast_window: VecDeque<Instant>,
    ordinary_window: VecDeque<Instant>,
    last_ordinary_round: Option<Instant>,
    last_auxiliary_send: Option<Instant>,
    auxiliary_cursor: usize,
    fast_remaining: usize,
    credit: Duration,
    sequence: u64,
    lan: bool,
    prefer_peer_issuers: bool,
    /// The words of the other side's address at home, looked for before anything else until this time.
    home: Option<([Id; 3], u64, Instant)>,
    /// A joiner's search for the room's own record goes alone until this time, so that the first second's requests last
    /// for what that record calls for.
    alone: Option<(Id, Instant)>,
    /// Announces of a new host's address at home that go beside its ordinary credit.
    home_credit: u8,
    publication_enabled: bool,
    own_mapping: Option<(SocketAddrV4, Instant)>,
    public_port: Option<u16>,
    /// When the room last began to take players.
    eager_since: Instant,
}

impl Room {
    #[cfg(not(target_os = "switch"))]
    pub fn new(bind: SocketAddrV4, seeds: &[SocketAddrV4], lan: bool) -> io::Result<Self> {
        let seeds = seeds.iter().copied().filter(|address| allowed_seed(*address, lan)).collect();
        Ok(Self::from_rpc(EdenRpc::new(bind, seeds, lan)?, lan))
    }

    pub(super) fn with_datagram(
        socket: impl mainline::DatagramSocket + 'static,
        seeds: &[SocketAddrV4],
        lan: bool,
    ) -> io::Result<Self> {
        let seeds = seeds.iter().copied().filter(|address| allowed_seed(*address, lan)).collect();
        Ok(Self::from_rpc(EdenRpc::with_datagram(Box::new(socket), seeds, lan)?, lan))
    }

    fn from_rpc(rpc: EdenRpc, lan: bool) -> Self {
        let created = mainline::eden_now();
        Self {
            rpc, targets: Vec::new(), main: None, pending: HashMap::new(), events: VecDeque::new(), beside: Vec::new(), waiting: Vec::new(),
            preview: None, preview_reserve: Duration::ZERO,
            deferred: 0, created, last_credit: created,
            fast_pending: HashMap::new(),
            fast_window: VecDeque::new(), ordinary_window: VecDeque::new(),
            last_ordinary_round: None,
            last_auxiliary_send: None,
            auxiliary_cursor: 0,
            fast_remaining: FAST_QUERIES_PER_SESSION,
            credit: CAPACITY, sequence: 0, lan,
            prefer_peer_issuers: false,
            home: None,
            alone: None,
            home_credit: HOME_ANNOUNCES,
            publication_enabled: true,
            own_mapping: None,
            public_port: None,
            eager_since: created,
        }
    }

    pub fn bound(&self) -> SocketAddrV4 { self.rpc.local_addr() }

    /// A room opened without a local network has one now.
    pub(crate) fn allow_lan(&mut self) -> io::Result<()> {
        self.rpc.allow_lan()?;
        self.lan = true;
        Ok(())
    }

    pub(crate) fn prefer_peer_issuers(&mut self) {
        self.prefer_peer_issuers = true;
    }

    pub(crate) fn set_own_mapping(&mut self, endpoint: Option<SocketAddrV4>) {
        self.own_mapping = endpoint.map(|address| (address, mainline::eden_now()));
    }

    /// The port a new peer finds us at, while some nodes saw another one. Announces name it then, because a node would
    /// otherwise store the port of its own packet, where nobody else may reach us. What was announced to a node that
    /// saw another port, or did not say, is said again.
    pub(crate) fn set_public_port(&mut self, port: Option<u16>) {
        let before = std::mem::replace(&mut self.public_port, port);
        if before == port || port.is_none() {
            return;
        }
        for target in &mut self.targets {
            let Some(publication) = target.publish.as_mut().filter(|publication| publication.port.is_none()) else { continue; };
            for candidate in target.candidates.iter_mut().filter(|candidate| before.is_some() || candidate.reported != port) {
                candidate.ack = None;
                candidate.attempts = 0;
                candidate.cooldown = None;
                publication.sent_once.retain(|sent| *sent != (candidate.address, candidate.id));
            }
        }
    }

    pub(crate) fn own_mapping(&self) -> Option<SocketAddrV4> {
        self.own_mapping.filter(|(_, observed)| mainline::eden_now().saturating_duration_since(*observed) < LOOKUP_RECOVERY * 4)
            .map(|(endpoint, _)| endpoint)
    }

    #[cfg(not(target_os = "switch"))]
    pub(crate) fn handoff_native_socket(
        &mut self, wrap: impl FnOnce(std::net::UdpSocket) -> Box<dyn mainline::DatagramSocket>,
    ) -> io::Result<std::net::UdpSocket> {
        self.rpc.handoff_native_socket(wrap)
    }

    #[cfg(not(target_os = "switch"))]
    pub(crate) fn into_native_socket(self) -> Option<std::net::UdpSocket> {
        self.rpc.into_native_socket()
    }

    pub fn bootstrap(&mut self, seeds: &[SocketAddrV4]) {
        let seeds: Vec<_> = seeds.iter().copied().filter(|address| allowed_seed(*address, self.lan)).collect();
        if let Some(id) = self.rpc.add_bootstrap(&seeds) {
            if let Some(target) = self.targets.iter_mut().find(|target| target.id == id) {
                target.traversed = false;
            }
        }
    }

    pub(crate) fn routing_start(&mut self, target: Id, hints: Vec<crate::secure::routing::Contact>, had_blob: bool) {
        self.rpc.routing_start(target, hints.into_iter().map(|hint| (hint.id, hint.address, hint.seen, hint.misses)).collect(), had_blob);
    }

    /// Placed or waiting for a place.
    #[cfg(test)]
    pub(crate) fn fixture_wanted(&self, id: Id) -> bool {
        self.targets.iter().any(|target| target.id == id) || self.waiting.iter().any(|wanted| wanted.id == id)
    }

    /// Whether a lookup was asked to run once more.
    #[cfg(test)]
    pub(crate) fn fixture_asked_again(&mut self, id: Id) -> bool {
        self.targets.iter_mut().find(|target| target.id == id).is_some_and(|target| std::mem::take(&mut target.requested))
    }

    /// The port a live publication carries.
    #[cfg(test)]
    pub(crate) fn fixture_publication_port(&self, id: Id, generation: u64) -> Option<Option<u16>> {
        self.targets.iter().find(|target| target.id == id && target.generation == generation)
            .and_then(|target| target.publish.as_ref()).map(|publication| publication.port)
    }

    /// Whether a second search was ordered since the last call.
    #[cfg(test)]
    pub(crate) fn fixture_again(&mut self) -> bool { self.targets.iter_mut().fold(false, |any, target| std::mem::take(&mut target.again) | any) }

    #[cfg(test)]
    pub(crate) fn fixture_targets(&self) -> (usize, Vec<(Id, bool)>) {
        (self.targets.len(), self.targets.iter().map(|target| (target.id, target.publish.is_some())).collect())
    }

    /// The port that is published under this key.
    #[cfg(test)]
    pub(crate) fn fixture_publication(&self, id: Id) -> Option<u16> {
        self.targets.iter().find(|target| target.id == id)?.publish.as_ref()?.port
    }

    #[cfg(test)]
    pub(crate) fn fixture_request_time(&mut self, now: Instant) {
        self.rpc.fixture_request_time(now);
    }

    pub(crate) fn cache_bootstrap_active(&self) -> bool {
        self.rpc.cache_bootstrap_active()
    }

    pub(crate) fn routing_export(&self, out: &mut [u8], utc: u64) -> io::Result<Option<usize>> {
        use crate::secure::routing::{encode, Contact, CONTACTS_MAX, MAX_MISSES};
        use std::cmp::Reverse;

        let now = mainline::eden_now();
        let mut contacts: Vec<Contact> = Vec::new();
        let observed = self.rpc.routing_contacts().map(|(id, address, seen)| {
            (id, address, utc.saturating_sub(now.saturating_duration_since(seen).as_secs()), 0)
        });
        let mut saved: Vec<_> = self.rpc.retained_contacts().collect();
        saved.sort_by_key(|(_, _, seen, misses)| (*misses, Reverse(*seen)));
        for (id, address, seen, misses) in observed.chain(saved) {
            if contacts.len() == CONTACTS_MAX { break; }
            if seen == 0 || misses >= MAX_MISSES || !public(address)
                || contacts.iter().any(|c| c.address.ip() == address.ip() || c.id == id)
            {
                continue;
            }
            contacts.push(Contact { address, id, seen, misses });
        }
        if contacts.is_empty() && !self.rpc.replaces_routing_blob() {
            return Ok(None);
        }
        encode(out, &contacts)
    }

    pub fn contacts(&self) -> Vec<SocketAddrV4> {
        self.rpc.contacts().filter(|address| public(*address)).take(MAX_CONTACTS).collect()
    }

    pub fn start(&mut self, id: Id, generation: u64, publish: Option<Option<u16>>) -> bool {
        self.register(id, generation, publish, true, false, CLASS_ROOM)
    }

    /// Start an optional public directory or readiness traversal, keyed by
    /// its exact scope. Ordinary room targets always own an overlapping ID.
    pub fn start_outside(&mut self, id: Id, generation: u64, publish: bool) -> bool {
        self.start_outside_class(id, generation, publish, CLASS_ADMISSION)
    }

    /// Ruling 1407: an optional traversal of `class`. Without a free place it takes a lower class's place or waits for
    /// the next free one (it is wanted until stopped); true unless the waiting list is full.
    pub(crate) fn start_outside_class(&mut self, id: Id, generation: u64, publish: bool, class: u8) -> bool {
        if let Some(target) = self.targets.iter().find(|target| target.id == id) {
            return target.outside && target.generation == generation
                && target.publish.is_some() == publish;
        }
        if self.waiting.iter().any(|wanted| wanted.id == id && wanted.generation == generation) {
            return true;
        }
        let wanted = Wanted {
            id, generation, publish: publish.then_some(None), lan_word: false, outside: true, class, sustain: false, skipped: 0,
        };
        // Others wait already: take a turn among them (the next tick fills by class and age).
        if !self.waiting.is_empty() || self.targets.len() == MAX_TARGETS && !self.make_place(class) {
            return self.wait(wanted);
        }
        self.place(wanted);
        true
    }

    /// Ruling 1407: give a place to `class` by sending the oldest target of the lowest class below it to the waiting
    /// list. False when every target is of `class` or higher.
    fn make_place(&mut self, class: u8) -> bool {
        let rpc = &self.rpc;
        let open = |target: &&Target| Self::gives_place(rpc, target, class);
        let Some(lowest) = self.targets.iter().filter(open).map(|target| target.class).min() else {
            return false;
        };
        let target = self.targets.iter().filter(open).find(|target| target.class == lowest).expect("a target of that class");
        let wanted = Wanted {
            id: target.id, generation: target.generation,
            publish: target.publish.as_ref().map(|publication| publication.port),
            lan_word: target.lan_word, outside: target.outside, class: target.class, sustain: target.sustain_lookup,
            skipped: 0,
        };
        self.stop_target(wanted.id, wanted.generation);
        self.wait(wanted)
    }

    /// A target that gives its place to class: of a lower class, and not inside a fair turn's first traversal.
    fn gives_place(rpc: &EdenRpc, target: &Target, class: u8) -> bool {
        target.class < class && (!target.fair || target.traversed && !rpc.has_traversal(target.id))
    }

    fn wait(&mut self, wanted: Wanted) -> bool {
        self.waiting.retain(|held| held.id != wanted.id);
        if self.waiting.len() == MAX_TARGETS {
            return false;
        }
        self.waiting.push(wanted);
        true
    }

    fn place(&mut self, wanted: Wanted) {
        if wanted.outside {
            let mut target = Target::new(wanted.id, wanted.generation, wanted.publish, false, true);
            target.class = wanted.class;
            self.targets.push(target);
            self.rpc.set_outside(wanted.id, true);
        } else if self.register(wanted.id, wanted.generation, wanted.publish, false, wanted.lan_word, wanted.class)
            && wanted.sustain
        {
            self.sustain_lookup(wanted.id, wanted.generation);
        }
    }

    /// Ruling 1407: fill the free places from the waiting list, by class and oldest first; every fourth place goes to
    /// the longest waiting target of any class, so no class waits for ever.
    fn fill_places(&mut self) {
        while !self.waiting.is_empty() {
            // One that saw FAIR_EVERY - 1 places go to others goes first, whatever its class.
            // Only those that can have a place now: any of them while one is free, otherwise one that a lower class
            // gives its place to. One that cannot (its fair turn included) waits on and stands in nobody's way.
            let free = self.targets.len() < MAX_TARGETS;
            let (rpc, targets) = (&self.rpc, &self.targets);
            let placeable = |wanted: &Wanted| free || targets.iter().any(|target| Self::gives_place(rpc, target, wanted.class));
            let fair = self.waiting.iter().position(|wanted| wanted.skipped + 1 >= FAIR_EVERY && placeable(wanted));
            let Some(index) = fair.or_else(|| {
                let best = self.waiting.iter().filter(|wanted| placeable(wanted)).map(|wanted| wanted.class).max()?;
                self.waiting.iter().position(|wanted| wanted.class == best && placeable(wanted))
            }) else {
                break;
            };
            let wanted = self.waiting.remove(index);
            if !free && !self.make_place(wanted.class) {
                self.waiting.insert(index, wanted);
                break;
            }
            for other in &mut self.waiting {
                other.skipped = other.skipped.saturating_add(1);
            }
            let fair = wanted.skipped + 1 >= FAIR_EVERY;
            let (id, generation) = (wanted.id, wanted.generation);
            self.place(wanted);
            if let Some(target) = self.targets.iter_mut().find(|target| target.id == id && target.generation == generation) {
                target.fair = fair;
            }
        }
    }

    /// Ruling 1407: the LAN words' tries are over (a player in its volunteer stage): they become background.
    pub(crate) fn demote_lan_words(&mut self) {
        for target in self.targets.iter_mut().filter(|target| target.lan_word) {
            target.class = CLASS_BACKGROUND;
        }
        for wanted in self.waiting.iter_mut().filter(|wanted| wanted.lan_word) {
            wanted.class = CLASS_BACKGROUND;
        }
    }

    /// Ruling 1407: a volunteer-only worker learns its address from its outside replies too.
    pub(crate) fn set_outside_votes(&mut self, enabled: bool) {
        self.rpc.set_outside_votes(enabled);
    }

    /// Placed or waiting for a place (Ruling 1407: a wanted target is never dropped for want of a place).
    pub fn outside_live(&self, id: Id, generation: u64) -> bool {
        self.targets.iter().any(|target| {
            target.outside && target.id == id && target.generation == generation
        }) || self.waiting.iter().any(|wanted| wanted.outside && wanted.id == id && wanted.generation == generation)
    }

    /// An optional lookup that is over may begin again. Near some keys every node answers at once and a lookup takes a
    /// third of a second.
    pub(crate) fn outside_due(&self, id: Id, generation: u64) -> bool {
        let now = mainline::eden_now();
        self.targets.iter().find(|target| target.outside && target.id == id && target.generation == generation)
            .is_some_and(|target| {
                let eager = now.saturating_duration_since(self.eager_since) < HOST_EAGER;
                now.saturating_duration_since(target.queried) >= spread(if eager { LOOKUP_RECOVERY } else { OUTSIDE_RECOVERY }, id)
            })
    }

    pub fn stop_outside(&mut self, id: Id, generation: u64) {
        if self.outside_live(id, generation) {
            self.stop_target(id, generation);
        }
    }

    pub(crate) fn stage_publication(&mut self, id: Id, generation: u64) -> bool {
        self.register(id, generation, Some(None), false, false, CLASS_ROOM)
    }

    /// Ruling 1405: a publication that shares the main's first round as a LAN word does (implied port).
    pub(crate) fn stage_beside_main(&mut self, id: Id, generation: u64) -> bool {
        self.stage_beside_main_class(id, generation, CLASS_ADMISSION)
    }

    /// The same, of `class` in the room's scheduler.
    pub(crate) fn stage_beside_main_class(&mut self, id: Id, generation: u64, class: u8) -> bool {
        let targets = &self.targets;
        self.beside.retain(|&(id, generation)| targets.iter().any(|t| t.id == id && t.generation == generation));
        let staged = self.register(id, generation, Some(None), false, true, class);
        if staged && !self.beside.contains(&(id, generation)) {
            self.beside.push((id, generation)); // bounded by the live targets
        }
        staged
    }

    /// The current code's LAN words are admission work (players in the same home join through them); a previous or
    /// next code's are background.
    pub(crate) fn register_lan_word(&mut self, id: Id, generation: u64, port: Option<u16>) -> bool {
        let current = self.main.is_none_or(|(_, main)| main == generation);
        let class = if current { CLASS_ADMISSION } else { CLASS_BACKGROUND };
        self.register(id, generation, port.map(Some), false, true, class)
    }

    /// Until `peer_found`, or for a moment, look for this record alone.
    pub(crate) fn search_alone(&mut self, id: [u8; 20]) { self.alone = Some((id.into(), mainline::eden_now() + ALONE)); }

    pub(crate) fn peer_found(&mut self) { self.alone = None; }

    /// The other side seems to be in this home: its address there is the shortest way. The words of it (the first one is
    /// our own network's, so the other two do) go before every other search for a moment. Once per generation.
    pub(crate) fn home_first(&mut self, words: [[u8; 20]; 3], generation: u64) {
        if self.home.is_some_and(|(_, held, _)| held == generation) { return; }
        let words = words.map(Id::from);
        for id in words {
            if self.waiting.iter().any(|wanted| wanted.id == id && wanted.generation == generation && wanted.publish.is_none()) {
                self.register(id, generation, None, false, true, CLASS_ROOM);
            }
        }
        self.home = Some((words, generation, mainline::eden_now() + HOME_SEARCH));
    }

    /// The words that are still looked for before everything else.
    fn home_words(&self, now: Instant) -> Option<[Id; 2]> {
        let ([_, low, port], generation, until) = self.home?;
        let missing = [low, port].iter().any(|id| self.targets.iter()
            .any(|target| target.id == *id && target.generation == generation && !target.has_value));
        (now < until && missing).then_some([low, port])
    }

    /// The host's own address for the current code: without a broadcast nothing else leads a player in the same home to
    /// it, so it does not wait behind searches that only help.
    pub(crate) fn register_host_lan_word(&mut self, id: Id, generation: u64, port: u16) -> bool {
        self.register(id, generation, Some(Some(port)), false, true, CLASS_RECOVERY)
    }

    /// A newer code is displayed: the LAN words of this one give their places to it, and the new one's are told as the
    /// first one's were.
    pub(crate) fn retire_lan_words(&mut self, generation: u64) {
        self.home_credit = HOME_ANNOUNCES;
        let beside = &self.beside;
        let word = |id: Id, of: u64| of == generation && !beside.contains(&(id, of));
        for target in self.targets.iter_mut().filter(|target| target.lan_word && word(target.id, target.generation)) {
            target.class = CLASS_BACKGROUND;
        }
        for wanted in self.waiting.iter_mut().filter(|wanted| wanted.lan_word && word(wanted.id, wanted.generation)) {
            wanted.class = CLASS_BACKGROUND;
        }
    }

    // The host supplies the remaining interval from its display clock. Bank
    // only what cannot refill before preparation. Never mint credit or change
    // the active main, peer lookups, or the eligibility of an ACK.
    pub(crate) fn plan_preview(&mut self, due_in: Option<Duration>, preview: Option<(Id, u64)>) {
        self.preview = preview;
        self.preview_reserve = due_in.map_or(Duration::ZERO, |left| CAPACITY.saturating_sub(left));
    }

    fn waiting_preview(&self) -> Option<usize> {
        let (id, generation) = self.preview?;
        self.targets.iter().position(|target| target.id == id && target.generation == generation
            && target.publish.as_ref().is_some_and(|p| !p.close_ack))
    }

    pub(crate) fn promote_publication(&mut self, id: Id, generation: u64) {
        debug_assert!(self.targets.iter().any(|target| {
            target.id == id && target.generation == generation && target.publish.is_some()
        }));
        self.main = Some((id, generation));
    }

    pub(crate) fn sustain_lookup(&mut self, id: Id, generation: u64) {
        if let Some(target) = self.targets.iter_mut().find(|target| {
            target.id == id && target.generation == generation
                && (target.publish.is_none() || !target.lan_word)
        }) {
            target.sustain_lookup = true;
            if target.publish.is_some() && target.fast.is_none() {
                target.fast = Some(FastLookup::new(mainline::eden_now()));
            }
        }
    }

    /// The second try of a search that found nobody: once more through the DHT from every node known now. Those that
    /// stayed silent are left out (`limits.rs`), so others get their turn.
    pub(crate) fn search_again(&mut self, generations: &[u64]) {
        for target in self.targets.iter_mut().filter(|target| {
            target.reads_peers() && !target.outside && !target.lan_word && generations.contains(&target.generation)
        }) {
            target.again = true;
        }
    }

    pub(crate) fn prioritize_lookups<const N: usize>(&mut self, keys: [[u8; 20]; N], generation: u64) {
        // Keep the previous and adjacent groups available as auxiliary targets.
        for key in keys.into_iter().rev() {
            if let Some(index) = self.targets.iter().position(|target| {
                target.id == key.into() && target.generation == generation && target.reads_peers()
            }) {
                let target = self.targets.remove(index);
                self.targets.insert(0, target);
            }
        }
    }

    pub(crate) fn stop_target(&mut self, id: Id, generation: u64) {
        self.waiting.retain(|wanted| wanted.id != id || wanted.generation != generation);
        let Some(index) = self.targets.iter().position(|target| {
            target.id == id && target.generation == generation
        }) else { return; };
        let target = self.targets.remove(index);
        self.rpc.cancel(id);
        if target.outside {
            self.rpc.set_outside(id, false);
        }
        self.events.retain(|event| event.target != Some(id) || event.generation != generation);
        self.pending.retain(|_, pending| pending.target != id || pending.generation != generation);
        self.fast_pending.retain(|_, pending| pending.target != id || pending.generation != generation);
        if self.main == Some((id, generation)) {
            self.main = None;
        }
    }

    pub(crate) fn demote_publication(&mut self, id: Id, generation: u64) {
        if self.main == Some((id, generation)) {
            self.main = None;
        }
    }

    pub(crate) fn stop_publication(&mut self, id: Id, generation: u64) {
        let Some(target) = self.targets.iter_mut().find(|target|
            target.id == id && target.generation == generation && target.shared_reader()
        ) else {
            self.stop_target(id, generation);
            return;
        };
        target.publish = None;
        for candidate in &mut target.candidates {
            candidate.ack = None;
            candidate.attempts = 0;
            candidate.reacquired = false;
            candidate.cooldown = None;
        }
        self.pending.retain(|_, pending| pending.target != id || pending.generation != generation);
        self.events.retain(|event| event.target != Some(id) || event.generation != generation
            || !matches!(event.kind, ANNOUNCE_SENT | ANNOUNCE_ACK | ANNOUNCE_ERROR));
        if self.main == Some((id, generation)) {
            self.main = None;
        }
    }

    fn register(
        &mut self, id: Id, generation: u64, publish: Option<Option<u16>>, foreground: bool,
        lan_word: bool, class: u8,
    ) -> bool {
        // Cancel an outside alias first so tokens and replies cannot migrate.
        if let Some((alias, alias_generation)) = self.targets.iter()
            .find(|target| target.id == id && target.outside).map(|target| (target.id, target.generation))
        {
            self.stop_outside(alias, alias_generation);
        }
        self.waiting.retain(|wanted| wanted.id != id);
        // Ruling 1407: on a full table a lower class gives its place and waits; a target of the room's own class that
        // finds none fails as before, any other waits for the next free place.
        if self.targets.iter().all(|target| target.id != id) && self.targets.len() == MAX_TARGETS
            && !self.make_place(class)
        {
            return class != CLASS_ROOM && self.wait(Wanted {
                id, generation, publish, lan_word, outside: false, class, sustain: false, skipped: 0,
            });
        }
        if let Some(target) = self.targets.iter_mut().find(|t| t.id == id) {
            if target.generation != generation {
                self.pending.retain(|_, pending| pending.target != id);
                self.events.retain(|event| event.target != Some(id));
                self.fast_pending.retain(|_, pending| pending.target != id);
                self.rpc.cancel(id);
                if self.main == Some((id, target.generation)) {
                    self.main = None;
                }
                target.generation = generation;
                target.since = mainline::eden_now();
                target.queried = target.since;
                target.fast = None;
                target.ordinary = None;
                target.sustain_lookup = false;
                target.has_value = false;
                target.usable_route = false;
                target.traversed = false;
                target.candidates.clear();
                target.publish = target.publish.take().map(|state| Publication::new(state.port));
            }
            target.lan_word = lan_word;
            target.class = class;
            if let Some(port) = publish {
                if target.publish.as_ref().is_some_and(|state| state.port != port) {
                    target.candidates.clear();
                    self.pending.retain(|_, pending| pending.target != id);
                    target.traversed = false;
                    self.rpc.cancel(id);
                    if port.is_some() && self.main == Some((id, generation)) {
                        self.main = None;
                    }
                    target.publish = None;
                }
                if !target.shared_reader() {
                    target.fast = None;
                    target.ordinary = None;
                    target.usable_route = false;
                }
                if target.publish.is_none() {
                    target.publish = Some(Publication::new(port));
                }
            }
            if target.publish.is_none() && target.fast.is_none() {
                target.fast = Some(FastLookup::new(mainline::eden_now()));
            }
            target.requested = true;
        } else {
            if self.targets.len() == MAX_TARGETS {
                return false;
            }
            let mut target = Target::new(id, generation, publish, lan_word, false);
            target.class = class;
            self.targets.push(target);
        }
        if foreground && publish == Some(None) {
            self.main = Some((id, generation));
        }
        true
    }

    fn main_index(&self) -> Option<usize> {
        self.main.and_then(|(id, generation)| self.targets.iter()
            .position(|target| target.id == id && target.generation == generation))
    }

    fn waiting_for_close_ack(&self) -> Option<usize> {
        self.main_index().filter(|&index| {
            self.targets[index].publish.as_ref().is_some_and(|publication| !publication.close_ack)
        })
    }

    fn optional_targets(&self, main_index: usize) -> Vec<Id> {
        // The callers register the peer's normal and symmetric IDs first.
        // The current LAN words can follow the peer traversals. A prior
        // invite's words remain auxiliary until the current one is published.
        let generation = self.targets[main_index].generation;
        let mut peer_lookups = usize::from(self.targets[main_index].shared_reader());
        self.targets.iter().enumerate().filter_map(|(index, target)| {
            if index == main_index { return None; }
            if target.outside { return Some(target.id); }
            if target.lan_word {
                return (target.generation != generation).then_some(target.id);
            }
            if !target.reads_peers() { return Some(target.id); }
            peer_lookups += 1;
            (peer_lookups > PEER_LOOKUP_COUNT).then_some(target.id)
        }).collect()
    }

    fn start_traversals(&mut self, now: Instant, paused: &[Id], main_first_pass: Option<Id>) {
        let mut peer_index = 0;
        let home = self.home.map(|(words, ..)| [words[1], words[2]]);
        let at_home = |id: Id| home.is_some_and(|words| words.contains(&id));
        for target in &mut self.targets {
            if !target.outside && target.reads_peers() {
                let index = peer_index;
                peer_index += usize::from(!target.lan_word);
                let foreground = !target.lan_word && index < PEER_LOOKUP_COUNT;
                if foreground || target.sustain_lookup {
                    let ordinary = target.ordinary.get_or_insert_with(|| OrdinaryLookup {
                        next_send: now,
                        foreground,
                        next_round: now + spread(LOOKUP_RECOVERY, target.id) + Duration::from_secs(index.min(1) as u64),
                        waiting: VecDeque::new(),
                        ack_cursor: None,
                        fallback_cursor: None,
                    });
                    ordinary.foreground = foreground;
                } else {
                    target.ordinary = None;
                }
            }
            if paused.contains(&target.id) || (target.usable_route && target.publish.is_none()) {
                continue;
            }
            let initial = !target.traversed;
            let missing_publication = target.publish.as_ref().is_some_and(|publication| {
                let published = target.candidates.iter().any(|candidate|
                    candidate.ack.is_some_and(|ack| now.duration_since(ack) < TOKEN_AGE));
                // A repeated implied publication can also be a caller's search on the same ID.
                !published || (publication.port.is_none() && target.requested && !target.has_value)
            });
            let missing_lookup = if target.ordinary.is_some() {
                !target.usable_route && !target.candidates.iter().any(|node| node.lookup_ready(now))
            } else {
                !target.has_value
            };
            let missing = missing_publication || (target.reads_peers() && missing_lookup);
            // Outside readers take one bounded sample on explicit start.
            // Optional publications use the normal token refresh lifecycle.
            let recovery = (!target.outside || target.publish.is_some()) && missing
                && now.duration_since(target.queried) >= spread(if target.lan_word && target.publish.is_none()
                    && now.saturating_duration_since(target.since) >= LAN_EAGER { LAN_RECOVERY }
                    else if at_home(target.id) && now.saturating_duration_since(target.since) < HOME_RECOVERY_FOR { HOME_RECOVERY }
                    else { LOOKUP_RECOVERY }, target.id)
                && main_first_pass.is_none_or(|id| id == target.id);
            let refresh_publication = !missing && target.publish.is_some()
                && now.duration_since(target.queried) >= spread_early(PUBLICATION_REFRESH, target.id);
            // The network was away for a moment: who holds the record missed two questions and is asked no more, and
            // the other player's record is there too.
            let lost_holders = target.publish.is_some() && target.shared_reader()
                && now.duration_since(target.queried) >= LOST_HOLDERS
                && target.candidates.iter().any(|node| node.open_ack(now))
                && !target.candidates.iter().any(|node| node.open_ack(now) && node.lookup_ready(now))
                && target.candidates.iter().any(|node| node.lookup_ready(now));
            let requested_lookup = !target.outside && target.requested && target.publish.is_none()
                && target.ordinary.is_none() && target.has_value;
            if (initial || recovery || refresh_publication || lost_holders || requested_lookup || target.again)
                && self.rpc.get_peers(target.id)
            {
                target.again = false;
                target.requested = false;
                target.queried = now;
                target.traversed = true;
                if initial && !target.outside && target.reads_peers() {
                    target.fast = Some(FastLookup::new(now));
                }
            }
        }
    }

    pub fn set_usable_route(&mut self, id: Id, generation: u64, usable: bool) -> bool {
        let Some(target) = self.targets.iter_mut().find(|target| {
            target.id == id && target.generation == generation && target.reads_peers()
        }) else { return false; };
        target.usable_route = usable;
        if usable {
            if target.publish.is_none() {
                self.rpc.cancel(id);
            }
            if let Some(ordinary) = &mut target.ordinary {
                ordinary.waiting.clear();
            }
        }
        true
    }

    pub fn cancel(&mut self, generation: u64) {
        self.waiting.retain(|wanted| wanted.outside || wanted.generation != generation);
        if self.main.is_some_and(|(_, main_generation)| main_generation == generation) {
            self.main = None;
        }
        self.targets.retain(|target| {
            if target.generation == generation && !target.outside {
                self.rpc.cancel(target.id);
                false
            } else { true }
        });
        let targets = &self.targets;
        let keep = |id| targets.iter().any(|target| {
            target.outside && target.id == id && target.generation == generation
        });
        self.events.retain(|event| {
            event.generation != generation || event.target.is_none_or(keep)
        });
        self.pending.retain(|_, pending| pending.generation != generation || keep(pending.target));
        self.fast_pending.retain(|_, pending| pending.generation != generation);
    }

    pub fn lookup_finished(&self, id: Id, generation: u64) -> bool {
        self.targets.iter().any(|target| target.id == id && target.generation == generation
            && target.traversed && !self.rpc.has_traversal(id))
    }

    pub fn traversal_refusals(&self) -> u32 {
        self.rpc.traversal_refusals()
    }

    pub(crate) fn publication_steps(&self, id: Id, generation: u64) -> (bool, bool) {
        self.targets.iter().find(|t| t.id == id && t.generation == generation)
            .and_then(|t| t.publish.as_ref())
            .map_or((false, false), |p| (p.token_seen, p.announce_sent))
    }

    pub fn publication_stats(&self, id: Id, generation: u64) -> PublicationStats {
        let Some(target) = self.targets.iter().find(|target| target.id == id && target.generation == generation)
        else { return PublicationStats::default(); };
        let Some(publication) = &target.publish else { return PublicationStats::default(); };
        PublicationStats {
            acks: publication.acks,
            published: target.candidates.iter()
                .filter(|candidate| candidate.ack.is_some_and(|ack| mainline::eden_now().saturating_duration_since(ack) < TOKEN_AGE))
                .count() as u32,
        }
    }

    #[cfg(any(test, all(
        feature = "host-test-fixtures",
        debug_assertions,
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    )))]
    pub(crate) fn fixture_ack(&mut self, id: Id, generation: u64) {
        let target = self.targets.iter_mut().find(|target| target.id == id && target.generation == generation)
            .expect("registered fixture publication");
        let publication = target.publish.as_mut().expect("fixture publication");
        publication.acks = 1;
        publication.close_ack = true;
    }

    #[cfg(test)]
    pub(crate) fn fixture_shared_intents(&self, id: Id, generation: u64) -> Option<(bool, bool)> {
        self.targets.iter().find(|target| target.id == id && target.generation == generation)
            .map(|target| (target.shared_reader(), target.publish.is_some()))
    }

    pub fn publication_close_acked(&self, id: Id, generation: u64) -> bool {
        self.targets.iter().any(|target| {
            target.id == id
                && target.generation == generation
                && target.publish.as_ref().is_some_and(|publication| publication.close_ack)
        })
    }

    pub fn send_opening(&mut self, to: SocketAddrV4, data: &[u8], hops: u32) -> io::Result<()> {
        self.rpc.send_opening(to, data, hops)
    }

    pub fn can_send_short(&mut self, hops: u32) -> bool { self.rpc.can_send_short(hops) }

    pub fn send_aside(&mut self, to: SocketAddrV4, data: &[u8], hops: Option<u32>) -> io::Result<()> {
        self.rpc.send_aside(to, data, hops)
    }

    pub fn recv_aside(&mut self) -> io::Result<Option<(SocketAddrV4, Vec<u8>)>> { self.rpc.recv_aside() }

    pub fn close_aside(&mut self) { self.rpc.close_aside(); }

    pub fn send_raw(&mut self, to: SocketAddrV4, data: &[u8]) -> io::Result<()> {
        self.rpc.send_raw(to, data)
    }

    fn event(&mut self, mut event: Event) {
        if matches!(event.kind, ANNOUNCE_SENT | ANNOUNCE_ERROR) {
            // Keep the most recent advisory event of each kind.
            if let Some(old) = self.events.iter().position(|entry| entry.kind == event.kind) {
                self.events.remove(old);
            }
        }
        debug_assert!(self.events.len() < MAX_EVENTS);
        event.time_ms = mainline::eden_now().saturating_duration_since(self.created).as_millis().min(u128::from(u64::MAX)) as u64;
        self.sequence = self.sequence.saturating_add(1);
        event.sequence = self.sequence;
        self.events.push_back(event);
    }

    pub fn tick(&mut self) {
        self.fill_places();
        let raw_full = self.events.iter().filter(|entry| entry.kind == RAW).count() >= MAX_RAW_EVENTS;
        for _ in 0..RX_DATAGRAMS_PER_TICK {
            // Reserve room before reading: a consumed reply may not be repeated.
            // Publication also needs space for up to two coalesced advisory events.
            if raw_full || self.events.len() > MAX_EVENTS - ADVISORY_SLOTS - EVENTS_PER_DATAGRAM {
                break;
            }
            let (received, packet) = self.rpc.poll();
            match packet {
                Some(EdenPacket::Raw(address, bytes)) => {
                    self.event(Event { kind: RAW, address: Some(address), bytes, ..Event::default() });
                    break;
                }
                Some(EdenPacket::Reply(reply)) => self.reply(reply),
                None => {}
            }
            if !received { break; }
        }
        // A completed traversal can already be due for recovery. Observe
        // completion and ACK rank before start_traversals replaces it, even
        // when peer rechecks are scheduled ahead of auxiliary sends.
        self.update_publications();
        let preview = self.waiting_preview().map(|index| self.targets[index].id);
        let urgent = self.waiting_for_close_ack().is_some() || preview.is_some();
        if urgent {
            self.dispatch_publications();
        } else if self.prefer_peer_issuers {
            // A fast read would occupy this tuple until its reply or timeout.
            // Give an already-tokened shared write the available turn first.
            self.dispatch_publication_turn(true, false);
        }
        let waiting = self.waiting_for_close_ack();
        let mut paused = waiting.map_or_else(Vec::new, |index| self.optional_targets(index));
        let main = waiting.map(|index| self.targets[index].id);
        let main_first_pass = waiting.filter(|&index| self.targets[index].publish.as_ref()
            .is_some_and(|publication| !publication.traversal_completed)).map(|index| self.targets[index].id);
        let now = mainline::eden_now();
        let home = self.home_words(now);
        if let Some(words) = home {
            paused.extend(self.targets.iter().filter(|target| !words.contains(&target.id) && (target.publish.is_none() || target.lan_word)).map(|target| target.id));
            paused.retain(|id| !words.contains(id));
        } else if let Some((id, _)) = self.alone.filter(|(_, until)| now < *until) {
            paused.extend(self.targets.iter().map(|target| target.id).filter(|other| *other != id));
        }
        self.start_traversals(now, &paused, main_first_pass);
        // A cached preview can sit behind dozens of older first visits to
        // one IP. Give it the existing single overtake before rechecks.
        if let Some(id) = preview.filter(|_| waiting.is_none()) {
            self.rpc.advance_preview(id);
        }
        if let Some(words) = home {
            let others: Vec<_> = self.targets.iter().map(|target| target.id).filter(|id| !words.contains(id)).collect();
            self.lookup_more(now, &others, false);
        } else {
            self.lookup_more(now, &paused, main_first_pass.is_some());
            if main_first_pass.is_none() {
                self.maintain_peer_lookups(now, &paused);
            }
        }
        // After the close publication ACK, let due foreground rechecks use
        // their available wire slot before auxiliary announcements and visits.
        if !urgent {
            self.dispatch_publications();
        }
        let secondary = waiting.filter(|_| home.is_none()).map_or_else(Vec::new, |index| {
            let generation = self.targets[index].generation;
            self.targets.iter().filter(|target| target.lan_word && target.generation == generation)
                .map(|target| target.id).collect()
        });
        let outside: Vec<_> = self.targets.iter().filter(|target| target.outside)
            .map(|target| target.id).collect();
        for id in &outside {
            if !paused.contains(id) {
                paused.push(*id);
            }
        }
        let places = self.places_of_the_code();
        self.rpc.set_room_searches(places);
        self.rpc.advance_traversals(main, &paused, &secondary);
        if !urgent && !outside.is_empty() {
            self.dispatch_publication_turn(false, true);
            self.rpc.advance_outside_traversals(&outside);
        }
    }

    /// A host's searches for where to announce: the present and the next code, and the address at home, until each is
    /// announced. They may use the share of the minute that is kept for rooms.
    fn places_of_the_code(&self) -> Vec<Id> {
        if self.prefer_peer_issuers { return Vec::new(); }
        let next = self.waiting_preview().map(|index| self.targets[index].id);
        self.targets.iter().filter(|target| target.publish.as_ref().is_some_and(|publication| {
            Some(target.id) == next || if target.lan_word {
                target.class != CLASS_BACKGROUND && publication.port.is_some() && publication.spent < HOME_FIRST
            } else {
                self.main == Some((target.id, target.generation)) && !publication.close_ack
            }
        })).map(|target| target.id).collect()
    }

    // Spend at most one existing accelerated lookup credit per foreground
    // publication. Use actual responders from sibling searches, never peer values.
    fn recover_main_token(&mut self, now: Instant) -> bool {
        if self.fast_remaining == 0 || self.fast_window.len() >= FAST_QUERIES_PER_SECOND {
            return false;
        }
        let Some(index) = self.waiting_for_close_ack() else { return false; };
        let target = &self.targets[index];
        let Some(state) = &target.publish else { return false; };
        if state.token_seen || state.token_retried || !target.traversed
            || now.saturating_duration_since(target.queried) < Duration::from_secs(1)
            || now.saturating_duration_since(target.queried) >= LOOKUP_RECOVERY
        {
            return false;
        }
        let id = target.id;
        let mut close = self.targets.iter()
            .filter(|t| t.id != id && t.generation == target.generation
                && t.publish.is_none() && !t.lan_word && !t.outside)
            .flat_map(|t| t.ranked(now).map(|(_, node)| node))
            .filter(|node| node.lookup_ready(now))
            .map(|node| (distance(id, node.id), node.address))
            .collect::<Vec<_>>();
        close.sort_unstable();
        let alternatives = close.into_iter().take(REPLICAS).map(|(_, address)| address).collect::<Vec<_>>();
        if !self.rpc.retry_token(id, &alternatives, now) { return false; }
        self.fast_window.push_back(mainline::eden_now());
        self.fast_remaining -= 1;
        self.targets[index].publish.as_mut().expect("main publication").token_retried = true;
        true
    }

    fn shared_host_publication(&self) -> Option<(Id, u64)> {
        if self.prefer_peer_issuers { None } else { self.main }
    }

    fn lookup_more(&mut self, now: Instant, paused: &[Id], main_first_pass: bool) -> usize {
        while self.fast_window.front().is_some_and(|sent_at| now.duration_since(*sent_at) >= Duration::from_secs(1)) {
            self.fast_window.pop_front();
        }
        let host_publication = self.shared_host_publication();
        let targets = &mut self.targets;
        self.fast_pending.retain(|_, pending| {
            if pending.expires > now { return true; }
            if let Some(node) = targets.iter_mut()
                .find(|target| target.id == pending.target && target.generation == pending.generation)
                .and_then(|target| target.lookup_node(pending.address, pending.issuer))
            {
                node.lookup_misses = node.lookup_misses.saturating_add(1);
            }
            false
        });

        if main_first_pass && self.recover_main_token(now) {
            return 1;
        }
        if main_first_pass {
            return 0;
        }
        let mut fast_slots = MAX_FAST_LOOKUPS;
        let mut sent = 0;
        for target in &mut self.targets {
            if paused.contains(&target.id) { continue; }
            let prioritize_acks = host_publication == Some((target.id, target.generation))
                && target.shared_reader();
            let satisfied = target.usable_route || (target.ordinary.is_none() && target.has_value);
            if let Some(fast) = &mut target.fast {
                let accelerated = !satisfied && fast_slots > 0 && self.fast_remaining > 0 && fast.active(now);
                if accelerated {
                    fast_slots -= 1;
                    let native_round = now >= fast.next_round;
                    let mut pacing = target.ordinary.as_mut()
                        .filter(|ordinary| prioritize_acks && ordinary.foreground);
                    let paced_ack_due = fast.paced_acks.len() < REPLICAS - 1
                        && pacing.as_ref().is_some_and(|ordinary| now >= ordinary.next_send);
                    if !native_round && !paced_ack_due { continue; }

                    let acknowledged = ready_responders(&target.candidates,
                        pacing.as_ref().and_then(|ordinary| ordinary.ack_cursor), now)
                        .filter(|candidate| prioritize_acks && candidate.open_ack(now)
                            && !fast.paced_acks.contains(&candidate.id));
                    let closest = if native_round {
                        // Leave at least one slot for a non-ACK responder. Reads
                        // already paced out of this burst reduce its remainder.
                        let slots = REPLICAS - fast.paced_acks.len();
                        let other = ready_responders(&target.candidates, None, now)
                            .filter(|candidate| !(prioritize_acks && candidate.open_ack(now)
                                || fast.paced_acks.contains(&candidate.id)));
                        let ack_slots = slots - usize::from(other.clone().next().is_some());
                        acknowledged.clone().take(ack_slots).chain(other)
                            .chain(acknowledged.skip(ack_slots)).take(slots)
                            .map(|candidate| (candidate.address, candidate.id, candidate.open_ack(now)))
                            .collect::<Vec<_>>()
                    } else {
                        acknowledged.map(|candidate| (candidate.address, candidate.id, true)).collect()
                    };
                    if closest.is_empty() {
                        // If the only live issuers already received their slice of this
                        // burst, advance normally instead of retrying them every tick.
                        if native_round && !fast.paced_acks.is_empty() {
                            fast.advance(now);
                        }
                        continue;
                    }

                    let before = sent;
                    let mut retry_at = None;
                    for (address, issuer, acknowledged) in closest {
                        if self.fast_remaining == 0 || self.fast_window.len() >= FAST_QUERIES_PER_SECOND {
                            break;
                        }
                        match self.rpc.fast_get_peers(address, target.id) {
                            Ok(transaction) => {
                                let sent_at = mainline::eden_now();
                                self.fast_window.push_back(sent_at);
                                self.fast_remaining -= 1;
                                sent += 1;
                                self.fast_pending.insert(transaction, FastPending {
                                    target: target.id, generation: target.generation, address, issuer,
                                    expires: sent_at + TIMEOUT,
                                });
                                if let Some(ordinary) = pacing.as_deref_mut().filter(|_| acknowledged) {
                                    ordinary.next_send = now + LOOKUP_RECOVERY / REPLICAS as u32;
                                    ordinary.ack_cursor = Some(issuer);
                                    ordinary.waiting.retain(|node| *node != (address, issuer));
                                }
                                if !native_round {
                                    fast.paced_acks.push(issuer);
                                    break;
                                }
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                if native_round {
                                    let blocked_at = mainline::eden_now();
                                    let ready = self.rpc.rate_ready_at(address, blocked_at)
                                        .unwrap_or(blocked_at + Duration::from_millis(25));
                                    retry_at = Some(retry_at.map_or(ready, |old: Instant| old.min(ready)));
                                }
                            }
                            Err(_) => {
                                if let Some(candidate) = target.candidates.iter_mut()
                                    .find(|candidate| candidate.address == address && candidate.id == issuer)
                                {
                                    candidate.lookup_misses = FAST_LOOKUP_MISSES;
                                }
                                self.deferred = self.deferred.saturating_add(1);
                            }
                        }
                    }
                    if native_round {
                        if sent == before {
                            // Preserve this round on a transient send refusal.
                            fast.next_round = retry_at.unwrap_or_else(|| {
                                mainline::eden_now() + Duration::from_millis(175)
                            });
                        } else {
                            fast.advance(mainline::eden_now());
                        }
                    }
                }
            }
        }
        sent
    }

    fn maintain_peer_lookups(&mut self, now: Instant, paused: &[Id]) -> usize {
        let second = Duration::from_secs(1);
        while self.ordinary_window.front().is_some_and(|sent| now.duration_since(*sent) >= second) {
            self.ordinary_window.pop_front();
        }
        let mut sent = 0;
        // A live grace or adjacent epoch can keep one ranked responder moving.
        // It shares one slot in the existing aggregate window.
        if self.last_auxiliary_send.is_none_or(|last| now.duration_since(last) >= second) {
            let count = self.targets.len();
            for offset in 0..count {
                let index = (self.auxiliary_cursor + offset) % count;
                let target = &self.targets[index];
                if target.usable_route || paused.contains(&target.id)
                    || target.ordinary.as_ref().is_none_or(|ordinary| ordinary.foreground)
                {
                    continue;
                }
                if self.send_ordinary(index, now, 1) != 0 {
                    self.auxiliary_cursor = (index + 1) % count;
                    self.last_auxiliary_send = Some(now);
                    sent += 1;
                    break;
                }
            }
        }
        for index in 0..self.targets.len() {
            let target = &self.targets[index];
            if target.usable_route || paused.contains(&target.id)
                || target.ordinary.as_ref().is_none_or(|ordinary| !ordinary.foreground)
            {
                continue;
            }
            sent += self.send_ordinary(index, now, REPLICAS);
        }
        sent
    }

    fn send_ordinary(&mut self, index: usize, now: Instant, limit: usize) -> usize {
        if self.ordinary_window.len() >= ORDINARY_QUERIES_PER_SECOND {
            return 0;
        }
        let host_publication = self.shared_host_publication();
        let eager = now.saturating_duration_since(self.eager_since) < HOST_EAGER;
        let target = &mut self.targets[index];
        let prioritize_acks = host_publication == Some((target.id, target.generation))
            && target.shared_reader();
        let Some(ordinary) = &mut target.ordinary else { return 0; };
        // Spread each existing eight-node round over its two-second
        // interval. A guest arriving just after one query can now reach
        // another overlapping issuer without waiting for the next burst.
        if ordinary.foreground && now < ordinary.next_send {
            return 0;
        }
        let around = if prioritize_acks { host_round(target.id, eager) } else { LOOKUP_RECOVERY };
        let round_due = now >= ordinary.next_round
            && (!ordinary.foreground || prioritize_acks || self.last_ordinary_round.is_none_or(
                |last| now.duration_since(last) >= Duration::from_secs(1)
            ))
            && !(self.fast_remaining > 0 && target.fast.as_ref().is_some_and(|fast| fast.active(now)));
        if round_due {
            let queued = ordinary.waiting.len();
            if prioritize_acks && ordinary.foreground {
                // Keep one slot for a live responder outside the write set so
                // continuous publication ACKs cannot suppress that route.
                let fallback = ready_responders(&target.candidates, ordinary.fallback_cursor, now)
                    .find(|candidate| !candidate.open_ack(now));
                let fallback_owed = fallback.is_some_and(|candidate|
                    !ordinary.waiting.contains(&(candidate.address, candidate.id)));
                let ack_slots = REPLICAS - usize::from(fallback_owed);
                let acknowledged = ready_responders(&target.candidates, ordinary.ack_cursor, now)
                    .filter(|candidate| candidate.open_ack(now));
                for candidate in acknowledged {
                    if ordinary.waiting.len() >= ack_slots { break; }
                    let node = (candidate.address, candidate.id);
                    if !ordinary.waiting.contains(&node) {
                        ordinary.waiting.push_back(node);
                        ordinary.ack_cursor = Some(candidate.id);
                    }
                }
                if let Some(candidate) = fallback.filter(|_| fallback_owed && ordinary.waiting.len() < REPLICAS) {
                    ordinary.waiting.push_back((candidate.address, candidate.id));
                    ordinary.fallback_cursor = Some(candidate.id);
                }
            }
            merge_due_responders(&mut ordinary.waiting, target.candidates.iter()
                .filter(|node| node.lookup_ready(now))
                .map(|node| (node.address, node.id)));
            if ordinary.waiting.len() > queued {
                if ordinary.foreground && !prioritize_acks {
                    self.last_ordinary_round = Some(now);
                }
                ordinary.next_round = now + around;
            }
        }
        let mut sent = 0;
        for _ in 0..ordinary.waiting.len() {
            if sent >= limit || self.ordinary_window.len() >= ORDINARY_QUERIES_PER_SECOND {
                break;
            }
            let (address, issuer) = ordinary.waiting.pop_front().expect("one entry per iteration");
            let Some(node) = target.candidates.iter_mut()
                .find(|node| node.address == address && node.id == issuer && node.lookup_ready(now))
            else { continue; };
            match self.rpc.fast_get_peers(address, target.id) {
                Ok(transaction) => {
                    let sent_at = mainline::eden_now();
                    self.ordinary_window.push_back(sent_at.max(now));
                    self.fast_pending.insert(transaction, FastPending {
                        target: target.id, generation: target.generation, address, issuer,
                        expires: sent_at + TIMEOUT,
                    });
                    sent += 1;
                    if ordinary.foreground {
                        ordinary.next_send = now + around / REPLICAS as u32;
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    ordinary.waiting.push_back((address, issuer));
                }
                Err(_) => {
                    node.lookup_misses = FAST_LOOKUP_MISSES;
                    self.deferred = self.deferred.saturating_add(1);
                }
            }
        }
        sent
    }

    fn reply(&mut self, reply: EdenReply) {
        let now = mainline::eden_now();
        if let Some(pending) = self.fast_pending.remove(&reply.transaction) {
            let Some(node) = self.targets.iter_mut()
                .find(|target| target.id == pending.target && target.generation == pending.generation)
                .and_then(|target| target.lookup_node(pending.address, pending.issuer)) else { return; };
            if reply.from != pending.address || reply.target != Some(pending.target) ||
                reply.author != Some(pending.issuer) || reply.error || !reply.peer_response
            {
                node.lookup_misses = FAST_LOOKUP_MISSES;
                return;
            }
            node.lookup_misses = 0;
            node.responded_at = now;
        }
        if let Some(issuer) = reply.author {
            if let Some(observed) = reply.observed.filter(|address| public(*address)) {
                self.event(Event { kind: OBSERVED, issuer: Some(issuer), address: Some(reply.from),
                    observed: Some(observed), transaction: reply.transaction, ..Event::default() });
            }
        }
        if let Some(pending) = self.pending.remove(&reply.transaction) {
            if pending.address != reply.from || pending.expires < now { return; }
            let correct = reply.author == Some(pending.issuer);
            let Some(target) = self.targets.iter_mut()
                .find(|target| target.id == pending.target && target.generation == pending.generation)
            else { return; };

            if !pending.refresh && reply.acknowledgement && correct {
                if let Some(publication) = &mut target.publish {
                    publication.acks = publication.acks.saturating_add(1);
                }
                let public_port = self.public_port;
                if let Some(candidate) = target.candidates.iter_mut().find(|c| c.address == pending.address && c.id == pending.issuer)
                    // Sent before the port was known: the node holds another one. Say it again.
                    .filter(|c| pending.port.is_some_and(|port| public_port.is_none_or(|now| now == port))
                        || pending.port.is_none() && (public_port.is_none() || c.reported == public_port))
                {
                    candidate.ack = Some(now);
                    candidate.attempts = 0;
                    candidate.cooldown = None;
                    candidate.reacquired = false;
                }
                if !target.outside {
                    self.event(Event { kind: ANNOUNCE_ACK, generation: pending.generation,
                        target: Some(pending.target), issuer: Some(pending.issuer), address: Some(reply.from),
                        transaction: reply.transaction, ..Event::default() });
                }
                return;
            }
            if !pending.refresh && reply.error {
                if let Some(candidate) = target.candidates.iter_mut().find(|c| c.address == pending.address && c.id == pending.issuer) {
                    candidate.token.clear();
                }
                if !target.outside {
                    self.event(Event { kind: ANNOUNCE_ERROR, generation: pending.generation,
                        target: Some(pending.target), issuer: Some(pending.issuer), address: Some(reply.from),
                        transaction: reply.transaction, ..Event::default() });
                }
                return;
            }
            if !pending.refresh || !correct { return; }
        }
        let (Some(id), Some(issuer)) = (reply.target, reply.author) else { return; };
        if !reply.peer_response { return; }
        let Some(index) = self.targets.iter().position(|t| t.id == id && t.since <= reply.sent_at) else { return; };
        let (bound, own_mapping) = (self.rpc.local_addr(), self.own_mapping());
        let target = &mut self.targets[index];
        if !reply.traversal && !target.candidates.iter().any(|c| c.address == reply.from && c.id == issuer) {
            return;
        }
        let generation = target.generation;
        let reported = reply.observed.filter(|address| public(*address)).map(|address| address.port());
        let new_token = EdenRpc::eligible_issuer(issuer, reply.from)
            && target.record(reply.from, issuer, reply.token, now, reply.traversal);
        if let (Some(port), Some(candidate)) = (reported, target.lookup_node(reply.from, issuer)) {
            candidate.reported = Some(port);
        }
        if self.prefer_peer_issuers && new_token && target.shared_reader() {
            if let Some(candidate) = target.lookup_node(reply.from, issuer) {
                let peer_bearing = reply.values.iter().copied().any(|value|
                    value != bound && Some(value) != reply.observed && Some(value) != own_mapping
                    && (public(value) || (bound.ip().is_loopback() && value.ip().is_loopback()))
                );
                candidate.peer_token = peer_bearing.then(|| candidate.peer_token.unwrap_or(now));
            }
        }
        if new_token && target.candidates.iter().any(|c| c.address == reply.from && c.has_token(now)) {
            if let Some(publication) = &mut target.publish {
                publication.token_seen = true;
            }
        }
        let outside = target.outside;
        if !reply.values.is_empty() && (!outside || target.reads_peers()) {
            self.event(Event { kind: PEERS, generation, target: Some(id),
                issuer: Some(issuer), address: Some(reply.from), transaction: reply.transaction,
                observed: reply.observed,
                values: reply.values, ..Event::default() });
            self.targets[index].has_value = true;
        }
        if new_token && !outside {
            self.event(Event { kind: TOKEN, generation, target: Some(id), issuer: Some(issuer),
                address: Some(reply.from), transaction: reply.transaction, ..Event::default() });
        }
    }

    #[cfg(test)]
    fn publish(&mut self) {
        self.update_publications();
        self.dispatch_publications();
    }

    fn update_publications(&mut self) {
        let now = mainline::eden_now();
        for target in self.targets.iter_mut().filter(|target| target.publish.is_some()) {
            let rank_ready = target.ranked(now).filter(|(_, candidate)| candidate.has_token(now))
                .nth(REPLICAS - 1).is_some_and(|(_, candidate)| {
                    !self.rpc.traversal_settle_blocked(target.id, candidate.id)
                });
            // ranked() is sorted by full XOR distance, with unique IDs.
            let mut nearer = [target.id; REPLICAS];
            let close_ack = !target.publish.as_ref().is_some_and(|p| p.close_ack)
                && target.ranked(now).enumerate().any(|(rank, (_, candidate))| {
                    nearer[rank] = candidate.id;
                    candidate.ack.is_some_and(|ack| now.duration_since(ack) < TOKEN_AGE)
                        && self.rpc.traversal_referrals(target.id).is_none_or(|ids| {
                            known_close(ids, target.id, candidate.id, &nearer[..rank])
                        })
                });
            let complete = target.traversed && !self.rpc.has_traversal(target.id);
            if let Some(publication) = &mut target.publish {
                publication.traversal_completed |= complete;
                publication.rank_ready = rank_ready;
                publication.close_ack |= close_ack;
            }
        }
    }

    fn dispatch_publications(&mut self) {
        self.dispatch_publication_turn(false, false);
    }

    pub(crate) fn set_publication_enabled(&mut self, enabled: bool) {
        if enabled && !self.publication_enabled { self.eager_since = mainline::eden_now(); }
        self.publication_enabled = enabled;
    }

    fn dispatch_publication_turn(&mut self, ready_peer_writes_only: bool, outside: bool) {
        if !self.publication_enabled && !outside {
            return;
        }
        let now = mainline::eden_now();
        self.credit = (self.credit + now.duration_since(self.last_credit)).min(CAPACITY);
        self.last_credit = now;
        self.pending.retain(|_, p| p.expires > now);
        let main = self.main_index();
        // Once the displayed main is acknowledged, the next invite has a
        // deadline. Don't spend its reserve on LAN words, the neighbouring
        // hour or extra replicas of the already published invite.
        let preview = self.waiting_preview();
        let first = self.waiting_for_close_ack();
        let reserve = if first.is_some() {
            Duration::ZERO
        } else if preview.is_some() {
            // After the display boundary the retiring public routes still need
            // renewal. Let them spend only a surplus turn at full credit if
            // the preview has no sendable work. Never issue extra credit.
            if main.is_none() { CAPACITY - CREDIT } else { CAPACITY }
        } else {
            self.preview_reserve
        };
        let mut paced = Vec::new();
        while self.pending.len() < MAX_INFLIGHT && self.credit >= CREDIT {
            if outside && (self.credit < SETTLED_PUBLISH_RESERVE + CREDIT
                    || self.pending.len() >= MAX_INFLIGHT - usize::from(EARLY_PUBLISH_CREDITS))
            {
                return;
            }
            let mut best = None;
            for (target_index, target) in self.targets.iter().enumerate() {
                if target.outside != outside { continue; }
                let Some(publication) = &target.publish else { continue; };
                if preview != Some(target_index) && self.credit < reserve + CREDIT {
                    continue;
                }
                // The present code's address at home, its first nodes: renewals alone can use up every credit, and the
                // other copies of the code's key take eight. Around the full hour a code has it under two hours.
                let home = target.lan_word && publication.port.is_some() && publication.spent < HOME_FIRST
                    && target.class != CLASS_BACKGROUND;
                let first_home = home && publication.spent == 0
                    && main.is_some_and(|index| self.targets[index].publish.as_ref().is_some_and(|main| main.close_ack));
                if let Some(main_index) = main.filter(|index| *index != target_index) {
                    let main_target = &self.targets[main_index];
                    // Replies arrive in waves. Keep unsent early main credits for
                    // closer tokens that may arrive on the very next poll.
                    let early = main_target.publish.as_ref()
                        .filter(|p| !p.settled())
                        .map_or(0, |p| EARLY_PUBLISH_CREDITS.saturating_sub(p.early_spent));
                    let main_reserve = SETTLED_PUBLISH_RESERVE + CREDIT * u32::from(early);
                    if main_target.publish.as_ref().is_some_and(|main| !main.close_ack)
                        && !(target.lan_word
                            && target.generation == main_target.generation
                            && publication.spent == 0
                            && preview.is_none()
                            && self.pending.len() < MAX_INFLIGHT - 1
                            && self.credit >= main_reserve.max(self.preview_reserve) + CREDIT)
                    {
                        continue;
                    }
                    // Keep credit for ranked main replicas whose send is still queued.
                    let owed = main_target.ranked(now).filter(|(_, candidate)| {
                        candidate.token_at.is_some() && candidate.ack.is_none()
                            && !self.pending.values().any(|request| {
                                !request.refresh && request.target == main_target.id
                                    && request.address == candidate.address
                            })
                    }).count();
                    if preview != Some(target_index) && !first_home && self.credit < CREDIT * (owed as u32 + 1) {
                        continue;
                    }
                }
                let guest_target = self.prefer_peer_issuers
                    && self.main == Some((target.id, target.generation)) && target.shared_reader();
                // Ruling 1405: a knock announce's first replica goes out as soon as a token allows it.
                let beside = publication.spent == 0 && self.beside.contains(&(target.id, target.generation));
                // A joiner looks for a word of the address at home at the nodes closest to it: two early, the others when
                // those are known.
                if target.lan_word && !publication.settled() && publication.spent >= 2 { continue; }
                let early_limit = !beside && !publication.settled() && (publication.early_spent >= EARLY_PUBLISH_CREDITS
                    || self.credit < SETTLED_PUBLISH_RESERVE + CREDIT);
                if !guest_target && (early_limit || ready_peer_writes_only) {
                    continue;
                }
                for (rank, (index, c)) in target.live_ranked(now).enumerate() {
                    if rank >= REPLICAS && !guest_target { break; }
                    if c.cooldown.is_some_and(|t| t > now) || paced.contains(&(target.id, c.address)) { continue; }
                    let sent_once = guest_target && publication.sent_once.contains(&(c.address, c.id));
                    if sent_once && !c.written {
                        // Re-inserting a responder cannot reset its initial write.
                        continue;
                    }
                    // A matched same-key peer-bearing token identifies a useful
                    // destination even while closer traversal referrals are silent.
                    let direct_since = c.peer_token.filter(|_| guest_target && c.has_token(now)
                        && c.ack.is_none() && !c.reacquired
                        && publication.sent_once.len() < MAX_CANDIDATES && !sent_once);
                    // After a full direct wave leave one credit and the next
                    // selection to ordinary placement whenever rank permits.
                    let yield_ranked = direct_since.is_some() && publication.direct_streak >= REPLICAS;
                    if ready_peer_writes_only && (direct_since.is_none() || yield_ranked) {
                        continue;
                    }
                    if yield_ranked && self.credit < CREDIT * 2 { continue; }
                    if direct_since.is_none() {
                        if early_limit || rank >= REPLICAS { continue; }
                        if !publication.settled() && publication.early_spent >= EARLY_PUBLISH_CREDITS / 2
                            && self.rpc.traversal_referrals(target.id).is_some_and(|ids| {
                                outside_replicas(ids, target.id, c.id, &[])
                            })
                        {
                            continue;
                        }
                    }
                    let Some(token_at) = c.token_at else { continue; };
                    let due = c.ack.is_some_and(|t| now.duration_since(t) >= TOKEN_AGE);
                    let pending = self.pending.values().any(|p| p.target == target.id && p.address == c.address);
                    let refresh = c.token.is_empty() || now.duration_since(token_at) >= TOKEN_AGE;
                    if refresh && c.reacquired { continue; }
                    if pending || (c.ack.is_some() && !due) { continue; }
                    let priority = if c.attempts != 0 { 2 } else if due || home { 0 } else { 1 };
                    if priority == 2 && self.credit < RETRY_RESERVE + CREDIT { continue; }
                    // A complete LAN hint needs all three words. Share equal-
                    // priority sends among auxiliaries before repeating any one
                    // of them. Pending sends count too, even before their ACKs.
                    let prefer = self.prefer_peer_issuers && c.peer_token.is_some() && !refresh;
                    let base = (!first_home && main.or(preview).is_some_and(|index| index != target_index),
                        priority, publication.spent);
                    let placement = if yield_ranked { 2 } else { u8::from(direct_since.is_none()) };
                    let priority = (placement, direct_since, base, !prefer);
                    if best.is_none_or(|(old, _, _, _, _)| priority < old) {
                        best = Some((priority, target_index, index, rank + 1, refresh));
                    }
                }
            }
            let Some((priority, target_index, index, rank, refresh)) = best else { return; };
            let directed = priority.1.is_some();
            let target = &mut self.targets[target_index];
            let Some(publication) = &mut target.publish else { return; };
            let c = &mut target.candidates[index];
            let address = c.address;
            let issuer = c.id;
            let id = target.id;
            let generation = target.generation;
            let port = publication.port.or(self.public_port);
            let result = if refresh {
                self.rpc.direct_get_peers(address, id)
            } else {
                self.rpc.announce(address, id, port, c.token.clone().into_boxed_slice())
            };
            if result.as_ref().is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock) {
                paced.push((id, address));
                self.deferred = self.deferred.saturating_add(1);
                continue;
            }
            if refresh {
                c.reacquired = true;
            } else {
                if c.cooldown.is_some_and(|t| t <= now) {
                    c.attempts = 0;
                    c.cooldown = None;
                }
                c.attempts += 1;
                if c.attempts >= 2 { c.cooldown = Some(now + RETRY_AFTER); }
            }
            match result {
                Ok(transaction) => {
                    publication.spent = publication.spent.saturating_add(1);
                    if target.lan_word && !refresh && self.home_credit != 0 {
                        self.home_credit -= 1;
                    } else {
                        self.credit -= CREDIT;
                    }
                    if !publication.settled() {
                        publication.early_spent = publication.early_spent.saturating_add(1);
                    }
                    if !refresh && self.prefer_peer_issuers && self.main == Some((id, generation)) {
                        c.written = true;
                        if publication.sent_once.len() < MAX_CANDIDATES
                            && !publication.sent_once.contains(&(address, issuer))
                        {
                            publication.sent_once.push((address, issuer));
                        }
                        publication.direct_streak = if directed {
                            publication.direct_streak.saturating_add(1)
                        } else {
                            0
                        };
                    }
                    self.pending.insert(transaction, Pending {
                        target: id, generation, address, issuer, expires: now + TIMEOUT, refresh, port,
                    });
                    if !refresh {
                        publication.announce_sent = true;
                        if !outside {
                            self.event(Event { kind: ANNOUNCE_SENT, generation, target: Some(id), issuer: Some(issuer),
                                address: Some(address), transaction, detail: rank as u32, ..Event::default() });
                        }
                    }
                }
                Err(_) => {
                    paced.push((id, address));
                    self.deferred = self.deferred.saturating_add(1);
                    if !outside {
                        self.event(Event { kind: ANNOUNCE_ERROR, generation, target: Some(id), issuer: Some(issuer),
                            address: Some(address), ..Event::default() });
                    }
                }
            }
        }
    }
}

// The two secure-first partitions can repeat an ID at different
// endpoints. Count distinct IDs with bounded stack space, even if the
// referral list is long. Callers supply only a prefix of ranked().
fn full_set(ids: impl Iterator<Item = Id>, prefix: &[Id]) -> bool {
    let mut seen = [None; REPLICAS];
    let mut used = 0;
    for id in prefix.iter().copied().chain(ids) {
        if !seen[..used].contains(&Some(id)) {
            seen[used] = Some(id);
            used += 1;
            if used == REPLICAS {
                return true;
            }
        }
    }
    false
}

fn outside_replicas(
    ids: impl Iterator<Item = Id>, target: Id, issuer: Id, nearer: &[Id],
) -> bool {
    let distance = issuer.xor(&target);
    full_set(ids.filter(|id| id.xor(&target) < distance), nearer)
}

fn known_close(
    ids: impl Iterator<Item = Id> + Clone, target: Id, issuer: Id, nearer: &[Id],
) -> bool {
    // Preserve Mainline's existing qualification for listed responders.
    // An omitted responder needs a full comparison set and fewer than
    // eight distinct closer IDs across both sources.
    if let Some(rank) = ids.clone().position(|id| id == issuer) {
        return rank < REPLICAS;
    }
    full_set(ids.clone(), &[]) && !outside_replicas(ids, target, issuer, nearer)
}

/// How long a host takes once around the nodes that hold its record. A share of up to a quarter more comes from the key
/// (a hash), so that hosts which started together do not go on asking together.
fn host_round(key: Id, eager: bool) -> Duration {
    spread(if eager { HOST_LOOKUP } else { LOOKUP_RECOVERY }, key)
}

fn spread(interval: Duration, key: Id) -> Duration {
    interval + interval * u32::from(key.as_bytes()[0]) / 1_024
}

/// The same for what must not come late: up to an eighth earlier.
fn spread_early(interval: Duration, key: Id) -> Duration {
    interval - interval * u32::from(key.as_bytes()[0]) / 2_048
}

fn merge_due_responders<T: Copy + Eq>(
    waiting: &mut VecDeque<T>,
    due: impl Iterator<Item = T>,
) {
    for pair in due.take(REPLICAS) {
        if waiting.len() == REPLICAS {
            break;
        }
        if !waiting.contains(&pair) {
            waiting.push_back(pair);
        }
    }
}

fn ready_responders(candidates: &[Candidate], after: Option<Id>, now: Instant)
    -> impl Iterator<Item = &Candidate> + Clone
{
    let start = after.and_then(|id| candidates.iter().position(|node| node.id == id))
        .map_or(0, |index| index + 1);
    candidates[start..].iter().chain(&candidates[..start])
        .filter(move |candidate| candidate.lookup_ready(now))
}

impl Candidate {
    fn open_ack(&self, now: Instant) -> bool {
        self.ack.is_some_and(|ack| now.duration_since(ack) < TOKEN_AGE)
    }

    fn lookup_ready(&self, now: Instant) -> bool {
        self.recent(now) && self.lookup_misses < FAST_LOOKUP_MISSES
    }

    fn recent(&self, now: Instant) -> bool {
        now.duration_since(self.responded_at) < TOKEN_AGE
    }

    fn has_token(&self, now: Instant) -> bool {
        !self.token.is_empty() && self.token_at.is_some_and(|at| now.duration_since(at) < TOKEN_AGE)
    }
}

impl Target {
    fn new(id: Id, generation: u64, publish: Option<Option<u16>>, lan_word: bool, outside: bool) -> Self {
        let now = mainline::eden_now();
        Self {
            id, generation, since: now, queried: now,
            fast: (publish.is_none() && !outside).then(|| FastLookup::new(now)), ordinary: None,
            sustain_lookup: false, lan_word, outside, has_value: false, usable_route: false,
            requested: true, again: false, traversed: false, publish: publish.map(Publication::new),
            candidates: Vec::new(),
            class: if outside { CLASS_ADMISSION } else { CLASS_ROOM },
            fair: false,
        }
    }

    fn shared_reader(&self) -> bool {
        self.sustain_lookup && !self.lan_word
    }

    fn reads_peers(&self) -> bool {
        self.publish.is_none() || self.shared_reader()
    }

    fn lookup_node(&mut self, address: SocketAddrV4, issuer: Id) -> Option<&mut Candidate> {
        self.candidates.iter_mut().find(|node| node.address == address && node.id == issuer)
    }

    fn live_ranked(&self, now: Instant) -> impl Iterator<Item = (usize, &Candidate)> {
        self.candidates.iter().enumerate().filter(move |(_, candidate)| candidate.recent(now))
    }

    fn ranked(&self, now: Instant) -> impl Iterator<Item = (usize, &Candidate)> {
        self.live_ranked(now).take(REPLICAS)
    }

    fn record(&mut self, address: SocketAddrV4, id: Id, token: Option<Vec<u8>>,
              now: Instant, traversal: bool) -> bool {
        if let Some(node) = self.candidates.iter_mut().find(|node| node.address == address) {
            if node.id != id { return false; }
            if traversal {
                node.responded_at = now;
                node.lookup_misses = 0;
            }
            let Some(token) = token else { return false; };
            node.token = token;
            node.token_at = Some(now);
            if node.cooldown.is_some_and(|time| time <= now) {
                node.attempts = 0;
                node.cooldown = None;
                node.reacquired = false;
            }
            return true;
        }
        if !traversal || self.candidates.iter().any(|node| node.id == id) { return false; }
        if self.candidates.len() == MAX_CANDIDATES {
            if let Some(index) = self.candidates.iter().rposition(|node|
                now.duration_since(node.responded_at) >= TOKEN_AGE)
            {
                self.candidates.remove(index);
            }
        }
        let position = self.candidates.partition_point(|other| distance(self.id, other.id) <= distance(self.id, id));
        if position >= MAX_CANDIDATES { return false; }
        if self.candidates.len() == MAX_CANDIDATES { self.candidates.pop(); }
        let token_at = token.as_ref().map(|_| now);
        self.candidates.insert(position, Candidate {
            address, id, token: token.unwrap_or_default(), token_at, responded_at: now,
            ack: None, attempts: 0, reacquired: false, cooldown: None, lookup_misses: 0,
            peer_token: None,
            written: false,
            reported: None,
        });
        token_at.is_some()
    }
}

fn distance(target: Id, id: Id) -> [u8; 20] {
    std::array::from_fn(|i| target.as_bytes()[i] ^ id.as_bytes()[i])
}

fn allowed_seed(address: SocketAddrV4, lan: bool) -> bool {
    public(address) || (lan && address.port() != 0 && address.ip().is_loopback())
}

pub(crate) fn public(address: SocketAddrV4) -> bool {
    let ip = address.ip();
    let [first, second, third, _] = ip.octets();
    address.port() != 0 && first != 0 && first < 224 &&
        !ip.is_private() && !ip.is_loopback() && !ip.is_link_local() &&
        !ip.is_broadcast() && !ip.is_documentation() && !ip.is_unspecified() &&
        !(first == 100 && (64..128).contains(&second)) &&
        !(first == 192 && second == 0 && third == 0) &&
        !(first == 198 && matches!(second, 18 | 19))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::{Arc, Mutex};

    #[test]
    fn contact_scope_excludes_benchmark_and_protocol_assignment_ranges() {
        for prefix in [[192, 0, 0], [198, 18, 0], [198, 19, 255]] {
            for last in [0, 1, 2, 255] {
                let [a, b, c] = prefix;
                assert!(!public(SocketAddrV4::new(Ipv4Addr::new(a, b, c, last), 1)));
            }
        }
    }

    type DatagramQueue = Arc<Mutex<VecDeque<(SocketAddrV4, Vec<u8>)>>>;

    #[derive(Debug)]
    struct BufferedSocket(DatagramQueue);

    impl mainline::DatagramSocket for BufferedSocket {
        fn local_addr(&self) -> io::Result<SocketAddrV4> {
            Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1))
        }

        fn send_to(&mut self, _: &[u8], _: SocketAddrV4) -> io::Result<()> {
            Ok(())
        }

        fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
            Ok(self.0.lock().unwrap().pop_front().map(|(from, bytes)| {
                buffer[..bytes.len()].copy_from_slice(&bytes);
                (from, bytes.len())
            }))
        }
    }

    #[derive(Debug)]
    struct FilteringSocket(BufferedSocket, usize);

    impl mainline::DatagramSocket for FilteringSocket {
        fn local_addr(&self) -> io::Result<SocketAddrV4> {
            self.0.local_addr()
        }

        fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
            self.0.send_to(bytes, to)
        }

        fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
            self.0.recv_from(buf)
        }

        fn read_datagram(&mut self, buf: &mut [u8]) -> io::Result<crate::DatagramRead> {
            if self.1 != 0 {
                self.1 -= 1;
                return Ok(crate::DatagramRead::Discarded);
            }
            self.0.read_datagram(buf)
        }
    }

    #[test]
    fn discarded_packets_do_not_end_a_tick_or_bypass_its_receive_budget() {
        for discarded in [1, RX_DATAGRAMS_PER_TICK] {
            let queue = DatagramQueue::default();
            let socket = FilteringSocket(BufferedSocket(queue.clone()), discarded);
            let mut room = Room::with_datagram(socket, &[], true).unwrap();
            queue.lock().unwrap().push_back((room.bound(), raw_frame(1)));
            room.tick();
            if discarded == RX_DATAGRAMS_PER_TICK {
                assert!(room.events.is_empty());
                assert_eq!(queue.lock().unwrap().len(), 1);
                room.tick();
            }
            assert_eq!(room.events.pop_front().unwrap().bytes, raw_frame(1));
            assert!(queue.lock().unwrap().is_empty());
        }
    }

    fn buffered_room() -> (Room, DatagramQueue) {
        let datagrams = DatagramQueue::default();
        let room = Room::with_datagram(BufferedSocket(datagrams.clone()), &[], true)
            .expect("fixture transport");
        (room, datagrams)
    }

    fn compact(address: SocketAddrV4) -> [u8; 6] {
        let [a, b, c, d] = address.ip().octets();
        let [e, f] = address.port().to_be_bytes();
        [a, b, c, d, e, f]
    }

    fn response(transaction: u32, issuer: Id, observed: SocketAddrV4, value: Option<SocketAddrV4>) -> Vec<u8> {
        let mut bytes = b"d2:ip6:".to_vec();
        bytes.extend(compact(observed));
        bytes.extend(b"1:rd2:id20:");
        bytes.extend(issuer.as_bytes());
        if let Some(value) = value {
            bytes.extend(b"5:token1:x6:valuesl6:");
            bytes.extend(compact(value));
            bytes.push(b'e');
        }
        bytes.extend(b"e1:t4:");
        bytes.extend(transaction.to_be_bytes());
        bytes.extend(b"1:y1:re");
        bytes
    }

    #[test]
    fn outside_lookup_has_no_foreground_slot_and_is_exact_scope() {
        let (mut room, _) = buffered_room();
        let outside = Id::from([1; 20]);
        let room_id = Id::from([2; 20]);
        let symmetric = Id::from([3; 20]);
        assert!(room.start_outside(outside, 1, false));
        assert!(room.start(room_id, 1, None));
        assert!(room.start(symmetric, 1, None));
        assert!(!room.start_outside(room_id, 1, false));
        assert!(!room.start_outside(outside, 2, true));
        room.stop_outside(outside, 2);
        assert!(room.outside_live(outside, 1));
        room.start_traversals(Instant::now(), &[], None);
        assert!(room.targets[0].ordinary.is_none() && room.targets[0].fast.is_none());
        assert!(room.targets[1..].iter().all(|target| {
            target.ordinary.as_ref().is_some_and(|ordinary| ordinary.foreground)
        }));
        room.stop_outside(outside, 1);
        assert!(!room.outside_live(outside, 1));
        room.stop_outside(room_id, 1);
        assert!(room.targets.iter().any(|target| target.id == room_id));
    }

    #[test]
    fn outside_target_cannot_block_the_next_room_target() {
        let (mut room, _) = buffered_room();
        let outside = Id::from([0; 20]);
        assert!(room.start_outside(outside, 1, false));
        for index in 1..=MAX_TARGETS {
            assert!(room.start(Id::from([index as u8; 20]), 1, None));
        }
        // Ruling 1407: it gave its place and waits for the next free one.
        assert!(room.targets.iter().all(|target| target.id != outside));
        assert!(room.outside_live(outside, 1));
        assert_eq!(room.targets.len(), MAX_TARGETS);
    }

    /// Ruling 1407 (operator: "preventing starvation"): admission work keeps refilling a full table, and a background
    /// target still gets a place within four freed places.
    #[test]
    fn a_background_target_gets_its_turn_while_admission_refills() {
        let (mut room, _) = buffered_room();
        for i in 0..MAX_TARGETS as u8 {
            assert!(room.start_outside(Id::from([i + 1; 20]), 1, false));
        }
        let background = Id::from([0xEE; 20]);
        assert!(room.register_lan_word(background, 1, None), "it waits");
        room.demote_lan_words();
        assert!(room.targets.iter().all(|target| target.id != background));
        let placed = (0..FAIR_EVERY as u8).find(|&round| {
            room.stop_target(Id::from([round + 1; 20]), 1);
            assert!(room.start_outside(Id::from([0x80 + round; 20]), 1, false), "admission waits for its turn");
            room.fill_places();
            room.targets.iter().any(|target| target.id == background)
        });
        assert!(
            placed.is_some(),
            "the background target never got a place: waiting {:?}, classes {:?}",
            room.waiting.iter().map(|wanted| (wanted.id.as_bytes()[0], wanted.class)).collect::<Vec<_>>(),
            room.targets.iter().map(|target| target.class).collect::<Vec<_>>(),
        );
    }

    /// A waiting target whose fair turn has come but which cannot take a place (the table is full and nothing of a
    /// lower class holds one) must not stand in the way of a higher class behind it: a seat's recovery lookup still
    /// takes an admission target's place at once.
    #[test]
    fn a_fair_turn_that_cannot_be_placed_does_not_block_recovery() {
        let (mut room, _) = buffered_room();
        for i in 0..MAX_TARGETS as u8 {
            assert!(room.start_outside(Id::from([i + 1; 20]), 1, false));
        }
        let background = Id::from([0xEE; 20]);
        assert!(room.register_lan_word(background, 1, None), "it waits");
        room.demote_lan_words();
        // Three places go to admission work that came later: the background target's fair turn is next.
        for round in 0..FAIR_EVERY as u8 - 1 {
            room.stop_target(Id::from([round + 1; 20]), 1);
            assert!(room.start_outside(Id::from([0x80 + round; 20]), 1, false));
            room.fill_places();
        }
        assert_eq!(room.targets.len(), MAX_TARGETS);
        assert!(room.waiting.iter().any(|wanted| wanted.id == background && wanted.skipped + 1 >= FAIR_EVERY));
        // A held seat's lookup arrives. Sixteen admission targets hold the places.
        let recovery = Id::from([0xDD; 20]);
        assert!(room.start_outside_class(recovery, 1, false, CLASS_RECOVERY));
        room.fill_places();
        assert!(
            room.targets.iter().any(|target| target.id == recovery),
            "the recovery lookup waits behind a background target that cannot be placed",
        );
        assert!(room.waiting.iter().any(|wanted| wanted.id == background), "which still waits for the next free place");
    }
    /// Ruling 1409: a player's early directory read takes one LAN word's place on a full table, never the place of a
    /// room lookup or of its member knock; the LAN word waits and comes back.
    #[test]
    fn an_early_directory_read_takes_one_lan_words_place_only() {
        let (mut room, _) = buffered_room();
        let id = |n: u8| Id::from([n; 20]);
        let knock = id(1);
        assert!(room.stage_beside_main_class(knock, 1, CLASS_DISCOVERY));
        for i in 2..12 {
            assert!(room.start(id(i), 1, None));
        }
        for i in 12..=MAX_TARGETS as u8 {
            assert!(room.register_lan_word(id(i), 1, None));
        }
        assert_eq!(room.targets.len(), MAX_TARGETS);
        let read = id(0x90);
        assert!(room.start_outside_class(read, 1, false, CLASS_DISCOVERY));
        room.fill_places();
        let placed = |room: &Room, id: Id| room.targets.iter().any(|target| target.id == id);
        assert!(placed(&room, read) && (1..12).all(|i| placed(&room, id(i))));
        let words = |room: &Room| (12..=MAX_TARGETS as u8).filter(|&i| placed(room, id(i))).count();
        assert_eq!(words(&room), MAX_TARGETS - 12, "one LAN word waits");
        room.stop_outside(read, 1);
        room.fill_places();
        assert_eq!(words(&room), MAX_TARGETS - 11, "and is back");
    }

    /// Ruling 1407: a lookup that loses its place to a higher class waits and comes back once a place is free.
    #[test]
    fn a_target_that_loses_its_place_comes_back() {
        let (mut room, _) = buffered_room();
        for i in 0..MAX_TARGETS as u8 {
            assert!(room.start_outside(Id::from([i + 1; 20]), 1, false));
        }
        assert!(room.start(Id::from([0x40; 20]), 1, None), "the room's own lookup takes a place");
        assert!(room.outside_live(Id::from([1; 20]), 1), "the one it pushed out is still wanted");
        room.stop_target(Id::from([0x40; 20]), 1);
        room.fill_places();
        assert!(room.targets.iter().any(|target| target.id == Id::from([1; 20])), "and placed again");
    }
    #[test]
    fn outside_reply_does_not_vote_and_late_reply_is_discarded() {
        let (mut room, queue) = buffered_room();
        let outside = Id::from([1; 20]);
        let issuer = Id::from([2; 20]);
        let from = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let observed = SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 1);
        assert!(room.start_outside(outside, 1, false));
        let tid = room.rpc.direct_get_peers(from, outside).unwrap();
        queue.lock().unwrap().push_back((from, response(tid, issuer, observed, Some(from))));
        let (_, packet) = room.rpc.poll();
        let Some(EdenPacket::Reply(reply)) = packet else { panic!("matched fixture reply") };
        assert_eq!(reply.observed, None);
        room.reply(reply);
        assert!(room.events.is_empty());

        let tid = room.rpc.direct_get_peers(from, outside).unwrap();
        room.stop_outside(outside, 1);
        assert!(room.start(outside, 2, None));
        queue.lock().unwrap().push_back((from, response(tid, issuer, observed, Some(from))));
        let (received, packet) = room.rpc.poll();
        assert!(received);
        assert!(packet.is_none());
    }

    #[test]
    fn outside_requests_leave_the_shared_destination_slot_available() {
        let (mut room, _) = buffered_room();
        let outside = Id::from([1; 20]);
        let ordinary = Id::from([2; 20]);
        let from = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        assert!(room.start_outside(outside, 1, false));
        for _ in 0..3 {
            assert!(room.rpc.direct_get_peers(from, outside).is_ok());
        }
        assert_eq!(
            room.rpc.direct_get_peers(from, outside).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
        );
        assert!(room.rpc.direct_get_peers(from, ordinary).is_ok());
        assert_eq!(
            room.rpc.direct_get_peers(from, ordinary).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
        );
    }

    #[test]
    fn ordinary_fast_read_preempts_optional_transaction_on_same_tuple() {
        let (mut room, queue) = buffered_room();
        let outside = Id::from([1; 20]);
        let ordinary = Id::from([2; 20]);
        let issuer = Id::from([3; 20]);
        let from = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let observed = SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 1);
        assert!(room.start_outside(outside, 1, false));
        let optional_tid = room.rpc.direct_get_peers(from, outside).unwrap();
        let ordinary_tid = room.rpc.fast_get_peers(from, ordinary).unwrap();
        queue.lock().unwrap().extend([
            (from, response(optional_tid, issuer, observed, Some(from))),
            (from, response(ordinary_tid, issuer, observed, Some(from))),
        ]);
        let (received, packet) = room.rpc.poll();
        assert!(received);
        assert!(packet.is_none());
        let (_, packet) = room.rpc.poll();
        let Some(EdenPacket::Reply(reply)) = packet else { panic!("ordinary reply") };
        assert_eq!(reply.observed, Some(observed));
        assert_eq!(reply.target, Some(ordinary));
    }

    #[test]
    fn room_rotation_does_not_cancel_an_outside_scope_with_the_same_generation() {
        let (mut room, _) = buffered_room();
        let outside = Id::from([1; 20]);
        let ordinary = Id::from([2; 20]);
        assert!(room.start_outside(outside, 1, true));
        assert!(room.start(ordinary, 1, Some(None)));
        room.cancel(1);
        assert!(room.outside_live(outside, 1));
        assert!(!room.targets.iter().any(|target| target.id == ordinary));
    }

    #[test]
    fn shared_target_keeps_one_traversal_and_reads_after_depublication() {
        for publish_first in [false, true] {
            let seed = private_fixture_receiver(1);
            let endpoint = loopback_address(&seed);
            let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
            let mut room = Room::new(bind, &[endpoint], true).unwrap();
            let id = Id::from([9; 20]);
            if publish_first {
                assert!(room.start(id, 1, Some(None)));
            }
            assert!(room.start(id, 1, None));
            room.sustain_lookup(id, 1);
            room.start_traversals(Instant::now(), &[], None);
            let first = room.targets[0].queried;
            assert!(room.rpc.has_traversal(id));
            assert!(room.start(id, 1, Some(None)));
            room.start_traversals(Instant::now(), &[], None);
            assert_eq!(room.targets.len(), 1);
            assert_eq!(room.targets[0].queried, first);
            assert!(room.targets[0].ordinary.is_some());
            assert!(room.targets[0].publish.is_some());

            let issuer = Id::from([1; 20]);
            room.targets[0].record(endpoint, issuer, Some(vec![1]), first, true);
            room.publish();
            assert!(room.pending.values().any(|p| p.target == id));
            room.stop_publication(id, 1);
            assert!(room.rpc.has_traversal(id));
            assert!(room.pending.is_empty());
            assert!(room.targets[0].ordinary.is_some());
            assert!(room.targets[0].publish.is_none());
            assert!(room.targets[0].candidates[0].has_token(Instant::now()));

            room.rpc.cancel(id);
            room.fast_remaining = 0;
            let due = first + spread(LOOKUP_RECOVERY, id);
            room.targets[0].has_value = true; // A raw own-only reply is not a usable route.
            // Depublishing removes Room bookkeeping, not the actual KRPC
            // request on the socket. A fast query must not overlap it.
            let spare = private_fixture_receiver(2);
            let free = loopback_address(&spare);
            room.targets[0].record(free, Id::from([2; 20]), None, first, true);
            assert_eq!(room.maintain_peer_lookups(due, &[]), 1);
            assert!(room.fast_pending.values().any(|p| p.target == id && p.address == free));
            assert!(room.targets[0].ordinary.as_ref().unwrap().waiting.contains(&(endpoint, issuer)));
            room.cancel(1);
            assert!(room.fast_pending.is_empty());
            assert!(room.targets.is_empty());
        }
    }

    #[test]
    fn shared_guest_prefers_a_matched_token_with_nonself_value_only_under_its_own_target() {
        let (mut room, inbox) = buffered_room();
        let local = room.bound();
        let peer = SocketAddrV4::new(*local.ip(), local.port() + 1);
        let target = Id::from([0; 20]);
        let other = Id::from([1; 20]);
        room.prefer_peer_issuers();
        assert!(room.start(target, 1, Some(None)));
        assert!(room.start(other, 1, None));
        room.sustain_lookup(target, 1);
        room.sustain_lookup(other, 1);
        let now = Instant::now();
        let [nearer, peer_holder, wrong_target] = [11, 12, 13].map(|n|
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, n), 1)
        );
        for (key, index, from, id, value) in [
            (target, 0, nearer, Id::from([2; 20]), local),
            (target, 0, peer_holder, Id::from([3; 20]), peer),
            (other, 1, wrong_target, Id::from([4; 20]), peer),
        ] {
            room.targets[index].record(from, id, None, now, true);
            let transaction = room.rpc.direct_get_peers(from, key).unwrap();
            inbox.lock().unwrap().push_back((from, response(transaction, id, local, Some(value))));
            let (_, packet) = room.rpc.poll();
            let Some(EdenPacket::Reply(reply)) = packet else { panic!("matched fixture reply") };
            assert_eq!(reply.target, Some(key));
            room.reply(reply);
        }
        assert!(room.targets[0].candidates[0].peer_token.is_none());
        assert!(room.targets[0].candidates[1].peer_token.is_some());
        assert!(room.targets[1].candidates[0].peer_token.is_some());
        room.credit = SETTLED_PUBLISH_RESERVE + CREDIT;
        room.dispatch_publications();
        assert_eq!(room.pending.len(), 1);
        let announce = room.pending.values().next().unwrap();
        assert_eq!(announce.address, peer_holder);
        assert_eq!(announce.target, target);
        assert_eq!(announce.generation, 1);
    }

    fn raw_frame(label: u8) -> Vec<u8> {
        let mut bytes = vec![0; 40];
        bytes[..6].copy_from_slice(b"EDP2\x01\x01");
        bytes[6] = label;
        bytes
    }

    #[test]
    fn reply_burst_keeps_matched_values_tokens_observations_ack_and_raw() {
        let (mut room, inbox) = buffered_room();
        let target = Id::from([0; 20]);
        assert!(room.start(target, 1, None));
        let observed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 1);
        let now = Instant::now();
        let mut transactions = Vec::new();
        for label in 1..=24 {
            let issuer = Id::from([label; 20]);
            let from = SocketAddrV4::new(Ipv4Addr::new(127, 1, 0, label), 1);
            let value = SocketAddrV4::new(*observed.ip(), u16::from(label) + 1);
            room.targets[0].record(from, issuer, None, now, true);
            let transaction = room.rpc.direct_get_peers(from, target).expect("fixture query");
            inbox.lock().unwrap().push_back((from, response(transaction, issuer, observed, Some(value))));
            transactions.push((from, issuer, value, transaction));
        }
        let (from, issuer, _, _) = transactions[0];
        let ack = room.rpc.announce(from, target, None, vec![1].into()).expect("fixture announce");
        room.pending.insert(ack, Pending {
            address: from, target, generation: 1, issuer, expires: now + TIMEOUT, refresh: false, port: None,
        });
        inbox.lock().unwrap().extend([
            (from, response(ack, issuer, observed, None)),
            (from, raw_frame(1)),
        ]);

        room.event(Event { kind: ANNOUNCE_SENT, ..Event::default() });
        room.event(Event { kind: ANNOUNCE_ERROR, ..Event::default() });
        room.tick();
        assert_eq!(room.events.len(), 62);
        assert_eq!(inbox.lock().unwrap().len(), 6);
        assert_eq!(room.events.pop_front().unwrap().kind, ANNOUNCE_SENT);
        assert_eq!(room.events.pop_front().unwrap().kind, ANNOUNCE_ERROR);
        let mut events: Vec<_> = room.events.drain(..).collect();
        room.tick();
        assert!(inbox.lock().unwrap().is_empty());
        events.extend(room.events.drain(..));
        assert!(events.windows(2).all(|pair| pair[0].sequence < pair[1].sequence));

        let (replies, tail) = events.split_at(transactions.len() * 3);
        for (batch, (from, issuer, value, transaction)) in replies.as_chunks::<3>().0.iter().zip(transactions) {
            assert_eq!([batch[0].kind, batch[1].kind, batch[2].kind], [OBSERVED, PEERS, TOKEN]);
            assert!(batch.iter().all(|event| {
                event.address == Some(from) && event.issuer == Some(issuer) && event.transaction == transaction
            }));
            assert_eq!(batch[0].observed, Some(observed));
            assert_eq!(batch[1].target, Some(target));
            assert_eq!(batch[1].values, [value]);
        }
        assert_eq!(tail.iter().map(|event| event.kind).collect::<Vec<_>>(), [OBSERVED, ANNOUNCE_ACK, RAW]);
        assert_eq!(tail[1].transaction, ack);
        assert_eq!(tail[2].bytes, raw_frame(1));
        assert!(room.targets[0].has_value);
    }

    #[test]
    fn raw_capacity_waits_for_drain_and_keeps_datagram_order() {
        let (mut room, inbox) = buffered_room();
        let from = room.bound();
        let final_label = MAX_RAW_EVENTS as u8;
        inbox.lock().unwrap().extend((0..=final_label).map(|label| (from, raw_frame(label))));
        for _ in 0..=MAX_RAW_EVENTS {
            room.tick();
        }
        assert_eq!(room.events.len(), MAX_RAW_EVENTS);
        assert_eq!(inbox.lock().unwrap().len(), 1);
        assert_eq!(room.events.pop_front().unwrap().bytes, raw_frame(0));
        room.tick();
        assert!(inbox.lock().unwrap().is_empty());
        for (event, label) in room.events.drain(..).zip(1..=final_label) {
            assert_eq!(event.kind, RAW);
            assert_eq!(event.bytes, raw_frame(label));
        }
    }

    #[test]
    fn advisory_updates_keep_latest_details_without_evicting_a_peer_event() {
        let (mut room, _) = buffered_room();
        room.event(Event { kind: ANNOUNCE_ERROR, ..Event::default() });
        room.event(Event { kind: PEERS, ..Event::default() });
        for detail in 1..=100 {
            room.event(Event { kind: ANNOUNCE_SENT, detail, ..Event::default() });
            room.event(Event { kind: ANNOUNCE_ERROR, detail, ..Event::default() });
        }
        let events: Vec<_> = room.events.drain(..).collect();
        assert_eq!(events.iter().map(|event| event.kind).collect::<Vec<_>>(), [PEERS, ANNOUNCE_SENT, ANNOUNCE_ERROR]);
        assert_eq!(events[1].detail, 100);
        assert_eq!(events[2].detail, 100);
        assert!(events.windows(2).all(|pair| pair[0].sequence < pair[1].sequence));
    }

    #[derive(Debug)]
    struct ContendedSocket {
        receive: DatagramQueue,
        sent: DatagramQueue,
        blocked: Arc<std::sync::atomic::AtomicBool>,
        busy_ip: Ipv4Addr,
    }

    impl mainline::DatagramSocket for ContendedSocket {
        fn local_addr(&self) -> io::Result<SocketAddrV4> {
            Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1))
        }

        fn send_to(&mut self, data: &[u8], address: SocketAddrV4) -> io::Result<()> {
            if *address.ip() == self.busy_ip && self.blocked.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.sent.lock().unwrap().push_back((address, data.to_vec()));
            Ok(())
        }

        fn recv_from(&mut self, data: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
            BufferedSocket(self.receive.clone()).recv_from(data)
        }
    }

    #[test]
    fn token_retry_preserves_traversal_budget_and_generation() {
        use std::sync::atomic::{AtomicBool, Ordering};

        for alternate in [true, false] {
            let seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
            let other = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 3);
            let expected = if alternate { other } else { seed };
            let sent = DatagramQueue::default();
            let receive = DatagramQueue::default();
            let blocked = Arc::new(AtomicBool::new(false));
            let mut room = Room::with_datagram(ContendedSocket {
                receive: receive.clone(), sent: sent.clone(),
                blocked: blocked.clone(), busy_ip: *expected.ip(),
            }, &[seed], true).unwrap();
            let id = Id::from([1; 20]);
            assert!(room.start(id, 1, Some(None)));
            room.tick();
            let tid = |bytes: &[u8]| {
                let marker = b"1:t4:";
                let at = bytes.windows(marker.len()).position(|b| b == marker).unwrap() + marker.len();
                u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
            };
            let original = tid(&sent.lock().unwrap().pop_front().unwrap().1);
            let now = Instant::now();
            if alternate {
                assert!(room.start(Id::from([3; 20]), 1, None));
                room.targets[1].record(other, Id::from([2; 20]), None, now, true);
            }
            assert!(!room.recover_main_token(now));
            let due = now + Duration::from_millis(1050);
            blocked.store(true, Ordering::Relaxed);
            assert!(!room.recover_main_token(due));
            assert_eq!(room.fast_remaining, FAST_QUERIES_PER_SESSION);
            blocked.store(false, Ordering::Relaxed);
            assert!(room.recover_main_token(due + Duration::from_millis(100)));
            assert!(!room.recover_main_token(due + Duration::from_millis(200)));
            assert_eq!(room.fast_remaining, FAST_QUERIES_PER_SESSION - 1);
            assert_eq!(room.fast_window.len(), 1);
            let (dest, query) = sent.lock().unwrap().pop_front().unwrap();
            assert_eq!(dest, expected);
            let retry = tid(&query);
            assert_ne!(original, retry);
            let issuer = Id::from([2; 20]);
            receive.lock().unwrap().push_back((seed, response(original, issuer, seed, Some(other))));
            room.tick();
            assert_eq!(room.publication_steps(id, 1), (false, false));
            receive.lock().unwrap().push_back((dest, response(retry, issuer, seed, Some(other))));
            room.tick();
            assert_eq!(room.publication_steps(id, 1), (true, true));
            assert!(room.start(id, 2, Some(None)));
            assert_eq!(room.publication_steps(id, 2), (false, false));
            assert_eq!(room.publication_steps(id, 1), (false, false));
        }
    }

    #[test]
    fn entirely_deferred_peer_round_keeps_credit_with_backoff() {
        let seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let room_socket = ContendedSocket {
            receive: DatagramQueue::default(), sent: DatagramQueue::default(),
            blocked: Arc::new(std::sync::atomic::AtomicBool::new(true)), busy_ip: *seed.ip(),
        };
        let mut room = Room::with_datagram(room_socket, &[], true).unwrap();
        let now = Instant::now();
        assert!(room.start(Id::from([1; 20]), 1, None));
        room.targets[0].fast = Some(FastLookup::new(now - FAST_LOOKUP_START));
        room.targets[0].record(seed, Id::from([2; 20]), None, now, true);
        assert_eq!(room.lookup_more(now, &[], false), 0);
        let fast = room.targets[0].fast.as_ref().unwrap();
        assert_eq!(fast.rounds, 0);
        assert!(fast.next_round > now);
        assert_eq!(room.fast_remaining, FAST_QUERIES_PER_SESSION);
    }

    #[test]
    fn would_block_keeps_traversal_open_until_the_original_visit_sends_and_replies() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let blocked = Arc::new(AtomicBool::new(true));
        let receive = DatagramQueue::default();
        let sent = DatagramQueue::default();
        let mut room = Room::with_datagram(ContendedSocket {
            receive: receive.clone(), sent: sent.clone(), blocked: blocked.clone(), busy_ip: *seed.ip(),
        }, &[seed], true).expect("fixture transport");
        let target = Id::from([1; 20]);
        assert!(room.start(target, 1, None));

        for refusals in 1..=3 {
            room.tick();
            assert!(room.rpc.has_traversal(target), "a refused visit cannot complete a traversal");
            assert_eq!(room.traversal_refusals(), refusals);
            assert!(sent.lock().unwrap().is_empty());
        }

        blocked.store(false, Ordering::Relaxed);
        room.tick();
        let (destination, query) = sent.lock().unwrap().pop_front().expect("original visit retried");
        assert_eq!(destination, seed);
        assert!(query.windows(20).any(|key| key == target.as_bytes()));
        let marker = b"1:t4:";
        let tid_at = query.windows(marker.len()).position(|bytes| bytes == marker).unwrap() + marker.len();
        let tid = u32::from_be_bytes(query[tid_at..tid_at + 4].try_into().unwrap());
        let reply = response(tid, Id::from([2; 20]), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3), None);
        receive.lock().unwrap().push_back((seed, reply));
        room.tick();
        room.tick();
        assert!(!room.rpc.has_traversal(target), "the dispatched visit has received its reply");
        assert_eq!(room.traversal_refusals(), 3);
    }

    #[test]
    fn one_blocked_destination_preserves_fifo_without_blocking_another_ip() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let busy = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let idle = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 2);
        let blocked = Arc::new(AtomicBool::new(true));
        let sent = DatagramQueue::default();
        let mut room = Room::with_datagram(ContendedSocket {
            receive: DatagramQueue::default(), sent: sent.clone(),
            blocked: blocked.clone(), busy_ip: *busy.ip(),
        }, &[busy, idle], true).expect("fixture transport");
        let keys = [Id::from([1; 20]), Id::from([2; 20])];
        for key in keys {
            assert!(room.start(key, 1, None));
        }

        room.tick();
        assert_eq!(room.traversal_refusals(), 1);
        let sent_to: Vec<_> = sent.lock().unwrap().drain(..).map(|(address, _)| address).collect();
        assert_eq!(sent_to, [idle, idle]);

        blocked.store(false, Ordering::Relaxed);
        room.tick();
        let packets: Vec<_> = sent.lock().unwrap().drain(..).collect();
        assert_eq!(packets.len(), 2);
        for ((address, query), key) in packets.into_iter().zip(keys) {
            assert_eq!(address, busy);
            assert!(query.windows(20).any(|field| field == key.as_bytes()));
        }
    }

    fn query_transaction(packet: &[u8]) -> u32 {
        let marker = b"1:t4:";
        let offset = packet.windows(marker.len()).position(|bytes| bytes == marker)
            .expect("transaction marker") + marker.len();
        u32::from_be_bytes(packet[offset..offset + 4].try_into().expect("transaction bytes"))
    }

    fn referrals(packet: &[u8], issuer: Id, nodes: &[(Id, SocketAddrV4)]) -> Vec<u8> {
        let mut bytes = b"d1:rd2:id20:".to_vec();
        bytes.extend(issuer.as_bytes());
        bytes.extend(format!("5:nodes{}:", nodes.len() * 26).as_bytes());
        for (id, address) in nodes {
            bytes.extend(id.as_bytes());
            bytes.extend(compact(*address));
        }
        bytes.extend(b"5:token1:xe1:t4:");
        bytes.extend(query_transaction(packet).to_be_bytes());
        bytes.extend(b"1:y1:re");
        bytes
    }

    fn sent_get(packet: &[u8], target: Id) -> bool {
        packet.windows(b"1:q9:get_peers".len()).any(|bytes| bytes == b"1:q9:get_peers")
            && packet.windows(20).any(|bytes| bytes == target.as_bytes())
    }

    #[test]
    fn queued_preview_has_one_first_visit_then_yields_to_older_queries() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let seeds = [SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3)];
        let sent = DatagramQueue::default();
        let blocked = Arc::new(AtomicBool::new(true));
        let mut room = Room::with_datagram(ContendedSocket {
            receive: DatagramQueue::default(), sent: sent.clone(),
            blocked: blocked.clone(), busy_ip: Ipv4Addr::LOCALHOST,
        }, &seeds, true).unwrap();
        let old = Id::from([1; 20]);
        let next = Id::from([2; 20]);
        assert!(room.start(old, 1, None));
        room.tick();
        assert!(sent.lock().unwrap().is_empty());
        assert!(room.stage_publication(next, 2));
        room.plan_preview(None, Some((next, 2)));
        blocked.store(false, Ordering::Relaxed);
        room.tick();
        let packets = sent.lock().unwrap();
        assert_eq!(packets.len(), 4);
        for ((_, packet), expected) in packets.iter().zip([next, old, old, next]) {
            assert!(sent_get(packet, expected));
        }
    }

    #[test]
    fn main_learned_visit_gets_one_turn_before_older_work_on_the_same_ip() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let shared = Ipv4Addr::new(127, 1, 0, 2);
        let old_node = SocketAddrV4::new(shared, 2);
        let close_nodes = [
            (Id::from([1; 20]), SocketAddrV4::new(shared, 3)),
            (Id::from([2; 20]), SocketAddrV4::new(shared, 4)),
        ];
        let blocked = Arc::new(AtomicBool::new(true));
        let receive = DatagramQueue::default();
        let sent = DatagramQueue::default();
        let mut room = Room::with_datagram(ContendedSocket {
            receive: receive.clone(), sent: sent.clone(), blocked: blocked.clone(), busy_ip: shared,
        }, &[seed], true).expect("fixture transport");
        let main = Id::from([0; 20]);
        let peer = Id::from([3; 20]);
        assert!(room.start(peer, 1, None));
        assert!(room.start(main, 1, Some(None)));
        room.tick();
        let initial: Vec<_> = sent.lock().unwrap().drain(..).collect();
        let peer_get = initial.iter().find(|(_, packet)| sent_get(packet, peer)).expect("peer seed query");
        let main_get = initial.iter().find(|(_, packet)| sent_get(packet, main)).expect("main seed query");
        receive.lock().unwrap().push_back((seed, referrals(&peer_get.1, Id::from([6; 20]),
            &[(Id::from([5; 20]), old_node)])));
        room.tick();
        assert!(sent.lock().unwrap().is_empty());
        receive.lock().unwrap().push_back((seed, referrals(&main_get.1, Id::from([6; 20]), &close_nodes)));

        blocked.store(false, Ordering::Relaxed);
        room.tick();
        let ranked_sends: Vec<_> = sent.lock().unwrap().iter().filter(|(address, _)| *address.ip() == shared)
            .map(|(address, _)| *address).collect();
        assert_eq!(ranked_sends, [close_nodes[0].1, old_node, close_nodes[1].1]);
    }

    #[test]
    fn live_lan_words_share_the_first_round_after_main_and_peer_queries() {
        let seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let sent = DatagramQueue::default();
        let mut room = Room::with_datagram(ContendedSocket {
            receive: DatagramQueue::default(), sent: sent.clone(),
            blocked: Arc::new(std::sync::atomic::AtomicBool::new(false)), busy_ip: *seed.ip(),
        }, &[seed], true).expect("fixture transport");
        let [main, peer_a, peer_b, lan_lookup, old_lan] = [0, 1, 2, 3, 4].map(|label| Id::from([label; 20]));
        assert!(room.start(main, 2, Some(None)));
        // Interleave registrations to confirm the word cannot acquire either ordinary slot.
        assert!(room.register_lan_word(lan_lookup, 2, None));
        assert!(room.register_lan_word(old_lan, 1, None));
        assert!(room.start(peer_a, 2, None));
        assert!(room.start(peer_b, 2, None));
        room.tick();
        let initial: Vec<_> = sent.lock().unwrap().drain(..).collect();
        for key in [main, peer_a, peer_b] {
            let position = initial.iter().position(|(_, bytes)| sent_get(bytes, key)).unwrap();
            let word = initial.iter().position(|(_, bytes)| sent_get(bytes, lan_lookup)).unwrap();
            assert!(position < word);
        }
        assert!(!initial.iter().any(|(_, bytes)| sent_get(bytes, old_lan)));
        assert!(!room.publication_close_acked(main, 2));
        assert!(room.targets.iter().filter_map(|target| target.ordinary.as_ref())
            .all(|ordinary| ordinary.foreground));
        assert_eq!(room.targets.iter().filter(|target| target.ordinary.is_some()).count(), 2);
    }

    #[test]
    fn lan_words_leave_room_for_late_close_tokens() {
        let (mut room, _) = buffered_room();
        let main = Id::from([0; 20]);
        assert!(room.start(main, 1, Some(None)));
        for label in 1..=3 {
            assert!(room.register_lan_word(Id::from([label; 20]), 1, Some(label.into())));
        }
        let now = Instant::now();
        for (index, target) in room.targets.iter_mut().enumerate() {
            for extra in 1..=2 {
                let label = (index as u8) * 2 + extra;
                target.record(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, label), 2),
                    Id::from([label + 20; 20]), Some(vec![1]), now, true);
            }
        }
        room.publish();
        for label in [9, 10] {
            room.targets[0].record(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, label), 2),
                Id::from([label; 20]), Some(vec![1]), now, true);
        }
        room.publish();
        assert_eq!(room.targets[0].publish.as_ref().unwrap().spent, 4);
        assert!(room.credit >= SETTLED_PUBLISH_RESERVE);
    }

    /// The address at home of a room that has just opened: a joiner there looks for it at once, so its words are told to
    /// a few nodes beside the room's own credit, and no more than that.
    #[test]
    fn the_first_announces_of_an_address_at_home_cost_the_room_nothing() {
        let (mut room, _) = buffered_room();
        assert!(room.start(Id::from([0; 20]), 1, Some(None)));
        for label in 1..=3 {
            assert!(room.register_lan_word(Id::from([label; 20]), 1, Some(label.into())));
        }
        let now = Instant::now();
        for (index, target) in room.targets.iter_mut().enumerate() {
            for extra in 1..=2 {
                let label = (index as u8) * 2 + extra;
                target.record(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, label), 2), Id::from([label; 20]), Some(vec![1]), now, true);
            }
        }
        room.publish();
        room.last_credit = Instant::now() - CREDIT * 2;
        room.publish();
        let words: u32 = room.targets[1..].iter().map(|target| target.publish.as_ref().unwrap().spent).sum();
        assert!(words >= 2 && u32::from(HOME_ANNOUNCES - room.home_credit) == words, "{words}");
        assert_eq!(room.targets[0].publish.as_ref().unwrap().spent, 2);
        assert_eq!(room.credit, CAPACITY, "two turns for the room's own record, and two came back");
    }

    #[test]
    fn early_lan_announces_only_use_spare_main_credit() {
        let (mut room, _) = buffered_room();
        room.home_credit = 0; // a new room's first ones have their own, see below
        let main = Id::from([0; 20]);
        assert!(room.start(main, 1, Some(None)));
        for label in 1..=3 {
            assert!(room.register_lan_word(Id::from([label; 20]), 1, Some(label.into())));
        }
        let now = Instant::now();
        for (index, target) in room.targets.iter_mut().enumerate() {
            for extra in 1..=2 {
                let label = (index as u8) * 2 + extra;
                target.record(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, label), 2),
                    Id::from([label; 20]), Some(vec![1]), now, true);
            }
        }
        room.publish();
        assert_eq!(room.pending.len(), 2);
        room.last_credit = Instant::now() - CREDIT * 2;
        room.publish();
        assert_eq!(room.credit, SETTLED_PUBLISH_RESERVE + CREDIT * 2);
        assert_eq!(room.targets[0].publish.as_ref().unwrap().spent, 2);
        let counts: Vec<_> = room.targets[1..].iter().map(|target| target.publish.as_ref().unwrap().spent).collect();
        assert_eq!(counts, [1, 1, 0]);
        assert!(!room.publication_close_acked(main, 1));
        room.last_credit = Instant::now() - CREDIT;
        room.publish();
        let counts: Vec<_> = room.targets[1..].iter().map(|target| target.publish.as_ref().unwrap().spent).collect();
        assert_eq!(counts, [1, 1, 1]);
        assert!(room.credit >= SETTLED_PUBLISH_RESERVE);
    }

    #[test]
    fn other_auxiliary_work_starts_in_the_poll_that_matches_the_first_close_ack() {
        let seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let receive = DatagramQueue::default();
        let sent = DatagramQueue::default();
        let mut room = Room::with_datagram(ContendedSocket {
            receive: receive.clone(), sent: sent.clone(),
            blocked: Arc::new(std::sync::atomic::AtomicBool::new(false)), busy_ip: *seed.ip(),
        }, &[seed], true).expect("fixture transport");
        let [main, lan_publish, peer_a, peer_b, lan_lookup] = [0, 40, 41, 42, 43].map(|label| Id::from([label; 20]));
        assert!(room.start(main, 1, Some(None)));
        assert!(room.start(lan_publish, 1, Some(Some(5))));
        for id in [peer_a, peer_b, lan_lookup] {
            assert!(room.start(id, 1, None));
        }
        room.tick();
        let initial: Vec<_> = sent.lock().unwrap().drain(..).collect();
        let initial_keys = [main, peer_a, peer_b].map(|id|
            initial.iter().find(|(_, packet)| sent_get(packet, id)).expect("initial foreground query"));
        assert_eq!(initial.len(), initial_keys.len(), "no optional queries before the main token");

        let closer: Vec<_> = (1..=8).map(|label|
            (Id::from([label; 20]), SocketAddrV4::new(Ipv4Addr::new(127, 1, 0, label), 2))).collect();
        let far_issuer = Id::from([25; 20]);
        receive.lock().unwrap().push_back((seed, referrals(&initial_keys[0].1, far_issuer, &closer)));
        room.tick();
        let requests: Vec<_> = sent.lock().unwrap().drain(..).collect();
        let far_announce = requests.iter().find(|(address, _)| *address == seed).expect("far announce");
        let (close_issuer, close_address) = closer[0];
        let close_get = requests.iter().find(|(address, packet)| *address == close_address && sent_get(packet, main))
            .expect("first ranked traversal query");
        receive.lock().unwrap().push_back((seed, response(query_transaction(&far_announce.1), far_issuer, seed, None)));
        room.tick();
        assert!(!room.rpc.has_traversal(lan_publish));
        assert!(!room.rpc.has_traversal(lan_lookup));
        assert_eq!(room.publication_stats(main, 1).acks, 1, "far ACK still counts as a publication");

        let refs = || room.rpc.traversal_referrals(main).unwrap();
        let mut near = [0; 20];
        near[19] = 1;
        assert!(!outside_replicas(refs(), main, Id::from(near), &[]),
            "a seed absent from eight farther referrals still ranks first");
        assert!(outside_replicas(refs(), main, far_issuer, &[]));
        assert!(known_close(refs(), main, Id::from(near), &[]));
        assert!(!known_close(refs(), main, far_issuer, &[]));
        // Seven nearer referrals and one nearer independent responder
        // push this issuer out. A duplicate must not count twice.
        let mut eighth = [7; 20];
        eighth[19] = 8;
        assert!(!known_close(refs(), main, Id::from(eighth), &[Id::from(near)]));
        assert!(known_close(refs(), main, Id::from(eighth), &[closer[0].0]));
        // More out-of-rank tokens arrive before the first close answer.
        // Even a full wave cannot exhaust all four early credits.
        let target = room.targets.iter_mut().find(|t| t.id == main).unwrap();
        for label in 26..=29 {
            let address = SocketAddrV4::new(Ipv4Addr::new(127, 1, 0, label), 2);
            target.record(address, Id::from([label; 20]), Some(vec![1]), Instant::now(), true);
        }
        room.publish();
        assert_eq!(room.pending.len(), 1, "only one more speculative far send");
        receive.lock().unwrap().push_back((close_address, referrals(&close_get.1, close_issuer, &[])));
        room.tick();
        let close_announce = sent.lock().unwrap().drain(..).find(|(address, packet)| {
            *address == close_address && !sent_get(packet, main)
        }).expect("close announce before admitting optional work");
        assert!(!room.rpc.has_traversal(lan_publish));
        receive.lock().unwrap().push_back((close_address, response(
            query_transaction(&close_announce.1), close_issuer, seed, None)));
        room.tick();
        assert!(room.rpc.has_traversal(lan_publish));
        assert!(room.rpc.has_traversal(lan_lookup));
        assert_eq!(room.publication_stats(main, 1).acks, 2);
    }

    #[test]
    fn overdue_preview_latches_completion_before_same_tick_recovery() {
        let seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let mut room = Room::with_datagram(BufferedSocket(DatagramQueue::default()), &[seed], true).unwrap();
        let id = Id::from([1; 20]);
        assert!(room.stage_publication(id, 2));
        room.plan_preview(None, Some((id, 2)));
        // State immediately after poll retired a long traversal. There is
        // no current main after display expiry. An issuer has a fresh token,
        // but no ACK and all four speculative sends have been spent.
        let now = Instant::now();
        let target = &mut room.targets[0];
        target.traversed = true;
        target.queried = now - spread(LOOKUP_RECOVERY, id);
        target.publish.as_mut().unwrap().early_spent = EARLY_PUBLISH_CREDITS;
        target.record(seed, Id::from([2; 20]), Some(vec![1]), now, true);
        assert!(!room.rpc.has_traversal(id));
        room.tick();
        assert!(room.rpc.has_traversal(id), "recovery was due on the same tick");
        assert!(room.targets[0].publish.as_ref().unwrap().traversal_completed);
        assert_eq!(room.pending.len(), 1, "settled replica can spend the reserve");
        assert!(!room.publication_close_acked(id, 2), "still requires a real ACK");
    }

    /// With an old code in its grace, and near the full hour with two keys for each code, the renewals of the other keys
    /// take every announce there is, one a second. The address at home of the code on the screen goes out first.
    #[test]
    fn the_present_codes_address_at_home_goes_out_before_renewals_of_other_keys() {
        address_at_home_before_renewals(1);
    }

    /// Its words for the neighbouring hour, which a player at home may look for, do not wait either.
    #[test]
    fn the_address_at_home_for_the_neighbouring_hour_goes_out_before_renewals_too() {
        address_at_home_before_renewals(2);
    }

    fn address_at_home_before_renewals(generation: u64) {
        let (mut room, _) = buffered_room();
        let main = Id::from([1; 20]);
        assert!(room.start(main, 1, Some(None)));
        room.fixture_ack(main, 1);
        for n in 0..3 { assert!(room.stage_publication(Id::from([0x10 + n; 20]), 2 + u64::from(n))); }
        let words = [0x20, 0x21, 0x22].map(|n| Id::from([n; 20]));
        for id in words { assert!(room.register_host_lan_word(id, generation, 5)); }
        let now = Instant::now();
        let long_ago = now.checked_sub(TOKEN_AGE).expect("a machine that is up for half a minute");
        for target in &mut room.targets[1..] {
            target.publish.as_mut().unwrap().traversal_completed = true;
            for n in 1..=8 {
                target.record(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, n), 2), Id::from([n; 20]), Some(vec![1]), now, true);
            }
            if !target.lan_word {
                target.publish.as_mut().unwrap().spent = 8;
                for candidate in &mut target.candidates { candidate.ack = Some(long_ago); }
            }
        }
        (room.credit, room.last_credit) = (CREDIT * 7, now);
        room.publish();
        let sent = |id| room.pending.values().filter(|pending| pending.target == id).count();
        assert_eq!(words.map(sent), [2, 2, 2], "two nodes for each of the three words");
        assert!(room.pending.len() >= 7, "then the renewals go on");
    }

    /// Once the code's key is at a node close to it, one announce of each word comes before its other copies: they take
    /// eight seconds, and a player at home waited for them (public DHT, 2027-01-01).
    #[test]
    fn the_address_at_home_does_not_wait_for_every_copy_of_the_codes_key() {
        let (mut room, _) = buffered_room();
        room.home_credit = 0; // a room's first ones have their own; this is about the later ones
        let main = Id::from([1; 20]);
        let words = [0x20, 0x21, 0x22].map(|n| Id::from([n; 20]));
        assert!(room.start(main, 1, Some(None)));
        for id in words { assert!(room.register_host_lan_word(id, 1, 5)); }
        let now = Instant::now();
        for target in &mut room.targets {
            target.publish.as_mut().unwrap().traversal_completed = true;
            for n in 1..=8 {
                target.record(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, n), 2), Id::from([n; 20]), Some(vec![1]), now, true);
            }
        }
        let sent = |room: &Room, id| room.pending.values().filter(|pending| pending.target == id).count();
        (room.credit, room.last_credit) = (CREDIT * 2, now);
        room.publish();
        assert_eq!((sent(&room, main), words.map(|id| sent(&room, id))), (2, [0; 3]), "nothing before the first close copy");
        room.fixture_ack(main, 1);
        (room.credit, room.last_credit) = (CREDIT * 4, Instant::now());
        room.publish();
        assert_eq!((sent(&room, main), words.map(|id| sent(&room, id))), (3, [1; 3]));
    }

    #[test]
    fn stalled_preview_allows_grace_publication_at_full_credit_after_demotion() {
        let (mut room, _) = buffered_room();
        let old = Id::from([1; 20]);
        let preview = Id::from([2; 20]);
        assert!(room.start(old, 1, Some(None)));
        room.fixture_ack(old, 1);
        assert!(room.stage_publication(preview, 2));
        room.plan_preview(None, Some((preview, 2)));
        let target = &mut room.targets[0];
        target.publish.as_mut().unwrap().traversal_completed = true;
        for n in 1..=2 {
            let address = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, n), 2);
            target.record(address, Id::from([n; 20]), Some(vec![1]), Instant::now(), true);
        }
        room.publish();
        assert!(room.pending.is_empty());
        room.demote_publication(old, 1);
        room.publish();
        assert_eq!(room.pending.len(), 1);
        assert!(room.pending.values().all(|pending| pending.target == old));
        assert_eq!(room.credit, CAPACITY - CREDIT);
    }

    #[test]
    fn preview_banks_real_refill_and_wins_over_settled_auxiliary_work() {
        let (mut room, _) = buffered_room();
        let main = Id::from([1; 20]);
        let lan = Id::from([2; 20]);
        let preview = Id::from([3; 20]);
        let now = Instant::now();
        let add = |target: &mut Target, n| {
            let address = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, n), 2);
            target.record(address, Id::from([n; 20]), Some(vec![1]), now, true);
        };
        assert!(room.start(main, 1, Some(None)));
        assert!(room.start(lan, 1, Some(Some(4))));
        room.fixture_ack(main, 1);
        room.targets[1].publish.as_mut().unwrap().traversal_completed = true;
        for n in 1..=8 { add(&mut room.targets[1], n); }
        room.plan_preview(Some(CREDIT * 2), None);
        room.publish();
        assert_eq!(room.pending.len(), 2);
        assert_eq!(room.credit, CAPACITY - CREDIT * 2);
        room.pending.clear();
        room.plan_preview(Some(Duration::ZERO), None);
        room.publish();
        assert!(room.pending.is_empty(), "credit is banked while preparation waits");
        assert!(room.credit < CAPACITY, "planning cannot fabricate credits");
        room.last_credit = Instant::now() - CREDIT * 2;
        assert!(room.stage_publication(preview, 2));
        room.plan_preview(None, Some((preview, 2)));
        for n in 9..=14 { add(&mut room.targets[2], n); }
        room.publish();
        assert_eq!(room.pending.len(), usize::from(EARLY_PUBLISH_CREDITS));
        assert!(room.pending.values().all(|p| p.target == preview));
        assert_eq!(room.credit, SETTLED_PUBLISH_RESERVE);
        assert_eq!(room.main, Some((main, 1)));
        assert!(!room.publication_close_acked(preview, 2));
        room.fixture_ack(preview, 2);
        room.publish();
        assert!(room.pending.values().any(|p| p.target == lan), "release on close ACK");
    }

    #[test]
    fn limited_preparation_credit_reaches_every_lan_word_and_the_edge() {
        let (mut room, _) = buffered_room();
        let main = Id::from([1; 20]);
        assert!(room.start(main, 1, Some(None)));
        room.fixture_ack(main, 1);
        for i in 2u8..=5 {
            let port = (i < 5).then_some(u16::from(i));
            assert!(room.register(Id::from([i; 20]), u64::from(i), Some(port), false, false, CLASS_ROOM));
            let target = room.targets.last_mut().unwrap();
            target.publish.as_mut().unwrap().traversal_completed = true;
            for j in 1..=4 {
                let address = SocketAddrV4::new(Ipv4Addr::new(127, 0, i, j), 2);
                target.record(address, Id::from([j; 20]), Some(vec![1]), Instant::now(), true);
            }
        }
        room.plan_preview(Some(CREDIT * 4), None);
        room.publish();
        assert_eq!(room.pending.len(), 4);
        for target in &room.targets[1..] {
            assert!(room.pending.values().any(|p| p.target == target.id));
        }
        assert_eq!(room.credit, CAPACITY - CREDIT * 4);
    }

    #[test]
    fn preview_cannot_preempt_an_unacknowledged_main_or_reuse_a_generation() {
        let (mut room, _) = buffered_room();
        let main = Id::from([1; 20]);
        let preview = Id::from([2; 20]);
        assert!(room.start(main, 1, Some(None)));
        assert!(room.stage_publication(preview, 2));
        room.plan_preview(None, Some((preview, 2)));
        for (i, target) in room.targets.iter_mut().enumerate() {
            let n = i as u8 + 1;
            target.record(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, n), 2),
                Id::from([n; 20]), Some(vec![1]), Instant::now(), true);
        }
        room.publish();
        assert_eq!(room.pending.len(), 1);
        assert!(room.pending.values().all(|p| p.target == main));
        room.cancel(2);
        assert!(room.stage_publication(preview, 3));
        assert!(room.waiting_preview().is_none());
    }

    #[test]
    fn main_publication_uses_early_credit_before_a_ready_lan_word_and_counts_acks() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut room = Room::new(bind, &[], true).expect("fixture transport");
        let lan = Id::from([1; 20]);
        let main = Id::from([2; 20]);
        assert!(room.start(lan, 1, Some(Some(4))));
        assert!(room.start(main, 2, Some(None)));
        let lan_node = private_fixture_receiver(10);
        let main_node = private_fixture_receiver(11);
        let from = loopback_address(&main_node);
        let issuer = Id::from([3; 20]);
        let now = Instant::now();
        room.targets[0].record(loopback_address(&lan_node), issuer, Some(vec![1]), now, true);
        room.targets[0].publish.as_mut().unwrap().traversal_completed = true;

        room.publish();
        assert!(room.pending.is_empty(), "LAN cannot spend early credit before the main responder");
        room.targets[1].record(from, issuer, Some(vec![1]), now, true);
        room.publish();
        let (&transaction, pending) = room.pending.iter().next().expect("main announce");
        assert_eq!(pending.target, main);
        assert_eq!(room.pending.len(), 1);

        for _ in 0..2 {
            room.reply(EdenReply {
                from, author: Some(issuer), observed: None, transaction, target: None,
                peer_response: false, traversal: false, sent_at: now, token: None, values: Vec::new(),
                acknowledgement: true, error: false,
            });
        }
        assert_eq!(room.publication_stats(main, 2), PublicationStats { acks: 1, published: 1 });
        assert_eq!(room.publication_stats(main, 1), PublicationStats::default());
        assert_eq!(room.publication_stats(lan, 1), PublicationStats::default());
        room.targets[1].candidates[0].ack = Some(Instant::now() - TOKEN_AGE);
        assert_eq!(room.publication_stats(main, 2), PublicationStats { acks: 1, published: 0 });
    }

    fn loopback_address(socket: &UdpSocket) -> SocketAddrV4 {
        let std::net::SocketAddr::V4(address) = socket.local_addr().expect("fixture address")
            else { panic!("expected IPv4 listener"); };
        address
    }

    #[test]
    fn tokenless_responders_count_toward_publication_rank() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut room = Room::new(bind, &[], true).expect("loopback transport");
        assert!(room.start(Id::from([0; 20]), 1, Some(None)));
        let listeners: Vec<_> = (0..9).map(|_| UdpSocket::bind(bind).expect("receiver")).collect();
        for (index, listener) in listeners.iter().enumerate().rev() {
            let token = (index == 8).then_some(vec![1]);
            room.targets[0].record(loopback_address(listener), Id::from([index as u8 + 1; 20]),
                token, Instant::now(), true);
        }
        room.publish();
        assert!(room.pending.is_empty());
        assert_eq!(room.credit, CAPACITY);

        let closest = loopback_address(&listeners[0]);
        assert!(room.targets[0].record(closest, Id::from([1; 20]), Some(vec![1]), Instant::now(), false));
        room.publish();
        assert_eq!(room.pending.len(), 1);
        assert_eq!(room.pending.values().next().map(|send| send.address), Some(closest));
        assert_eq!(room.credit, CAPACITY - CREDIT);
        let announce = room.events.iter().find(|event| event.kind == ANNOUNCE_SENT).expect("send event");
        assert_eq!(announce.detail, 1);
    }

    fn private_fixture_receiver(label: u8) -> UdpSocket {
        UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::new(127, 1, 0, label), 0)).expect("fixture receiver")
    }

    #[test]
    fn repeated_implied_publish_still_recovers_a_missing_value() {
        let seed = private_fixture_receiver(1);
        let address = loopback_address(&seed);
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut room = Room::new(bind, &[address], true).expect("loopback transport");
        let id = Id::from([0; 20]);
        assert!(room.start(id, 1, Some(None)));
        let now = Instant::now();
        let target = &mut room.targets[0];
        target.traversed = true;
        target.queried = now - LOOKUP_RECOVERY;
        target.requested = false;
        target.record(address, Id::from([1; 20]), Some(vec![1]), now, true);
        target.candidates[0].ack = Some(now);
        target.publish.as_mut().unwrap().close_ack = true;

        room.start_traversals(now, &[], None);
        assert!(!room.rpc.has_traversal(id), "no periodic retry of a current publication");
        assert!(room.start(id, 1, Some(None)));
        room.start_traversals(Instant::now(), &[], None);
        assert!(room.rpc.has_traversal(id), "an explicit repeat still looks for a missing value");
    }

    #[test]
    fn directed_lookup_caps_rounds_targets_and_session_and_stops_after_value() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut room = Room::new(bind, &[], true).expect("loopback transport");
        let listeners: Vec<_> = (1..=36).map(private_fixture_receiver).collect();
        let now = Instant::now();
        for target in 0..4 {
            let id = Id::from([target; 20]);
            assert!(room.start(id, target.into(), None));
            let state = &mut room.targets[target as usize];
            state.since = now - FAST_LOOKUP_START;
            state.queried = now - FAST_LOOKUP_START;
            state.fast = Some(FastLookup::new(now - FAST_LOOKUP_START));
            for (index, listener) in listeners.as_chunks::<9>().0[target as usize].iter().enumerate() {
                state.record(loopback_address(listener), Id::from([index as u8 + 16; 20]), None, now, true);
            }
        }
        assert_eq!(room.lookup_more(now, &[], false), 24);
        assert_eq!(room.fast_remaining, FAST_QUERIES_PER_SESSION - 24);
        assert_eq!(room.lookup_more(Instant::now(), &[], false), 0);
        let (transaction, pending) = room.fast_pending.iter()
            .find(|(_, pending)| pending.target == Id::from([0; 20])).expect("fast request");
        let address = pending.address;
        room.reply(EdenReply {
            from: address, author: Some(pending.issuer), observed: None, transaction: *transaction,
            target: Some(pending.target), peer_response: true, traversal: false,
            sent_at: now, token: None, values: vec![address], acknowledgement: false, error: false,
        });
        assert!(room.targets[0].has_value);
        assert_eq!(room.events.back().map(|event| event.kind), Some(PEERS));
        assert_eq!(room.lookup_more(Instant::now(), &[], false), 0, "a replacement target cannot exceed the rolling cap");

        room.fast_window.clear();
        room.fast_remaining = 1;
        room.cancel(1);
        room.cancel(2);
        room.targets[1].fast = Some(FastLookup::new(Instant::now() - FAST_LOOKUP_START));
        assert_eq!(room.lookup_more(Instant::now(), &[], false), 1);
        assert_eq!(room.fast_remaining, 0);
        room.cancel(3);
        assert!(room.start(Id::from([7; 20]), 4, None));
        assert_eq!(room.fast_remaining, 0, "a new lookup must not reset the session budget");
    }

    #[test]
    fn deferred_responder_does_not_hold_healthy_rounds() {
        let mut queue = VecDeque::from([0usize]);
        for _ in 0..3 {
            merge_due_responders(&mut queue, 0..REPLICAS + 2);
            assert_eq!(queue.len(), REPLICAS);
            assert_eq!(queue.pop_front(), Some(0));
            assert!(queue.drain(..).eq(1..REPLICAS));
            queue.push_back(0);
        }
    }

    #[test]
    fn c2_guest_sends_each_host_returning_token_before_rank_qualification() {
        let inbox = DatagramQueue::default();
        let sends = DatagramQueue::default();
        let blocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let endpoint = |last| SocketAddrV4::new(Ipv4Addr::new(127, 9, 0, last), 1);
        let seed = endpoint(24);
        let id = |label| Id::from([label; 20]);
        let key = id(0);
        let host = endpoint(110);
        let mut room = Room::with_datagram(ContendedSocket {
            receive: inbox.clone(), sent: sends.clone(), blocked: blocked.clone(),
            busy_ip: *endpoint(26).ip(),
        }, &[seed], true).unwrap();
        room.prefer_peer_issuers();
        assert!(room.start(key, 1, Some(None)));
        room.sustain_lookup(key, 1);
        room.tick();

        let seed_query = sends.lock().unwrap().drain(..).find(|(to, packet)| {
            *to == seed && sent_get(packet, key)
        }).expect("initial lookup to the seed").1;
        let silent = (1..=8).map(|label| (id(label), endpoint(label))).collect::<Vec<_>>();
        inbox.lock().unwrap().push_back((seed, referrals(&seed_query, id(24), &silent)));
        room.tick();
        assert!(room.rpc.traversal_referrals(key).is_some_and(|nodes| {
            outside_replicas(nodes, key, id(25), &[])
        }));
        sends.lock().unwrap().clear();

        for (label, value, token) in [(25, host, b'a'), (26, host, b'b'), (27, room.bound(), b'c')] {
            let from = endpoint(label);
            room.targets[0].record(from, id(label), None, Instant::now(), true);
            let tx = room.rpc.direct_get_peers(from, key).unwrap();
            let mut packet = response(tx, id(label), room.bound(), Some(value));
            let token_at = packet.windows(9).position(|field| field == b"5:token1:").unwrap() + 9;
            packet[token_at] = token;
            inbox.lock().unwrap().push_back((from, packet));
            let (_, packet) = room.rpc.poll();
            let Some(EdenPacket::Reply(reply)) = packet else { panic!("matched peer-bearing reply") };
            room.reply(reply);
        }
        sends.lock().unwrap().clear();
        room.credit = SETTLED_PUBLISH_RESERVE;
        room.last_credit = Instant::now();

        blocked.store(true, std::sync::atomic::Ordering::Relaxed);
        room.dispatch_publications();
        let first = sends.lock().unwrap().drain(..).collect::<Vec<_>>();
        assert_eq!(first.len(), 1, "the first token sends despite eight silent closer referrals");
        assert_eq!(first[0].0, endpoint(25));
        assert!(first[0].1.windows(10).any(|field| field == b"5:token1:a"));

        blocked.store(false, std::sync::atomic::Ordering::Relaxed);
        room.dispatch_publications();
        let second = sends.lock().unwrap().drain(..).collect::<Vec<_>>();
        assert_eq!(second.len(), 1, "the paced issuer kept its distinct token");
        assert_eq!(second[0].0, endpoint(26));
        assert!(second[0].1.windows(10).any(|field| field == b"5:token1:b"));
        assert!(room.credit >= SETTLED_PUBLISH_RESERVE - CREDIT * 2);
        assert!(!room.publication_close_acked(key, 1));
        room.dispatch_publications();
        assert!(sends.lock().unwrap().is_empty(), "no duplicate send or self-only publish");
    }

    #[test]
    fn due_c2_write_precedes_fast_read_to_the_same_issuer_after_close_ack() {
        let sends = DatagramQueue::default();
        let address = SocketAddrV4::new(Ipv4Addr::new(127, 9, 0, 61), 1);
        let mut room = Room::with_datagram(ContendedSocket {
            receive: DatagramQueue::default(), sent: sends.clone(),
            blocked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            busy_ip: Ipv4Addr::UNSPECIFIED,
        }, &[], true).unwrap();
        let key = Id::from([0; 20]);
        let symmetric = Id::from([2; 20]);
        let issuer = Id::from([9; 20]);
        room.prefer_peer_issuers();
        assert!(room.start(key, 1, Some(None)));
        room.sustain_lookup(key, 1);
        assert!(room.start(symmetric, 1, None));

        let now = mainline::eden_now();
        room.targets[0].record(address, issuer, Some(vec![b'q']), now, true);
        room.targets[0].lookup_node(address, issuer).unwrap().peer_token = Some(now);
        let publication = room.targets[0].publish.as_mut().unwrap();
        publication.close_ack = true;
        publication.traversal_completed = true;
        room.targets[1].record(address, issuer, None, now, true);
        room.targets[1].fast = Some(FastLookup { next_round: now, ..FastLookup::new(now) });

        room.tick();
        let sent = sends.lock().unwrap();
        let (_, first_to_issuer) = sent.iter().find(|(to, _)| *to == address).unwrap();
        assert!(first_to_issuer.windows(13).any(|field| field == b"announce_peer"));
        assert!(first_to_issuer.windows(10).any(|field| field == b"5:token1:q"));
        assert!(!sent.iter().any(|(to, packet)| *to == address && sent_get(packet, symmetric)));
    }

    #[test]
    fn sparse_ack_does_not_displace_the_other_seven_issuers() {
        let sends = DatagramQueue::default();
        let mut room = Room::with_datagram(ContendedSocket {
            receive: DatagramQueue::default(), sent: sends.clone(),
            blocked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            busy_ip: Ipv4Addr::UNSPECIFIED,
        }, &[], true).unwrap();
        let key = Id::from([0; 20]);
        assert!(room.start(key, 1, Some(None)));
        room.sustain_lookup(key, 1);
        let now = mainline::eden_now();
        room.start_traversals(now, &[], None);
        room.rpc.cancel(key);
        let target = &mut room.targets[0];
        for label in 1..=8 {
            let address = SocketAddrV4::new(Ipv4Addr::new(127, 11, 0, label), 1);
            let issuer = Id::from([label; 20]);
            assert!(target.record(address, issuer, Some(vec![label]), now, true));
            if label == 1 {
                target.lookup_node(address, issuer).unwrap().ack = Some(now);
            }
        }
        // A fast reply already cleared the socket flight. This issuer used one
        // turn in this burst. The next seven belong to distinct fallback paths.
        let mut fast = FastLookup::new(now);
        fast.paced_acks.push(Id::from([1; 20]));
        fast.next_round = now + LOOKUP_RECOVERY;
        target.fast = Some(fast);
        target.ordinary.as_mut().unwrap().next_send = now;
        assert_eq!(room.lookup_more(now, &[], false), 0);
        assert_eq!(room.lookup_more(now + LOOKUP_RECOVERY, &[], false), REPLICAS - 1);
        let outgoing = sends.lock().unwrap();
        assert_eq!(outgoing.len(), REPLICAS - 1);
        let addresses: std::collections::HashSet<_> = outgoing.iter().map(|(to, _)| *to).collect();
        assert_eq!(addresses.len(), REPLICAS - 1);
        let already_served = SocketAddrV4::new(Ipv4Addr::new(127, 11, 0, 1), 1);
        assert!(!addresses.contains(&already_served));
    }

    #[test]
    fn host_rechecks_ack_issuers_between_fast_rounds_within_the_same_burst() {
        let sends = DatagramQueue::default();
        let mut room = Room::with_datagram(ContendedSocket {
            receive: DatagramQueue::default(), sent: sends.clone(),
            blocked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            busy_ip: Ipv4Addr::UNSPECIFIED,
        }, &[], true).unwrap();
        let key = Id::from([0; 20]);
        assert!(room.start(key, 1, Some(None)));
        room.sustain_lookup(key, 1);
        let now = mainline::eden_now();
        room.start_traversals(now, &[], None);
        room.rpc.cancel(key);
        let fallback = SocketAddrV4::new(Ipv4Addr::new(127, 11, 0, 1), 1);
        let target = &mut room.targets[0];
        for label in 1..=9 {
            let address = SocketAddrV4::new(Ipv4Addr::new(127, 11, 0, label), 1);
            let issuer = Id::from([label; 20]);
            assert!(target.record(address, issuer, Some(vec![label]), now, true));
            if address != fallback {
                target.lookup_node(address, issuer).unwrap().ack = Some(now);
            }
        }
        let native_round = now + LOOKUP_RECOVERY;
        let spacing = LOOKUP_RECOVERY / REPLICAS as u32;
        target.fast = Some(FastLookup {
            next_round: native_round, interval: LOOKUP_RECOVERY, rounds: 3, ..FastLookup::new(now)
        });
        target.ordinary.as_mut().unwrap().next_send = now + spacing;
        assert!(target.ordinary.as_ref().unwrap().waiting.is_empty());

        assert_eq!(room.lookup_more(now, &[], false), 0);
        let starting_budget = room.fast_remaining;
        for step in 1..REPLICAS as u32 {
            let at = now + spacing * step;
            assert_eq!(room.lookup_more(at, &[], false), 1, "paced ACK read at slot {step}");
            assert_eq!(room.lookup_more(at, &[], false), 0, "same slot spent twice");
            assert_eq!(room.maintain_peer_lookups(at, &[]), 0);
        }
        let before_native = sends.lock().unwrap().clone();
        assert_eq!(before_native.len(), REPLICAS - 1);
        let addresses: std::collections::HashSet<_> = before_native.iter().map(|(to, _)| *to).collect();
        assert_eq!(addresses.len(), REPLICAS - 1);
        assert!(!addresses.contains(&fallback));
        assert!(before_native.iter().all(|(_, packet)| sent_get(packet, key)));

        assert_eq!(room.lookup_more(native_round, &[], false), 1);
        assert!(room.ordinary_window.is_empty());
        assert_eq!(room.fast_remaining, starting_budget - REPLICAS);
        let outgoing = sends.lock().unwrap();
        assert_eq!(outgoing.len(), REPLICAS);
        assert_eq!(outgoing.back().unwrap().0, fallback);
    }

    #[test]
    fn c2_host_polls_acknowledged_issuers_and_rotates_the_overflow() {
        let sent = DatagramQueue::default();
        let mut room = Room::with_datagram(ContendedSocket {
            receive: DatagramQueue::default(), sent: sent.clone(),
            blocked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            busy_ip: Ipv4Addr::UNSPECIFIED,
        }, &[], true).unwrap();
        let id = |label| Id::from([label; 20]);
        let endpoint = |last| SocketAddrV4::new(Ipv4Addr::new(127, 10, 0, last), 1);
        let key = id(0);
        assert!(room.start(key, 1, Some(None)));
        room.sustain_lookup(key, 1);
        let now = Instant::now();
        room.start_traversals(now, &[], None);
        room.rpc.cancel(key);
        room.fast_remaining = 0;
        for label in 1..=18 {
            let target = &mut room.targets[0];
            assert!(target.record(endpoint(label), id(label), Some(vec![label]), now, true));
            if label > 8 {
                target.lookup_node(endpoint(label), id(label)).unwrap().ack = Some(now);
            }
        }
        let due = now + LOOKUP_RECOVERY;
        // Once around all of them every second while a code is shown.
        let around = Duration::from_secs(1);
        let spacing = around / REPLICAS as u32;
        for step in 0..REPLICAS as u32 {
            let time = due + spacing * step;
            assert_eq!(room.maintain_peer_lookups(time, &[]), 1);
            assert_eq!(room.maintain_peer_lookups(time, &[]), 0);
        }
        let round = sent.lock().unwrap().drain(..).map(|(address, query)| {
            assert!(sent_get(&query, key));
            address
        }).collect::<Vec<_>>();
        assert_eq!(round, (9..=15).chain([1]).map(endpoint).collect::<Vec<_>>());

        for (step, label) in [16, 17, 18, 2].into_iter().enumerate() {
            assert_eq!(room.maintain_peer_lookups(due + around + spacing * step as u32, &[]), 1);
            let (actual, query) = sent.lock().unwrap().pop_front().unwrap();
            assert_eq!(actual, endpoint(label));
            assert!(sent_get(&query, key));
        }
    }

    /// Public DHT nodes drop or ban who asks too often (libtorrent: 50 packets in ten seconds). Ten minutes of a host
    /// that waits with its code shown, its record held by ten nodes that answer and one that went silent.
    #[test]
    fn a_waiting_host_keeps_the_request_limits_and_slows_down() {
        struct NativeClock;
        impl Drop for NativeClock {
            fn drop(&mut self) { mainline::eden_set_test_time(None); }
        }
        let _native = NativeClock;
        let now = Instant::now();
        mainline::eden_set_test_time(Some(now));
        let (sent, receive) = (DatagramQueue::default(), DatagramQueue::default());
        let mut room = Room::with_datagram(ContendedSocket {
            receive: receive.clone(), sent: sent.clone(),
            blocked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            busy_ip: Ipv4Addr::UNSPECIFIED,
        }, &[], true).unwrap();
        let endpoint = |last| SocketAddrV4::new(Ipv4Addr::new(127, 10, 0, last), 1);
        let key = Id::from([0; 20]);
        assert!(room.start(key, 1, Some(None)));
        room.sustain_lookup(key, 1);
        room.start_traversals(now, &[], None);
        room.rpc.cancel(key);
        room.fast_remaining = 0;
        for label in 1..=11 {
            assert!(room.targets[0].record(endpoint(label), Id::from([label; 20]), Some(vec![label]), now, true));
        }
        let silent = endpoint(11);
        let mut asked: Vec<(u64, SocketAddrV4)> = Vec::new();
        for ms in (0..600_000u64).step_by(25) {
            let at = now + Duration::from_millis(ms);
            mainline::eden_set_test_time(Some(at));
            while let (true, packet) = room.rpc.poll() {
                if let Some(EdenPacket::Reply(reply)) = packet { room.reply(reply); }
            }
            room.events.clear();
            for node in room.targets[0].candidates.iter_mut().filter(|node| node.address != silent) {
                (node.responded_at, node.ack) = (at, Some(at));
            }
            room.lookup_more(at, &[], false);
            room.maintain_peer_lookups(at, &[]);
            for (to, query) in sent.lock().unwrap().drain(..) {
                asked.push((ms, to));
                if to != silent {
                    let id = Id::from([to.ip().octets()[3]; 20]);
                    receive.lock().unwrap().push_back((to, response(query_transaction(&query), id, endpoint(99), Some(endpoint(98)))));
                }
            }
        }
        let minute = |n: u64| asked.iter().filter(|(ms, _)| ms / 60_000 == n).count();
        assert!((400..=480).contains(&minute(0)) && minute(2) <= 480, "{} then {}", minute(0), minute(2));
        for n in 3..10 { assert!((200..=240).contains(&minute(n)), "minute {n}: {}", minute(n)); }
        for label in 1..=11 {
            let times: Vec<_> = asked.iter().filter(|(_, to)| *to == endpoint(label)).map(|(ms, _)| *ms).collect();
            assert!(times.windows(2).all(|pair| pair[1] - pair[0] >= 900), "node {label} asked again too soon");
        }
        assert!(asked.iter().filter(|(_, to)| *to == silent).count() <= 2, "a silent node is left alone");
    }

    /// A few seconds without a network: every node that holds the record missed two questions and is asked no more,
    /// while others still answer. The host would find nobody until the record's renewal at 28 s.
    #[test]
    fn a_host_whose_record_holders_all_went_silent_searches_again() {
        let seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        for silent in [7, 8] {
            let mut room = Room::with_datagram(BufferedSocket(DatagramQueue::default()), &[seed], true).unwrap();
            let key = Id::from([0; 20]);
            assert!(room.start(key, 1, Some(None)));
            room.sustain_lookup(key, 1);
            let now = mainline::eden_now();
            room.start_traversals(now, &[], None);
            room.rpc.cancel(key);
            for label in 1..=11u8 {
                let at = SocketAddrV4::new(Ipv4Addr::new(127, 10, 0, label), 1);
                assert!(room.targets[0].record(at, Id::from([label; 20]), Some(vec![label]), now, true));
            }
            for node in &mut room.targets[0].candidates[..8] { node.ack = Some(now); }
            for node in &mut room.targets[0].candidates[..silent] { node.lookup_misses = FAST_LOOKUP_MISSES; }
            let mut searches = Vec::new();
            for ms in (0..20_000u64).step_by(100) {
                let before = room.targets[0].queried;
                room.start_traversals(now + Duration::from_millis(ms), &[], None);
                if room.targets[0].queried != before { searches.push(ms); }
                room.rpc.cancel(key);
            }
            // Nobody answers the new searches either: one every five seconds, no faster.
            assert_eq!(searches, if silent == 8 { vec![5_000, 10_000, 15_000] } else { vec![] }, "{silent} of 8 silent");
        }
    }

    struct NativeClock;
    impl Drop for NativeClock {
        fn drop(&mut self) { mainline::eden_set_test_time(None); }
    }

    /// A DHT of 127.10.0.0/16 on the test clock. Who is not `silent` answers at the next step.
    struct Wire { rpc: EdenRpc, sent: DatagramQueue, receive: DatagramQueue, began: Instant, asked: Vec<(u64, SocketAddrV4)> }

    fn node(n: usize) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(127, 10, (n / 250) as u8, (n % 250 + 1) as u8), 1) }

    impl Wire {
        fn new() -> (NativeClock, Self) { Self::with(Vec::new()) }
        fn with(seeds: Vec<SocketAddrV4>) -> (NativeClock, Self) {
            let began = Instant::now();
            mainline::eden_set_test_time(Some(began));
            let (sent, receive) = (DatagramQueue::default(), DatagramQueue::default());
            let rpc = EdenRpc::with_datagram(Box::new(ContendedSocket {
                receive: receive.clone(), sent: sent.clone(),
                blocked: Arc::new(std::sync::atomic::AtomicBool::new(false)), busy_ip: Ipv4Addr::UNSPECIFIED,
            }), seeds, true).unwrap();
            (NativeClock, Self { rpc, sent, receive, began, asked: Vec::new() })
        }
        fn at(&mut self, ms: u64, silent: impl Fn(SocketAddrV4) -> bool) {
            mainline::eden_set_test_time(Some(self.began + Duration::from_millis(ms)));
            for (to, query) in self.sent.lock().unwrap().drain(..) {
                if silent(to) { continue; }
                let bytes = response(query_transaction(&query), Id::from([7; 20]), node(9_999), Some(node(9_998)));
                self.receive.lock().unwrap().push_back((to, bytes));
            }
            while let (true, _) = self.rpc.poll() {}
        }
        /// Asks if it is let. `holder`: a question to a node that holds the room's record.
        fn ask(&mut self, ms: u64, to: SocketAddrV4, holder: bool) -> bool {
            let key = Id::from([1; 20]);
            let result = if holder { self.rpc.fast_get_peers(to, key) } else { self.rpc.direct_get_peers(to, key) };
            if result.is_ok() { self.asked.push((ms, to)); }
            result.is_ok()
        }
    }

    fn most_in(window: u64, times: &[u64]) -> usize {
        times.iter().enumerate().map(|(index, at)| times[index..].partition_point(|later| *later < at + window)).max().unwrap_or(0)
    }

    /// The hard limits, for whoever uses the socket: a caller that asks as fast as it is let, for five minutes.
    #[test]
    fn no_minute_and_no_node_gets_more_than_its_limit() {
        let (_clock, mut wire) = Wire::new();
        for step in 0..30_000u64 {
            let ms = step * 10;
            wire.at(ms, |_| false);
            for n in 0..4 { wire.ask(ms, node((step * 4 + n) as usize % 1_500), n == 0); }
            wire.ask(ms, node(2_000), true);
        }
        let all: Vec<_> = wire.asked.iter().map(|(ms, _)| *ms).collect();
        let one: Vec<_> = wire.asked.iter().filter(|(_, to)| *to == node(2_000)).map(|(ms, _)| *ms).collect();
        let most = most_in(60_000, &all);
        assert!((3_000..=3_600).contains(&most), "{most} requests in a minute");
        assert!(most_in(60_000, &one) <= 90 && most_in(10_000, &one) <= 40, "one node: {} a minute", most_in(60_000, &one));
        assert!(all.iter().filter(|ms| **ms >= 240_000).count() > 2_000, "and it goes on");
    }

    /// Searches leave a part of the minute to the announces and the questions to the nodes that hold the record.
    #[test]
    fn a_room_keeps_its_share_of_the_minute() {
        let (_clock, mut wire) = Wire::new();
        for step in 0..3_000u64 {
            wire.at(step * 10, |_| false);
            for n in 0..4 { wire.ask(step * 10, node((step * 4 + n) as usize % 1_500), false); }
        }
        let searches = wire.asked.len();
        assert!((2_900..=3_000).contains(&searches), "{searches} searches");
        // A few at a time, and they answer: the limit here is the minute's, not that of the open requests.
        let mut ask = |from: usize, count: usize, ms: u64| (0..count).filter(|n| {
            let at = ms + *n as u64 / 4 * 10;
            wire.at(at, |_| false);
            wire.ask(at, node(from + n), true)
        }).count();
        let holders = ask(3_000, 100, 30_000);
        assert_eq!(holders, 100);
        // Questions and searches for the room leave the last ones to the announces.
        let more = ask(3_100, 1_000, 30_300);
        assert!(searches + holders + more < 3_600, "{}", searches + holders + more);
        assert!(wire.rpc.announce(node(6_000), Id::from([1; 20]), None, Box::from([1u8])).is_ok());
    }

    /// A host uses up its searches in the first half minute. A new code then: its key and its address at home are looked
    /// up all the same, and nothing else is (public DHT, two machines at home, 2027-01-01: joins 27 s later than with
    /// the first code, or not at all).
    #[test]
    fn a_new_code_gets_its_places_in_the_dht_in_a_minute_that_is_spent() {
        let (_clock, mut wire) = Wire::with((5_000..5_004).map(node).collect());
        for step in 0..3_000u64 {
            wire.at(step * 10, |_| false);
            for n in 0..4 { wire.ask(step * 10, node((step * 4 + n) as usize % 1_500), false); }
        }
        let (sent, receive, began) = (wire.sent.clone(), wire.receive.clone(), wire.began);
        let (mut room, _) = buffered_room();
        room.rpc = wire.rpc;
        let (main, other) = (Id::from([0x31; 20]), Id::from([0x32; 20]));
        let words = [0x20, 0x21, 0x22].map(|n| Id::from([n; 20]));
        assert!(room.start(main, 1, Some(None)) && room.start(other, 1, None));
        for id in words { assert!(room.register_host_lan_word(id, 1, 5)); }
        let mut asked = Vec::new();
        for step in 1..=300u64 {
            mainline::eden_set_test_time(Some(began + Duration::from_millis(30_000 + step * 10)));
            room.tick();
            for (to, query) in sent.lock().unwrap().drain(..) {
                for id in words.into_iter().chain([main, other]) { if sent_get(&query, id) && !asked.contains(&id) { asked.push(id); } }
                receive.lock().unwrap().push_back((to, response(query_transaction(&query), Id::from([7; 20]), node(9_999), None)));
            }
        }
        for id in words.into_iter().chain([main]) { assert!(asked.contains(&id), "{id:?} of {asked:?}"); }
        assert!(!asked.contains(&other), "a search that only helps waits for the next minute");
    }

    #[test]
    fn a_silent_node_is_asked_less_and_less_until_it_answers() {
        let (_clock, mut wire) = Wire::new();
        for ms in (0..260_000u64).step_by(100) {
            wire.at(ms, |to| to == node(1) && ms < 150_000);
            if ms % 1_000 == 0 { wire.ask(ms, node(2), true); }
            wire.ask(ms, node(1), true);
        }
        let times: Vec<_> = wire.asked.iter().filter(|(_, to)| *to == node(1)).map(|(ms, _)| *ms / 1_000).collect();
        let silent: Vec<_> = times.iter().filter(|second| **second < 138).collect();
        assert!((5..=7).contains(&silent.len()), "asked at {silent:?} s");
        assert!(silent.windows(2).skip(1).all(|pair| *pair[1] - *pair[0] >= 6), "asked at {silent:?} s");
        assert!(times.iter().filter(|second| **second > 150).count() > 20, "it is back: {times:?}");
    }

    /// Nobody answers: our own network was away. Nobody is shut out for that.
    #[test]
    fn the_silence_of_everybody_is_our_own() {
        let (_clock, mut wire) = Wire::new();
        for ms in (0..40_000u64).step_by(100) {
            wire.at(ms, |_| true);
            wire.ask(ms, node(1 + ms as usize / 100 % 4), true);
        }
        let late = wire.asked.iter().filter(|(ms, _)| *ms >= 30_000).count();
        assert!(late >= 12, "{late} requests in the last ten seconds");
    }

    /// Two hosts that start in the same moment: after some minutes their searches do not fall together any more.
    #[test]
    fn two_hosts_do_not_ask_in_step() {
        let seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let now = mainline::eden_now();
        let searches = [40u8, 200].map(|first| {
            let mut room = Room::with_datagram(BufferedSocket(DatagramQueue::default()), &[seed], true).unwrap();
            let id = |n: u8| Id::from([first + n; 20]);
            assert!(room.start(id(0), 1, Some(None)));
            for n in 1..4 { assert!(room.register_lan_word(id(n), 1, None)); }
            let mut times = Vec::new();
            for ms in (0..600_000u64).step_by(25) {
                let before: Vec<_> = room.targets.iter().map(|target| target.queried).collect();
                // Its record is held: only the renewal searches again.
                let publisher = &mut room.targets[0];
                assert!(publisher.record(node(1), Id::from([9; 20]), Some(vec![1]), now + Duration::from_millis(ms), true));
                publisher.candidates[0].ack = Some(now + Duration::from_millis(ms));
                publisher.has_value = true;
                room.start_traversals(now + Duration::from_millis(ms), &[], None);
                for (target, before) in room.targets.iter().zip(before) { if target.queried != before { times.push(ms); } }
                for n in 0..4 { room.rpc.cancel(id(n)); }
            }
            times
        });
        for times in &searches { assert!(times.len() > 100, "{}", times.len()); }
        let late = |times: &[u64]| times.iter().copied().filter(|ms| *ms > 300_000).collect::<Vec<_>>();
        let (one, other) = (late(&searches[0]), late(&searches[1]));
        let together = one.iter().filter(|ms| other.iter().any(|at| at.abs_diff(**ms) <= 100)).count();
        assert!(together * 5 < one.len(), "{together} of {} fall together", one.len());
    }

    /// Hosts do not ask in step: the round of each is longer by a share its own key gives.
    #[test]
    fn two_codes_do_not_ask_in_step() {
        assert_eq!(host_round(Id::from([0; 20]), true), HOST_LOOKUP);
        let other = host_round(Id::from([255; 20]), true);
        assert!(other > HOST_LOOKUP && other < HOST_LOOKUP * 5 / 4);
        assert!(host_round(Id::from([255; 20]), false) >= LOOKUP_RECOVERY);
    }

    /// Nobody at home: the three searches for a player on the home network were over half of a waiting host's requests.
    #[test]
    fn a_home_search_that_finds_nobody_slows_down() {
        let seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let mut room = Room::with_datagram(BufferedSocket(DatagramQueue::default()), &[seed], true).unwrap();
        let word = Id::from([3; 20]);
        assert!(room.register_lan_word(word, 1, None));
        let now = mainline::eden_now();
        let mut searches = Vec::new();
        for ms in (0..300_000u64).step_by(100) {
            let before = room.targets[0].queried;
            room.start_traversals(now + Duration::from_millis(ms), &[], None);
            if room.targets[0].queried != before { searches.push(ms); }
            room.rpc.cancel(word);
        }
        let between = |from: u64, to: u64| searches.iter().filter(|ms| (from..to).contains(*ms)).count();
        assert!(between(0, 16_000) >= 7, "quick while somebody may just be joining: {searches:?}");
        assert!((6..=8).contains(&between(120_000, 180_000)), "then every eight seconds: {searches:?}");
    }

    #[test]
    fn c2_direct_credit_cannot_starve_settled_placement_and_preserves_fifo() {
        let (mut room, inbox) = buffered_room();
        let key = Id::from([0; 20]);
        let id = |label| Id::from([label; 20]);
        let endpoint = |label| SocketAddrV4::new(Ipv4Addr::new(127, 11, 0, label), 1);
        room.prefer_peer_issuers();
        assert!(room.start(key, 1, Some(None)));
        room.sustain_lookup(key, 1);
        let now = Instant::now();
        room.targets[0].publish.as_mut().unwrap().traversal_completed = true;
        room.targets[0].record(endpoint(1), id(1), Some(vec![1]), now, true);

        let candidate = |room: &mut Room, label, seen| {
            let target = &mut room.targets[0];
            target.record(endpoint(label), id(label), Some(vec![label]), now, true);
            target.lookup_node(endpoint(label), id(label)).unwrap().peer_token = Some(seen);
        };
        for label in 11..=20 {
            candidate(&mut room, label, now + Duration::from_micros(u64::from(label)));
        }
        room.credit = CREDIT * 9;
        room.last_credit = now;
        room.dispatch_publications();
        assert_eq!(room.pending.len(), 8);
        assert!(!room.pending.values().any(|p| p.issuer == id(1)));

        // Freshly returned duplicates do not extend the direct send count.
        let pending = room.pending.iter().map(|(&tx, p)| (tx, p.address, p.issuer)).collect::<Vec<_>>();
        for (tx, address, issuer) in pending {
            inbox.lock().unwrap().push_back((address, response(tx, issuer, room.bound(), None)));
            let (_, packet) = room.rpc.poll();
            let Some(EdenPacket::Reply(reply)) = packet else { panic!("matched announce acknowledgement") };
            room.reply(reply);
        }
        room.targets[0].candidates.retain(|node| node.id != id(11));
        candidate(&mut room, 11, now); // Same issuer after candidate eviction.
        candidate(&mut room, 21, now + Duration::from_micros(21));
        candidate(&mut room, 22, now + Duration::from_micros(22));
        room.dispatch_publications();
        assert_eq!(room.pending.len(), 1);
        assert_eq!(room.pending.values().next().unwrap().issuer, id(1));
        assert!(room.credit < CREDIT);
        room.dispatch_publications();
        assert_eq!(room.pending.len(), 1);

        // Four existing refill slots release older pending destinations and
        // the later peer even though duplicate and fresh hints still arrive.
        room.last_credit = Instant::now() - CREDIT * 4;
        room.dispatch_publications();
        for label in 19..=22 {
            assert!(room.pending.values().any(|p| p.issuer == id(label)));
        }
        assert_eq!(room.pending.len(), 5);
        assert!(room.credit < CREDIT);
    }

    #[test]
    fn c2_credit_refill_sends_the_current_generation_and_leaves_stale_tokens_behind() {
        let (mut room, _) = buffered_room();
        let key = Id::from([0; 20]);
        let issuer = |label| Id::from([label; 20]);
        let address = |label| SocketAddrV4::new(Ipv4Addr::new(127, 13, 0, label), 1);
        let now = Instant::now();
        room.prefer_peer_issuers();
        assert!(room.start(key, 1, Some(None)));
        room.sustain_lookup(key, 1);
        let seed_candidate = |room: &mut Room, label, seen| {
            let target = &mut room.targets[0];
            assert!(target.record(address(label), issuer(label), Some(vec![label]), seen, true));
            target.lookup_node(address(label), issuer(label)).unwrap().peer_token = Some(seen);
        };
        seed_candidate(&mut room, 1, now);
        room.credit = Duration::ZERO;
        room.last_credit = now;
        room.dispatch_publications();
        assert!(room.pending.is_empty());
        assert_eq!(room.targets[0].candidates[0].peer_token, Some(now));

        room.stop_target(key, 1);
        assert!(room.start(key, 2, Some(None)));
        room.sustain_lookup(key, 2);
        seed_candidate(&mut room, 2, now - TOKEN_AGE);
        seed_candidate(&mut room, 3, now);
        room.last_credit = now - CREDIT;
        room.dispatch_publications();
        assert_eq!(room.pending.len(), 1);
        let request = room.pending.values().next().unwrap();
        assert_eq!((request.generation, request.address, request.issuer), (2, address(3), issuer(3)));
        assert!(!request.refresh);
        assert!(room.credit < CREDIT);
    }

    #[test]
    fn c2_previous_generation_and_unmatched_source_cannot_seed_a_new_write() {
        let (mut room, inbox) = buffered_room();
        let local = room.bound();
        let address = |label| SocketAddrV4::new(Ipv4Addr::new(127, 12, 0, label), 1);
        let key = Id::from([0; 20]);
        let id = Id::from([9; 20]);
        let wrong = Id::from([10; 20]);
        let from = address(11);
        let host = address(12);
        room.prefer_peer_issuers();

        assert!(room.start(key, 1, Some(None)));
        room.sustain_lookup(key, 1);
        room.targets[0].record(from, id, None, Instant::now(), true);
        let tx = room.rpc.direct_get_peers(from, key).unwrap();
        // The same transaction arriving at a different source or with a
        // different issuer must never bind the recorded candidate's token.
        inbox.lock().unwrap().push_back((address(14), response(tx, id, local, Some(host))));
        inbox.lock().unwrap().push_back((from, response(tx, wrong, local, Some(host))));
        for _ in 0..2 {
            if let (_, Some(EdenPacket::Reply(reply))) = room.rpc.poll() { room.reply(reply); }
        }
        assert!(room.targets[0].candidates.iter().all(|c| c.peer_token.is_none()));
        room.dispatch_publications();
        assert!(room.pending.is_empty());

        let next_from = address(15);
        room.targets[0].record(next_from, id, None, Instant::now(), true);
        let next = room.rpc.direct_get_peers(next_from, key).unwrap();
        room.stop_target(key, 1);
        assert!(room.start(key, 2, Some(None)));
        room.sustain_lookup(key, 2);
        room.targets[0].record(next_from, id, None, Instant::now(), true);
        inbox.lock().unwrap().push_back((next_from, response(next, id, local, Some(host))));
        if let (_, Some(EdenPacket::Reply(reply))) = room.rpc.poll() { room.reply(reply); }
        room.dispatch_publications();
        assert!(room.targets[0].candidates[0].peer_token.is_none());
        assert!(room.pending.is_empty());

        // Retain an old peer-bearing hint while its ordinary token ages.
        // An expired token may trigger a refresh, but never a direct write.
        let now = Instant::now();
        room.targets[0].record(next_from, id, Some(vec![1]), now, true);
        let candidate = room.targets[0].lookup_node(next_from, id).unwrap();
        candidate.token_at = Some(now - TOKEN_AGE);
        candidate.peer_token = candidate.token_at;
        room.dispatch_publications();
        assert!(room.pending.values().all(|pending| pending.refresh));
    }

    #[test]
    fn aged_lookup_repolls_despite_raw_value_and_honors_verified_route() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let receive = DatagramQueue::default();
        let sent = DatagramQueue::default();
        let blocked = Arc::new(AtomicBool::new(true));
        let busy = Ipv4Addr::new(127, 0, 0, 1);
        let mut room = Room::with_datagram(ContendedSocket {
            receive, sent: sent.clone(), blocked: blocked.clone(), busy_ip: busy,
        }, &[], true).expect("fixture transport");
        let keys = [Id::from([101; 20]), Id::from([102; 20])];
        for key in keys {
            assert!(room.start(key, 1, None));
        }
        let start = Instant::now() - Duration::from_secs(20);
        room.start_traversals(start, &[], None);
        room.fast_remaining = 0;
        for (index, target) in room.targets.iter_mut().enumerate() {
            target.has_value = true; // Value decoded successfully, but still no verified route.
            for node in 1..=REPLICAS {
                let ip = Ipv4Addr::new(127, 0, index as u8, node as u8);
                target.record(SocketAddrV4::new(ip, 2), Id::from([node as u8; 20]), None, start, true);
            }
            room.rpc.cancel(target.id);
        }
        let due = start + Duration::from_secs(20);
        room.start_traversals(due, &[], None);
        assert!(keys.iter().all(|key| !room.rpc.has_traversal(*key)));
        let spacing = LOOKUP_RECOVERY / REPLICAS as u32;
        for step in 0..4 {
            let now = due + spacing * step;
            assert_eq!(room.maintain_peer_lookups(now, &[]), 1);
            assert_eq!(room.maintain_peer_lookups(now, &[]), 0);
        }
        assert_eq!(room.targets[0].ordinary.as_ref().unwrap().waiting.len(), 4);
        assert!(sent.lock().unwrap().iter().all(|(_, query)| sent_get(query, keys[0])));
        blocked.store(false, Ordering::Relaxed);
        for step in 4..8 {
            let now = due + spacing * step;
            assert_eq!(room.maintain_peer_lookups(now, &[]), 2);
            assert_eq!(room.maintain_peer_lookups(now, &[]), 0);
        }
        let datagrams = sent.lock().unwrap();
        assert_eq!(datagrams.iter().filter(|(_, query)| sent_get(query, keys[0])).count(), 8);
        assert!(datagrams.iter().any(|(addr, _)| *addr.ip() == busy), "carry the refused responder");
        drop(datagrams);
        assert!(room.set_usable_route(keys[0], 1, true));
        assert!(!room.set_usable_route(keys[0], 2, false));
        assert_eq!(room.maintain_peer_lookups(due + LOOKUP_RECOVERY, &[]), 1);
        assert!(room.set_usable_route(keys[0], 1, false));
        // The depleted responder set recovers only once no eligible issuer is left.
        for candidate in &mut room.targets[0].candidates {
            candidate.lookup_misses = FAST_LOOKUP_MISSES;
        }
        let recovery_seed = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3);
        room.bootstrap(&[recovery_seed]);
        room.start_traversals(due + Duration::from_secs(2), &[], None);
        assert!(room.rpc.has_traversal(keys[0]));
    }

    #[test]
    fn fast_lookup_backoff_and_absolute_window() {
        let start = Instant::now();
        let mut fast = FastLookup::new(start);
        for due_ms in [500, 1500, 3500, 5500] {
            let due = start + Duration::from_millis(due_ms);
            assert!(fast.active(due));
            assert_eq!(fast.next_round, due);
            fast.advance(due);
        }
        assert!(!fast.active(start + Duration::from_millis(5500)));
        let fresh = FastLookup::new(start);
        assert!(!fresh.active(start + FAST_LOOKUP_WINDOW));
    }

    #[test]
    fn fast_lookup_retires_a_responder_on_two_timeouts_or_matched_error() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut room = Room::new(bind, &[], true).expect("loopback transport");
        let target = Id::from([0; 20]);
        assert!(room.start(target, 1, None));
        let issuer = Id::from([1; 20]);
        let error_issuer = Id::from([2; 20]);
        let no_reply = loopback_address(&private_fixture_receiver(1));
        let error_reply = loopback_address(&private_fixture_receiver(2));
        let now = Instant::now();
        room.targets[0].record(no_reply, issuer, None, now, true);
        room.targets[0].record(error_reply, error_issuer, None, now, true);
        for expected in 1..=2 {
            room.fast_pending.insert(1, FastPending {
                address: no_reply, target, generation: 1, issuer, expires: now,
            });
            room.lookup_more(now, &[], false);
            assert_eq!(room.targets[0].lookup_node(no_reply, issuer).unwrap().lookup_misses, expected);
        }
        room.fast_pending.insert(2, FastPending {
            address: error_reply, target, generation: 1, issuer: error_issuer, expires: now + TIMEOUT,
        });
        room.reply(EdenReply {
            from: error_reply, author: None, observed: None, transaction: 2, target: Some(target),
            peer_response: false, traversal: false, sent_at: now, token: None, values: Vec::new(),
            acknowledgement: false, error: true,
        });
        assert_eq!(room.targets[0].lookup_node(error_reply, error_issuer).unwrap().lookup_misses, FAST_LOOKUP_MISSES);
        assert!(!room.targets[0].has_value);
        assert!(room.fast_pending.is_empty());
    }

    #[test]
    fn unsettled_publication_spends_four_and_reserves_eight_for_changed_rank() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut room = Room::new(bind, &[], true).expect("loopback transport");
        let id = Id::from([0; 20]);
        assert!(room.start(id, 1, Some(None)));
        let listeners: Vec<_> = (1..=17).map(private_fixture_receiver).collect();
        for (index, listener) in listeners.iter().enumerate().skip(8).take(REPLICAS - 1) {
            room.targets[0].record(loopback_address(listener), Id::from([index as u8 + 1; 20]),
                Some(vec![1]), Instant::now(), true);
        }
        room.publish();
        assert_eq!(room.pending.len(), 4);
        assert_eq!(room.credit, SETTLED_PUBLISH_RESERVE);
        room.pending.clear();
        room.credit += CREDIT;
        room.publish();
        assert!(room.pending.is_empty(), "refill must not reset the startup spending limit");

        for (index, listener) in listeners.iter().take(8).enumerate() {
            room.targets[0].record(loopback_address(listener), Id::from([index as u8 + 1; 20]),
                Some(vec![1]), Instant::now(), true);
        }
        room.publish();
        assert!(room.targets[0].publish.as_ref().unwrap().rank_ready,
            "eight eligible ranked replies release the reserve on this pass");
        assert_eq!(room.pending.len(), 8);
        assert!(room.pending.values().all(|pending| pending.issuer.as_bytes()[0] <= 8));
    }

    #[test]
    fn traversal_completion_unblocks_unsettled_publication() {
        let mut publication = Publication::new(None);
        assert!(!publication.settled());
        publication.traversal_completed = true;
        assert!(publication.settled());
    }

    #[test]
    fn repeated_referral_in_both_partitions_does_not_change_rank() {
        let id = |n| Id::from([n; 20]);
        let target = id(0);
        // Same ID appears once in each ordered partition.
        let short = [2, 3, 4, 5, 2, 6, 7, 8].map(id);
        assert!(!known_close(short.into_iter(), target, id(1), &[]));
        assert!(!outside_replicas(short.into_iter(), target, id(9), &[]));
        let full = [2, 3, 4, 5, 2, 6, 7, 8, 10].map(id);
        assert!(known_close(full.into_iter(), target, id(9), &[id(2)]));
        assert!(!known_close(full.into_iter(), target, id(9), &[id(1)]));
        assert!(outside_replicas(full.into_iter(), target, id(11), &[]));
    }

    #[test]
    fn unresolved_visits_keep_the_eight_credits_reserved() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let silent = private_fixture_receiver(25);
        let mut room = Room::new(bind, &[loopback_address(&silent)], true).expect("loopback transport");
        let id = Id::from([0; 20]);
        assert!(room.start(id, 1, Some(None)));
        room.start_traversals(Instant::now(), &[], Some(id));
        let listeners: Vec<_> = (1..=8).map(private_fixture_receiver).collect();
        for (index, listener) in listeners.iter().enumerate() {
            room.targets[0].record(loopback_address(listener), Id::from([index as u8 + 1; 20]),
                Some(vec![1]), Instant::now(), true);
        }
        room.publish();
        let state = room.targets[0].publish.as_mut().unwrap();
        assert!(!state.settled());
        room.publish();
        assert!(room.rpc.has_traversal(id));
        assert_eq!(room.pending.len(), 4);
        assert_eq!(room.credit.as_secs(), SETTLED_PUBLISH_RESERVE.as_secs());
    }

    #[test]
    fn all_krpc_sends_share_the_ip_limit_and_accelerated_requests_do_not_overlap() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut rpc = EdenRpc::new(bind, Vec::new(), true).expect("loopback transport");
        let id = Id::from([1; 20]);
        let first = private_fixture_receiver(1);
        let address = loopback_address(&first);
        rpc.direct_get_peers(address, id).expect("ordinary get");
        assert_eq!(rpc.fast_get_peers(address, id).expect_err("ordinary outstanding").kind(), io::ErrorKind::WouldBlock);
        let second = UdpSocket::bind(SocketAddrV4::new(*address.ip(), 0)).expect("second receiver on same IP");
        let second_addr = loopback_address(&second);
        rpc.fast_get_peers(second_addr, id).expect("accelerated get");
        assert_eq!(rpc.announce(second_addr, id, None, vec![1].into()).expect_err("accelerated outstanding").kind(),
            io::ErrorKind::WouldBlock);
        for _ in 0..2 {
            rpc.announce(address, id, None, vec![1].into()).expect("publication within IP budget");
        }
        assert_eq!(rpc.direct_get_peers(address, id).expect_err("IP budget spent").kind(), io::ErrorKind::WouldBlock);
        let different = private_fixture_receiver(2);
        rpc.direct_get_peers(loopback_address(&different), id).expect("different IP may send");
    }

    #[test]
    fn expired_responders_release_rank_and_retries_keep_full_reserve() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut room = Room::new(bind, &[], true).expect("bind a loopback transport");
        let id = Id::from([0; 20]);
        assert!(room.start(id, 1, Some(None)));
        let stale = Instant::now() - TOKEN_AGE;
        let listeners: Vec<_> = (0..9).map(|_| UdpSocket::bind(bind).expect("fixture receiver")).collect();
        for (index, listener) in listeners.iter().enumerate() {
            let std::net::SocketAddr::V4(address) = listener.local_addr().expect("fixture address")
                else { panic!("expected loopback IPv4 listener"); };
            let issuer = Id::from([index as u8 + 1; 20]);
            let candidate = Candidate {
                address, id: issuer, token: if index < 8 { vec![] } else { vec![1] },
                token_at: Some(if index < 8 { stale } else { Instant::now() }),
                responded_at: if index < 8 { stale } else { Instant::now() },
                ack: None, attempts: 0, reacquired: index < 8, cooldown: None, lookup_misses: 0,
                peer_token: None,
                written: false,
                reported: None,
            };
            room.targets[0].candidates.push(candidate);
        }
        room.publish();
        let ninth = room.targets[0].candidates[8].address;
        assert_eq!(room.pending.len(), 1);
        assert_eq!(room.pending.values().next().map(|send| send.address), Some(ninth));
        room.pending.clear();
        room.targets[0].publish.as_mut().unwrap().traversal_completed = true;
        room.credit = RETRY_RESERVE + Duration::from_millis(500);
        room.last_credit = Instant::now();
        room.publish();
        assert!(room.pending.is_empty());
    }

    /// One port holds for everybody but a few nodes: it is announced by number, and a node that may hold another one
    /// is told again. Until some node disagrees the announce stays what it was.
    #[test]
    fn a_known_public_port_is_announced_and_told_again_where_another_one_may_be_held() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut room = Room::new(bind, &[], true).expect("bind a loopback transport");
        assert!(room.start(Id::from([0; 20]), 1, Some(None)));
        room.targets[0].publish.as_mut().unwrap().traversal_completed = true;
        let nodes: Vec<_> = [Some(1300), Some(1301), None].into_iter().enumerate().map(|(index, reported)| {
            let listener = private_fixture_receiver(index as u8 + 1);
            listener.set_nonblocking(true).unwrap();
            let now = Instant::now();
            room.targets[0].candidates.push(Candidate {
                address: loopback_address(&listener), id: Id::from([index as u8 + 1; 20]), token: vec![1], token_at: Some(now),
                responded_at: now, ack: None, attempts: 0, reacquired: false, cooldown: None, lookup_misses: 0,
                peer_token: None, written: false, reported,
            });
            listener
        }).collect();
        let announces = |nodes: &[UdpSocket]| nodes.iter().map(|node| {
            let mut bytes = [0; 512];
            node.recv(&mut bytes).ok().map(|n| {
                let has = |field: &[u8]| bytes[..n].windows(field.len()).any(|part| part == field);
                (has(b"13:announce_peer"), has(b"12:implied_porti1e"), has(b"4:porti1300e"))
            })
        }).collect::<Vec<_>>();
        let acked = |room: &mut Room| {
            for (_, sent) in room.pending.drain() {
                let node = room.targets[0].candidates.iter_mut().find(|node| node.address == sent.address).unwrap();
                node.ack = Some(Instant::now());
            }
        };
        room.publish();
        assert_eq!(announces(&nodes), [Some((true, true, false)); 3]);
        acked(&mut room);
        room.publish();
        assert_eq!(announces(&nodes), [None; 3]);
        room.set_public_port(Some(1300));
        room.publish();
        assert_eq!(announces(&nodes), [None, Some((true, false, true)), Some((true, false, true))]);
        acked(&mut room);
        room.set_public_port(Some(1300));
        room.publish();
        assert_eq!(announces(&nodes), [None; 3]);
    }

    #[test]
    fn normal_routing_never_sends_krpc_to_loopback_even_with_lan_enabled() {
        let fixture = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a loopback receiver");
        let std::net::SocketAddr::V4(destination) = fixture.local_addr().expect("fixture address")
            else { panic!("expected loopback IPv4 listener"); };
        let mut rpc = EdenRpc::new(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), Vec::new(), true)
            .expect("normal transport");
        let error = rpc.direct_get_peers(destination, Id::from([0; 20])).expect_err("blocked scope");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
