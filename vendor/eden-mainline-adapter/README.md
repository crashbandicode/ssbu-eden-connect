# R575 Eden Mainline adapter

One incremental BEP 5 publisher running directly on Mainline Rpc. The published Mainline 8.0.1 archive SHA-256 is 43e632c9dd114af78fdccb1169f01b89ccc10590df11e55f07cc56c857537de6. The pinned source patch is in vendor/mainline. Cargo.lock pins the upstream registry dependencies. The MIT upstream licence is present in the vendor tree. Build with Rust 1.98.1 and Cargo locked. Native Windows and Android final links belong to the author lane.

## Eden call sequence

Use eden_dht.h. Open one handle on the Eden session thread. Pass the selected local IPv4 binding and the LAN flag. Use numeric seeds only. The session can start lookup and announce with no seeds and inject asynchronously resolved public contacts through eden_dht_seed. After creating a target, use the same chosen generation for its lookup and announce. Both calls share a GetPeers traversal, and publication begins at the first eligible token. No wait-for-completion control exists in this adapter.

Poll the handle from the owning thread. Supply independent event, value and raw buffers. Callbacks run synchronously from the C++ consumer of the event and value arrays. Values are hints. Eden owns its existing scope, candidate policy, EDP2 authentication and ENet handoff. Process a successful authentication before stopping the handle for handoff. Stop is synchronous and leaves a null handle. EDEN_DHT_PANIC leaves a poisoned handle that permits stop. A size shortage leaves the leading record queued for a larger buffer. Grow only the caller buffer indicated by the returned required size. A practical starter is 64 events, 256 compact values and 512 bytes per poll. A repeated poll services another bounded receive batch. Do not interpret an observed public endpoint as the local binding.

Eden owns file I/O. For optional seeding, export contacts as caller-owned endpoints and re-seed them as numeric contacts. Export omits private and expired contacts. No write token crosses the ABI. Peer and raw buffers are process-local. Use equality or run-local labels when logging the events.

## Implementation scope

The pinned RPC patch exposes a narrow direct API, nonblocking EDP2 demultiplexing, matched reply and successful-send metadata, exact directed request support, and contact reseeding. RPC automatic serving is disabled in this path. Raw datagrams are checked for EDP2 v1 shape and dispatched to the existing caller authentication. The publication budget starts with 12 credits and refills at one per second with eight publication requests in flight. Directed token refreshes, retries and send errors share that budget. The sender ranks recent, eligible GetPeers traversal responders by exact XOR distance. A responder counts toward the closest eight even if its reply had no usable token. A credit can go only to a member of those eight. Reply processing runs before publication so queued closer responses can affect that round. Publication starts immediately with up to four credits per target while retaining eight in the shared balance. The reserve is released when the full closest eight have held their places for 200 ms or that target's initial traversal ends. A two-second deadline from the first usable token releases the reserve even if the rank is still changing. The traversal stays active so late replies can provide closer issuers and peer values. Re-search keeps the same generation and learned responder set.

The same lookup policy applies when the host searches a guest ID. Up to three unresolved targets can have a six-second accelerated window. The first round is eligible at +500 ms, with successive intervals of one, two and two seconds. Each of up to four rounds sends to at most eight recent ranked responders. One timeout increases the endpoint's miss count and a valid response clears it. Two consecutive misses or a matched KRPC error retire the endpoint from fast probing for that target. No accelerated probe can overlap any outstanding request to that endpoint, including an ordinary traversal request or announce. The directed refresh stops once a value is queued, while ordinary discovery continues. Full traversal repeats keep their existing two-second floor even while accelerated probes are active. Initial lookup and seed injection remain immediate. The Eden path uses the matched primary traversal response as the liveness check, saving the separate companion ping for each visit. Routing maintenance still uses its own pings when due. Its separate table-population walk waits for active peer traversals, which already populate the same routing table, and uses a two-second retry floor when no peer traversal is running.

### Query ceilings

The transport sends at most 256 KRPC datagrams per rolling second for one handle, and at most four per rolling second to any one destination IPv4 address. Requests, pings, announcements and any KRPC replies share the gate. The directed subset is at most eight per target per rolling second, 24 per handle per rolling second and 96 per handle across its lifetime, even if targets are replaced. One target generation can spend at most 32 directed packets. No counter resets on target or traversal restart. A handle active for T seconds can send at most 256 × ceil(T) KRPC datagrams, and at most 4 × ceil(T) to one IP. Continuing ordinary discovery has that time-dependent ceiling. Raw EDP2 is outside these KRPC counts.

BEP 5 defines the request and error protocol. As a receiver reference, libtorrent 2.0.11 defaults to 50 datagrams per source IP in ten seconds with a five-minute block on crossing the threshold. One adapter handle sends at most 40 KRPC datagrams to one IP over that period. Other handles and traffic behind the same NAT contribute separately to the receiver's tally, and receivers can use stricter settings. [BEP 5](https://www.bittorrent.org/beps/bep_0005.html) · [libtorrent 2.0.11 blocker](https://github.com/arvidn/libtorrent/blob/v2.0.11/src/kademlia/dos_blocker.cpp#L43-L99)

## Validation

XPS offline loopback tests cover public-format token and announce, a silent fixture seed, first ACK before its timeout, guest value lookup, raw delivery on the same binding, short output buffer recovery and immediate same-port rebind.

The local fixtures check public destination scope, the retry and initial publication reserves, tokenless responders in the rank, backoff, transaction overlap, per-IP pacing, retirement on misses/errors, the fast session and target caps and retrieval during an open traversal.

Bundle 02 incorporates the reviewed scope patch (008dfdc58ebb80e1053b5d90e636b030b80c152e88ea252427420d9d19cf927e) and refresh patch (3138dfdd349859175e7a2e0c592cb2c305a8550971cee51117c273989bffa80c). The public unicast guard applies to all KRPC sends, including referrals. Explicit loopback-only fixture transports remain valid. EDP2 LAN mode retains the existing limited broadcast. Retries preserve the full credit reserve. A recent responder continues to count in the rank even when its refresh is exhausted.

Standalone receipts are stored beside the archives. The author owns the integrated XPS ↔ Yoga acceptance runs.

## Skyline Rust integration

Use `eden-mainline-adapter` as a Cargo path dependency pointing at this directory.
`Rendezvous::new(socket, seeds)` takes a caller-configured nonblocking IPv4
datagram transport and numeric seed addresses. Implement `DatagramSocket` on a
wrapper around the SDK fd owner. Its `send_to` returns success only after a
complete datagram. Its `recv_from` returns `Ok(None)` when there is nothing to
read. Keep the caller's network and visit admission checks on both operations.
Use `Rendezvous::with_lan` for the existing LAN EDP2 path if the caller has
qualified the interface and subnet and has configured broadcast where needed.

Call `lookup(key, generation)` and `announce(key, generation, None)` from the
caller worker. `None` uses the UDP binding's implied port. Drive `tick()` and
drain `next_event()` there. `ANNOUNCE_ACK`, `OBSERVED`, `PEERS` and `RAW` are
independent events. An ACK concerns public DHT publication. Use the returned
peer values and raw EDP2 packets in the caller's validation flow. `cancel`
retires one generation. `contacts()` and `seed()` export and reload numeric
bootstrap contacts. Use `stats()` for bounded-queue drops and send deferrals.

A retained SDK socket owner can outlive `Rendezvous` and feed gameplay at the
same binding. Move receive ownership to that path after dropping or stopping
the adapter reader. Switch uses Skyline's SDK tick and `nnsdk` entropy.
Switch `tracing` is compiled with `max_level_off`; the event API is available
for the caller's existing redacted diagnostics.


## R608 traversal backpressure and publication counters

Drive one worker tick followed by a complete event drain. A traversal visit
deferred by `WouldBlock` stays pending, including its first-round seed visits.
For any destination IP, first-round visits precede continued work and visits of
the same class run in arrival order. This uses Mainline's existing rolling
256/s aggregate, 4/s per destination IP and 256 in-flight limits. No timer
interval or request timeout needs to change at the caller.

The main rendezvous id uses an implied port. Give explicit ports to LAN-word
records. The adapter reserves the initial announce credit for the main id while
its replica set is unsettled. If NAT classification changes, the latest new
implied-port target takes priority. Session code can defer starting LAN searches
until the main publication has its first acknowledged close replica.

`Rendezvous::stats().traversal_refusals` counts traversal send attempts that
returned `WouldBlock`. It is separate from the existing send-deferral count.
`Rendezvous::publication_stats(target, generation)` returns `acks` (cumulative
matched successful announces including refreshes) and `published` (tracked
issuers with a fresh ACK). An absent target or generation returns zero counts.
The C ABI provides the same fields through `eden_dht_poll_v2` and
`eden_dht_publication_stats`. The original poll entry point and result layout
are still available. Publish only the counts in application logs.

The nine-target fixture runs with caller-owned synthetic UDP and a 35 ms
scheduled reply delay. The close replicas share destination IPs with the seeds.
Run it with `cargo run --locked --offline --example r608_nine_targets`. Its
stdout contains only timings, event counts and refusal counts.


## R611 startup scheduling

The implied-port publication selected by the most recent announce is the main publication. Register the peer’s two ordinary lookup ids before any LAN-word lookup ids. This is the existing ordering in Eden and SSC. Additional lookups and other publications wait for a matched ACK from a close main issuer. Lookup-only sessions can start without a main publication. The initial foreground lookup can proceed before the main ACK. Its no-value recovery traffic waits until the main's first traversal completes or its close ACK arrives.

The first learned main visit at a destination can advance once per rolling one-second window. First-round/FIFO ordering serves the rest. An address with a full destination window is eligible again on the first caller tick on or after its earliest accepted send expires. A real traversal completion or eight eligible ranked responders with no unresolved improving visit releases the announce reserve. There is no quiet-period hold. The two-second period starts a recovery traversal only while no value or current publication is known. The wire and announce budgets are unchanged.

The room, Rust and C caller interfaces are the same as bundle 06 and Switch 03. Publication and refusal counters keep their existing meanings. Reservation of a rate-blocked visit avoids counting duplicate attempts before the same budget slot opens.


## Combined R635 room flow

Run `SecureRendezvous::new`, `tick` and any Argon2 or PAKE work on the existing
networking worker. The caller supplies numeric bootstrap contacts, OS entropy,
UTC seconds and a monotonic millisecond clock. The game hook and the SSC
`Attempt::start` only initialize or dispatch worker state. The worker keeps a
single fallible 4 MiB workspace until the attempt ends.

The host UI reads `code_display()` in Rust or `eden_room_v3_display` in C.
Only the Current state exposes a canonical eight-symbol room code and its
remaining seconds. Format that snapshot with `RoomCode::display()` or
`eden_room_code_display` for both the local label and clipboard. The display
is nine ASCII bytes including the hyphen. A freshly opened room can be
Refreshing until its initial close ACK. A rotation can also be Refreshing
when the prepared record has not received a close ACK. The display lifetime
is five minutes and the previous invitation's grace ends 60 seconds after
its original deadline.

Use `RoomCode::canonicalize` or `eden_room_code_canonicalize` to validate
entered text before starting a room operation. Host C callers pass NULL in
both code positions at open. Guest C callers pass the eight canonical bytes
as `code_in` and NULL as `code_out`. No helper requires a NUL terminator on a
sized input and no output includes one. Keep code bytes in local memory and
omit them from logs. The B3 root-salt label separates the Crockford format
from the legacy digit format even when the new code contains only digits.
On handoff, preserve the exact host repair reply and give gameplay the sole
UDP reader.

Both peers need EDP3 revision 3. The boundary uses `PACKET_LEN` (136) for each
secure datagram. The two foreground IDs keep asking close responders after the
fast period until a usable route or cancellation. Basic DHT callers can set
a verified usable route with `set_lookup_usable`; clear it when the path
becomes unusable. A parsed DHT value alone is insufficient. The secure driver
retires its whole rendezvous after mutual confirmation or a terminal local
state.

[Wire, rotation and hour seam](../R633-ROTATING-CODE-DESIGN.md)

### Product-clock marks

Drain Rust `next_mark()` or C `eden_room_v3_next_mark` on the network worker after construction and each tick, including the terminal tick. Each record carries a step and elapsed milliseconds from `open` or `new`. If product acceptance precedes worker startup, add that local offset once. An overflow record invalidates the timing row. The caller measures actual presentation, room admission and the first gameplay frame on its own monotonic clock. The regular C poll result retains its existing layout.

After a successful handoff, both callers use the adapter exporter for the room transport password. Rust uses `Authenticated::room_password()`. C uses `eden_room_v3_room_password` with the handoff and a 32-byte output buffer. Both return 32 lowercase ASCII hex bytes without a terminator. The key is the confirmed 32-byte session key. Keyed BLAKE2b with output size 16 hashes the one-byte label length 13 followed by the ASCII bytes of `room password`. Keep the inputs and result private and clear secret buffers after use.
