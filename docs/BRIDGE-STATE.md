# Bridge state blocks

SSC publishes three read-only blocks on the optional ssbu-hw-bridge provider
registry. Without the bridge nothing is published and nothing changes. All three
are registered from one lookup of the bridge's table in the first 30 seconds
of the worker. A block is plain text: `key=value` lines. Keys, order and the
fixed value lists below do not change inside a schema version; a reader must
treat a value outside its list as an error.

The prefix of every block is the bridge's own: `schema`, `rev`, `boot`, `ack`,
`ack.result` and `focus`. `rev` goes up by one on each published block;
`boot=0`, `ack=0` and `ack.result=unsupported` are the bridge's placeholders.

## ssc.mode/1 (schema id 16)

The Main Menu Online banner as the UI pass last painted it. Published when
the painted mode, the painted count or region text or `region.auto` changes, at most every 100 ms, up
to 512 bytes. While
Nintendo is the service SSC paints no banner: the UI pass hides the banner
pane, and that pass is the observation.

- `focus`: the mode, or `unknown` when the last paint is older than 300 ms.
- `observation`: a counter that goes up when the painted mode changes, also
  to and from Nintendo.
- `observation.active`: `yes` while the last paint is fresh, else `no`.
- `mode`: `nintendo`, `private`, `pending`, `switch_failed`, `restart` or
  `recovery_closed` (`unknown` when stale). A failure named by its cause is
  `switch_failed`. `private` names the service Online uses; `visit=admitted` in
  `ssc.net/1` says that it is in charge. Since 0.3.4 `private` is also shown
  while the chosen service waits for Online to be highlighted, which admits it.
- `service`: the token of the service shown (`nintendo` for stock), `none` for
  a mode that is no service, `unknown` when stale.
- `label`: the exact banner text in quotes. On a relay service whose counts
  are known (`online.seats` in `ssc.net/1`) the banner alternates every three
  seconds between the service's banner and the counts (`12 online, 3 rooms`;
  the players alone, `1000 online`, when both do not fit 21 bytes); `label`
  is whichever is on screen, `mode` and `service` stay the service's, and
  `observation` does not move (added 2026-12-19). On OpenSmash with a region
  chosen by Auto the turns are three: banner, `Auto: NA East` (`Auto: Europe`,
  `Auto: South America`), counts (added 2026-12-21). A quote, backslash or control
  character in a file-defined banner is shown as `?`. With `mode=nintendo`
  it is always `label=""`: no text is on screen. Read `mode` and `service`
  to tell Nintendo (`nintendo`, `nintendo`) from a stale block (`unknown`,
  `unknown`), whose label is empty too.
- `region.auto` ends the block (added 2026-12-21). On OpenSmash, `eu`, `na-east`
  or `sa` names the last Auto choice on every banner turn. It reads `none` on
  Nintendo and other services, before the first choice and as soon as a player
  picks a region by hand.

After an open fails and SSC returns the route to Nintendo, the cause is
painted for three seconds from the first paint with Nintendo back in charge
(`mode=switch_failed`, `service=none`, the cause as `label`). Then nothing
is painted (`mode=nintendo`, `service=nintendo`, `label=""`) and `observation`
has gone up by one. A reader that polls later finds the failure in
`ssc.net/1`: `cause` and `cause.gen` keep it until the next cause. A switch
that was refused before the route moved keeps its text until the next switch
request (L3, or X and Y held: see below).

## ssc.net/1 (schema id 17)

What SSC decided about the network path (Operator Ruling 168). Published
when any value differs from the last published block, at most every 250 ms.
The longest possible block is 1908 bytes (every counter at the largest u64, the
longest names), so this block has its own cap of 1920 bytes; `ssc.mode/1` keeps
512. A block that would not fit is not published (never cut); the room worker
counts it and logs the first one.

Counters are decimal u64 counts since boot and are never reset. Values are
read one by one, so a block may show a visit change one publish before its
generation or the other way round. The only variable text is the service
token. No account data, address, port, code, id or name is ever published.

- `focus`: the same as `visit`.
- `service`: the token of the service the route names (`ServiceId::token`,
  built-in or file row), or `none`.
  This is the service IN CHARGE.
- `selected`: the token of the service the player SELECTED in the picker
  (Rulings 1319, 1321), kept across starts. It differs from `service` while a
  switch runs, before the start-up take-up, and while the chosen service
  cannot open (signed out, unreachable); Nintendo's row is closed then. `none`
  while a stored private choice that is no row this start is held (Ruling
  1330 C): still private, Nintendo's row closed.
- `route`: how that service's traffic leaves: `native` is the title's own
  stack (Nintendo), `relay` is SSC's relay and forwarder, `none` when no
  service holds the route.
- `visit`: the newest decision about a visit, see the list below.
- `visit.gen`: goes up by one on every change of `visit`.
- `cause`: the last close or refusal cause (the `Cause` variant in snake_case);
  `none` before any, `unknown` for a failure with no known cause (the banner
  says "Switch failed"). It stays until the next cause.
- `cause.gen`: goes up by one each time a cause is set, also to the same one.
- `close.kind`: the `io::ErrorKind` of the last visit close, from the fixed
  list; anything else is `other`; `none` before the first close.
- `fwd.delivered`, `fwd.retried`: datagrams the forwarder handed to the relay,
  and retry attempts, native to relay.
- `fwd.drop.not_ready`, `fwd.drop.inactive`, `fwd.drop.no_slot`,
  `fwd.drop.no_ticket`, `fwd.drop.registry`, `fwd.drop.foreign`,
  `fwd.drop.denied`, `fwd.drop.expired`: datagrams the forwarder gave up, by
  reason (`expired` is a datagram dropped after 16 retries). The reason
  `Poisoned` of the same forwarder has no key.
- `fwd.send_error`: hard errors from the relay send, the path that ends the
  visit. `fwd.send_error.kind`: the kind of the last one, same list as
  `close.kind`, `none` before the first.
- `peers`: the size of the peer set the relay last published (0 when the
  visit ends; at most 255).
- `park`: the park of the previous service, see the list below.
- `worker`: the title's network worker: `removed` after SSC's own removal call
  returned, `present` at boot and again at the next native Online entry.
  `worker.removed` counts SSC's removal calls. `worker.rebuilt` is always 0:
  no existing observation sees the worker come back.
- `dlv.delivered`, `dlv.retried`: datagrams from the relay handed to the
  game's socket, and retry attempts, relay to native (added 2026-12-19).
- `dlv.drop.not_ready`, `dlv.drop.poisoned`, `dlv.drop.inactive`,
  `dlv.drop.no_slot`, `dlv.drop.no_ticket`, `dlv.drop.registry`,
  `dlv.drop.pack`, `dlv.drop.write`, `dlv.drop.stale`, `dlv.drop.expired`,
  `dlv.drop.foreign`, `dlv.drop.denied`: relay datagrams that were not handed
  over, by reason. `inactive` is a datagram not addressed to the visit's
  published address, `no_slot` one for a port no socket of the visit is bound
  on, `stale` one of an earlier visit.
- `dlv.miss.frame`: relay DATA frames the visit's check did not accept (not
  from the admitting relay, another wire version, not addressed to this seat,
  a zero port, or a source claiming the seat's own address). `dlv.miss.scope`: accepted datagrams
  that arrived while the native scope was not this visit.
- `dlv.full.small`, `dlv.full.medium`, `dlv.full.large`: accepted datagrams
  dropped because the queue to the editor thread had no free slot, by the
  size class of the datagram (up to 128 bytes, up to 1472, larger).
- `hook.errno.11`, `hook.errno.13`, `hook.errno.90`, `hook.errno.107`,
  `hook.errno.other`: sends the game's send hook refused itself, by the errno
  it gave the game: 11 SSC's state was busy, 13 port 0 or (Eden NSO) a
  destination the visit has not opened, 90 a datagram too large, 107 the visit not active.
  An error of the underlying send is not counted here.
- `online.seats`, `online.rooms`: players on the relay SSC holds a lease on
  (an Online visit, or Local Wireless official rooms) and rooms it advertised
  in the last four seconds, from the newest relay PONG; `unknown` without
  one. `online.searching`, `online.partition`: players searching and
  players in this seat's partition; only a protocol 3 PONG carries them, so
  they are `unknown` on a protocol 2 lease (the mock's Online visit). SSC
  sends no request for any of these: they are fields of the answer to the
  heartbeat it already sends (added 2026-12-19).
- `online.age_s`: whole seconds since the lease worker accepted the newest
  PONG, 0 to 10; `none` without counts. Counts older than ten
  seconds, and the counts of a visit that was parked, closed or replaced by a
  new request, are withdrawn: all five keys read `unknown` / `none` again.
- On Pando (Ruling 987 C, 2026-12-27), with no relay counts held:
  `online.seats` is Pando's total for this title from `GET /api/online-counts`
  (anonymous, on arrival at Main or in our menu and every 30 s there, never
  while searching, in an arena, at character select or in a match).
  `online.eden` and `online.switch` are its two parts: the capital title-id key
  (Eden) and the small one (Switch), confirmed in Ruling 990 C. `online.age_s`
  is the answer's age, 0 to 90. A missing or non-integer key leaves the total
  alone with both parts `unknown`. Withdrawn after 90 s without an answer and
  when the visit parks, closes or is replaced. Elsewhere `online.eden` and
  `online.switch` read `unknown`.

Visits: `requested` is a switch request taken (L3, or X + Y held alone for
30 input samples at Main with Online highlighted). A driver releases X and Y
first, holds them together for 40 frames, then releases both and reads the
same counter. The value `admitted` is the service
admitting the visit (it publishes ready), `entered` is the native Online entry
(for stock Nintendo, the Online decision), `parked` is the park of the
visit completing, `closed` is the visit's entry ended.

Park: `requested` (park asked for), `running` (manager captured, or transport
cut and empty), `drained` (parked, with or without the worker left),
`left` (idle claimed), `failed` and `recovering` (a retirement failed and is
being recovered), `none`.

## ssc.form/1 (schema id 18)

The Eden-room and OpenSmash forms on the dashboard, and the room connection
they start (Ruling 418). It is published when any value differs from the last
published block, at most every 250 ms, with its own cap of 640 bytes. A full
block is under 600 bytes.

**No value is ever published: no address, port, password, code, name, and no
hash of one.** A short value's hash would be reversible. To confirm a typed
value without reading it, a lane:

1. Types it through the emulator's keyboard response from its own owner-only
   file.
2. Compares `form.<field>.len` with that file's length and expects `valid=1`.
3. Takes `form.state=joined` (or `hosting`) as proof that the room accepted
   the values.

Keys:

- `focus` and `form.page`: the dashboard page (list below). `unknown` before
  the first dashboard frame; `none` while the stock menu owns input.
- `form.visible`: `1` while SSC's dashboard panel is drawn.
  A service's own words over the main menu read as `form.page=picker` with `form.focus=none`; A or B closes them. The words are not published.
- `form.focus`: the focused row of that page (list below), named by the menu
  model (`src/menu_model.rs`); `entry_N` is the picker's N-th service.
- Per field `host`, `port` and `password`, three keys each:
  - `form.<field>.set`: `1` when the editor holds a value.
  - `form.<field>.len`: its length in bytes. The host's is the length of its
    dotted text.
  - `form.<field>.valid`: `1` when the host parses as dotted IPv4, when the
    port is 1–65535, and when the password is 1–32 bytes.
  - All three are `unknown` until the editor first publishes.
  - On the Host page `host` is SSC's own LAN address, filled in by SSC.
  - Dispatch clears the room password facts when the editor erases it.
  - On the Solo page `password` is the solo code: `set` only, `len=0`.
- `form.state`: the room connection, from the worker's status line (list
  below). `declined` means the host or room answered no; `failed` means there
  was no usable answer.
- `form.state.gen`: goes up by one on every change of state, declined class
  or member count. Changes to private text alone do not advance it.
- `form.declined.class`: why the last connection ended (list below); `none`
  otherwise.
- `form.room.members`: `n/capacity` while joined or hosting, else `unknown`.
- `form.kbd.count` counts keyboard workers started since boot, including an
  applet that later fails to open.
- `form.kbd.field`: the field of the latest keyboard request, including a failed launch.
- `form.kbd.last`: what it returned.
  - `ok`: the text was stored.
  - `rejected`: the text was refused, for example a host with a character
    other than a digit or period.
  - `none`: no keyboard yet, or this keyboard has no result yet.
  - `cancel`: the keyboard closed without text or the visit ended before the result could be stored.
  - `fail`: the keyboard could not be shown.

The Host IP keyboard is the number pad with `.` as its extra key, at most 15
characters. The Port keyboard is the number pad, at most 5 digits. The
Password keyboard is unchanged.

## ssc.p2p/3 (schema id 19)

Where a room by code stands (R592). Published when a value differs from the
last published block, with at least 250 ms between attempts and a cap of
448 bytes. Version 3 (2026-12-22, R635) follows the adapter's secure room:
`p2p.code_s` is added; `p2p.nat`, `p2p.nodes`, `p2p.candidates`,
`p2p.peer_values` and `p2p.peer_sym` are gone; `p2p.peer_seen`,
`p2p.peer_sym_seen` and `p2p.legacy_frames` are new. The room worker also
publishes the block, so brief states such as key derivation can pass
between samples.

**The code, addresses, ports, node ids, the info-hash, nonces, the session
key and the room password are never published, and no hash of one.** Read
the host's code on the status line and enter it through the Room code
keyboard (`form.kbd.field=code`, eight letters and digits). Keep the code out of saved
stills, request logs and receipts.

Keys:

- `focus` and `p2p.state`: `idle`, `deriving` (keys from the code, on the
  room worker), `dht` (publishing), `waiting` (a guest: a node acknowledged
  its record; a host: a close node acknowledged its first code), `punching`
  (a record of the other side arrived), `connected` (mutual confirmation,
  socket handed to the room), `failed`.
- `p2p.gen`: counts attempts in this boot.
- `p2p.role`: `none`, `host`, `guest`.
- `p2p.code`: a host: `present` while its code is on screen, else
  `absent` (refreshing, ended, connected). A guest: `present` while it holds
  its typed code.
- `p2p.code_s`: a host's whole seconds left before its code changes (from the
  adapter's display time, 300, down to 1), or `none` when no code is on screen. A count only.
- `p2p.acks`, `p2p.published`: the adapter's own figures for the current
  code's main record: acknowledged announces (refreshes included) and nodes
  holding a fresh acknowledgement. `p2p.held`: traversal sends the adapter's
  rate limiter held back and retried, cumulative; a load figure, not a
  failure.
- `p2p.peer_seen`, `p2p.peer_sym_seen`: `1` once an eligible record of the
  other side (any, or its symmetric-NAT record) arrived, else `0`.
- `p2p.legacy_frames`: frames of an older protocol revision set aside.
- `p2p.cause`: `none`, `code_expired` (a host's room aged out), `no_room`
  (a guest found no record under its code: invalid or expired),
  `no_direct_path` (a host: no guest completed; a guest: the host answered and
  the exchange did not finish), `dht_unreachable`, `socket`, `memory`, `cancelled`,
  `stopped` (the adapter ended the attempt with an error), `unverified` (a guest
  saw a record under its code and no host answered for it), `room_full`,
  `update_needed`, or `lan_online` (a guest could not reach the DHT and Eden's
  automatic LAN Online transport rejected its room broadcast).
- `p2p.connect_ms`: milliseconds from accepting Create or Join to mutual
  confirmation, or `unknown`.

The room itself is then read from `ssc.form/1` (`form.state=hosting` or
`joined`, members out of 2).

## Fixed values

Each line is one list the encoder can emit; a host test keeps these lines and
the encoder equal.

```
visit: none requested admitted entered parked closed
route: none native relay
park: none requested running drained left failed recovering
worker: present removed
cause: none unknown no_account login_failed unreachable sign_in_busy account_storage sign_in_unavailable no_ticket not_set_up save_missing save_invalid open_failed save_restoring eden_nso records service_closed online_closing unavailable ownership busy left_main still_open timed_out park_timed_out open_timed_out resume mods_differ pando_not_set_up redirected pando_unreachable pando_open_failed pando_no_account update_needed pando_not_allowed
kind: none other interrupted invalid_input invalid_data timed_out would_block write_zero connection_reset connection_aborted not_connected broken_pipe unexpected_eof permission_denied not_found connection_refused addr_not_available already_exists unsupported
form.page: unknown none button main ip settings picker returning departing
form.focus: none button connect_by room_type create_room join_room volunteering online_settings your_ip host_ip port password create join selected_service service sign_in_via sign_in email account_password account sign_out region room room_code browse_rooms refresh_code_button entry_1 entry_2 entry_3 entry_4 entry_5 entry_6 entry_7 entry_8 entry_9
form.state: idle pending connecting joined hosting online account left declined failed
form.declined.class: none auth full version host name unreachable timeout closed scope other
form.kbd.field: none host port password email account_password code
form.kbd.last: none ok rejected cancel fail
```
