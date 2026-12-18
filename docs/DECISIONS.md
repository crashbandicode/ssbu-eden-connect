# Host endpoint discovery

On successful Local Wireless host admission the room worker sends an RFC 5389 Binding request on the bound room socket. Cloudflare (stun.cloudflare.com:3478) is the primary and Google (stun.l.google.com:19302) is the fallback. Each gets at most one request within the same two-second budget. The SDK resolver can block, so a single temporary resolver job looks up an IPv4 address off the room worker. Socket service continues during DNS.

The response must come from the queried endpoint and match the random 96-bit transaction. The status shows the observed IPv4 and the chosen listening port. A router can map an outbound packet to a different port without forwarding inbound guests. The user retains control of forwarding. The public endpoint is display-only.

The first line of last-host.txt keeps the last joined IPv4 endpoint. The optional second line stores host_port after successful host admission. Missing or invalid host ports default to 24872.

Both room roles can use either Local Wireless station or access-point calls. They qualify the same main imports and dispatch through the same virtual LDN state. After room loss, opening an access point or creating its network returns the existing connection-failed result. A newly opened form starts disconnected.

### 2026-12-13 · Private LDN migration

The room protocol carries ordinary LDN networks. After its host leaves, Smash may try to create a private replacement network. Keep all 25 stateful LDN imports on the virtual backend during that visit. Private creation and connection return the game's existing connection-failed result, and private scans report zero networks. Accept-all on an active AP succeeds. Unsupported policies and individual rejection return an error. The two pure address constructors use the SDK.

### 2026-12-13 · Smash Switch Connect phase 1

The existing last-host format carries forward to the renamed settings directory. Keep the protocol-1 room metadata stable for Eden. The dashboard adds OpenSmash and local account entry. The separate private relay uses UDP 39420 and the default namespace smash. The console operates a single eight-member namespace and forwards delay-based game traffic with its existing worker. Official relay regions remain pending.

### 2026-12-18 · Eden NSO station-address literals

Under Eden NSO private, the hook at Main+0x1bed38 answers the visit's Auth and Secure names and listener literals, and keeps the game's own conversion for every other IPv4 literal (`STATION_LITERALS = Literals::Any`, operator, 2026-12-18). A name that is not a route stays refused. Before this the hook refused every other string. That was the name resolver's default branch, not a recorded restriction, and it stopped the title's StationURL parser on the seat's own address: a seat on a different machine from its service left with 2618-0201. A conversion opens nothing. Connect, the curl connect, SendTo and both resolvers still decide every connection by address, port and role. `Private` and `Refuse` stay in the code as the narrower rules that were considered.

### 2026-12-18 · Eden NSO matched peer datagrams

Under Eden NSO private, a seat may exchange datagrams with a peer only after both of these hold (operator, 2026-12-18, Ruling 215): the peer's address is a private IPv4 entry of the visit's `allowed_peers`, and the title has converted that address from a StationURL in this visit. The service names a matched peer only as StationURL text on the Secure stream, which the plugin carries and does not parse; the title's station-address conversion at Main+0x1bed38 is the one point where that address reaches the plugin, so its hook records the literal (`Admitted::matched`). Any non-zero port on a recorded peer then passes unchanged in both directions, the same line as the NAT listener rule, and the record lasts until the visit ends: neither a port nor a session end is visible at that point. The NAT rows and the NAT listener rule are checked first. Connect, the curl connect and both resolvers are unchanged. This replaces an unused form of `matched` that took a session id and an exact port from a gathering completion the plugin never sees.

### 2026-12-18 · Eden NSO seat lifetime

An Eden NSO seat is open for exactly its visit: from publication until the visit is withdrawn (operator, 2026-12-18, Ruling 217). Before this the seat also closed 20 minutes after the selection. That limit copied the emulator fixture's own synthetic ID token, which expires after 20 minutes and is renewed when the title asks. Here it was tested before every read of the visit's routes, so 20 minutes after the selection every datagram, route name and new TLS handshake of an established visit was refused. The plugin's token is a random memory-only value that the receiver does not verify, and the title's sign-in holds a pointer to it across its call, so a renewed value would need an allocation and a service call inside a game hook and would prove nothing the first value did not. The token therefore stands for the visit and the seat has no clock. No destination rule changes.

### 2026-12-18 · Cause banner after a return to Nintendo

When an open fails after an L3 and the route returns to Nintendo, the Online banner names the cause for three seconds, counted from the first frame painted with Nintendo's owner restored and no switch pending, and then shows Nintendo's own banner again (operator, 2026-12-18, Ruling 230). This replaces the 2026-12-17 behaviour of commit 6d8f5b6, where the cause stayed until the next L3 or the next Online entry. Three seconds is this change's choice: the order names no number, the banner had no display time for a passing text, and the longest cause is 21 bytes. Only the painted text is timed. The recorded cause is kept until the next L3, admission or Online entry as before, so the next L3 still continues past the failed row, and `ssc.net/1` `cause` and events.log are unchanged. A switch refused before the route moved stays latched, with its text and with the Online tile closed, until the next L3: releasing that latch is not part of this decision. "Nintendo's own banner" in this entry is replaced by the next one: on Nintendo nothing is painted.

### 2026-12-18 · No banner on Nintendo

While Nintendo is the service, SSC paints no text on the Online card and hides its banner pane (operator, 2026-12-18). Before this the card read "Nintendo Online". The banner is a single text pane with no backing picture, so a hidden pane leaves nothing on screen. A cause after a failed switch is still painted for its three seconds (the entry above) and then nothing is painted. The banners of the private services, "Parking and switching..." and a latched refusal are unchanged; a latched refusal keeps its text until the next L3 and stays open. `ssc.mode/1` keeps `mode=nintendo` and `service=nintendo`, and `label` is empty there: the key is the text on screen, and a state name in it would report text that is not painted. A reader tells Nintendo from a stale block by `mode`. The row's name "Nintendo Online" stays in the service table. The private-name branch of the painter no longer accepts Nintendo's row, so that name cannot reach the card by any path.
