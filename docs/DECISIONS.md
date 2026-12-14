# Host endpoint discovery

On successful Local Wireless host admission the room worker sends an RFC 5389 Binding request on the bound room socket. Cloudflare (stun.cloudflare.com:3478) is the primary and Google (stun.l.google.com:19302) is the fallback. Each gets at most one request within the same two-second budget. The SDK resolver can block, so a single temporary resolver job looks up an IPv4 address off the room worker. Socket service continues during DNS.

The response must come from the queried endpoint and match the random 96-bit transaction. The status shows the observed IPv4 and the chosen listening port. A router can map an outbound packet to a different port without forwarding inbound guests. The user retains control of forwarding. The public endpoint is display-only.

The first line of last-host.txt keeps the last joined IPv4 endpoint. The optional second line stores host_port after successful host admission. Missing or invalid host ports default to 24872.

Both room roles can use either Local Wireless station or access-point calls. They qualify the same main imports and dispatch through the same virtual LDN state. After room loss, opening an access point or creating its network returns the existing connection-failed result. A newly opened form starts disconnected.

### 2026-12-13 · Private LDN migration

The room protocol carries ordinary LDN networks. After its host leaves, Smash may try to create a private replacement network. Keep all 25 stateful LDN imports on the virtual backend during that visit. Private creation and connection return the game's existing connection-failed result, and private scans report zero networks. Accept-all on an active AP succeeds. Unsupported policies and individual rejection return an error. The two pure address constructors use the SDK.

### 2026-12-13 · Smash Switch Connect phase 1

The existing last-host format carries forward to the renamed settings directory. Keep the protocol-1 room metadata stable for Eden. The dashboard adds OpenSmash and local account entry. The separate private relay uses UDP 39420 and the default namespace smash. The console operates a single eight-member namespace and forwards delay-based game traffic with its existing worker. Official relay regions remain pending.
