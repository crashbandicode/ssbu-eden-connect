# Automation and technical limits

For the player controls and connection videos, see the [connection guide](../README.md#connect).

<details>
<summary>Automation entry</summary>

To enable file automation, create an empty `sd:/ultimate/smash-switch-connect/developer-automation` before starting Smash. The same opt-in applies on isolated developer boots. The automation marker alone preserves ordinary Nintendo Online. Without the automation marker, SSC skips command polling and SD event logging. Startup still discards a stale command.

After the install line appears in `sd:/ultimate/smash-switch-connect/events.log`, atomically rename one complete UTF-8 file to `sd:/ultimate/smash-switch-connect/command.txt`. Use `join <IPv4> <port> <password>`, `host <port> <password>`, or `leave`. The remainder of a Join or Host line is the password, including spaces. The worker removes the file before acting. Wait for its outcome before publishing another. Startup discards a stale command.

On the Main Menu, highlight the native Local Wireless dashboard row, issue Join or Host, then press A after `pending: enter local wireless`. From the stock Rooms List, the command reports `pending: re-enter local wireless`. Return to Main and deliberately re-enter through the native Local Wireless row. The pending selection stays in memory. Cancel, a different destination, a new command, or closing the game discards it.

</details>

<details>
<summary>Wi-Fi safe</summary>

Smash Switch Connect opens a room socket only after a deliberate entry into Local Wireless. Ordinary entry uses the stock radio. For stock visits, the socket and wireless hooks pass calls directly to the SDK. If an Smash Switch Connect room ends while Smash still has its virtual Local Wireless visit open, the game receives disconnected wireless state until it finalizes that visit, leaves the scene, or starts a new native visit. The disconnected visit has no room socket. Online refuses a room command. Leaving Local Wireless revokes game traffic immediately. The worker may send a final room disconnect to existing peers, then closes the socket within one second or immediately on entry to Online. In an owned Eden Quickplay match with the plugin installed on one seat, both seats recorded normal end frame 11121 with zero desync detected. All 111 plugin traffic samples across that boot were zero.

An idle Socket call passes straight to the SDK. If it stays there while another thread opens and closes a virtual socket and then receives that same descriptor number, one operation on the unrelated socket could be refused inside Local Wireless. This has not been observed.

</details>

<details>
<summary>Security notes</summary>

The Switch software keyboard supports masked password entry. In Eden, enabling applet debug logging can write submitted keyboard text to the emulator’s own log. Other plugins that call nn::ldn directly see the real radio.

Anyone who has the room password can send traffic to the other members. A stock Eden host checks the password for normal Join, but does not check that every sender of game traffic joined the room or owns the source address it claims. Guests cannot verify who sent a packet. Use a unique password, share it only with the people you play with, and do not rely on it to filter hostile traffic.

ENet uses its default inbound fragment assembly limits before Smash Switch Connect can validate a room packet.
Scan, Connect and CreateNetwork first initialize a completion cell in an exclusively owned, worker-prepared ticket. This hook path allocates no memory.

</details>

## Networking record in `events.log`

A session played by hand leaves SSC's networking decisions in `sd:/ultimate/smash-switch-connect/events.log`. The room worker writes them; no game hook does. The worker records classes, counts, kinds and durations only. It records no address, port, code, id, name, token or rating. The file is capped at 256 KiB and starts over when the next line would cross that; a line is at most 512 bytes.

| Line | Meaning |
|---|---|
| `net visit=… service=… route=…` | The visit decision, selected service or route changed. File-defined rows appear as `file`. |
| `net cause=…`, `net closed kind=…`, `net lease end reason=…` | Why a visit failed, the error kind that closed it, and why the relay lease reader ended. |
| `net park=…`, `net worker=… removed=…`, `net peers=…` | Park of the previous service, the title's network worker, the relay's announced peers. |
| `net first out after_ms=…`, `net first in after_ms=…` | First game datagram forwarded to the relay and first one handed to the game on this link. |
| `net link live …` / `net link end …` | Every 5 s while counts move, and once at the end: `out`, `in`, retries, `out.drop[…]`, `in.drop[…]`, `in.miss[frame,scope]`, `in.full[…]` and `hook.errno[…]` since the link began. |
| `net admitted outside[…]` | Peers or hosts admitted that an address rule refused before 2026-12-20, by rule. At most one line in 5 s. |
| `net sock open=… native=… bound=… implicit=… closed=… live=…` | Since boot, the hook counts tagged and untagged datagram opens, explicit and first-send relay binds, tagged closes and relay sockets holding a port now. `bind_port` and `close_port` group those relay ports by class. `close.kept[busy,unknown,registry,native]` counts refused or failed device close attempts, including TCP. A busy or unknown device can fail before socket lookup. A count alone cannot establish that a relay socket leaked. At most one line in 5 s. |
| `net sock quiet port=… quiet_s=30 live=…` | The relay reader saw no arrival for this binding for 30 s. One line per quiet spell. A long search with no opponent can also write it. |
| `net unbound n=… peer=… port=… was=… kind=… size=…` | One of the first 16 datagrams of a relay visit that the reader saw without a bound relay socket. `peer` is an ordinal (`p1`–`p8`, `more`), `port` a class (`rollback`, `nex`, `nat`, `other`), `was` says whether a relay socket held that port earlier in this boot (`closed`) or never did, `kind` is `here` (an OpenSmash rollback presence message, with its `version`), `rollback`, `pia`, `empty` or `other`. |
| `net arrivals peers=… out[…] in[…] unbound[…] port[…] was[…] kind[…]` | Every 5 s while any count moves, totals since the relay reader started. Eight ordinals (`p1`–`p8`), then `more`. `match=N` counts distinct peer-protocol senders with a completed loopback write since this visit started or its last totals line. Zero is omitted. `9+` means at least nine. `out` counts successful sends to the relay. `in` counts datagrams the reader accepted, including unbound arrivals. An ordinal can represent a service or a player. `9+` means at least nine distinct peers across both directions. Back and re-entry on the same relay keep the totals. The reader samples before queueing. A bind or close before delivery can also explain a difference from `in.drop[no_slot]`. |
| `net stream auth[…] secure[…] auth.out[seg=…,bytes=…] … secure.in.len[…]` | The game's two matchmaking streams through the relay since boot. Each successful write adds its byte count. When a complete read has been forwarded it adds one segment and one length count. Stream opens and ends are counted per service. At most one line in 5 s. These counts show local traffic in each direction. They cannot identify a call or prove remote receipt. |
| `net sizes peer=… out[…] in[…] pia[out=…,in=…]` | With the totals line, for each peer whose counts moved: successful sends to the relay and completed writes to the game's loopback socket, by payload length (up to 32, 64, 128, 256 bytes, `more`), and how many were in the game's own peer protocol. Sizes can suggest keep-alives or frame traffic. They do not prove payload type or that the game read a delivered datagram. |
| `net sizes … over[out=…,in=…] send[short=…,size=…]` | Since 2026-12-21 the lengths are 32, 64, 128, 256, 512, 1024, 1280, 1472, more. `over` counts datagrams longer than 1400 B with the relay's 16-byte header on (the console's default link size). `send` counts relay sends that wrote a short count or were refused for their size. |
| `net end peer=… why=close|quiet in.quiet_ms=… out.quiet_ms=… stream.out_ms=… stream.in_ms=… large[out=…,in=…]` | Once per pairing end, for a peer whose peer-protocol datagrams reached the game: when a bound socket closes (`close`) or after 5 s of nothing either way (`quiet`). Each value is how long before the end that last happened, as an upper bound (250, 1000, 2000, 5000, more, never): a datagram from the peer, one to it, a matchmaking stream read sent, one received. `large` counts datagrams above 256 B since the peer's last such line. |
| `net drops out.drop.<reason>[…] in.drop.<reason>[…]` | Every 5 s while a count other than `no_slot` moves, totals since boot: each datagram SSC gave up, by direction, reason and payload length (up to 32, 64, 128, 256, more). `expired` is a socket that stayed full, `contended` a busy lock for 2 s, `evicted` the oldest of a full queue, `full` a new one the queue had no room for, `no_slot` a port no game socket holds (not queued since 2026-12-21). |
| `room open role=… members=…`, `room members=…` | An Eden room (host or guest) or relay room was joined; its member count changed. |
| `room member left n=… disconnect=…`, `room join declined n=… reason=…` | The host records a disconnect class and a fixed refusal reason. |
| `room first out kind=5 after_ms=…` (also `in`, and `kind=6`) | First game datagram (5) and first Local Wireless message (6) each way. A relay room counts its data as kind 5. |
| `room link live …` / `room link end … members=… disconnect=…` | Every 5 s while counts move and at the end. The counters cover `out5 in5 out6 in6`, `loss[…]` and `host[…]`. The disconnect class is `none`, `zero` or `nonzero`. |
| `room route src=… dst=… bcast=… kind=… size=… result=…` | Host only, the first eight of a room: a datagram for a broadcast address without the flag, for an address no member holds, with a sender address that is not the member's, or whose send failed. `src` is `host`, `guest` or `unseated`; `dst` is `host`, `member`, `subnet_broadcast`, `limited_broadcast`, `other` or `flagged`. The counters lines carry the totals in `host[…]`. |
| `ldn first <call>` | First occurrence in a room. Only byte counts, elapsed milliseconds and invalid-record counts have numeric details. |

Not recorded, because SSC does not parse them: the Quickplay pairing verdict (it is inside the game's own stream to the service), the game's own disconnect or result code for Online, and any comparison of mods between two players (the service compares; a refusal shows as `visit_refused reason=6`). The transport does not tell a peer timeout from a peer's own disconnect. SSC records only the class of the transport word.
