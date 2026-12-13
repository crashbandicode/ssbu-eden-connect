# Eden Connect

Eden Connect is a Skyline plugin for Smash Ultimate 13.0.5. Open Eden Connect beside Local Wireless to host a private password room or join one from Smash. A stock Eden player can join a plugin host through Direct Connect. On Yoga, the UI guest joined a stock host, played a one-stock match, saw the same placements and left through the game's waiting-room menu. See [Eden validation](VALIDATION.md).

Install path: `atmosphere/contents/01006A800016E000/romfs/skyline/plugins/libssbu_eden_connect.nro`.

<video src="docs/media/guest-match.mp4" autoplay muted loop playsinline controls></video>

*The guest goes offstage and the match ends. Eden, 2026-12-12, plugin build `bd59f063`.* [Open the clip](docs/media/guest-match.mp4)

### Hosting a stock Eden guest

<video src="docs/media/host-stock.mp4" muted playsinline controls></video>

Palutena hosts and Pyra joins through stock Direct Connect. Both seats reported Game Set at 0:40.53 and the same placements on XPS, December 12, 2026, release `573fcde2`. [Open the host clip](docs/media/host-stock.mp4)

Two plugin seats also completed a one-stock match on `9a5b7ebc`. Both recorded the same result and returned to the room. Measured peak Rust heap was 1,123,828 bytes for the host and 1,107,336 for the guest. [Validation record](VALIDATION.md)

### Join or host from Smash

Open the dashboard on the Main Menu and highlight Local Wireless. Press Left for Eden Connect, then A. Choose **Join a room** to enter the host’s IPv4 address, UDP port and room password. Choose **Host a room** to set the port and password for a stock Eden guest using Direct Connect. The keyboard masks the password and enforces a 32-character limit. The password field starts empty each time you edit it. The command file supports longer passwords. Eden Connect remembers only the most recent successfully joined address and port.

Submitting the form takes effect when Smash enters Local Wireless. The host creates the in-game lobby and approves the challenger. The room status shows the endpoint and member count. Use the game’s own Back and room-exit controls to leave. After a normal return to the Rooms List the status line reads “Left the room”.

<video src="docs/media/ui-guest-leave.mp4" autoplay muted loop playsinline controls></video>

*Confirming Leave Battle returns the guest to Rooms List with “Left the room”. Yoga, 2026-12-13, release `c8e299cd`.* [Open the clip](docs/media/ui-guest-leave.mp4)

<video src="docs/media/ui-host-leave.mp4" autoplay muted loop playsinline controls></video>

*The host confirms closing the room and returns to Rooms List. The stock guest receives the room closure. Yoga, 2026-12-13, release `705ff552`.* [Open the host exit clip](docs/media/ui-host-leave.mp4)

Guests on another network need the host’s public IPv4 address and chosen UDP port. Forward that UDP port on the router to the console’s displayed LAN address. A carrier-grade NAT can prevent inbound hosting. Switch hardware and WAN play are untested.

### Automation entry

After the install line appears in `sd:/ultimate/eden-connect/events.log`, atomically rename one complete UTF-8 file to `sd:/ultimate/eden-connect/command.txt`. Use `join <IPv4> <port> <password>`, `host <port> <password>`, or `leave`. The remainder of a Join or Host line is the password, including spaces. The worker removes the file before acting. Wait for its outcome before publishing another. Startup discards a stale command.

On the Main Menu, highlight the native Local Wireless dashboard row, issue Join or Host, then press A after `pending: enter local wireless`. From the stock Rooms List, the command reports `pending: re-enter local wireless`. Return to Main and deliberately re-enter through the native Local Wireless row. The pending selection stays in memory. Cancel, a different destination, a new command, or closing the game discards it.

### Wi-Fi safe

Eden Connect opens a room socket only after a deliberate entry into Local Wireless. Ordinary entry uses the stock radio. For stock visits, the socket and wireless hooks pass calls directly to the SDK. If an Eden Connect room ends while Smash still has its virtual Local Wireless visit open, the game receives disconnected wireless state until it finalizes that visit, leaves the scene, or starts a new native visit. The disconnected visit has no room socket. Online refuses a room command. Leaving Local Wireless revokes game traffic immediately. The worker may send a final room disconnect to existing peers, then closes the socket within one second or immediately on entry to Online. In an owned Eden Quickplay match with the plugin installed on one seat, both seats recorded normal end frame 11121 with zero desync detected. All 111 plugin traffic samples across that boot were zero.

An idle Socket call passes straight to the SDK. If it stays there while another thread opens and closes a virtual socket and then receives that same descriptor number, one operation on the unrelated socket could be refused inside Local Wireless. This has not been observed.

### Security notes
The Switch software keyboard supports masked password entry. In Eden, enabling applet debug logging can write submitted keyboard text to the emulator’s own log. Other plugins that call nn::ldn directly see the real radio.

Anyone who has the room password can send traffic to the other members. A stock Eden host checks the password for normal Join, but does not check that every sender of game traffic joined the room or owns the source address it claims. Guests cannot verify who sent a packet. Use a unique password, share it only with the people you play with, and do not rely on it to filter hostile traffic.

Build: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo skyline build --release`. MIT licensed. Developed with the assistance of AI.

ENet uses its default inbound fragment assembly limits before Eden Connect can validate a room packet.
Scan, Connect and CreateNetwork first initialize a completion cell in an exclusively owned, worker-prepared ticket. This hook path allocates no memory.
