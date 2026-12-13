# Eden Connect

Eden Connect is a Skyline plugin for Smash Ultimate 13.0.5. The guest can join a private Eden room with a command file and request entry to the host’s Local Wireless lobby in Smash. On December 12, both players completed a one-stock match, saw the same winner and returned to character select. The guest then left through the native menu. A plugin host also completed a match with a stock Direct Connect guest on XPS. See [Eden validation](VALIDATION.md).

Install path: `atmosphere/contents/01006A800016E000/romfs/skyline/plugins/libssbu_eden_connect.nro`.

<video src="docs/media/guest-match.mp4" autoplay muted loop playsinline controls></video>

*The guest goes offstage and the match ends. Eden, 2026-12-12, plugin build `bd59f063`.* [Open the clip](docs/media/guest-match.mp4)

### Hosting a stock Eden guest

<video src="docs/media/host-stock.mp4" muted playsinline controls></video>

Palutena hosts and Pyra joins through stock Direct Connect. Both seats reported Game Set at 0:40.53 and the same placements on XPS, December 12, 2026, release `573fcde2`. [Open the host clip](docs/media/host-stock.mp4)

Two plugin seats also completed a one-stock match on `9a5b7ebc`. Both recorded the same result and returned to the room. Measured peak Rust heap was 1,123,828 bytes for the host and 1,107,336 for the guest. [Validation record](VALIDATION.md)

### Automation entry
Enter Local Wireless before sending a room command. After the install line in `sd:/ultimate/eden-connect/events.log`, atomically rename one complete UTF-8 file to `sd:/ultimate/eden-connect/command.txt`. Use `join <IPv4> <port> <password>` or `leave`. The remainder of the join line is the password, including spaces. The worker removes the file before acting; wait for the outcome before publishing another. An old command at startup is discarded. Use `host <port> <password>` to open a room. A stock Eden guest can join through Direct Connect using that port and password. In Local Wireless, create the lobby and approve the guest’s request. Guests outside your home network need the host’s UDP port forwarded on the router. The recorded runs used a single XPS. Only the most recent admitted endpoint is written to `last-host.txt`; it is never an automatic join instruction. Use a unique room password: the Eden v1 protocol does not encrypt it.

### Wi-Fi safe

Eden Connect limits its room transport to a player-initiated Local Wireless visit. Outside that mode, Join and Host are refused. Without an active room, the socket and wireless imports call the original SDK functions. Leaving Local Wireless ends game traffic immediately. During shutdown the room worker may send a final disconnect to existing peers and must close the port within one second, or immediately on entry to Online. The owned-seat Quickplay comparison for this change is pending. Switch hardware and WAN play are untested.

### Security notes
The Switch software keyboard supports masked password entry. In Eden, enabling applet debug logging can write submitted keyboard text to the emulator’s own log. Other plugins that call nn::ldn directly see the real radio. Switch hardware and WAN play are untested.

Anyone who has the room password can send traffic to the other members. A stock Eden host checks the password for normal Join, but does not check that every sender of game traffic joined the room or owns the source address it claims. Guests cannot verify who sent a packet. Use a unique password, share it only with the people you play with, and do not rely on it to filter hostile traffic.

Build: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo skyline build --release`. MIT licensed. Developed with the assistance of AI.
