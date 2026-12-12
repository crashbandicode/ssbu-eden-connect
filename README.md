# Eden Connect

Eden Connect is a Skyline plugin for Smash Ultimate 13.0.5. The guest can join a private Eden room with a command file and request entry to the host’s Local Wireless lobby in Smash. On December 12, both players completed a one-stock match, saw the same winner and returned to character select. The guest then left through the native menu. Hosting validation is pending. See [Eden validation](VALIDATION.md).

Install path: `atmosphere/contents/01006A800016E000/romfs/skyline/plugins/libssbu_eden_connect.nro`.

<video src="docs/media/guest-match.mp4" autoplay muted loop playsinline controls></video>

*The guest goes offstage and the match ends. Eden, 2026-12-12, plugin build `bd59f063`.* [Open the clip](docs/media/guest-match.mp4)

### Automation entry
After the install line in `sd:/ultimate/eden-connect/events.log`, atomically rename one complete UTF-8 file to `sd:/ultimate/eden-connect/command.txt`. Use `join <IPv4> <port> <password>` or `leave`. The remainder of the join line is the password, including spaces. The worker removes the file before acting; wait for the outcome before publishing another. An old command at startup is discarded. `host <port> <password>` is reserved for the host phase. Only the most recent admitted endpoint is written to `last-host.txt`; it is never an automatic join instruction. Use a unique room password: the Eden v1 protocol does not encrypt it.

### Security notes
Anyone who has the room password can send traffic to the other members. A stock Eden host checks the password for normal Join, but does not check that every sender of game traffic joined the room or owns the source address it claims. Guests cannot verify who sent a packet. Use a unique password, share it only with the people you play with, and do not rely on it to filter hostile traffic.

Build: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo skyline build --release`. MIT licensed. Developed with the assistance of AI.
