# Eden Connect

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/f55382cea44a245abfd140117c92e7f9ba2af795" autoplay muted loop playsinline controls></video>

*Hosting shows the address and port to share. Eden, December 13, 2026, build `f7710e2f`. Documentation addresses replace the recorded IPv4 addresses.* [Open the hosting clip](docs/media/share-host-endpoint.mp4) · [Watch a Switch join a match](docs/media/switch-joins.mp4)

Eden Connect lets a Nintendo Switch join or host a password room with Eden emulator players through Smash Ultimate’s **Local Wireless** mode. The Eden player can use stock Eden. Ordinary Local Wireless still uses the console’s radio, and the plugin does nothing in online play.

## Install

Use **Super Smash Bros. Ultimate 13.0.5**, Skyline and ARCropolis on the Switch. With Smash closed, download [the release NRO](https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/releases/download/v0.1.1/libssbu_eden_connect.nro) and copy it to this SD card path. To uninstall, close Smash and remove the same file.

```text
atmosphere/contents/01006A800016E000/romfs/skyline/plugins/libssbu_eden_connect.nro
```

## Join an Eden room from Switch

1. Have the Eden player host a password-protected multiplayer room, then create a lobby in Smash’s Local Wireless mode. Ask for the host’s IPv4 address, UDP port and password.
2. On the Switch Main Menu, open the dashboard and highlight **Local Wireless**. Press **Left**, then **A** on **Eden Connect**. Choose **Join a room**, enter those three values and select **Join**.
3. In the Rooms List, look for **Connected to** and the member count. Select the host’s in-game lobby and request entry. Once the host approves, pick a fighter and ready up. The host starts with **L+R**.

The address uses a number pad with a period, and the port uses digits. The full keyboard masks passwords and accepts up to **32 characters**. An incorrect entry shows **Wrong password** in the Rooms List. Press **B** to return to the dashboard and retry. The plugin remembers the last successful address and port.

## Host on Switch

1. Open **Eden Connect** the same way. Choose **Host a room**, set a UDP port and password, and select **Host**. In Smash’s Rooms List choose **Create a Room**.
2. For internet guests, share **Tell guests** (public IPv4 and selected port) and the room password. For LAN guests, use the console IP on the Host form. The Host form remembers the last port you hosted on. In Eden, use **Multiplayer → Direct Connect**, then open Smash’s **Local Wireless** and request entry to the Switch lobby.
3. On the Switch, select **OK** on the challenger prompt. When both fighters are ready, press **L+R**. Use the game’s own back and room-exit controls to leave or close the room.

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/65140a0bf486c1fb76ca2ddaf13627124c0a10be" autoplay muted loop playsinline controls></video>

*The Switch host accepts the Eden challenger and P2 joins the waiting room. Nintendo Switch, December 13, 2026, build `2aa57f44`.* [Open the host clip](docs/media/switch-hosts.mp4)

<details>
<summary>Network limits, testing and build</summary>

Both directions reached matching results on a physical Switch and Eden over LAN. The operator also hosted and joined over the internet on v0.1.0. Guests outside the host’s network need its public IPv4 address and the chosen UDP port forwarded to the host’s LAN address. Carrier-grade NAT can prevent inbound hosting. Only when you start hosting, the plugin asks `stun.cloudflare.com:3478` for your public IPv4, with `stun.l.google.com:19302` as fallback. **Public IP: unavailable** means neither answered in time. Hosting still works. The displayed port is always the one you selected.

Play with people you trust. A room password controls normal admission. Room traffic does not authenticate every sender. Eden’s own applet debug logs can record keyboard input if enabled. Other plugins reading `nn::ldn` directly see the real radio.

[Validation](VALIDATION.md) · [Automation and technical limits](docs/OPERATING-NOTES.md)

Build with `cargo test`, `cargo clippy --all-targets -- -D warnings`, and `cargo skyline build --release`. [MIT license](LICENSE). Developed with the assistance of AI.

</details>
