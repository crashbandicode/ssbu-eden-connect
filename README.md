# Smash Switch Connect

**v0.2.6.** New: Eden rooms by code. One player creates a room and reads out an eight-character code, the other types it; no address, port or forwarding (Eden capture only so far, see the results). Choose where Smash Ultimate goes online: press **L3** with **Online** highlighted (GameCube controller: hold **X + Y**) to switch between Nintendo and OpenSmash Online. Each private service keeps its own save and rating; your Nintendo save is not written. Local Wireless still hosts and joins Eden and OpenSmash v0.5.9 rooms. The Online tile, Quickplay and Battle Arenas clips are from a Nintendo Switch on OpenSmash Online; the other captures are from Eden. [Hardware and Eden results](VALIDATION.md).

| Online tile | Switch capture |
| --- | --- |
| At Main, highlight **Online** and press **L3** to move to the next service. On a GameCube controller, which has no L3, hold **X and Y** (nothing else) for half a second; the same hold works on every controller. (A GameCube pad reaches the game as L → L, R → R, Z → ZR, C-stick → right stick; it has no ZL.) The line `gc-switch-off` in `online-services.txt` turns the hold off (read at start). Every service other than Nintendo shows its name on the Online card; Nintendo shows nothing. While OpenSmash reports them, the card alternates the name with the players and open rooms in your lobby on that service (with a private code set: only players using that code), for example **12 online, 3 rooms**. On OpenSmash with **Region: Auto**, the region Auto chose takes a turn between the two, for example **Auto: NA East**, and the Region row reads **Region: Auto (NA East)**. Quickplay then uses that service and its own save. Development rows (Eden NSO, Mock OpenSmash Online, your own instances) are enabled by `sd:/ultimate/smash-switch-connect/online-services.txt`. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/c13f407c7947f1b735225c9744b0c6b859e90812" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v021-online-count.mp4) |
| **Quickplay** — Search, get matched, fight, see Results. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/de042d786757c56cedd09fbcfd6f1332bb5dca4c" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v021-quickplay.mp4) |
| **Battle Arenas** — Pick a public arena, join, step into the ring, fight. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/935c3169a08235e66bbbda34c4007393c2e2f704" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v021-arena.mp4) |
| **Private code** — While the service is Nintendo, open the Smash Switch Connect menu (**Start here** below), choose **OpenSmash → Quickplay settings**, select the service, set **Solo: Private code**, choose **Enter private code**, then **Save Solo settings**. Players with the same code are matched with each other. | |
| **Mods** — OpenSmash pairs only players whose mod lists match. Otherwise the service refuses and the card shows **Mods don't match**. | |

| Start here | Eden capture |
| --- | --- |
| At Main, press **ZR**, highlight **Local Wireless**, press **Left**, then **A**. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/6a098b8fb873a5f1e03ef12eb8ebb36756f413e0" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-dashboard.mp4) |

**Upgrading from Eden Connect?** Close Smash, delete `libssbu_eden_connect.nro`, then install `libsmash_switch_connect.nro`. Your last join address, join port and host port carry over.

## Connect

| Choose a connection | Eden capture |
| --- | --- |
| **Join Eden room / Host Eden room** — Set **Players** to **Eden** for current Eden, or **OpenSmash** for the v0.5.9 Eden-compatible room client. Everyone must use the same profile. [Eden walkthrough](docs/EDEN-ROOMS.md) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/fa481ad6cdb8a1895226b2e9b05679aceca6dfba" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-profiles.mp4) |
| **Room by code** (Eden) — Choose **Create room** and tell the other player the code on the status line (eight letters and digits, shown as XXXX-XXXX) before the time beside it runs out (a new code every 5 minutes; the old one still works for 60 seconds), or enter their code under **Room code** and choose **Join**. Capitals and the hyphen are optional; O counts as 0, I and L as 1. The room has two places. The players find each other over the public BitTorrent DHT, or directly on the same network, and the plugin then opens a direct path. While it reads **Finding the room…**, **B** cancels. **Could not connect. Check code, version and network.** means something was found under that code but no host answered: either the code is wrong, or it is right and the two networks pass nothing to each other. Check the code first. **No direct path to the other player** means the host answered and the connection still could not be completed. In both cases Join/Host with a forwarded port is the way around. The contacts a room learned are kept in `sd:/ultimate/smash-switch-connect/p2p-routing.bin` so the next room starts faster; an empty file `p2p-routing-off` in that folder turns this off. The other player needs an Eden build with rooms by code, or this plugin. | |
| **OpenSmash → Join private host** — On PC, choose **Host**, then create a Local Wireless room. Enter the PC’s IPv4 and port (default **39420**) on the plugin. Request the room in Smash. The PC host approves. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/20e6b9445e4fd02acd777842f6c7059ffedd0ed5" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-private-join.mp4)<br><details><summary>OpenSmash PC host result</summary><img src="docs/media/opensmash-pc-host-result.jpg" alt="Mario first, Meta Knight second"></details> |
| **OpenSmash → Host for OpenSmash** — Choose a port and create a Local Wireless room. On PC, choose **Join**, enter the host address and port, then request the room in Smash. Approve the challenger. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/20bda896522eb1afe3609760528ee64f91ce75ce" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-private-host.mp4)<br><details><summary>OpenSmash PC guest result</summary><img src="docs/media/opensmash-pc-guest-result.jpg" alt="Simon first, Link second"></details> |
| **Account** — Enter an email and masked password with the native keyboards or supply the file below. Private rooms need no account. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/c4c19d241a2c0963f6732cf2df2a55e8ded73be0" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-account.mp4) |

*Eden captures from `17dd7147`, December 14, 2026. PC result stills are from OpenSmash v0.5.9.*

<details>
<summary>Install, upgrade or remove</summary>

Use Smash Ultimate **13.0.5**, Skyline and ARCropolis. With the game closed, install the new NRO at this path.

```text
atmosphere/contents/01006A800016E000/romfs/skyline/plugins/libsmash_switch_connect.nro
```

If the old canonical NRO is still installed, the old plugin remains active. Delete it and restart. Keep the original settings folder for a downgrade. To uninstall, close Smash and delete the new NRO.

</details>

<details>
<summary>Private rooms, ports and supported players</summary>

Use the default PC namespace `smash`. A private host has eight places including the host. Use the host’s LAN address on the same network. For internet play, share a reachable IPv4 and forward the chosen UDP port. Carrier-grade NAT can prevent inbound hosting. Private OpenSmash hosting has no address lookup. Eden-room hosting asks Cloudflare STUN, with Google as fallback, for the public address.

For an **Eden-compatible room** on OpenSmash for Windows, open **Settings → Advanced → YUZU ROOM**, enter the server, port, nickname and optional password, select **Eden / compatible**, then **Connect & play**. Set **Players** to **OpenSmash** on the plugin. Eden-room keyboard passwords allow up to 32 characters. The host address keyboard takes digits and periods (up to 15), the port keyboard digits (up to 5).

Both routes use Smash’s normal request and approval. When both fighters are ready, the host presses **L+R**. Use the game’s room exit to leave. Ordinary Local Wireless and Nintendo online play keep their native connections.

**Unsupported in v0.2.6**

- Battle Arenas on the private services: joining through the arena list is validated on the mock and on official OpenSmash, with a match to Results. Joining by Arena ID is not validated.
- Idle seats: the game disconnects a seat that sends no input for inactivity. CPU Pilot v0.2.8 can drive a PC (OpenSmash) seat as well as the Switch.
- Rollback. Matches use delay-based play.
- Current Eden and OpenSmash players in the same room.
- Private namespaces other than `smash`.

</details>

<details>
<summary>Optional local account file</summary>

Create a UTF-8 file at `sd:/ultimate/smash-switch-connect/account.txt` with the two lines below. Replace the placeholders before use.

```text
email=<your email>
password=<your password>
```

The file stores plain text on the SD card. To keep credentials off the card, use the Account screen instead. The dashboard shows only whether the fields are set. Eden’s applet debug logging can record keyboard input.

</details>

<details>
<summary>Build and license</summary>

Play with people you trust. Other plugins reading `nn::ldn` directly see the real radio. [Earlier hardware and Eden validation](VALIDATION.md) · [Operating notes](docs/OPERATING-NOTES.md).

Build with `cargo test`, `cargo clippy --all-targets -- -D warnings`, and `cargo skyline build --release`. [MIT license](LICENSE). Developed with the assistance of AI.

</details>

<details><summary>Saved OpenSmash sign-in</summary>

Only the renewable OpenSmash credential is saved. Sign out removes it. If the console identifier is unavailable, sign-in lasts for this boot. This protects against a copied SD file being loaded on another console and against tampering; it does not protect against someone who has both the SD and that console's identifier.

</details>
