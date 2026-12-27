# Smash Switch Connect

**v0.2.6.** New: Eden rooms by code. One player creates a room and reads out an eight-character code, the other types it; no address, port or forwarding. We tested the plugin on Switch and in Eden on Linux and Android. We also tested room connections between Linux and Windows; see [Topologies covered](#topologies-covered). Choose where Smash Ultimate goes online: press **L3** with **Online** highlighted (GameCube controller: hold **X + Y**) to switch between Nintendo and OpenSmash Online. Each private service keeps its own save and rating; your Nintendo save is not written. Local Wireless still hosts and joins Eden and OpenSmash v0.5.9 rooms. The Online tile, Quickplay and Battle Arenas clips are from a Nintendo Switch on OpenSmash Online; the other captures are from Eden. [Hardware and Eden results](VALIDATION.md).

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
| **Room by code** (Eden) — Choose **Create room** and tell the other players the code on the status line (eight letters and digits, shown as XXXX-XXXX) before the time beside it runs out (a new code every 5 minutes; the old one still works for 60 seconds), or enter their code under **Room code** and choose **Join**. Capitals and the hyphen are optional; O counts as 0, I and L as 1. The room holds up to four players, and the code keeps working while players are inside. The host takes new players only while its status line is on screen: in this menu, on the Local Wireless room list and in the waiting room; during fighter selection and a match a join waits or ends, so join before the host starts. **Room full** means all four places are taken. **Handing a room over:** the creator of a room with at least one other player can pass it to them before leaving. Hold the Left Stick button for one second in the waiting room and stay until the line reads **Room handed over · you can leave**. One of the other players becomes the host and the rest follow it; they form their lobby again with the new host. The creator's own lobby and a match in progress are not carried over, and a creator that just leaves, or whose console crashes, still ends the room. A room that was handed over keeps its players and takes no new ones: to let more players in, the new host closes the room and creates a new one. It cannot be handed over a second time. **Hand-over did not finish** means nobody took the room; it closes when the creator leaves. **Update required** means the other side runs a build with a different room protocol: both need the same version. The players find each other over the public BitTorrent DHT, or directly on the same network, and the plugin then opens a direct path. With three or four players, the guests also open direct paths to each other; two guests whose networks do not allow one reach each other through the host instead. While it reads **Finding the room…**, **B** cancels. **Could not connect. Check code, version and network.** means something was found under that code but no host answered: either the code is wrong, or it is right and the two networks pass nothing to each other. Check the code first. **No direct path to a player** means the host answered and the connection still could not be completed. In both cases Join/Host with a forwarded port is the way around. The contacts a room learned are kept in `sd:/ultimate/smash-switch-connect/p2p-routing.bin` so the next room starts faster; an empty file `p2p-routing-off` in that folder turns this off. Every player needs an Eden build with rooms by code of the same version, or this plugin. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/e6074c55a1860ed4ae9282e02f5836b51c97e5c2" autoplay muted loop playsinline controls></video><br>[Create a room](docs/media/v026-code-host.mp4)<br><video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/90a7a4dfcfe4c9a4c1c447c26c6cb024c55c1d1e" autoplay muted loop playsinline controls></video><br>[Join by code](docs/media/v026-code-join.mp4) |
| **OpenSmash → Join private host** — On PC, choose **Host**, then create a Local Wireless room. Enter the PC’s IPv4 and port (default **39420**) on the plugin. Request the room in Smash. The PC host approves. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/20e6b9445e4fd02acd777842f6c7059ffedd0ed5" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-private-join.mp4)<br><details><summary>OpenSmash PC host result</summary><img src="docs/media/opensmash-pc-host-result.jpg" alt="Mario first, Meta Knight second"></details> |
| **OpenSmash → Host for OpenSmash** — Choose a port and create a Local Wireless room. On PC, choose **Join**, enter the host address and port, then request the room in Smash. Approve the challenger. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/20bda896522eb1afe3609760528ee64f91ce75ce" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-private-host.mp4)<br><details><summary>OpenSmash PC guest result</summary><img src="docs/media/opensmash-pc-guest-result.jpg" alt="Simon first, Link second"></details> |
| **Account** — Enter an email and masked password with the native keyboards or supply the file below. Private rooms need no account. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/c4c19d241a2c0963f6732cf2df2a55e8ded73be0" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-account.mp4) |

*Eden captures from `17dd7147`, December 14, 2026; the two Room by code clips from the v0.2.6 release file, December 23, 2026 (the codes on them belong to closed rooms). PC result stills are from OpenSmash v0.5.9.*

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

<details><summary>Room addresses (known limitation)</summary>

SSC normally assigns virtual addresses from a pool of 254. Each player's direct connection, room controls and place on the roster are tied to that player. The host forwards some game packets by destination address alone. If the room gives that address to another player, a late packet for the previous player can reach the new one.

For example, in a four-player room where the host and two guests stay and the fourth place keeps changing, the normal rotation gives out 250 other addresses before it uses the same one again. That count starts when the address is assigned. The pool can already be close to that address when its player leaves. A new host starts its own rotation. We accept this limit for private rooms and will revisit it before supporting persistent public rooms.

</details>

<details><summary>Who a room trusts (private rooms)</summary>

In this build, a planned handover still needs a majority of the players who last confirmed the room. Rooms created by code now carry a separate policy for private rooms. Once the exception is enabled, a live host that chooses to hand over can use a majority of the players staying in the room only if the previous majority is unavailable. This does not let players replace a host that crashed.

The exception puts more trust in the outgoing host. A modified host could misrepresent who stayed or hand the room to two people. Ranked or public rooms would keep the stricter rule.

The protection against two hosts admitting players at once assumes that each player runs an unmodified build, each host and signing key has only one active copy, and clocks and deadlines are respected. It covers lost, delayed, repeated and replayed messages. It does not cover restoring an earlier copy of the room or a player deliberately breaking the rules.

</details>

<details><summary>Pando sign-in (in progress, not in a release yet)</summary>

Sign a seat in to Pando once from your PC; the seat keeps it across restarts until you sign out. Start the Pando sign-in on the seat, then run on the PC (Python 3, nothing to install):

- Switch: `python3 tools/pando_sign_in.py http://<the address the Switch shows>`
- Eden: `python3 tools/pando_sign_in.py --eden <Eden's sdmc folder>`

Your browser opens Pando's sign-in page. The helper waits at most five minutes, checks that the answer belongs to this sign-in, and hands only the account's access bearer to that one seat; the seat takes it once. Cookies stay in the browser. The seat saves the bearer sealed like the OpenSmash session, in `smash-switch-connect/pando/session.bin`. Use trusted Wi-Fi for the Switch address. Tests (local fixture only): `python3 -I tools/test_pando_sign_in.py`.

</details>

## Topologies covered

Rooms by code in v0.2.6, run on December 23, 2026. Each row says what was run and how it went. Each count is for room joins. “Eden” means a build with room codes unless marked upstream. The [test results](VALIDATION.md) identify the builds. Rows marked *library* used the room connection code without the game.

| Between | What was run | Result |
| --- | --- | --- |
| Same network | Plugin and Eden on two computers and in two windows on one computer. Each side hosted once in each setup. | 4 of 4 connected |
| Internet, one side behind a VPN exit | Plugin and Eden on two computers, each hosting once | 2 of 2 connected |
| Nintendo Switch and a phone on mobile data (carrier NAT) | Switch hosting twice, the phone (Eden for Android) hosting three times | 5 of 5 connected |
| Nintendo Switch and the plugin on a phone on mobile data | Switch hosting once | 1 of 1 connected |
| Nintendo Switch and a second Android phone | Switch hosting once | 1 of 1 connected |
| Phone on mobile data and Eden on a Linux computer | Each hosting once | 2 of 2 connected |
| Linux and Windows | Windows Eden and the Linux room test tool, each hosting once (no game running) | 2 of 2 connected |
| Symmetric NAT on one side, endpoint-independent mapping on the other, with open and with address-restricted filtering (*library*, **simulated** in network namespaces on one computer) | Both hosting directions, two rooms per case | 8 of 8 connected. Each time the other side learned the changed port, verified the player behind it and used it. No relay. |
| One known DHT contact, every default bootstrap server silenced (*library*) | Five rooms with the guest holding the contact, five with the host | 10 of 10 connected |
| Stock upstream Eden v0.2.1 for Linux | See below | All connected |

**Stock upstream Eden.** v0.2.6 was tested on stock upstream Eden v0.2.1 for Linux on December 23, 2026, with Skyline, ARCropolis and this plugin only: upstream on a VPN exit with upstream on the home network, upstream with a Nintendo Switch, and upstream with a phone on mobile data. The maintainer confirmed all three connections by hand, without timing them. Upstream Eden's own room window has no room codes; the codes come from this plugin.

**Not covered, or not measured**

- Symmetric or port-restricted NAT on both sides. This is expected not to connect: there is no relay. Join/Host with a forwarded port is the way around.
- The phone carrier's NAT type was not measured.
- On one of our test computers, two emulator windows running on that same computer did not connect to each other (4 of 4). This is that one machine: players on the same network connect, as the table shows, and two windows on another computer did too.

**Matches.** The counts above are room joins. Once a room is connected, matches run as in any Local Wireless room; the maintainer played matches by hand over rooms by code on the same network and on the hardware above.
