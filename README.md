# Smash Switch Connect

**v0.3.1.** The room code now renews by itself while you wait in the lobby, and the new code is shown there. Players in a room automatically help carry each other's gameplay when that gives a better connection. This can use up to about 0.6 Mbit/s up and down. Pando sign-in now needs only a phone.

- **Room by code.** One player creates a room and reads out an eight-character code, the others type it; no address, port or forwarding. A room made here holds four players. You can also join an Eden room, which holds up to eight. See [Room by code](#room-by-code).
- **Online services.** Press **L3** with **Online** highlighted (GameCube controller: hold **X + Y**) to move between Nintendo, [Pando](#pando) and OpenSmash Online. Each private service keeps its own save; your Nintendo save is not written.
- **Local Wireless** still hosts and joins Eden and OpenSmash v0.5.9 rooms.

The Online tile, Quickplay and Battle Arenas clips are from a Nintendo Switch on OpenSmash Online; the other captures are from Eden. [Hardware and Eden results](VALIDATION.md) · [Topologies covered](#topologies-covered)

[What ran on a Nintendo Switch and in Eden for 0.3.1 and 0.3.0](VALIDATION.md).

**In Eden, turn off Airplane Mode first** (it is on by default). While it is on, Pando and OpenSmash Online cannot connect.
PC: **Emulation → Configure... → Network → Enable Airplane Mode**. Android: **Settings → Advanced settings → Applets → Airplane Mode**.

| Online tile | Switch capture |
| --- | --- |
| At Main, highlight **Online** and press **L3** to move to the next service. On a GameCube controller, which has no L3, hold **X and Y** (nothing else) for half a second; the same hold works on every controller. (A GameCube pad reaches the game as L → L, R → R, Z → ZR, C-stick → right stick; it has no ZL.) The line `gc-switch-off` in `online-services.txt` turns the hold off (read at start). Every service other than Nintendo shows its name on the Online card; Nintendo shows nothing. While OpenSmash reports them, the card alternates the name with the players and open rooms in your lobby on that service (with a private code set: only players using that code), for example **12 online, 3 rooms**. On OpenSmash with **Region: Auto**, the region Auto chose takes a turn between the two, for example **Auto: NA East**, and the Region row reads **Region: Auto (NA East)**. Pando shows its own counts, for example **33 online** and **27 Eden, 6 Switch** (see [Pando](#pando)). Quickplay then uses that service and its own save. Development rows (Eden NSO, Mock OpenSmash Online, your own instances) are enabled by `sd:/ultimate/smash-switch-connect/online-services.txt`. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/c13f407c7947f1b735225c9744b0c6b859e90812" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v021-online-count.mp4) |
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
| **Room by code** — Choose **Create room** and read out the code, or type a friend's code and choose **Join**. [Details](#room-by-code) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/e6074c55a1860ed4ae9282e02f5836b51c97e5c2" autoplay muted loop playsinline controls></video><br>[Create a room](docs/media/v026-code-host.mp4)<br><video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/90a7a4dfcfe4c9a4c1c447c26c6cb024c55c1d1e" autoplay muted loop playsinline controls></video><br>[Join by code](docs/media/v026-code-join.mp4) |
| **OpenSmash → Join private host** — On PC, choose **Host**, then create a Local Wireless room. Enter the PC’s IPv4 and port (default **39420**) on the plugin. Request the room in Smash. The PC host approves. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/20e6b9445e4fd02acd777842f6c7059ffedd0ed5" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-private-join.mp4)<br><details><summary>OpenSmash PC host result</summary><img src="docs/media/opensmash-pc-host-result.jpg" alt="Mario first, Meta Knight second"></details> |
| **OpenSmash → Host for OpenSmash** — Choose a port and create a Local Wireless room. On PC, choose **Join**, enter the host address and port, then request the room in Smash. Approve the challenger. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/20bda896522eb1afe3609760528ee64f91ce75ce" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-private-host.mp4)<br><details><summary>OpenSmash PC guest result</summary><img src="docs/media/opensmash-pc-guest-result.jpg" alt="Simon first, Link second"></details> |
| **Account** — Enter an email and masked password with the native keyboards or supply the file below. Private rooms need no account. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/c4c19d241a2c0963f6732cf2df2a55e8ded73be0" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v020-account.mp4) |

*Eden captures from `17dd7147`, December 14, 2026; the two Room by code clips from the v0.2.6 release file, December 23, 2026 (the codes on them belong to closed rooms). PC result stills are from OpenSmash v0.5.9.*

### Room by code

Create a room or join one with its code. Both are in the SSC menu under **Room by code**.

**Create and join**

- The code is eight letters and digits, shown as XXXX-XXXX. A new one appears every 5 minutes; the old one still works for 60 seconds.
- To join, type it under **Room code** and choose **Join**. Capitals and the hyphen are optional; O counts as 0, I and L as 1.
- While it reads **Finding the room…**, **B** cancels.
- The host takes new players only while its status line is on screen: in this menu, on the Local Wireless room list and in the waiting room. Join before the host starts.
- If the host does not accept your request in time, SSC leaves the room. Enter the code again to rejoin.

**Who fits**

- A room created here holds four players. You can also join a room an Eden player created, which holds up to eight. **Room full** means every place is taken.
- SSC 0.3.1, SSC 0.3.0 and the released Eden build with rooms by code can share rooms. SSC 0.2.x and Eden 2026.12.26 use an older protocol.
- If you have 0.3.1 or 0.3.0 and join an older room, you usually read **Update required**.
- SSC 0.2.8 trying a 0.3.1 or 0.3.0 room reads **Could not connect. Check code, version and network.** Eden 2026.12.26 says the other player's Eden uses an incompatible direct-connection version.

**How players connect**

- Players find each other on the public BitTorrent DHT, or directly on the same network, then open a direct path.
- Gameplay goes straight between two players who can connect directly.
- Players in a room automatically help carry each other's gameplay when that gives a better connection. This can use up to about 0.6 Mbit/s up and down. You cannot read or change what you carry.
- Two players in the same house can connect directly, even when the room's creator is somewhere else.
- When a direct path fails, gameplay can go through another member of the same room. The room creator can still carry traffic between guests who cannot connect directly.


**Leaving**

- The room closes for everyone when its creator leaves or the console crashes. The others read **Room closed**.
- An Eden creator can instead hand the room over, with a pause of about a second. An SSC player can become the new host. Lobbies and a match in progress are not carried over, and a room is handed over only once.
- If a hand-over fails, the players who stay read **This room can't take new players anymore.** Create a new room to add people.
- If the host leaves a local room, the others can see communication error 2618-0006. OK returns them to the main menu.

**If it does not connect**

- **Could not connect. Check code, version and network.** Check the code first. If it is right, the two networks pass nothing to each other.
- **No direct path to a player** means the host answered but the connection could not be completed.
- Joining fails if one side has symmetric NAT and the other has symmetric or port-restricted NAT. Use Join/Host with a forwarded port instead.

Room contacts are saved in `sd:/ultimate/smash-switch-connect/p2p-routing.bin` so the next room starts faster. An empty file `p2p-routing-off` in that folder turns this off.

## Pando

Pando is an online service next to Nintendo and OpenSmash. It has Quickplay and Battle Arenas: list, join, join by Arena ID and create.

**In Eden, turn off Airplane Mode first** (it is on by default). While it is on, Pando and OpenSmash Online cannot connect.
PC: **Emulation → Configure... → Network → Enable Airplane Mode**. Android: **Settings → Advanced settings → Applets → Airplane Mode**.

**Sign in once, with your phone**

1. In the SSC menu (**Start here** above), open **Account**, go back and open it again for the Pando page. Choose **Sign in**.
2. Scan the QR code with a phone on the same Wi-Fi, and leave that screen open until you are signed in (**B** there ends the sign-in). Tap **Sign in**, sign in to Pando and tap **Allow**.
3. The phone then opens an address that starts with `http://127.0.0.1`. It does not load. That is expected: copy the whole address.
4. Go back to the first page, paste it and tap **Send to Switch**. SSC shows **Pando: Signed in** and keeps it until you choose **Sign out**.

In Eden it works the same way. The phone must reach the computer: leave any Eden multiplayer room first, and let Eden through the computer's firewall. If Eden runs on your phone, do these steps on a second phone or tablet.

Until you are signed in, **L3** shows **No Pando account** and moves on.

**Good to know**

- The Online card takes turns showing **Pando Online**, how many are playing (**21 online**) and how many are on each (**16 Eden, 5 Switch**).
- SSC tells Pando where it runs: **Nintendo Switch**, **Eden desktop** or **Eden Android**.
- If that is wrong, set it in `sd:/ultimate/smash-switch-connect/config.ini`: under `[pando]`, `platform = auto` (default), `switch`, `eden_desktop` or `eden_android`. SSC creates the file on your first Pando visit and reads it each time you enter Pando.
- Eden on Android with the dynarmic CPU shows as **Eden desktop**; Eden with the native CPU on an ARM computer shows as **Eden Android**. Set `platform` for these.
- Switch and Eden players are not kept apart.
- An arena ends for everyone when its host leaves. That is how the game's arenas work on Pando.
- Tried on Eden desktop: SSC made an arena, another player joined, and one fight ran to its normal end.
- Tried on Eden for Android (Galaxy S21): SSC told Pando **Eden Android** by itself and Pando accepted it. No match was played on the phone.
- Tried on a Nintendo Switch: SSC told Pando **Switch** by itself. Pando Online opened and a Quickplay search ran for ten minutes. It found nobody, so no Pando match has been played on a Switch.

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/233a4945645fca07b4b7c7f62a6783fa084bcd9f" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/v030-pando-online.mp4)

<details>
<summary>How the Pando sign-in is kept</summary>

The copied address holds a one-time sign-in code: do not share it, and use trusted Wi-Fi. The console takes one address that belongs to this sign-in and exchanges the code with Pando itself; a sign-in not finished in ten minutes ends. Only the account's access token is kept, sealed like the OpenSmash session, in `smash-switch-connect/pando/session.bin`. Your password and the phone's cookies never reach the console.

</details>

<details>
<summary>Install, upgrade or remove</summary>

Use Smash Ultimate **13.0.5**, Skyline and ARCropolis. With the game closed, install the new NRO at this path. The title screen then shows `Smash Switch Connect Ver. <version>` under the game's and ARCropolis's versions.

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

**Unsupported in v0.3.1**

- Battle Arenas on OpenSmash: joining through the arena list is validated on the mock and on official OpenSmash, with a match to Results. Joining by Arena ID is not validated there.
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

This applies when an Eden creator hands a room over and SSC players are in it. A planned handover needs a majority of the players who last confirmed the room. Rooms created by code now carry a separate policy for private rooms. Once the exception is enabled, a live host that chooses to hand over can use a majority of the players staying in the room only if the previous majority is unavailable. This does not let players replace a host that crashed.

The exception puts more trust in the outgoing host. A modified host could misrepresent who stayed or hand the room to two people. Ranked or public rooms would keep the stricter rule.

The protection against two hosts admitting players at once assumes that each player runs an unmodified build, each host and signing key has only one active copy, and clocks and deadlines are respected. It covers lost, delayed, repeated and replayed messages. It does not cover restoring an earlier copy of the room or a player deliberately breaking the rules.

</details>

## Topologies covered

These are the v0.2.6 runs of December 23, 2026, with two players per room. Each row says what was run and how it went. Each count is for room joins. “Eden” means a build with room codes unless marked upstream. The [test results](VALIDATION.md) identify the builds. Rows marked *library* used the room connection code without the game.

| Between | What was run | Result |
| --- | --- | --- |
| Same network | Plugin and Eden on two computers and in two windows on one computer. Each side hosted once in each setup. | 4 of 4 connected |
| Internet, one side behind a VPN exit | Plugin and Eden on two computers, each hosting once | 2 of 2 connected |
| Nintendo Switch and a phone on mobile data (carrier NAT) | Switch hosting twice, the phone (Eden for Android) hosting three times | 5 of 5 connected |
| Nintendo Switch and the plugin on a phone on mobile data | Switch hosting once | 1 of 1 connected |
| Nintendo Switch and a second Android phone | Switch hosting once | 1 of 1 connected |
| Phone on mobile data and Eden on a Linux computer | Each hosting once | 2 of 2 connected |
| Linux and Windows | Windows Eden and the Linux room test tool, each hosting once (no game running) | 2 of 2 connected |
| Symmetric NAT on one side, endpoint-independent mapping on the other, with open and with address-restricted filtering (*library*, **simulated** in network namespaces on one computer) | Both hosting directions, two rooms per case | 8 of 8 connected. Each time the other side learned the changed port, verified the player behind it and used it. No relay (v0.2.6 had none). |
| One known DHT contact, every default bootstrap server silenced (*library*) | Five rooms with the guest holding the contact, five with the host | 10 of 10 connected |
| Stock upstream Eden v0.2.1 for Linux | See below | All connected |

**Stock upstream Eden.** v0.2.6 was tested on stock upstream Eden v0.2.1 for Linux on December 23, 2026, with Skyline, ARCropolis and this plugin only: upstream on a VPN exit with upstream on the home network, upstream with a Nintendo Switch, and upstream with a phone on mobile data. The maintainer confirmed all three connections by hand, without timing them. Upstream Eden's own room window has no room codes; the codes come from this plugin.

**0.3.1** (December 29, 2026)

| What was run | Result |
| --- | --- |
| A Nintendo Switch creates a room; three plugin players in Eden join, one of them still on 0.3.0 | Two matches of four to Results; nobody was disconnected |
| The code runs out while players wait in the Switch's lobby | A new code after five minutes; both players stayed, a third joined with the new code |
| Pando sign-in with a phone, on the Switch and in Eden | Signed in. A test program did the phone's part; a phone's own browser was not tested |
| Two players with a slow connection to each other, and a third in the room who is close to both (simulated network, in Eden) | Ping 52 to 60 ms; with 0.3.0 it was 121 ms |

**0.3.0 rooms and matches** (December 27 and 28, 2026; most on test builds made before the released file)

| What was run | Result |
| --- | --- |
| Four players, plugin and Eden, in an Eden room; some connected directly | Match to Results |
| Eight in one room (all on Eden in this run) | All eight joined by code; three of them played a match to Results; then a hand-over with seven staying |
| Five players (two Eden, three SSC) in an Eden room; the creator hands over after two matches | Matches of four to Results, two before and one after the hand-over |
| Room created by an SSC player: two SSC and two Eden players, all in Eden | One match of four to Results |
| Four players, one pair relayed by a third guest who turned it on | Two matches to Results |
| Four players, a volunteer relaying between an SSC player and an Android player | About 2 min 18 s of battle with nothing missing; our test tool cut the match short |
| Four plugin players, then the creator leaves | Match to Results; the room closed for everyone |
| One player with 2 % packet loss added | Match to Results |
| Pando: Quickplay and an arena | Matches to Results |
| Simulated network, Eden players only, no game | 50 of 59 scenarios passed; 9 expected or already known results |

**0.3.0 on a Nintendo Switch** (December 28, 2026)

| What was run | Result |
| --- | --- |
| The Switch creates a room; one plugin player in Eden and two Eden players join\* | Match of four to Results |
| An Eden player creates a room; the Switch, a plugin player in Eden and another Eden player join\* | Match of four to Results, then the creator handed the room to the Switch and the other two stayed |
| The Switch creates a room; one Eden player joins | Match of two to Results |
| Pando Online, then a Quickplay search | Pando opened; the search ran for ten minutes and found nobody, so there was no match |

\* These two ran an earlier 0.3.0 file. The released file differs from it only in how Pando's certificate is checked.

**Not covered, or not measured**

- Joining fails if one side has symmetric NAT and the other has symmetric or port-restricted NAT. Join/Host with a forwarded port is the way around.
- Port-restricted NAT on both sides was not measured.
- The v0.2.6 table above has no 0.3.0 runs; those are in their own table.
- The phone carrier's NAT type was not measured.
- On one of our test computers, two emulator windows running on that same computer did not connect to each other (4 of 4). This is that one machine: players on the same network connect, as the table shows, and two windows on another computer did too.

**Matches.** The counts above are room joins. Once a room is connected, matches run as in any Local Wireless room; the maintainer played matches by hand over rooms by code on the same network and on the hardware above.
