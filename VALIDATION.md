# Hardware and Eden validation

## v0.3.4

**The file to download** is `libsmash_switch_connect.nro`, 2,318,336 bytes, SHA-256 `5bad4fcfb70b3e30767ae5155909eeacc9eb66380142de52de8b2bcfb0a21779`, built from `ce10c58c` with networking core `c75cbce`. Its automated tests: 1,877 passed, 0 failed, 3 skipped.

| Check | Result |
| --- | --- |
| On a Nintendo Switch, with this file | Passed on 2027-01-01, three players, one room: an Eden host left during a match and the Switch stayed; another host left and the Switch became the host; the Switch left and both others stayed; everybody who had left came back with the new code; then a match of three to Results on all three. |
| On a Nintendo Switch, with an earlier 0.3.4 test build: an Eden host leaves during a match | Passed three times of three. Another player was the host within two seconds, twice the Switch. The room went on each time, and once the next match of three was played to Results. |
| On a Nintendo Switch, same build: the Switch made the room and leaves | Passed after a match and from the Rooms List. Another player became the host; a further one joined with the new code. |
| On a Nintendo Switch, same build: **L3** for a new code, a cancelled join, a wrong code | Passed. New code after about four seconds on both screens. After a cancelled join or a wrong code the menu of SSC was back; the reason was replaced too soon by another line, which was fixed afterwards. |
| On a Nintendo Switch, same build: an option changed offline while OpenSmash was connected | Passed. The change was in the player's own save after a restart. |
| On a Nintendo Switch, same build: matches of three | Two of six did not start: **A communication error has occurred.** The PCs in the room were busy. In Eden the same happened with 0.3.3 and 0.3.4 whenever one PC needed about 29 seconds longer to load than the first. |
| In Eden, with a later test build: **Close** after a match that did not start | Passed. Everybody stayed in the room and the next lobby was played. |
| On a Nintendo Switch: the first start with a later test build | Smash crashed once, two seconds after the title. The next ten starts with the same file reached the main menu. The cause is not proven. The report shows a single wrong bit in the game's memory; this console has had such crashes since 2024, before this plugin. |
| A lost volunteer | On a simulated network, with Eden players: the game went on after at most 0.9 seconds. Not played live. |
| Joins through more kinds of routers | On a simulated network only. [The cases](docs/CONNECTIONS.md#two-routers-in-a-row) |
| The message for an OpenSmash update that is not tested | Automated tests only. |

## v0.3.3

**The file to download** is `libsmash_switch_connect.nro`, 2,146,304 bytes, SHA-256 `080946c95f9757707d62dd56066823d740ae11eb325b437ee2b8583505f40b2e`, built from `ce62d878` with networking core `875226c5`. Its automated tests: 1,694 passed, 0 failed, 1 skipped.

| Check with this file | Result |
| --- | --- |
| On a Nintendo Switch: start, create, join and leave a room by code | Passed. Smash started twice and stayed signed in to OpenSmash, Pando and Nintendo. The Switch created a room that Eden joined, joined a room of Eden, left Local Wireless with a room open and made a second one. No crash report. No match was played. |
| In Eden with ozone: make a room by code, leave Local Wireless, make a second room | Passed. Six rooms by code in one start, each left with the room open; a second player joined the first one. No crash, and Smash ran on for 75 seconds after the last. v0.3.2 crashed there. ozone 1.1.3; no match was played. |
| In Eden: a sign-in page without a network | Passed. With Eden's Airplane Mode on, Pando and OpenSmash both show **No network. Turn off Airplane or Offline mode.** With it off, both show the sign-in page. No sign-in was completed in this run. |
| In Eden: Pando's message for an account it does not let play online | Passed. The whole message showed at once after the sign-in, and by itself on the main menu after a restart. **A** and **B** close it. |
| In Eden: stay signed in | Passed for OpenSmash after a normal restart and after Eden was closed by force, and for Pando after one restart. |
| In Eden: **Sign Out** | Passed. One press for each service, OpenSmash while it was connected at the main menu; both services confirmed the end of the sign-in. |
| In Eden: rooms while OpenSmash is connected | Passed. Browse Rooms, a room by code and a room by IP address opened; the five save records checked were the player's own. |
| In Eden and on the Switch: **Online**, back, then a change in **Online Settings** | **Known problem.** The change is saved, but the Online tile stays on **Parking and switching...**. On the Switch, choosing the service again with **L3** brought it back. |

Matches were not played again for this version; the networking core is the same as in 0.3.2.

## v0.3.2

**The file to download** is `libsmash_switch_connect.nro`, 2,117,632 bytes, SHA-256 `1a5cbb8855fc709ac80c4147f5fadf4424419679e3e0435caf9b4e0cb2bb988d`, built from `2de72f41` with networking core `875226c5`. Its automated tests: 1635 passed, 0 failed, 1 skipped. It replaced the first 0.3.2 file, which has the same size. One thing changed: it sends the version numbers of OpenSmash 0.6.5. If a later OpenSmash asks for an update, **Online** shows **Update required**.

| Check with this file | Result |
| --- | --- |
| In Eden on a PC, Quickplay against OpenSmash 0.6.5 on another PC, on our own test server | Passed. Four matches of two went to Results. In each, both games showed the same positions, damage and stocks in every compared frame. The first pairing ended with error 2618-0006 before a match; it did not happen again in five more. One more match ended because our computer player stood still and the game disconnected both sides for inactivity. |
| On a Nintendo Switch | Passed. Smash started to the main menu. OpenSmash Online let the Switch in, public Quickplay found a match 18 seconds after the search began, and the match went to Results. Rooms by code were not run again with this file; their code did not change. |

**The first file** was 2,117,632 bytes, SHA-256 `c434cbe414bbc9a172dda3e9ea2294c1ebbcd3f06d841b0c7d169311fc520eb1`, built from `c9080bcd` with networking core `875226c5`. Its automated tests: 1635 passed, 0 failed, 1 skipped.

| Check with the first file | Result |
| --- | --- |
| In Eden on a PC: join by code, stop a search | Passed. The first **Join Room** after a fresh start opened the keyboard. A search for a room that was gone showed **Searching for room** until it ended by itself after 36 seconds. In a second try **B** ended it in 0.4 seconds. |
| On a Nintendo Switch: start, create, join and leave rooms by code | Passed. The title screen shows version 0.3.2, and a search shows **Searching for room**. A player in Eden left the Switch's room, and the seat was free after 0.5 seconds. The Switch left a room made in Eden, and its seat was free after 0.6 seconds. The console refused the first start after the file was copied with "Unable to start software"; the second start worked. |
| Filmed match with the Switch, two computers and a phone | Passed. Eden 0.3.2 on Linux created the room. Eden on an Android phone with mobile data, Eden on Windows and the Switch joined by code, after 3.4, 9.5 and 40 seconds; the Switch's time includes its menus. One match of four to Results. The phone reached the creator directly, so this match shows no join through another player or a volunteer. |

The runs below are from December 30, 2026, with earlier 0.3.2 test builds. Since build `76de342b`, the way a player finds a volunteer changed, the words **Searching for room** were added, and a player who leaves now tells the others at once. “Eden” is our build with rooms by code, 0.3.2 unless marked.

**On a Switch, build `76de342b`** (SHA-256 `7765228939d3caff7b33813b604f0b4ac37ffb62d75f343773138fa4e09f3ff7`)

| Row | Result |
| --- | --- |
| The Switch creates a room; a player in Eden joins | Passed. The Switch showed version 0.3.2. In a match of two, the Eden player's connection dropped for two seconds; the match went on to Results for both and nobody was disconnected. The Eden player then left the room and was back at the main menu after one message. |
| A player still on 0.3.1 joins the Switch's room | Passed. Players with the published Eden 0.3.1 and SSC 0.3.1 joined, stayed, and left without an error; the Switch kept its room. |
| The Switch joins a room made in Eden, with a second Eden player | Passed. In a match of three, the creator's connection dropped for two seconds; all three reached Results and nobody left the room. |
| The Switch leaves a room | Passed. The Switch left with the ordinary menu and went back to the main menu; the game stayed open. |

**Later test builds**

| Row | Result |
| --- | --- |
| The Switch joins a room made in Eden, build `f5e46a55` | Passed. One match of two to Results. The Switch then left and was back at the main menu; our test tool took longer for that walk than its limit. |
| The Switch creates a room; a player in Eden joins by code and leaves, build `5bcb8d07` | Passed, no match played. The seat was free again only about 16 seconds after the player left. The first file and the file to download have a fix for that; see the table of the first file. |
| In Eden, a search for a room that is gone, build `5bcb8d07` | It ended by itself after 36 seconds with **Could not connect. Check code, version and network.** In a second try **B** ended it in 0.4 seconds. |
| In Eden, the words **Searching for room**, build `e4f860ee` | Shown docked and handheld. They went away after joining, after a failed search and after **B**. The first file shows them on a Switch too. |

**Simulated network.** Eden players only, no game running, networking core `875226c5`: four of four cases passed.

| Case | Result |
| --- | --- |
| Direct join | Joined after 1.3 seconds |
| Join through a player in the room | Joined after 4.2 seconds |
| Two players who cannot reach the creator, each through a volunteer of their own | Joined after 11.4 and 14.5 seconds. When one volunteer disappeared, that player's connection ended and the seat was free again after about 10 seconds. |
| Join when several volunteers cannot help and one can | Joined after 20.2 seconds |

Joining through another player or a volunteer was not yet tried on a Switch: see [Connections](docs/CONNECTIONS.md).

**Known:** when players' connections come back on a new port after a short loss, one round of messages to the room's creator can be lost while they move; nobody loses their seat.

## v0.3.1

**The file to download** is `libsmash_switch_connect.nro`, 1,839,104 bytes, SHA-256 `ef24eb270433a90da3167605bc4ef3a3ce28a2729405866975072bed23e754c2`, built from `9ba3abef`. Its automated tests: 1396 passed, 0 failed, 1 skipped. It replaced the first 0.3.1 file on December 29. One thing changed: each online service now keeps its own record of disconnected battles.

**The first file**, called “released file” below, was 1,839,104 bytes, SHA-256 `b39415e336f899a90d729e723bb4bf422e320ce2c51c09dacdb489988ca10a7e`, built from `32ba014f`. Its automated tests: 1366 passed, 0 failed, 1 skipped.

The runs below are from December 29, 2026. “Eden” is our build with rooms by code. Delays were added by our network test tool, on Linux.

| Row | Result |
| --- | --- |
| Slow direct connection between two players, fast ones to the room's creator | Passed. The players' ping was 52 to 60 ms instead of 121 ms in v0.3.0, and the faster route held for the whole filmed match. In the match before it, one player's window stalled for about half a second; that pair went back to the older path for 75 seconds and nobody was disconnected. |
| Slow connection between the creator and one player | Passed on the build before the released file: another player carried 99.8 % of it, nothing was lost, match to Results. |
| Connections that change, get worse, fail or recover | Passed in seven of eight cases: a faster route is taken when the direct connection is slow or gets slower, and given up again when the direct one recovers. In the eighth, a room of four, the faster route started 18 seconds after the slowdown instead of within 10; after that it worked as in the others. Simulated network, no game running. |
| Pando sign-in with a phone | Passed on a Nintendo Switch and in Eden: SSC showed “Pando: Signed in”. A test program did the phone's part against Pando's real sign-in page; a phone's own browser was not tested. |
| The room code renews in the lobby | Passed on a Nintendo Switch: the code changed after five minutes, both players in the room stayed (one of them on v0.3.0), and a third joined with the new code. |
| Nintendo Switch pass of the release file | Passed on December 29. The Switch showed version 0.3.1 and created a room of four by code. The other three ran the plugin in Eden: two with this file, one with v0.3.0. Two matches of four went to Results, about six and five minutes long, and nobody was disconnected. Before each match all four ran at 58 to 60 fps. A fifth player was turned away with “Room full”. After a visit to Pando, Nintendo was selected again; Nintendo Online itself was not opened. Not read: which path each pair of players used. The “Routing for …” line did not appear on the Switch in this run. |
| Nintendo Switch pass of the file to download | Passed on December 29. The Switch showed version 0.3.1 and created a room by code. A player in Eden joined, and their match of two ran to Results. Before that, two attempts to join did not find the room; the cause is not known. Online was not opened in this run. |
| A disconnect stays with the service it happened on | Passed in Eden, against our own test servers. A real battle was cut off on the second service, and the disconnect was recorded only there. With the first file, the same steps also stored it on the first service. |

**Known:** a route through another player that is quick but uneven is kept; loss, a stall or a longer delay ends it. A player who is in the room but not in the match is not picked as a new route while that match runs.

## v0.3.0

**The file to download** is `libsmash_switch_connect.nro`, 1,773,568 bytes, SHA-256 `56ac8d7b11cf5e86afcc15e90fcf80c88799d49aa4ba531ff5a9d9072da1ca2f`, built from `f7bde87a`. Its automated tests: 1370 passed, 0 failed, 1 skipped. It replaced the first 0.3.0 file on December 29. One thing changed: each online service now keeps its own record of disconnected battles.

**The first file**, called “released file” below, was 1,773,568 bytes, SHA-256 `07bb62a02cef6f7b2878858c27ad062adbaaf31b6f45a17ae042dfa4bf8402aa`, built from `f6e8e7ae`. Its automated tests: 1340 passed, 0 failed, 1 skipped.

Eden rows below that say “released file” ran an earlier build of 0.3.0 (SHA-256 `3b279a44cbce88a6aa57cdb984523cd0183ca8a6483d18ebb637a6153121fe2c`, from `2a3a7b8a`). Two things changed after that. On a real Switch, Nintendo Online stays available when Pando’s address cannot be looked up. A Pando connection now passes the certificate check that a real Switch requires. Rooms and gameplay are the same.

The runs below are from December 27 and 28, 2026. Unless a row says otherwise, they used test builds made before the released file. “Eden” is our build with rooms by code.

| Row | Result |
| --- | --- |
| Room of four: plugin creates, Eden players join, match to Results | Passed: one match of four to Results. A plugin player created the room and hosted the match; a second plugin player and two Eden players joined. Both plugin players ran the released file in Eden, the two Eden players the released Windows and Linux builds. No Switch was in this run. |
| Room of up to eight: Eden creates, plugin joins | Passed with four players, one of them on a Switch: match to Results. A Switch or any other plugin player can take any place in the room; the largest mixed room run so far had five. In the run with eight, everyone happened to be on Eden: all eight joined by code and three of them played a match to Results. |
| Gameplay straight between players, plugin and Eden, match to Results | Passed: four players to Results, a plugin player and an Eden player connected directly. |
| Pair that cannot connect directly: through the room creator | Passed in a simulated network with Eden players only. No game match was run this way. |
| Pair that cannot connect directly: through a third guest who turned it on | Passed: two four-player matches to Results. |
| Plugin creator leaves: the room closes for everyone | Passed with four plugin players. |
| Eden creator hands over, plugin player stays | Passed with the released file, in a room of five: another Eden player became the creator, the four who stayed kept the room, and their next match ran to Results. In an earlier run on a test build, a plugin player took over and the match after it failed. That is fixed in the released file; a plugin player taking over has not been followed by a match since. On December 28 a room was handed to a Switch; the other two players stayed, and no match was played after it. |
| Two guests behind the same router | Passed: they connected directly over the home network. |
| Internet: players in different places, with a phone | Passed with four players, one a phone over the internet: match to Results. A VPN exit was not part of this run. |
| Nintendo Switch pass of the release file | Passed on December 28. The released file started on a Switch and showed version 0.3.0. Pando Online opened; a Quickplay search ran for ten minutes and found nobody, so there was no Pando match. A room created on the Switch played a match of two to Results with the released Windows build of Eden. Two matches of four to Results ran before that with an earlier 0.3.0 file, which differs only in how Pando’s certificate is checked: one in a room the Switch created, one in a room an Eden player created and then handed to the Switch. In all three matches nobody steered the Switch’s fighter. Ping on the Switch was not read. |
| Nintendo Switch pass of the file to download | Passed on December 29. The Switch showed version 0.3.0 and created a room by code. A player on the released Eden 0.3.1 joined, and their match of two ran to Results. Online was not opened in this run. |
| A disconnect stays with the service it happened on | Passed in automated tests. The battle that was cut off on purpose ran with the corrected 0.3.1 file, which has the same fix. |
| A player with 2 % packet loss added | Passed: match to Results. |
| Match with a volunteer relaying | Passed live: a volunteer carried the play of an SSC player and an Android player, both ways, in the waiting room and for about 2 min 18 s of a four-player battle, with nothing missing. Our own test tool then cut the match short, so it has no Results. |
| Room of five (two Eden, three plugin players), matches of four | Passed: two matches to Results, then the hand-over and a third match to Results. Each match had three plugin players and one Eden player. The plugin players ran the released file and connected directly, with nothing missing or late between them in the last match. The creator ran an Eden test build, the other Eden player the released Windows build. |
| Pando: sign-in, Quickplay, match to Results | Passed. |
| Pando arenas: list, join, join by ID, create, fight to Results | Passed. |
| Pando player counts and the place SSC reports | Passed on Eden for computers and Android. On a Galaxy S21, the release file told Pando **Eden Android** by itself, Pando accepted it and the visit closed cleanly; no match was played on the phone. On a Nintendo Switch, SSC told Pando **Switch** by itself. |
| Local Wireless after a Pando visit | Passed: one match of two to Results over a room by code, after a visit to Pando in the same boot. The plugin player ran the released file in Eden on Linux as the guest; the host ran the released Windows build of Eden. The plugin's log showed no Pando connection afterwards. On a Switch, a match of two to Results ran after a Pando visit in the same boot. |

**Simulated network.** Eden players only, no game running, several members on one computer: 59 room scenarios with 3 to 8 members gave 50 passes and 9 expected or already known results. A connection cut of about three seconds can remove that player from the room. A planned hand-over pauses traffic for about a second.
## December 23, 2026 · v0.2.6

0.2.6 adds Eden rooms by code: **Room by code → Create room** shows a code of eight letters and digits as XXXX-XXXX, **Join** takes it in capitals or small letters, with or without the hyphen, O for 0 and I or L for 1. The players find each other on the public BitTorrent DHT or on the same network, open a direct UDP path and verify each other with Eden's handshake; the Eden room then runs on that path with two places.

**The released file** is `libsmash_switch_connect.nro`, 1,269,760 bytes, SHA-256 `8486f4b65c07f05e642c6681f7e8377d3af4c2c58fb797eac920cb18f54702c6`, built from `53a5b4c3`. The commits after it change documents and clips only. The rows marked *release file* ran on it; "Eden" in them is the Eden build with rooms by code, `72a001b`, unless another is named. The release checks below ran on December 23, 2026. Each time is for one join.

- **Hardware tested, release file: Nintendo Switch and Android phones.** The file was written to the card and read back twice. With a phone on mobile data (carrier NAT; the carrier's NAT type was not measured): the Switch hosted and Eden for Android joined twice (1,807 and 895 ms, phone clock); the phone hosted and the Switch joined three times (1,791, 1,931 and 3,616 ms on the Switch's clock); the Switch hosted and this plugin on the phone joined once (834 ms). The Switch also hosted once for a second phone running the earlier Android build of Eden (`e4e61be`). The test tool saw the connection after 3,082 ms, including its own delays. Seven joins, seven connected; the mobile-data rows ran over the public route. No match was played. The host line on the Switch showed the code as XXXX-XXXX with 5:00, and the Switch keyboard took nine typed characters including the hyphen.
- **Phone on mobile data and Eden on a Linux computer** (Eden on both sides): each hosted once, both connected (2,034 and 1,594 ms).
- **Same network, release file** (Eden `e4e61be`, before the message and empty-entry changes in `72a001b`): two windows on one computer, the plugin hosted and Eden joined (156 ms), Eden hosted and the plugin joined with the code typed in small letters without the hyphen (236 ms). Between two computers, Eden hosted and the plugin joined (732 ms), the plugin hosted and Eden joined (228 ms on Eden's clock). Four of four connected over the same-network route.
- **Internet, release file, one side behind a VPN exit:** Eden hosted and the plugin joined (2,021 ms), the plugin hosted and Eden joined (2,275 ms on Eden's clock). Both connected over the public route. The same two joins on Eden `e4e61be` earlier that day took 862 and 786 ms, and two more 2,485 and 1,089 ms.
- **Wrong code, release file with Eden `e4e61be`:** a well-formed code no room used, typed on the plugin while an Eden room was open on the same network, ended **Room not found. Check code and version.** twice. A host that had just had a wrong-code guest accepted the next guest with the right code in the same room (109 ms).
- **Two windows on one Wi-Fi computer did not connect** (Eden `e4e61be`): four attempts in both hosting directions (two on this file, two on `8a34635b`) failed: neither side received a handshake packet from the other. The plugin logged **Could not connect. Check code, version and network.** The same builds connected between that computer and another (the two-computer rows above), so this is that computer's two seats on one Wi-Fi interface; the cause there is not known.
- **Stock upstream Eden v0.2.1 for Linux, release file** (Skyline, ARCropolis and this plugin only; hand test by the maintainer, no timings): upstream on a VPN exit with upstream on the home network, upstream with the Nintendo Switch, and upstream with a phone on mobile data all connected. The plugin loads and its menu opens there. Upstream Eden's own room window has no room codes; the codes come from the plugin.
- **Linux and Windows** (no game running): the Windows Eden app and the Linux room test tool each hosted once. Both joins connected.
- **Symmetric NAT, simulated** (the connection code without the game, in network namespaces on one computer): one side behind a symmetric NAT, the other with endpoint-independent mapping, with open and with address-restricted filtering, both hosting directions, two rooms per case. Eight of eight connected; in each, the symmetric side's real port differed from the one it had published, the other side learned it, verified the player behind it and used it. No relay exists; symmetric or port-restricted NAT on both sides is expected not to connect and was not run.
- **One known DHT contact** (the connection code without the game): with one live contact and every default bootstrap server and other stored contact silenced, ten of ten rooms connected, five with the guest holding the contact and five with the host.
- **Not tested on the released plugin:** playing a match, changing the code after 5 minutes and accepting the old code for another 60 seconds, or cancelling during a search.
- **Known:** a record with no player behind it can appear under a code nobody uses; a join with that code then ends **Could not connect…** instead of **Room not found…**. After the other side leaves a room, the game can show its own communication error box; one **B** returns to Main.

### Earlier builds and controls

- **Code entry, one Eden seat** (R675, `8a34635b`, December 23): the host line read `Room code: XXXX-XXXX` with a minutes:seconds countdown, nothing clipped. Through the software keyboard (letters, limit 9), capitals with hyphen, small letters without, O/I/L in place of 0/1 and two groups with a space were accepted; seven symbols and a code with U gave **Enter the 8-character room code** and started no search; ten characters were stopped by the keyboard. A well-formed code no room used ended **Room not found. Check code and version.** after 12 s. Entries were handed to the keyboard as text, not typed key by key. The game font draws 0 and O alike.
- **Wrong code beside an open room** (R675 row G3, `8a34635b`): a well-formed code no room used, typed while another room was open on the same network, ended **No direct path to the other player**: a record was seen under the code and no host answered. This release shows **Could not connect. Check code, version and network.** for that ending. Rerun on the release file, the same entry found no record and ended **Room not found…** (above).
- **Eden pair, same network, digit-code build** (R669, `e763febb` against Eden `f92af8a`): six joins of six connected, three in each hosting direction (plugin as guest 190 to 346 ms, Eden as guest 69 to 78 ms from Join). One match was played to Results (3 stock, about 4.5 minutes), both seats showed the same result, and the guest rejoined by code afterwards.
- **Eden pair, same network** (R592, `7b22ab9d`, against Eden `a045a0e9f8` with SSC 0.2.5 on the other seat, which used Eden's own rooms by code): the plugin hosted by code and Eden joined, and Eden hosted and the plugin joined, both to 2/2. Host by code, leave, then join by code worked in both orders tried. With the code room up, a native Local Wireless room was created, requested and accepted in both hosting directions, two members on each seat. No match was played in these rows.
- **Eden pair, public path** (`140bc5b6`): with same-network discovery turned off on the Eden seat, the plugin hosted by code and Eden joined over the public route (`route=public`, 64 DHT nodes, both networks keeping one public port, Eden's punch 3.9 s), 2/2. Both seats were behind the same router, so this covers the DHT and public-address path, not two separate networks.
- **Cancel** (`7b22ab9d`): pressing **B** during **Finding the room…** ended the search after 121 ms and 139 ms in two trials. The Rooms List returned after 2,152 ms and 2,235 ms respectively with **Cancelled** and no error box, the same end state as an ordinary join to an unreachable host.
- **Memory** (`7b22ab9d`): the highest heap use measured with a code room connected was 4,987,568 bytes (606,298 bytes at startup). The log held no code, address, port or id. The release file is 499,712 bytes larger than 0.2.5 (770,048 bytes).
- **Earlier crash on return to Main:** in an Eden comparison on `140bc5b6`, the game crashed once in ten returns from a joined room and never in ten returns after cancelling a search. On v0.2.5 all ten returns after joining by address and all ten after a failed join reached Main. The same fault appeared with Eden Connect 0.1.x. Its cause is unknown.

## December 21, 2026 · v0.2.5

0.2.5 lets a GameCube controller, which has no L3, switch the service: at Main with Online highlighted, hold X and Y alone for half a second. The bare line `gc-switch-off` in `online-services.txt` turns that off. In the lobby browser a right-stick direction stands for L3, R3, L and R. The Online tile works again after SSC's settings page is closed (the 0.2.4 known issue). `events.log` numbers peers per pairing, names each room once with anonymous tags, and notes when the game sets its sync-mismatch flag (classes and counts only).

- **Hardware tested: the released file on a Nintendo Switch with a GameCube-mode pad** (`785bb108`, 770,048 bytes, SHA-256 `6bbd5bfb…2c77`, read back from the card twice; R590-hw). The boot line read `smash-switch-connect/0.2.5`. X and Y held together for 620 ms made one request and admitted OpenSmash; pressed 171 ms apart and held, one request back to Nintendo; six eligible holds in the boot made six requests. A 130 ms tap, X alone, Y alone, X and Y on another tile and with the game's side menu open made none. After entering OpenSmash, returning to Main and closing SSC's Solo settings, the Online submenu opened again in the same visit. One public Quickplay pairing with one opponent was played to Results (inputs by hand); the log had its `net room n=1` line, the peer's `net end` with its tag, and no sync line. X and Y then returned the console to Nintendo.
- **GameCube mapping measured on the console:** L → L, R → R, Z → ZR, C-stick → right stick. Earlier notes assumed L → ZL, R → ZR, Z → R from the SDK layout; that was wrong.
- **Lobby browser on the Switch, partly covered:** on the official Rooms List with the browser on, C-stick left gave the browse/refresh response, and right → diagonal → right left one Find active. Not verified: Cancel (a separate right after neutral did not show it completing) and up/down (the list was empty). A GameCube pad has no ZL, so it cannot press the browser's page step. Z (ZR) is the browser's select key and also opens the game's side menu on that list; that is so on every pad and older than this release.
- **Eden, X and Y hold** (R589-eden): X or Y alone does nothing. X and Y held about 50 frames made exactly one switch request and the switch completed, also pressed 4 frames apart in either order. No request on another tile, with the game's side menu or SSC's page open, with a third button or direction, or held 18 frames. L3 made one request per press. These rows ran on `6fba5f3e`; the hold and one L3 round trip were repeated on the code of this release (`08150039`, SHA-256 `0945965b…c10a`).
- **Eden, off line** (R589-eden, `08150039`): with `gc-switch-off` in the file, X and Y held 50 and 95 frames made no request; L3 still switched; the file's service row still worked.
- **Eden, Online tile and room lines** (R586, `7ab35a25`): after entering a private service, returning to Main and closing SSC's page, A opened Online both times tried. Two pairings were played to Results; each peer kept its tag across them; no sync line was written.
- **Not seen on Eden or hardware:** the browser's right-stick keys on Eden (they run only during a signed-in official OpenSmash visit), the right stick on a Rooms List that has rooms, the off line on the Switch, and the two prompts that name the keys (`Closing: L3 / GC X+Y`, `Restart: L3 / GC X+Y`).
- **Size:** +4,096 bytes of file against 0.2.4; BSS unchanged.
## December 21, 2026 · v0.2.4

0.2.4 stops losing Quickplay datagrams on a relay service, gives the game one address on a relay as a PC client's game has, shows the region that Auto chose (Online card, Region row, Bridge), and writes more of the network's behaviour to `events.log` (classes and counts only: no address, port, id or name).

- **Hardware tested: public OpenSmash Quickplay on a Nintendo Switch** (candidate `78e06776`, 765,952 bytes, SHA-256 `a644b6e9…3c65`; the release differs by the version and the embedded revision, and its code is laid out differently). 13 pairings in one session: 12 were played to Results (9 with one opponent, 3 with two). The 13th, the first four-player room, ended mid-match with the game's communication notice after another player stopped responding (R574, R575). These 13 pairings were not repeated on the released file.
- **The released file on the Switch** (`fb3314e3`, 765,952 bytes, SHA-256 `d016419a…f0c4`): one boot went from the first OpenSmash entry straight into Quickplay, was paired once with one opponent and played to Results; Auto chose NA East; after the match, one A on Main opened Online again (R583). An earlier boot entered OpenSmash and showed the Auto region, then met the known issue below before any search (R581).
- **Known issue, present since 0.2.3:** after entering OpenSmash, going back to the main menu, and opening and closing SSC's settings page, the Online tile does not respond. Restart the game. L3 to Nintendo and L3 again should also start afresh; that was not tried from this state on a Switch. Fixed in 0.2.5.
- **Auto region on the Switch:** Auto chose NA East. The Online card rotated through the service's name, "Auto: NA East" and the counts; the Region row read "Region: Auto (NA East)" (R574).
- **Eden:** one boot on the mock through L3 to OpenSmash and back to Nintendo (R566, on `eb1eea0f`).
- **Size:** +24,576 bytes of file and +12,288 bytes of BSS against 0.2.3.
- **Not validated on hardware:** a player leaving a room of three or four mid-match; "Auto: Europe" and "Auto: South America" on screen.

## December 20, 2026 · v0.2.3

0.2.3 writes each networking decision to `events.log` on the SD card and to the Skyline log (classes and counts only: no address, port, code, id or name), removes the address, range and slot rules on services that are not Nintendo's (the fence toward Nintendo is unchanged), and fixes routing in a hosted Eden room: a datagram for a broadcast address without the broadcast flag reaches every member, and one for an address no member holds no longer counts against the room.

- **Hardware tested: Switch-hosted Eden room, WAN, to Results** (candidate `d77e2cc6`, 741,376 bytes, SHA-256 `f3f5051b…7684`; the release differs by the version and the embedded revision). An Android guest (S21) played a full match to matching Results twice (R511, R516); a Linux guest did the same through the router's public address (R513) and through a port forward (R515). The match-start abort seen on 0.2.2 did not recur. The operator then tried a second Android phone on cellular data, the case that had aborted twice on 0.2.2, and reported that it works (`artifacts/phase23/ssc-console-hw/R511-RESULT.md`, `R513-RESULT.md`, `R515-RESULT.md`, `R516-RESULT.md`).
- **Networking record on the card:** one hosted room left 113 `room link live` lines and its closing line in `events.log`, read back from the card (R514).
- **Not validated on hardware:** public Quickplay and Battle Arenas with the removed address rules.
## December 20, 2026 · v0.2.2

0.2.2 publishes the Eden-room join and host form to the Bridge (`ssc.form/1`: lengths, validity and keyboard state, never the values) and restricts the Host IP keyboard to digits and periods (at most 15) and the Port keyboard to digits (at most 5).

- **Eden, two seats, full join to an Eden room** (`0f55a6ea`, 720,896 bytes, SHA-256 `5515df21…fa59`, R418): each typed field's published length matched what was typed and read valid; while a keyboard was open the block named that field with no result yet; the join went idle → connecting → joined, the room held the two seats, and the password facts cleared after the join. The Host IP keyboard opened as the number pad with a period key (`artifacts/phase23/ssc-hw-opponent/receipts/r418/`).
- **Not validated on hardware:** the form keys and keyboards on the Switch.

## December 19, 2026 · v0.2.1

0.2.1 adds the relay's player and room counts to the Online card, the OpenSmash menu pages and the Bridge (`online.*` in `ssc.net/1`), and sends the relay a LEAVE when a visit parks. The counts are fields of the heartbeat answer SSC already receives; no request was added.

- **Battle Arenas through the list** (0.2.0 `c5b4dd40`, unchanged code path): two SSC seats in Eden on the mock joined through the arena list and played (`artifacts/phase23/ssc-hw-opponent/receipts/a1-c5b4dd40/`). On the Switch against a PC on an official OpenSmash private lobby, the Switch joined the PC's arena through the list and the match ran to the same Results on both seats; the Nintendo figures read 0.0 ppm afterwards and the denial, miss and queue-full counters stayed 0 (`artifacts/phase23/ssc-console-hw/R298-A2-RESULT.md`).
- **Not validated:** joining an arena by Arena ID.
- **Counts on the Switch** (candidate `c6937f34`, 716,800 bytes, SHA-256 `600a4867…5dec`, `artifacts/phase23/ssc-console-hw/R311-RESULT.md`): on Nintendo the Online tile showed no banner and `online.*` read unknown. After an official OpenSmash admission the tile alternated "OpenSmash Online" with "1 online, 0 rooms", and the SSC OpenSmash page showed the same line. L3 back to Nintendo withdrew the counts and parked the visit. A re-open 2.8 seconds later was admitted and showed the counts again. A Nintendo rating look afterwards found no `rating_write` on that boot.
- **The count is the lobby's count:** with a private code set, the Switch read 1 player alone and 2 with the PC in the same private lobby (R325), while the PC launcher's header showed its region total (26 players, 3 rooms) in the R311 minutes. That is why the two numbers differ.
- **Official private-lobby Quickplay to Results** (`c6937f34`, R325 row Q): the Switch against the PC on our private lobby code, with CPU Pilot driving both seats (0.2.8 on the PC). The Switch finished first. At the return to the character select, forwarded/delivered were 14,222/10,794, and denials and frame/scope misses were 0.
## December 19, 2026 · v0.2.0 on Nintendo Switch and in Eden

The hardware rows ran on the operator's Switch (SSBU 13.0.5) with release builds `edf0649b` (708,608 bytes, SHA-256 `c3eaa30f…1ca2c`) and `d79d0d5b` (712,704 bytes, SHA-256 `c73d0b4f…a840`). `d79d0d5b` adds delivery counters to `ssc.net` and changes no behaviour. The opponent was a PC running stock OpenSmash 0.6.3 on the same private lobby code. Receipts are kept in the evidence store under `artifacts/phase23/ssc-console-hw/` (`R273-RESULT.md`, `R283-RESULT.md`, `R287-RESULT.md`, `R288-RESULT.md`) and `artifacts/phase23/ssc-hw-opponent/receipts/` (`r274-edf0649b`, `r281-d79d0d5b`).

- **Nintendo stays untouched** (`edf0649b`, `d79d0d5b`): the Online card shows no banner on Nintendo. After official OpenSmash visits, an L3 back, a close and reopen, and a final look, the same Nintendo figures read +0.0 ppm at every look on `d79d0d5b`. The completed-match boot logged two rating writes, both `writer=private`, and no stock-writer record.
- **Official OpenSmash private-lobby Quickplay played to Results** (`d79d0d5b`, R287): Switch Bowser beat the PC's Kirby. Bridge counters showed 3,692 forwarded and 3,175 delivered datagrams, with no denied forwards, send errors, queue-full or frame/scope misses. After a reopen, the OpenSmash figure read the same twice (+0.0 ppm).
- **Re-entry and park** (`edf0649b`, R273): Online reopened after Back in the same visit; L3 returned to Nintendo, parked and drained, also after an abandoned search.
- **Earlier stops came from an idle PC seat** (R283): with the PC seat not receiving real input, both earlier matches stopped about 30 seconds in for inactivity. SSC's counters showed no loss of its own. With real host input on the PC (R287) the match finished.
- **Eden, mock OpenSmash Quickplay, two seats** (`r274-edf0649b` rows 1–3, `r281-d79d0d5b`): matches played with the Pilot on both seats, each seat logged a private `apply=no` then `apply=yes` rating write, L3 parked both seats, and no `park_timeout` or refusal was logged. On `d79d0d5b`, each seat delivered all but 65–68 of the other's roughly 8,000 forwarded datagrams.

Not established in this release:

- **Battle Arenas** on the private services were not validated in 0.2.0.
- **OpenSmash displayed figure.** It moved down across visits: about 19.5 % across the visit with the won match, and lower on a reopened visit with no new match (R273 S7). The figure comes from the server, and the cause is not established.
- **One long Nintendo interval** on `edf0649b` was inconclusive: over about 55 minutes the fighter figure moved +275 ppm against +12 ppm on the control (R273 S5). Every shorter interval, and every look on `d79d0d5b`, read +0.0 ppm.

## December 13, 2026 · v0.1.1 pre-release in Eden

Two Eden seats ran the release build `f7710e2f` with the 22-plugin lineup. The host’s displayed public IPv4 matched an independent check. Blocking both discovery attempts showed **Public IP: unavailable**. The same password room still admitted its guest. The Host form remembered port 25137. The address keyboard showed digits and a period, and the port keyboard showed digits.

Both seats ranked Daisy first and Sheik second. Both detectors ended at frame 1511 with no desync. After the host closed the room, the guest dismissed Smash’s disconnect message, returned to Main and hosted a fresh password room. The former host cancelled an empty address field, reopened it, retyped, and joined. The physical keyboard crash did not reproduce in Eden; the input that also navigated the underlying dashboard did, and the fix kept the form in place. This build awaits Switch testing.

## 2026-12-13 · Nintendo Switch and stock Eden over LAN

Release build `2aa57f442334b8688beb633d84c46daa4f9bb99c` booted on Switch. With the Switch as guest and then as host, the host approved the challenger and both seats played to results. Both ranked Simon first and Pyra second in each match. The Switch returned to Main in both roles. With an incorrect password, the Switch showed **Wrong password** and the host stayed alone. The end of the guest match falls in a gap in the physical recording. The paired results pictures cover it. The Eden guest’s return to Main after the Switch closed its room was unobserved in this session.

The shipped NRO is 311,296 bytes. SHA-256: `201575610d9b8b1f31ca818de9c17dd1514270cd83d6ee1c284ff55db76769b6`. The release tag adds documentation and footage to the hardware-tested source. The build embeds the source revision.

<details>
<summary>Earlier development runs and investigations</summary>

## 2026-12-12 · Private room admission

In XPS run `eden-connect-dd079cfa-flight`, stock Eden hosted a private room. Release `dd079cfa` ran on the guest. The guest command file produced `wrong_password` for an incorrect password and `joined` after the correct retry. The host roster showed the guest nickname `Switch381ce468`. A command targeting an unused UDP endpoint produced `unreachable`.

## 2026-12-12 · Local Wireless discovery

In XPS run `eden-connect-phase2-2`, guest release `9060e532` installed, joined the password room and listed the stock host in Smash. After the guest selected the host and requested entry, Smash displayed “Unable to join.” The host stayed on its waiting screen. Match results, desync detector readings during gameplay, and normal leave remain unverified.
## 2026-12-12 · Host approval and countdown

In XPS run `eden-connect-phase2-3`, release `85c2b387` joined the password room. Paired stills `window-003` and `window-024` record the request and admission. The stock host reported 2/8 in its native waiting room and both players became Ready. After the host pressed L+R, the guest reached the stage and displayed a communication error at 6:59.98. The host remained on Get Ready. No scripted attacks, agreeing results or normal leave were observed. The host's trace recorded successful 1440-byte and 1456-byte sends after Start. Guest logs reported proxy drops without timestamps that could establish a cause.

## 2026-12-12 · One-stock match start

XPS run `eden-connect-phase2-4` used guest release `da633d13` and a stock host with one stock, a one-minute limit, no items, stage hazards off and FS meter off. The host approved the guest. Both screens showed Simon and Pyra/Mythra Ready. Both entered Get Ready after L+R. The guest showed a communication error there while the host reached the versus screen. The host's 1,360-byte and 1,440-byte datagrams reached the guest intact. The guest trace recorded 1,366 failed broadcast sends with errno 11 during the transition. The pair was released without results or a normal in-game leave.

## 2026-12-12 · Guest completes a match with a stock host

In XPS flight 5, guest release `bd59f063` joined the password room by command file. Stock Eden approved the Local Wireless request. Both seats showed Ready, entered the stage after the host pressed L+R, played the scripted inputs and saw GAME SET at 0:33.58. Both ranked Simon first and Pyra second. Both returned to character select. After the guest confirmed the native leave dialog, the guest saw the host alone in Rooms List and the host showed P2 None. Neither console log contained a crash signature. Both desync detectors reported the same end frame (1911). The guest detector reported one evidence loss.

For the countdown failures in flights 3 and 4, cause not established. Flight 4 recorded 1,366 refused sends. Flight 5 split the send and receive locks and moved recording until after both players were onstage. Flight 5 used a /16 broadcast address while stock Eden used /24. Other plugins calling nn::ldn directly see the real radio. Flight 5 predated heap instrumentation. The first instrumented guest on 67d78b6b measured 791,455 bytes.

## 2026-12-12 · Plugin host with a stock Direct Connect guest

On XPS, host release `573fcde2` refused the incorrect password and admitted the stock guest with the correct password. The host approved its Local Wireless request. Both seats selected fighters and showed Ready. The host issued native L+R. The controller script played Palutena versus Pyra. Both seats showed Game Set at 0:40.53, Palutena first with one KO and Pyra second with one fall. Both detectors recorded end frame 1494. Both players returned to character select. The guest confirmed leave and saw the host alone in Rooms List. The host showed P2 None. Its command-file leave also completed. Host Rust-heap peak was 787,928 bytes with zero measured hook allocations. Both seat logs were free of crash signatures during play. During teardown the guest refused game.stop and both processes were forcibly stopped. Both slots were released.

The review corrections include stock /24 broadcast handling, validation of assigned addresses, event initialization and bounded transport ownership. The host and guest sets qualify independently behind the 13.0.5 and 64-byte import checks. The host flight encountered a transient getter refusal while creating the first lobby and a same-port listener reuse failure. The instrumented release `67d78b6b` includes the corresponding snapshot and socket-close fixes. Other plugins that read nn::ldn directly still observe the real radio.

## 2026-12-12 · Corrected plugin-to-plugin match

Both plugin seats ran 9a5b7ebc on the XPS. The host closed and reopened port 34051. The guest's command file received wrong_password, then joined with two members. The host approved the native request. Before membership, all five host and all 27 guest Scan calls succeeded, as did their corresponding CloseStation calls. Both players showed Ready before native L+R. Both played the scripted one-stock match and displayed Game Set at 0:38.16. Both ranked Palutena first and Isabelle second. Both showed Isabelle out at 0:21 with one self-destruct, zero KOs and zero falls. Both detectors recorded end frame 1636. Both players returned to character select. After native guest leave, the guest saw one occupant and the host saw P2 None. Guest and host command-file leave each completed.
 
The plugin's measured peak Rust heap was 1,123,828 bytes as host and 1,107,336 bytes as guest. Both hook allocation counters and both console crash-signature counts were zero. The guest detector reported one evidence loss, the host zero. Both processes were forcibly stopped during teardown, with zero game.stop errors. Both slots were released.

## 2026-12-13 · In-game Join and Host

Yoga UI host `6e71b5a0` created a room with the masked password applet. The stock Direct Connect guest submitted the wrong password first and then the correct password. The host approved the challenger. Both played and ranked Lucario first and Donkey Kong second. Both reported peer end frame 834. The host used 867,203 bytes of peak Rust heap. The old shortcut displayed communication error 2618-0006 on deliberate Leave. Subsequent builds remove it and use the native exit.

Yoga UI guest `c8e299cd` joined a stock password host through the dashboard form. Wrong password and the correct retry produced distinct Rooms List outcomes. The host approved the challenger. Both played the one-stock match and ranked Sonic first and Shulk second. The guest confirmed Leave Battle in the native waiting room. It returned to Rooms List with “Left the room” while the host showed P2 None. The guest's measured peak Rust heap was 862,822 bytes.

On `58bd5dbc`, the stock seat reached the Quickplay menu but the plugin seat displayed black. Its first fault came from the dashboard update receiving an Online scene controller. The installed Quickplay jump target matched the exported dashboard callback. TrainingRooms and Eden Connect had both exported `frame`. The correction in `15d3903b` names all eight UI callbacks specifically for Eden Connect.

Yoga `eden-connect-quickplay-03` ran release `705ff552` on A against the same card lineup on B without Eden Connect. Both entered the same owned LAN Online room and used the recorded Quickplay route. A refused Join at Elite Smash. With the existing CPU Pilot driving both seats, the three-minute match ranked Sephiroth first and Pyra/Mythra second on both. Each detector recorded normal sync_end frame 11121 with desync_seen=0 and fault_code=0. All 111 room-worker samples after installation showed zero traffic. One prior attempt ended on inactivity and a second on excessive self-destructs. Those attempts did not reach results.

The Yoga UI host repeated the entire flow on `705ff552`. The masked Host form opened port 60790. Stock Direct Connect refused an incorrect password and accepted the correct one. Both seats played the one-stock match and recorded normal end frame 2387 with desync_seen=0. Both ranked Donkey Kong first with Sheik out at 0:34 after one self-destruct. From the waiting room the host chose the game's exit and confirmed closing the room. The host returned to Rooms List with “Left the room”. The guest received “The room has been shut down”. Both returned to Main. Host peak Rust heap was 866,972 bytes. The final release NRO is 307,200 bytes with 143,360 bytes of BSS. Neither hardware nor WAN play was tested.

</details>
