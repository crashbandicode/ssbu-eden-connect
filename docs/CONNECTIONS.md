# Which connections work

With a room code, one player creates a room, the others type the code, and nobody has to change router settings. Some pairs of internet connections cannot reach each other. This page shows what was tried.

[Back to the main page](../README.md)

## Does my connection work?

| Your situation | Does it work? | What to do |
| --- | --- | --- |
| Same home network | Yes, in the tests below | Use a room code. |
| Different homes, ordinary routers | Usually | Use a room code. |
| One player uses a VPN | It did in the tests below | Use a room code. |
| One player is on mobile data | It did in the tests below, with one carrier | Use a room code. |
| Two strict routers ("symmetric" on one side, "symmetric" or "port-restricted" on the other) | Not directly. It works if a player in the room or a volunteer can reach both. | Ask a friend who can reach the creator to join first, or use [a room by address](ROOMS.md#rooms-by-address) with a forwarded port. |
| You want to host by address and your provider shares one address between customers (carrier-grade NAT) | Friends may not be able to reach you | Use a room code, or let a friend host. |

You do not need to know your router type. Try a room code first.

## How players connect

- Players find each other on the public BitTorrent DHT, or directly on the same network, then open a direct path.
- Gameplay goes straight between two players who can connect directly.
- Players in a room automatically help carry each other's gameplay when that gives a better connection. This averages about 0.5 Mbit/s up and down, about 1 Mbit/s at busy moments, with a cap of 3 Mbit/s. You cannot read or change what you carry.
- Two players in the same house can connect directly, even when the room's creator is somewhere else.
- When a direct path fails, gameplay can go through another member of the same room. The room creator can still carry traffic between guests who cannot connect directly.
- A new player who cannot reach the creator can [join through a player](ROOMS.md#if-you-cannot-reach-the-creator) who is already in.
- If the volunteer who carries you leaves, your connection ends. Join again with the room code.

## Topologies covered

These are the v0.2.6 runs of December 23, 2026, with two players per room. Each row says what was run and how it went. Each count is for room joins. “Eden” means a build with room codes unless marked upstream. The [test results](../VALIDATION.md) identify the builds. Rows marked *library* used the room connection code without the game.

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

**0.3.2** (December 30, 2026; the first row with the first released files, the others on earlier test builds)

| What was run | Result |
| --- | --- |
| Eden on Linux creates a room; an Android phone on mobile data, a Windows PC and a Nintendo Switch join by code | One match of four to Results |
| A Nintendo Switch creates a room; a player in Eden joins, loses their connection for two seconds during the match, and leaves afterwards | The match went to Results; nobody was disconnected |
| Players on 0.3.1 join a Switch room made with 0.3.2 | They joined and left; the room stayed |
| The Switch joins a room made in Eden with a second Eden player; the creator loses its connection for two seconds during the match | All three reached Results |
| A new player who cannot reach the creator joins through another player, or through a volunteer, in rooms of four and of eight (*library*, **simulated** network) | Joined each time, also when the room was busy |
| The player who carries someone leaves; another player in the room or a direct path takes over (*library*, **simulated**) | Same session each time; nobody lost their seat |
| A player's direct path to the creator breaks during play (*library*, **simulated**) | Went on through another player in the same session |
| Two players lose their connection for three seconds and come back on new ports (*library*, **simulated**) | Both kept their seats; one round of messages to the creator was lost |

Joining through another player or a volunteer was tested on a simulated network, not yet on a Switch.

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

- Without a player or volunteer in between, joining fails if one side has symmetric NAT and the other has symmetric or port-restricted NAT.
- Port-restricted NAT on both sides was not measured.
- The v0.2.6 table above has no 0.3.0 runs; those are in their own table.
- The phone carrier's NAT type was not measured.
- On one of our test computers, two emulator windows running on that same computer did not connect to each other (4 of 4). This is that one machine: players on the same network connect, as the table shows, and two windows on another computer did too.

**Matches.** The counts above are room joins. Once a room is connected, matches run as in any Local Wireless room; the maintainer played matches by hand over rooms by code on the same network and on the hardware above.
