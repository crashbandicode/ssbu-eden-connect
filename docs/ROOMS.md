# Rooms

A room is where you meet before a match. The easy way is a **room code**: nothing to set up on your router. You can also join **by address**. **Connect by** at the top of the menu switches between the two.

[Back to the main page](../README.md)

To open the plugin's menu: at the main menu press **ZR**, highlight **Local Wireless**, press **Left**, then **A**.

## Make a room and join it

| Step | What to do | Watch |
| --- | --- | --- |
| **Create** | **Connect by: Room Code** → **Create Room**. Read out the code. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/0009192f631cb33e76f1836acc51033577038912" autoplay muted loop playsinline controls></video><br>[Create](media/ssc-032-create-code-full.mp4) |
| **Join** | **Join Room**, type the code. Then ask to enter the host's room in the Rooms List. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/0e91c175727d709bdbfbf77147fd2a1f906d0e14" autoplay muted loop playsinline controls></video><br>[Join](media/ssc-032-join-code-full.mp4) |
| **Play** | When everyone is in, the host chooses **Create a Room** in Smash. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/abfff07f7f2f1d0f6886d537ae513ca33ff83cfd" autoplay muted loop playsinline controls></video><br>[A match](media/ssc-030-local-battle.mp4)<br>Watch: a match in a room. |

## The code

| Question | Answer |
| --- | --- |
| What does it look like? | Eight letters and digits, XXXX-XXXX, with the time left beside it. |
| How do I type it? | Capitals and the hyphen are optional. O counts as 0, I and L as 1. The letter U is not used. |
| How long does it last? | A new one appears every 5 minutes. The old one still works for 60 seconds. |
| How do I get a new code at once? | As the host, press **L3** on the Rooms List or in the waiting room, without moving the stick (GameCube controller: hold **X + Y**). The line under the code names the button. To change it, or to turn it off, use **Refresh code button** under **Connect by: Room Code**. The code it replaces works for 60 more seconds, or until you ask for another one. |
| What is **Refreshing code…**? | The next code is not ready yet. |
| What is **Players can't find the room. Reconnecting…**? | Your network is away, or the public network behind room codes does not answer. The code comes back by itself when it works again. Players already in the room stay. |
| Does it work at home too? | Yes. Joining takes a few seconds. The code is looked up on the public network, so it needs an internet connection. Without one, use [a room by address](#rooms-by-address), or Local Wireless between Switch consoles. |
| Can I stop a search? | Press **B** while it reads **Searching for room**. That lasts up to 18 seconds, or up to 46 seconds when it needs a volunteer. You are back in the plugin's menu. **Join Room** starts with the code you typed. |
| What if the join fails? | You are back in the plugin's menu too, and it says why. |

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/83d3d4d6d838316e3f93683ee2718bbb48635190" autoplay muted loop playsinline controls></video><br>[New code](media/ssc-031-new-code.mp4)

Watch: the timer ends and a new code appears.

## If you cannot reach the creator

Another player in the room, or a volunteer, passes your request on and carries your connection. You do nothing extra: type the code as usual. The creator still decides who gets in. Looking for a volunteer can take up to 30 seconds.

If a volunteer carries you, SSC looks for a second one while you play. When the first one goes, the second takes over: a match freezes for a moment and goes on.

| Good to know | Detail |
| --- | --- |
| Versions | The new player, the creator and whoever is in between all need 0.3.2 or newer. |
| A player in the room carries you and leaves | Another player takes over if one can reach you. Otherwise you see **Connection lost**. Join again. |
| A volunteer carries you and leaves | The second volunteer takes over. This needs 0.3.4 on your side and on the creator's. If there is no second one, you see **Connection lost**. Join again with the room code. |
| In a room made on a Switch | New volunteers are found only between matches, so one can be replaced per match. |
| After a room got a new host | Joining through a player is off until the room is made again. |

*Clip follows*

## Volunteering

**Volunteering: Off** is a row under **Connect by: Room Code**. It is off unless you turn it on.

Volunteering lets you carry another room’s connection. Your device can see both network addresses and the timing and sizes of packets. It cannot read the room code or gameplay or access the keys that protect it.

It works only while you are on SSC’s room screens, and takes on nothing new during your own match.

## While you wait

| Situation | What happens |
| --- | --- |
| Where can new players get in? | Only while the host's status line is on screen: the plugin menu, the Local Wireless room list and the waiting room. Join before the host starts. |
| Someone tries during fighter selection or a match | They do not get in. Try again when the host is back in the waiting room. |
| The host does not accept your request in time | SSC leaves the room. Enter the code again. |
| A place is free and the host is on the room list or waiting room | The room keeps getting new codes, even before anyone has joined. |
| Nobody joined and the host left those screens | The room closes 10 minutes after it was created or last renewed. |
| People are in the room and the host is elsewhere | They stay. The line reads **Room by code · connected**, and a new code appears when the host is back. |
| The room is full | No code is shown. |

## Who fits

| Room | Places |
| --- | --- |
| Made with this plugin | Four. The line counts them, for example **2/4**. |
| Made in Eden, joined from this plugin | Up to eight. |

**Room full** means every place is taken.

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/de79b6fbad282d1ad1ca7e957b4d03f2f27734df" autoplay muted loop playsinline controls></video><br>[Eight players](media/eden-030-eight-players.mp4)

Watch: eight join a room made in Eden, then a match starts.

## Versions

| You have | The room is | You see |
| --- | --- | --- |
| SSC 0.3.4, 0.3.3, 0.3.2, 0.3.1 or 0.3.0 | SSC or the Eden fork, 0.3.0 or newer | You can join directly and play together. For a [new host](#a-new-host), everybody should have 0.3.4. |
| SSC 0.3.x | Older | Usually **Update required**. |
| SSC 0.2.8 | 0.3.x | **Could not connect. Check code, version and network.** |
| Eden 2026.12.26 | Newer | Eden says the other player's Eden uses an incompatible direct-connection version. |

SSC 0.2.x and Eden 2026.12.26 use an older protocol.

## Better connections

Players in a room automatically help carry each other's gameplay when that gives a better connection. This averages about 0.5 Mbit/s up and down, about 1 Mbit/s at busy moments, with a cap of 3 Mbit/s. You cannot read or change what you carry. The room creator can still carry traffic between guests who cannot connect directly. [How players connect](CONNECTIONS.md#how-players-connect).

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/101f4ac5a1254fa0c7dd1614510502df3815987f" autoplay muted loop playsinline controls></video><br>[0.3.0 and 0.3.1 side by side](media/ssc-031-faster-route.mp4)

Watch: the ping above each side (simulated network).

## Leaving

| What happens | What the others see |
| --- | --- |
| The creator leaves its Smash lobby or goes back to the main menu (or an Eden creator leaves the room) | The room gets a [new host](#a-new-host). |
| The creator closes the game, or the console crashes | The room closes for everyone. |
| The player who carries you leaves | Another player takes over if one can reach you. Otherwise **Connection lost**. Join again. |
| The volunteer who carries you leaves | A second volunteer takes over if one was found. Otherwise **Connection lost**. Join again. |
| A Smash lobby or match ends with **A communication error has occurred.** and nobody left | The room stays, with everyone in it. **Close** goes to the Rooms List; choose or make a lobby again. |
| The host of a room by address leaves the local room | Communication error 2618-0006. **OK** returns to the main menu. In a room by code you go back to the Rooms List: see [a new host](#a-new-host). |

### A new host

When the creator leaves, the room goes to another player. This takes about one to three seconds, 20 at most.

| Question | Answer |
| --- | --- |
| Who becomes the host? | A player with a direct connection to everyone who stays. Players on Eden come first, then a Switch. |
| What do I see? | The new host reads **You host this room now**, the others **Room has a new host**. |
| What about the lobby and the match? | They are not carried over. If the creator also made the Smash lobby, you get the game's error. **OK** goes straight back to the Rooms List of the same room. |
| And if the main menu opens instead? | That happens when the screen stays black for more than 15 seconds. Your Switch stays in the room for 60 seconds and says **You are still in the room. Open Local Wireless.** Do that in time, and someone chooses **Create a Room** in Smash. |
| What ends that early? | Choosing anything else at the main menu, another room, or sleep. |
| May the creator go to the main menu at once? | Yes. **Online** there opens only when the room has been handed over. |
| How many fit afterwards? | Four if a Switch is the host, even if the room held eight before. |
| When does the room close instead? | If five or more stay and only Switches could take over, or if nobody reaches everyone else directly. |
| How often does it work? | As often as you like, also back to an earlier host. From the second change on, everyone in the room needs 0.3.4, in Eden too. With an older version in it, the room closes when its second host leaves. |
| What if somebody has an older version? | They can lose the room. SSC before 0.3.4 often misses the new host. An Eden before 0.3.4 cannot take over a room made here: if it is the one chosen, the room closes for everyone. Everybody should update. |

## Messages when joining

| Message | What it means |
| --- | --- |
| **Enter the 8-character room code** | The entry is not a code. Nothing is sent. |
| **Room not found. Check code and version.** | No room under that code. Ask for the current one, and check that both have the latest version. |
| **Could not connect. Check code, version and network.** | No host answered. Check the code first; if it is right, the two internet connections pass nothing to each other. |
| **No direct path to a player** | The connection could not be completed. Ask a friend who can reach the creator to join first, or use a room by address with a forwarded port. |
| **Room full** | All places are taken. |
| **Update required** | Both need the same version. |

## Rooms by address

Use these if a code does not work, or to play with a PC that runs OpenSmash. They need no account. Set **Connect by: IP Address**, pick a **Room Type**, then **Create Room** or **Join Room**.

| Room Type | For | Port | Password |
| --- | --- | --- | --- |
| **Eden** | Current Eden. [Step by step](EDEN-ROOMS.md) | 24872 | Yes |
| **OpenSmash** | A PC running OpenSmash 0.6.4 or newer, as a private host | 39420 | No |
| **OpenSmash (Yuzu Room)** | The v0.5.9 Eden-compatible room client of OpenSmash | 24872 | Yes |

| Step | What to do | Watch |
| --- | --- | --- |
| **Create** | Check **Port** and **Password**, choose **Create**. Share the address after **Tell guests** (on your home network, **Your IP**), the port and the password. Then choose **Create a Room** in Smash and approve the challenger. | *Clip follows* |
| **Join** | Enter **Host IP**, **Port** and **Password**, choose **Join**, then ask to join in Smash. The host approves. | *Clip follows* |

Rooms by address made on the console hold eight.

### Playing by address

| Topic | What to know |
| --- | --- |
| Start the match | Both routes use Smash's normal request and approval. When both fighters are ready, the host presses **L+R**. |
| Leave | Use the game's own room exit. |
| Same home network | Use the host's LAN address. |
| Over the internet | Share a reachable IPv4 address and forward the chosen UDP port on the router. |
| Provider shares your address (carrier-grade NAT) | Others may not be able to reach you when you host. |
| Finding your address | Eden-room hosting asks Cloudflare STUN, with Google as fallback. Private OpenSmash hosting has no address lookup. |
| Ordinary play | Ordinary Local Wireless and Nintendo online keep their normal connections. |

<details>
<summary>OpenSmash on a Windows PC, limits and what is not supported</summary>

| Topic | What to know |
| --- | --- |
| Eden-compatible room on OpenSmash for Windows | **Settings → Advanced → YUZU ROOM**, enter the server, port, nickname and optional password, select **Eden / compatible**, then **Connect & play**. On the plugin use **Room Type: OpenSmash (Yuzu Room)**. |
| Keyboard limits | Eden-room passwords up to 32 characters. Host address: digits and periods, up to 15. Port: digits, up to 5. |
| PC room name (namespace) | Use the default, `smash`. |
| Places in a private host | Eight, including the host. |

**Unsupported**

- Battle Arenas on OpenSmash: joining through the arena list is validated on the mock and on official OpenSmash, with a match to Results. Joining by Arena ID does not work there: the search answers that no arena was found, also between two PCs with OpenSmash. Use [the same Room Code](ONLINE-SERVICES.md#an-arena-with-friends-on-opensmash) instead.
- Idle seats: the game disconnects a seat that sends no input for inactivity. CPU Pilot v0.2.8 can drive a PC (OpenSmash) seat as well as the Switch.
- Rollback. Matches use delay-based play.
- Current Eden and OpenSmash players in the same room.
- Private namespaces other than `smash`.

</details>

## Known limits

<details>
<summary>Room addresses</summary>

SSC normally assigns virtual addresses from a pool of 254. Each player's direct connection, room controls and place on the roster are tied to that player. The host forwards some game packets by destination address alone. If the room gives that address to another player, a late packet for the previous player can reach the new one.

For example, in a four-player room where the host and two guests stay and the fourth place keeps changing, the normal rotation gives out 250 other addresses before it uses the same one again. That count starts when the address is assigned. The pool can already be close to that address when its player leaves. A new host starts its own rotation. We accept this limit for private rooms and will revisit it before supporting persistent public rooms.

</details>

<details>
<summary>Who a room trusts</summary>

This applies when a creator hands a room over. A planned handover needs a majority of the players who last confirmed the room. Rooms created by code now carry a separate policy for private rooms. Once the exception is enabled, a live host that chooses to hand over can use a majority of the players staying in the room only if the previous majority is unavailable. This does not let players replace a host that crashed.

The exception puts more trust in the outgoing host. A modified host could misrepresent who stayed or hand the room to two people. Ranked or public rooms would keep the stricter rule.

The protection against two hosts admitting players at once assumes that each player runs an unmodified build, each host and signing key has only one active copy, and clocks and deadlines are respected. It covers lost, delayed, repeated and replayed messages. It does not cover restoring an earlier copy of the room or a player deliberately breaking the rules.

</details>

Other plugins that read `nn::ldn` directly see the console's real radio, not the room.
