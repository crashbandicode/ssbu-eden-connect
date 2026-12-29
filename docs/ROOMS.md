# Rooms

A room is where you meet before a match. The easy way is a **room code**: nothing to set up on your router. You can also join **by address**.

[Back to the main page](../README.md)

To open the plugin's menu: at the main menu press **ZR**, highlight **Local Wireless**, press **Left**, then **A**.

## Make a room and join it

| Step | What to do | Watch |
| --- | --- | --- |
| **Create** | Choose **Room by code → Create room**. Read out the code. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/e6074c55a1860ed4ae9282e02f5836b51c97e5c2" autoplay muted loop playsinline controls></video><br>[Create a room](media/v026-code-host.mp4)<br>Watch: the code appears. |
| **Join** | Choose **Room by code**, type the code under **Room code**, then **Join**. Then ask to enter the host's room in the Rooms List. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/90a7a4dfcfe4c9a4c1c447c26c6cb024c55c1d1e" autoplay muted loop playsinline controls></video><br>[Join by code](media/v026-code-join.mp4)<br>Watch: the code is typed in. |
| **Play** | When everyone is in, the host chooses **Create a Room** in Smash. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/abfff07f7f2f1d0f6886d537ae513ca33ff83cfd" autoplay muted loop playsinline controls></video><br>[A match](media/ssc-030-local-battle.mp4)<br>Watch: a match in a room. |

## The code

| Question | Answer |
| --- | --- |
| What does it look like? | Eight letters and digits, XXXX-XXXX, with the time left beside it. |
| How do I type it? | Capitals and the hyphen are optional. O counts as 0, I and L as 1. The letter U is not used. |
| How long does it last? | A new one appears every 5 minutes. The old one still works for 60 seconds. |
| What is **Refreshing code…**? | The next code is not ready yet. |
| Can I stop a search? | Press **B** while it reads **Finding the room…**. That lasts up to 12 seconds. |

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/83d3d4d6d838316e3f93683ee2718bbb48635190" autoplay muted loop playsinline controls></video><br>[New code](media/ssc-031-new-code.mp4)

Watch: the timer ends and a new code appears.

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
| SSC 0.3.1 or 0.3.0 | SSC 0.3.1, 0.3.0 or the released Eden build with rooms by code | You can play together. |
| SSC 0.3.1 or 0.3.0 | Older | Usually **Update required**. |
| SSC 0.2.8 | 0.3.1 or 0.3.0 | **Could not connect. Check code, version and network.** |
| Eden 2026.12.26 | Newer | Eden says the other player's Eden uses an incompatible direct-connection version. |

SSC 0.2.x and Eden 2026.12.26 use an older protocol.

## Better connections

Players in a room automatically help carry each other's gameplay when that gives a better connection. This can use up to about 0.6 Mbit/s up and down. You cannot read or change what you carry. The room creator can still carry traffic between guests who cannot connect directly. [How players connect](CONNECTIONS.md#how-players-connect).

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/101f4ac5a1254fa0c7dd1614510502df3815987f" autoplay muted loop playsinline controls></video><br>[0.3.0 and 0.3.1 side by side](media/ssc-031-faster-route.mp4)

Watch: the ping above each side (simulated network).

## Leaving

| What happens | What the others see |
| --- | --- |
| The creator leaves or the console crashes | The room closes for everyone: **Room closed**. |
| An Eden creator hands the room over instead | A pause of about a second. An SSC player can become the new host. |
| During a hand-over | Lobbies and a match in progress are not carried over. A room is handed over only once. |
| A hand-over fails | **This room can't take new players anymore.** Create a new room to add people. |
| The host leaves a local room | Communication error 2618-0006. **OK** returns to the main menu. |

## Messages when joining

| Message | What it means |
| --- | --- |
| **Enter the 8-character room code** | The entry is not a code. Nothing is sent. |
| **Room not found. Check code and version.** | No room under that code. Ask for the current one, and check that both have the latest version. |
| **Could not connect. Check code, version and network.** | No host answered. Check the code first; if it is right, the two internet connections pass nothing to each other. |
| **No direct path to a player** | The host answered but the connection could not be completed. Try a room by address with a forwarded port. |
| **Room full** | All places are taken. |
| **Update required** | Both need the same version. |

## Rooms by address

Use these if a code does not work, or to play with a PC that runs OpenSmash. They need no account. In the menu, choose one of these.

| Choice | What to do | Watch |
| --- | --- | --- |
| **Join Eden room** / **Host Eden room** | Set **Players** to **Eden** for current Eden, or **OpenSmash** for the v0.5.9 Eden-compatible room client. Everyone uses the same setting. [Step-by-step with clips](EDEN-ROOMS.md) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/fa481ad6cdb8a1895226b2e9b05679aceca6dfba" autoplay muted loop playsinline controls></video><br>[Join and host](media/v020-profiles.mp4)<br>Watch: the **Players** setting. |
| **OpenSmash → Join private host** | On the PC choose **Host**, then create a Local Wireless room. On the plugin enter the PC's IPv4 and port (default **39420**). Ask to join in Smash. The PC host approves. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/20e6b9445e4fd02acd777842f6c7059ffedd0ed5" autoplay muted loop playsinline controls></video><br>[Join a PC](media/v020-private-join.mp4)<br>Watch: the request to the PC.<br><details><summary>Result on the PC</summary><img src="media/opensmash-pc-host-result.jpg" alt="Mario first, Meta Knight second"></details> |
| **OpenSmash → Host for OpenSmash** | Choose a port and create a Local Wireless room. On the PC choose **Join**, enter your address and port, then ask to join in Smash. Approve the challenger. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/20bda896522eb1afe3609760528ee64f91ce75ce" autoplay muted loop playsinline controls></video><br>[Host for a PC](media/v020-private-host.mp4)<br>Watch: the challenger is approved.<br><details><summary>Result on the PC</summary><img src="media/opensmash-pc-guest-result.jpg" alt="Simon first, Link second"></details> |

*The clips in this table are from Eden (`17dd7147`, December 14, 2026). The Create and Join clips at the top are from the v0.2.6 release file, December 23, 2026; the codes on them belong to closed rooms. PC result pictures are from OpenSmash v0.5.9.*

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
| Eden-compatible room on OpenSmash for Windows | **Settings → Advanced → YUZU ROOM**, enter the server, port, nickname and optional password, select **Eden / compatible**, then **Connect & play**. Set **Players** to **OpenSmash** on the plugin. |
| Keyboard limits | Eden-room passwords up to 32 characters. Host address: digits and periods, up to 15. Port: digits, up to 5. |
| PC room name (namespace) | Use the default, `smash`. |
| Places in a private host | Eight, including the host. |

**Unsupported in v0.3.1**

- Battle Arenas on OpenSmash: joining through the arena list is validated on the mock and on official OpenSmash, with a match to Results. Joining by Arena ID is not validated there.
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

This applies when an Eden creator hands a room over and SSC players are in it. A planned handover needs a majority of the players who last confirmed the room. Rooms created by code now carry a separate policy for private rooms. Once the exception is enabled, a live host that chooses to hand over can use a majority of the players staying in the room only if the previous majority is unavailable. This does not let players replace a host that crashed.

The exception puts more trust in the outgoing host. A modified host could misrepresent who stayed or hand the room to two people. Ranked or public rooms would keep the stricter rule.

The protection against two hosts admitting players at once assumes that each player runs an unmodified build, each host and signing key has only one active copy, and clocks and deadlines are respected. It covers lost, delayed, repeated and replayed messages. It does not cover restoring an earlier copy of the room or a player deliberately breaking the rules.

</details>

Other plugins that read `nn::ldn` directly see the console's real radio, not the room.
