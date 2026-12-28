# Eden room walkthrough

These clips show Eden Connect v0.1.x. In Smash Switch Connect, choose **Join Eden room** or **Host Eden room** and leave **Players** on **Eden** to follow them.

| Step | What to do | Watch |
| --- | --- | --- |
| **Open Eden Connect** | On Switch, press **ZR** at Main. Highlight **Local Wireless**, press **Left**, then **A**. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/5174ffa9471c7b56c9c185061e35f6531268f6f8" autoplay muted loop playsinline controls></video><br>[Eden capture](media/open-eden-connect.mp4) |
| **Switch joins** | Choose **Join**. Enter the Eden host’s IPv4, UDP port and password. Select **Join**, then request the host’s lobby in the Rooms List. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/c86acf7473a4988b903c89c7a235cd2227584988" autoplay muted loop playsinline controls></video><br>[Eden capture and Switch](media/join-eden-room.mp4) |
| **Eden hosts** | First choose **Multiplayer → Create Room** and set a password. In Smash, choose **Local Wireless → Create a Room**. Accept the challenger with **OK**. | ![Eden Create Room window](media/create-dialog.png)<br><video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/49c6c55ff0b8f7b14e5faf7f36acc263393ef980" autoplay muted loop playsinline controls></video><br>[Eden host](media/eden-approve.mp4) |
| **Switch hosts** | Choose **Host**. Set the port and password, then select **Host**. Share **Tell guests** and the password. Choose **Create a Room** in Smash. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/8e94cb314a4f8e430fc6f590ca70c05c659b7757" autoplay muted loop playsinline controls></video><br>[Eden capture](media/host-on-switch.mp4) |
| **Eden joins** | Choose **Multiplayer → Direct Connect to Room**. Enter the host’s exact address, port and password. Open Smash’s **Local Wireless** and request entry. | ![Eden Direct Connect window with example values](media/direct-dialog.png)<br><video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/ebd4f8a4ee07cd7aa78c9385064a514a17e2e3ab" autoplay muted loop playsinline controls></video><br>[Eden guest and Switch](media/eden-request.mp4) |
| **Create a room by code** | Choose **Room by code → Create room** and tell the others the code on the status line. When everyone is in, choose **Create a Room** in Smash. [Details](#create-a-room-by-code) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/e6074c55a1860ed4ae9282e02f5836b51c97e5c2" autoplay muted loop playsinline controls></video><br>[Eden capture](media/v026-code-host.mp4) |
| **Join a room by code** | Choose **Room by code**, enter the code under **Room code**, then **Join**. Then request the host's lobby in the Rooms List. [Details](#join-a-room-by-code) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/90a7a4dfcfe4c9a4c1c447c26c6cb024c55c1d1e" autoplay muted loop playsinline controls></video><br>[Eden capture](media/v026-code-join.mp4) |
| **Wrong password** | Press **B** once. Reopen Join and enter the password again. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/6856ce5e2324554820c4046abb147638a281451b" autoplay muted loop playsinline controls></video><br>[Eden capture](media/wrong-password.mp4) |
| **Host left** | Choose **Close** on the communication error to return to Main. A room by code closes for everyone when its creator leaves and reads **Room closed**. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/8537c851a79271a2a8c849da06ff9dee00cc3ef1" autoplay muted loop playsinline controls></video><br>[Eden capture](media/host-left-room.mp4) |
| **Public IP unavailable** | Hosting still works. Share the address yourself. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/4b608b6e3af25cf0ea517a9a3b80896fc7956306" autoplay muted loop playsinline controls></video><br>[Eden capture](media/public-ip-unavailable.mp4) |


## Create a room by code

- The code is eight letters and digits, shown as XXXX-XXXX, with the time left beside it. Every 5 minutes a new code replaces it; the old one still works for 60 seconds.
- **Refreshing code…** means the next code is not ready yet.
- A room created on the plugin holds four players. The line counts them, for example **2/4**.
- The host takes new players only while this line is on screen (this menu, the Local Wireless room list, the waiting room), not during fighter selection or a match.
- While the host waits on the room list or in the waiting room and a place is free, the room keeps getting new codes by itself, also before anyone has joined.
- Away from those screens, a room nobody has joined closes 10 minutes after it was created or last renewed. A room with players keeps them, reads **Room by code · connected** and gets a new code when the host is back.
- A full room shows no code.
- Gameplay goes straight between players who can connect directly. Others are reached through the room creator, or through a guest who turned on **Let other players in this room connect through me** (off by default, up to about 0.6 Mbit/s up and down).


## Join a room by code

Capitals and the hyphen are optional; O counts as 0, I and L as 1; the letter U is not used. **B** cancels while it reads **Finding the room…**, which lasts up to 12 seconds.

| Message | What it means |
| --- | --- |
| **Enter the 8-character room code** | The entry is not a code. Nothing is sent. |
| **Room not found. Check code and version.** | No room under that code. Ask for the current one, and check that both players have the latest version. |
| **Could not connect. Check code, version and network.** | Something was found under that code but no host answered. Check the code first; if it is right, the two networks pass nothing to each other. |
| **No direct path to a player** | The host answered but the connection could not be completed. Join/Host with a forwarded port is the way around. |
| **Room full** | All places are taken: four in a plugin room, eight in an Eden room. |
| **Update required** | The other side has a different room version. Both need the same version. |

A join while the host is in fighter selection or a match does not get in; try again when the host is back in the waiting room.

## Stored contacts

After a room by code, the plugin writes the public DHT nodes that answered (address, port, node id; at most 1,696 bytes) to `sd:/ultimate/smash-switch-connect/p2p-routing.bin` and reads them at the next room, so finding the other player starts faster. The SD card is not encrypted, so the file shows which DHT nodes this console talked to. To turn it off, create an empty file named `p2p-routing-off` in that folder: nothing is read or written any more, and the existing `p2p-routing.bin` can be deleted. An empty file named `p2p-cold` makes every room start without the stored contacts and also stops the writing; it wins over everything else. Remove the files to turn the store back on. *December 23, 2026.*

*December 13, 2026; the two room-by-code clips are from the v0.2.6 release file, December 23, 2026, and the codes on them belong to closed rooms. Eden keyboards and status use v0.1.1 (`f7710e2f`). Switch footage uses v0.1.0 (`2aa57f44`). Addresses are examples.*

