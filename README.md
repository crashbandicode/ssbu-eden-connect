# Smash Switch Connect

Play Super Smash Bros. Ultimate over the internet with friends: one player creates a room and reads out a short code, the others type it in. It works on a modded Nintendo Switch and in the Eden emulator, and can also switch the game's Online button to community online services.

<video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/2625d14bd998bc3f33a38ef65189225711be92c8" autoplay muted loop playsinline controls></video><br>[Open clip](docs/media/ssc-032-flow-full.mp4)

Watch: a PC creates a room, a Switch joins by code, then four players fight in another room.

**[Download Smash Switch Connect 0.3.4](https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/releases/tag/v0.3.4)**

New in 0.3.4: when a room's host leaves, another player takes the room over; when a volunteer drops, a second one steps in; the host gets a new code with **L3**; and offline play always uses your own save. Everybody in a room should update: a player on an older version can lose the room when the host changes.

New in 0.3.2: join a room through another player or a volunteer when a direct join is blocked, a simpler menu, and a list to pick your online service.

## What you need

| You need | Original | Our fork (optional) |
| --- | --- | --- |
| A modded Nintendo Switch, or the Eden emulator | | |
| Super Smash Bros. Ultimate **13.0.5** | | |
| Skyline, which lets the game load plugins | [Skyline](https://github.com/skyline-dev/skyline/releases/latest) | [Skyline fork](https://github.com/crashbandicode/skyline): safer logging |
| ARCropolis (the menu needs it) | [ARCropolis](https://github.com/Raytwo/ARCropolis/releases/latest) | [4.1.4-patched.8](https://github.com/crashbandicode/ARCropolis/releases/tag/v4.1.4-patched.8): new installs start with update checks off |

## Install

1. Close Smash.
2. Copy `libsmash_switch_connect.nro` to this folder on your SD card: `atmosphere/contents/01006A800016E000/romfs/skyline/plugins/`
3. In Eden only: **Airplane Mode** must be off. Eden 0.3.1 and newer start with it off. [Where to find it](docs/INSTALL.md#eden-airplane-mode).
4. Start Smash. The title screen shows `Smash Switch Connect Ver. 0.3.4`.

Upgrading, or coming from Eden Connect? [Read this first](docs/INSTALL.md).

## Ways to play

To open the plugin's menu: at the main menu press **ZR**, highlight **Local Wireless**, press **Left**, then **A**.

| I want to | What to press | Watch |
| --- | --- | --- |
| **Make a room for friends** | **Connect by: Room Code** → **Create Room**. Read out the code. [More](docs/ROOMS.md) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/0009192f631cb33e76f1836acc51033577038912" autoplay muted loop playsinline controls></video><br>[Create](docs/media/ssc-032-create-code-full.mp4) |
| **Join a friend's room** | **Connect by: Room Code** → **Join Room**, then type the code. [More](docs/ROOMS.md) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/0e91c175727d709bdbfbf77147fd2a1f906d0e14" autoplay muted loop playsinline controls></video><br>[Join](docs/media/ssc-032-join-code-full.mp4) |
| **Wait for late friends** | Stay in the waiting room. The new code is shown there. As the host, press **L3** to get one at once. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/83d3d4d6d838316e3f93683ee2718bbb48635190" autoplay muted loop playsinline controls></video><br>[New code](docs/media/ssc-031-new-code.mp4)<br>Watch: the timer ends and a new code appears. |
| **Change online service** | Highlight **Online**, press **L3** (GameCube controller: hold **X + Y**) and pick from the list. [More](docs/ONLINE-SERVICES.md) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/47fa0c9bba7411472313662d1d6cbbc6f29c00c7" autoplay muted loop playsinline controls></video><br>[The list](docs/media/ssc-032-service.mp4) |
| **Find a random opponent** | Pick a service, then play **Quickplay** as usual. | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/dccd245da334556f7237942589d7b6be0d3239e4" autoplay muted loop playsinline controls></video><br>[Quickplay](docs/media/ssc-032-opensmash-quickplay-2.mp4)<br>Watch: L3, OpenSmash, search, match, results. |
| **Join a public arena** | Pick a service, then open **Battle Arenas** as usual. [With friends on OpenSmash](docs/ONLINE-SERVICES.md#an-arena-with-friends-on-opensmash) | <video src="https://git.syntaxbyexample.com/intpa/ssbu-eden-connect/media/blob/0468f00cf8f2626a5f9774d6990c23667d00a707" autoplay muted loop playsinline controls></video><br>[Battle Arenas](docs/media/ssc-032-opensmash-arenas-2.mp4)<br>Watch: create an arena, a friend joins, results. |
| **Join by address instead** | **Connect by: IP Address** → choose **Room Type** → **Create Room** or **Join Room**. [More](docs/ROOMS.md#rooms-by-address) | *Clip follows* |

A room made by this plugin holds four players. You can also join a room made in Eden, which holds up to eight.

Players in a room automatically help carry each other's gameplay when that gives a better connection. This averages about 0.5 Mbit/s up and down, about 1 Mbit/s at busy moments, with a cap of 3 Mbit/s.

Cannot reach the room's creator? Another player in the room or a volunteer can let you in through their connection. [How it works](docs/ROOMS.md#if-you-cannot-reach-the-creator)

Each community online service keeps its own save. Your Nintendo save is not written.

## Signing in

Pando and OpenSmash need an account. Sign in from **Online Settings** with your phone. You stay signed in after a restart.
**[How to sign in, step by step](docs/SIGN-IN.md)**

## Common problems

| What you see | What to do |
| --- | --- |
| No version line on the title screen | Check the file is in the folder above, and that Skyline and ARCropolis work. |
| **Room not found. Check code and version.** | Ask for the current code. It changes every 5 minutes, and when the host asks for a new one. |
| **Could not connect. Check code, version and network.** | Check the code. If it is right, your two internet connections cannot reach each other. |
| **No direct path to a player** | Try [a room by address](docs/ROOMS.md#rooms-by-address) with an opened router port. |
| **Update required** | Everyone needs the newest version. |
| **Room full** | Every place in the room is taken. |
| **Room closed** | The host left and nobody could take the room over, or the host's game ended. [When that happens](docs/ROOMS.md#a-new-host). Make a new room. |
| **Players can't find the room. Reconnecting…** | The host's network is away. Wait: the code comes back by itself. |
| **Connection lost** | Join again. |
| **This room can't take new players anymore.** | Make a new room to add people. |
| **No Pando account** or **No OpenSmash account** | [Sign in](docs/SIGN-IN.md), or pick another service. |
| **The console's date is wrong. Set it in System Settings, then try again.** | Do that. |
| **Mods don't match** | OpenSmash only pairs players who use the same mods. |
| Pando or OpenSmash will not connect in Eden | Turn **Airplane Mode** off. |

## More

| Page | What is in it |
| --- | --- |
| [Install, upgrade, remove](docs/INSTALL.md) | Folders, upgrading, Eden settings |
| [Rooms](docs/ROOMS.md) | Codes, waiting, leaving, rooms by address |
| [Online services](docs/ONLINE-SERVICES.md) | Nintendo, Pando, OpenSmash |
| [Signing in](docs/SIGN-IN.md) | Every step on Switch and phone |
| [Settings](docs/SETTINGS.md) | Files you can change on the SD card |
| [Changes](CHANGELOG.md) · [Test results](VALIDATION.md) | What changed and what was tested |

For developers: [operating notes](docs/OPERATING-NOTES.md), [restrictions](docs/RESTRICTIONS.md), [decisions](docs/DECISIONS.md), [bridge state](docs/BRIDGE-STATE.md), [later optimizations](LATER-OPTIMIZATIONS.md). Build with `cargo test`, `cargo clippy --all-targets -- -D warnings` and `cargo skyline build --release`. [MIT license](LICENSE). Developed with the assistance of AI.

## Which connections work

Not sure your internet connection will work with a friend's? [Which connections work](docs/CONNECTIONS.md).
